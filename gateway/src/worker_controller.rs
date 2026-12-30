use std::collections::{HashMap, HashSet};
use std::sync::{Arc,Weak};
use laravel::db::sqlx::{self,Connection,SqliteConnection};
use std::time::{Duration, Instant, SystemTime};

use axum::{Router, extract::{State, ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade}}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, routing::get};
use chrono::{DateTime, SecondsFormat, Utc};
use tokio::sync::{Mutex, watch, mpsc, oneshot, Semaphore, OwnedSemaphorePermit};

use crate::database::runtime::DatabaseRuntime;
use crate::repositories::gateway_ownership_repository;
use crate::repositories::worker_repository::{self, WorkerScope};
use crate::services::cluster_service::ClusterConfig;
use crate::services::worker_execution_service::{self, ExecutionError, PinnedApproval};
use crate::services::worker_action_service::{RemoteUninstallAuthorization,AuthorizedMutationError,WorkerActionError};
use crate::services::mcp_tool_service::{self as mcp_tools,McpToolAuth,ToolFailure,McpJobRequest,FileMutationRequest,McpJobKind,ResolvedTarget};
use crate::auth::oauth_resource_service::AuthenticatedPrincipal;
use crate::services::worker_auth_service::{self, AuthenticatedWorker, ConnectRequest, WorkerAuthError, WorkerAuthService};
use crate::services::worker_connection_broker::{BrokerError, ConnectionHandle, JobOutcome, JobRequest, WorkerConnectionBroker};
use crate::services::worker_protocol::{self, InboundMessage, OutboundMessage};
use crate::services::worker_stream_service::{self as streams, FixtureStream, StreamHandle, StreamRequest, StreamCommand, StreamError, StreamEvent, StreamOutput, StreamRecord, StreamState};

async fn verify_pair_principal(connection: &mut SqliteConnection, scope: &WorkerScope<'_>,
    auth: &McpToolAuth) -> Result<AuthenticatedPrincipal,ExecutionError> {

    let denied=||ExecutionError::Broker(BrokerError::ForbiddenScope);
    let principal=mcp_tools::verify_terminal(connection,auth).await.map_err(|_|denied())?;
    let actual=mcp_tools::fleet_scope(&principal).map_err(|_|denied())?;
    match (scope,actual) {
        (WorkerScope::Admin,WorkerScope::Admin)=>{},
        (WorkerScope::Owner(expected),WorkerScope::Owner(actual)) if *expected==actual=>{},
        _=>return Err(denied()),
    }
    Ok(principal)
}

/// Fixed one-use maintenance handshake. A grant means the independently
/// authorized local controller may attempt its own trial; it is not OS
/// permission or release acceptance. Failure/close causes client recovery.
async fn run_pair_socket(
    context: &WorkerEndpoint,
    mut socket: WebSocket,
    scope: &WorkerScope<'_>,
    challenge: worker_execution_service::PairChallenge,
    mcp_auth: Option<&McpToolAuth>,
    signed_approval: Option<&(std::path::PathBuf,String)>,
) -> Result<(), ExecutionError> {
    // Revalidate the OAuth grant at the actual authorization boundary.
    async fn check_mcp(context: &WorkerEndpoint, scope: &WorkerScope<'_>, auth: Option<&McpToolAuth>) -> Result<(),ExecutionError> {
        let Some(auth)=auth else { return Ok(()); };
        let denied=||ExecutionError::Broker(BrokerError::ForbiddenScope);
        let mut db=context.database.connection().ok_or_else(denied)?.lock().await;
        verify_pair_principal(&mut db,scope,auth).await?;
        Ok(())
    }
    check_mcp(context,scope,mcp_auth).await?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Proof { signature: String }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reconnect { transaction: uuid::Uuid, artifact_sha256: String }

    async fn send(socket: &mut WebSocket, message: serde_json::Value) -> Result<(), ExecutionError> {
        tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Text(message.to_string().into())))
            .await.map_err(|_| ExecutionError::Broker(BrokerError::HeartbeatExpired))?
            .map_err(|_| ExecutionError::Broker(BrokerError::StaleConnection))
    }

    async fn receive<T: serde::de::DeserializeOwned>(socket: &mut WebSocket) -> Result<T, ExecutionError> {
        let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
        let Some(Ok(Message::Text(text))) = socket.recv().await else { return Err(denied()); };
        if text.len() > 4096 { return Err(denied()); }
        serde_json::from_str(&text).map_err(|_| denied())
    }

    let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
    send(&mut socket, serde_json::json!({"type":"challenge","message":challenge.message()})).await?;
    let proof: Proof = tokio::time::timeout(Duration::from_secs(5), receive(&mut socket))
        .await.map_err(|_| denied())??;
    if proof.signature.len() != 128 { return Err(denied()); }
    let signature = hex::decode(proof.signature).map_err(|_| denied())?;
    let peer_proof = context.request_runtime_pair_proof(scope, &challenge, &signature).await?;
    let trial = context.authorize_pair_trial_with_fence(scope, challenge, &peer_proof,
        signed_approval.is_some(),mcp_auth).await?;
    let transaction = trial.transaction();
    send(&mut socket, serde_json::json!({"type":"maintenance_granted","transaction":transaction})).await?;
    let report: Reconnect = receive(&mut socket).await?;
    if !trial.matches_report(report.transaction, &report.artifact_sha256) {
        return Err(denied());
    }
    check_mcp(context,scope,mcp_auth).await?;
    context.observe_pair_reconnect(scope, &trial, transaction).await?;
    send(&mut socket, serde_json::json!({"type":"reconnect_observed","transaction":transaction,"accepted":false})).await?;
    let Some((path,pin))=signed_approval else { return Ok(()); };
    let auth=mcp_auth.ok_or_else(denied)?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AcceptRequest {
        #[serde(rename="type")]
        kind:String,
        evidence:worker_execution_service::SignedAcceptance,
    }
    let request:AcceptRequest=tokio::time::timeout(Duration::from_secs(5),receive(&mut socket))
        .await.map_err(|_|denied())??;
    if request.kind!="accept_signed_release" {return Err(denied());}
    check_mcp(context,scope,Some(auth)).await?;
    {
        let mut state=context.state.lock().await;
        if state.closed {return Err(denied());}
        let mut db=context.database.connection().ok_or_else(denied)?.lock().await;
        let principal=mcp_tools::verify_terminal(&mut db,auth).await.map_err(|_|denied())?;
        let actual=mcp_tools::fleet_scope(&principal).map_err(|_|denied())?;
        worker_execution_service::authorize_signed_acceptance(
            &mut db,&state.broker,&actual,&trial,PinnedApproval {path,sha256:pin},&request.evidence,Instant::now()).await?;
        let mut fence=state.signed_fence.clone().filter(|f|f.approval.transaction==transaction
            && f.principal.as_ref()==Some(&principal) && f.acceptance_sha256==*pin && f.accepted_commit.is_none()).ok_or_else(denied)?;
        fence.accepted_commit=Some(request.evidence.commit().to_owned());
        fence.persist(&mut db,Some("signed_acceptance_authorized")).await?;
        state.signed_fence=Some(fence);
    }
    send(&mut socket,serde_json::json!({"type":"release_accepted","accepted":true,"evidence":request.evidence})).await?;
    // A grant is not completion. Observe the separate terminal heartbeat
    // (the local executor fsyncs the journal before its target reports it).
    tokio::time::timeout(Duration::from_secs(30),async {
        loop {
            if context.state.lock().await.signed_fence.as_ref().is_none_or(|f|f.approval.transaction!=transaction) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.map_err(|_|denied())?;
    Ok(())
}

const REVALIDATE_INTERVAL: Duration = Duration::from_secs(20);
const SEND_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const OUTBOUND_QUEUE_SLOTS: usize = 2;
const CONTROL_QUEUE_SLOTS: usize = 1;
const CONNECTION_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const CONNECTION_PROBE_NONCE_BYTES: usize = 12;
const MAX_ALERT_DELIVERIES: usize = 8;
const CONTROL_GLOBAL_BYTES: usize = 64 * 1024;
const OUTBOUND_GLOBAL_BYTES: usize = 8 * 1024 * 1024;
const STREAM_OUTPUT_GLOBAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_PRESENCE_REPAIRS: usize = 1024;
const MAX_SOCKET_TASKS: u32 = 1024;
const SOCKET_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
struct SocketClose {
    code: u16,
    reason: &'static str,
}

impl SocketClose {
    const NORMAL: Self = Self { code: 1000, reason: "" };
    const SHUTDOWN: Self = Self { code: 1001, reason: "server-shutdown" };
    const REPLACED: Self = Self { code: 4001, reason: "replaced" };
    const EXPIRED: Self = Self { code: 4002, reason: "heartbeat-expired" };
    const OWNER_DISABLED: Self = Self { code: 4003, reason: "owner-disabled" };
    const WORKER_DISABLED: Self = Self { code: 4003, reason: "worker-disabled" };
    const IDENTITY_CHANGED: Self = Self { code: 4003, reason: "worker-identity-changed" };
    const CAPABILITY_REVOKED: Self = Self { code: 4003, reason: "worker-capability-revoked" };
    const UNAVAILABLE: Self = Self { code: 4003, reason: "worker-status-unavailable" };
    const REMOVED: Self = Self { code: 4004, reason: "worker-removed" };
    const STREAM_FAILURE: Self = Self { code: 1011, reason: "stream-failed" };
}

/// WorkerDisconnect
///
/// @description Business reason for an administrative disconnect, mapped to
/// the baseline authoritative close code. Callers must pass the reason that
/// matches the committed database change; the socket is never closed with a
/// generic code when a specific one is known.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkerDisconnect {
    Disabled,
    Removed,
}

impl WorkerDisconnect {

    fn socket_close(self) -> SocketClose {

        match self {
            Self::Disabled => SocketClose::WORKER_DISABLED,
            Self::Removed => SocketClose::REMOVED,
        }
    }
}

/// GenerationLease
///
/// @description A live transport-state guard bound to one exact generation.
/// The holder is the only actor that can observe and then act on that
/// generation without a reconnect interleaving. It must acquire the database
/// lock after this lease, never before, to preserve the transport -> database
/// order used by socket registration.
pub struct GenerationLease<'a> {
    _state: tokio::sync::MutexGuard<'a, TransportState>,
    handle: ConnectionHandle,
}

impl GenerationLease<'_> {

    /// handle
    ///
    /// @description Return the exact generation this lease observed. Callers
    /// may clone it and later pass it to `disconnect_generation`.
    pub fn handle(&self) -> &ConnectionHandle {

        (&self.handle) as _
    }
}

/// MutationLease
///
/// @description A transport-state guard that a lifecycle mutation holds for
/// its whole database transaction, whether or not a socket is registered. It
/// is distinct from `GenerationLease`: that online lease refuses to exist for
/// an offline or expired Worker, which would leave the transport lock
/// unheld and let a registration interleave with the committed write. This
/// lease is always returned and carries the exact registered generation, or
/// None when no socket is registered. It captures a registered but
/// heartbeat-expired generation too, because that socket still exists and is
/// owned by this Worker: a disable or removal must be able to close precisely
/// it (and nothing else). It must still be acquired before the database lock
/// (sessions -> transport -> database), and its acquisition never waits on
/// database or network work.
pub struct MutationLease<'a> {
    _state: tokio::sync::MutexGuard<'a, TransportState>,
    handle: Option<ConnectionHandle>,
}

impl MutationLease<'_> {

    /// handle
    ///
    /// @description Return the exact generation registered while the lease was
    /// acquired, or None when no socket was registered. Callers may clone it
    /// and later pass it to `disconnect_generation`, which is a no-op once a
    /// replacement generation owns the socket.
    pub fn handle(&self) -> Option<&ConnectionHandle> {

        self.handle.as_ref()
    }
}

struct PendingConnectionProbe {
    nonce: Vec<u8>,
    started: Instant,
    deadline: Instant,
    reply: oneshot::Sender<u64>,
}

struct LiveConnection {
    handle: ConnectionHandle,
    stop: watch::Sender<SocketClose>,
    outbound: mpsc::Sender<QueuedJob>,
    control: mpsc::Sender<QueuedJob>,
    streams: HashMap<String, StreamRecord>,
    probe: Option<PendingConnectionProbe>,
}


enum FrameTarget {
    ConnectionProbe,
    Job(String),
    McpJob { id:String, auth:Arc<McpToolAuth>, target:String, principal_id:String, client_id:String, owner:Option<String>, profile_id:Option<String> },
    UpdateCheck(String),
    PairProof(String),
    RemoteUninstall {id:String,authorization:Arc<RemoteUninstallAuthorization>},
    Stream { id: String, closing: bool },
}

struct QueuedJob {
    target: FrameTarget,
    frame: Vec<u8>,
    deadline: Instant,
    // Count bytes until the socket send finishes, including dequeued frames.
    _budget: OwnedSemaphorePermit,
}

pub struct FixtureJob {
    pub job_id: String,
    pub outcome: oneshot::Receiver<JobOutcome>,
}

#[derive(Debug)]
pub enum EnqueueError {
    Offline,
    Backpressure,
    Execution(ExecutionError),
}

// A local owner may arm exactly one MCP-triggered trial. The wire cannot
// supply the approval, service, path, or the permitted OAuth client.
type PairAdmission = (worker_execution_service::PairChallenge,Arc<McpToolAuth>);
struct PendingMcpPair {
    owner:Option<String>,
    client_id:String,
    approval_path:std::path::PathBuf,
    approval_sha256:String,
    deadline:Instant,
    sender:oneshot::Sender<PairAdmission>,
}

// The configured signed trial fences its target before admission. It survives
// socket replacement; terminal reports are observed only from that identity.
#[derive(Clone,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedFence {
    approval:worker_execution_service::PairApproval,
    principal:Option<AuthenticatedPrincipal>,
    target_key:Option<String>,
    owner:Option<String>,
    accepted_commit:Option<String>,
    client_id:String,
    approval_sha256:String,
    acceptance_sha256:String,
    terminal:Option<worker_protocol::PairMaintenance>,
    #[serde(default)]
    unknown_reported:bool,
}

const FENCE_PREFIX:&str="dev.signed_pair.";

impl SignedFence {
    fn key(&self)->String {format!("{FENCE_PREFIX}{}",self.approval.transaction)}
    fn decode(value:&str)->Result<Self,ExecutionError> {
        serde_json::from_str(value).map_err(|_|ExecutionError::Broker(BrokerError::InvalidMessage))
    }
    /// A DEV challenge can observe only a durably closed, quiescent
    /// Gateway admission path. This is deliberately NOT local workload
    /// drain proof and cannot authorize OS service control.
    fn allows_challenge(&self, state: &TransportState,
        challenge: &worker_execution_service::PairChallenge, now: Instant) -> bool {
        self.admission_observation(state, challenge, now) == PairAdmissionObservation::Quiescent
    }

    fn admission_observation(&self, state: &TransportState,
        challenge: &worker_execution_service::PairChallenge, now: Instant) -> PairAdmissionObservation {
        use PairAdmissionObservation::{Busy, Quiescent, Unknown};
        let target = challenge.target();
        let peer = challenge.peer();
        if state.closed || self.unknown_reported || self.terminal.is_some()
            || self.accepted_commit.is_some()
            || self.approval.transaction != challenge.transaction()
            || self.approval.target != target.worker_id()
            || self.approval.peer != peer.worker_id()
            || self.target_key.as_deref() != Some(challenge.target_key())
            || !state.broker.maintenance_fenced_for(target.worker_id(), self.approval.transaction)
        {
            return Unknown;
        }
        // Require both original authenticated generations and live transport
        // entries. A reconnect, missing heartbeat or missing runtime report
        // must not turn into an empty queue observation.
        for handle in [target, peer] {
            if !state.live.get(handle.worker_id()).is_some_and(|live| &live.handle == handle)
                || state.broker.runtime_report(handle, now).is_none()
            {
                return Unknown;
            }
        }
        let blocked = state.broker.runtime_report(target, now)
            .and_then(|report| report.pair_maintenance.as_ref())
            .is_some_and(|report| report.transaction_id == self.approval.transaction.simple().to_string()
                && report.phase == "blocked");
        if !blocked {
            return Unknown;
        }
        match state.broker.pending_jobs_empty(target, now) {
            Some(true) => {}
            Some(false) => return Busy,
            None => return Unknown,
        }
        if state.live.get(target.worker_id()).is_some_and(|live| !live.streams.is_empty())
            || state.logical_mutations.get(target.worker_id()).is_some_and(|lease| lease.strong_count() > 0)
        {
            return Busy;
        }
        Quiescent
    }

    async fn read(connection:&mut SqliteConnection,id:uuid::Uuid)->Result<Option<Self>,ExecutionError> {
        let row=sqlx::query_scalar::<_,String>("SELECT value FROM system_settings WHERE key=?")
            .bind(format!("{FENCE_PREFIX}{id}")).fetch_optional(connection).await.map_err(ExecutionError::Database)?;
        row.as_deref().map(Self::decode).transpose()
    }
    async fn active(connection:&mut SqliteConnection)->Result<Option<Self>,ExecutionError> {
        let rows=sqlx::query_scalar::<_,String>("SELECT value FROM system_settings WHERE key LIKE 'dev.signed_pair.%' AND json_extract(value,'$.terminal') IS NULL LIMIT 2")
            .fetch_all(connection).await.map_err(ExecutionError::Database)?;
        if rows.len()>1 {return Err(ExecutionError::Broker(BrokerError::InvalidMessage));}
        rows.first().map(|v|Self::decode(v)).transpose()
    }
    async fn persist(&self,connection:&mut SqliteConnection,phase:Option<&str>)->Result<(),ExecutionError> {
        let data=serde_json::to_string(self).map_err(|_|ExecutionError::Broker(BrokerError::InvalidMessage))?;
        let mut tx=connection.begin_with("BEGIN IMMEDIATE").await.map_err(ExecutionError::Database)?;
        if let Some(prior)=Self::read(&mut tx,self.approval.transaction).await? {
            if serde_json::to_string(&prior).ok().as_deref()==Some(data.as_str()) {return tx.commit().await.map_err(ExecutionError::Database);}
            // Never overwrite settled evidence or regress a durable phase.
            let denied=||ExecutionError::Broker(BrokerError::InvalidMessage);
            if prior.terminal.is_some() || prior.approval!=self.approval || prior.owner!=self.owner
                || prior.target_key!=self.target_key || prior.client_id!=self.client_id
                || prior.approval_sha256!=self.approval_sha256 || prior.acceptance_sha256!=self.acceptance_sha256
                || prior.principal.as_ref().is_some_and(|p|self.principal.as_ref()!=Some(p))
                || prior.accepted_commit.as_ref().is_some_and(|c|self.accepted_commit.as_ref()!=Some(c))
                || (prior.unknown_reported && !self.unknown_reported) {
                return Err(denied());
            }
            let valid=match phase {
                Some("admitted")=>prior.principal.is_none() && self.principal.is_some() && self.terminal.is_none(),
                Some("signed_acceptance_authorized")=>prior.principal.is_some() && prior.accepted_commit.is_none() && self.accepted_commit.is_some() && self.terminal.is_none(),
                Some("committed_reported"|"rolled_back_reported"|"preparation_aborted")=>self.terminal.is_some(),
                Some("outcome_unknown")=>prior.principal.is_some() && !prior.unknown_reported && self.unknown_reported
                    && prior.accepted_commit==self.accepted_commit && self.terminal.is_none(),
                _=>false,
            };
            if !valid {return Err(denied());}
        } else if phase.is_some() {return Err(ExecutionError::Broker(BrokerError::InvalidMessage));}
        sqlx::query("INSERT INTO system_settings(key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at")
            .bind(self.key()).bind(data).bind(wall_time()).execute(&mut *tx).await.map_err(ExecutionError::Database)?;
        if let (Some(phase),Some(principal))=(phase,self.principal.as_ref()) {
            crate::services::mcp_audit_service::durable_cross_update_audit(&mut tx,principal,
                &self.approval.transaction.to_string(),phase,self.terminal.as_ref()).await.map_err(ExecutionError::Database)?;
        }
        tx.commit().await.map_err(ExecutionError::Database)
    }
    async fn mark_unknown(&mut self,connection:&mut SqliteConnection)->Result<(),ExecutionError> {
        if self.principal.is_none() || self.terminal.is_some() || self.unknown_reported {return Ok(());}
        let mut next=self.clone();
        next.unknown_reported=true;
        next.persist(connection,Some("outcome_unknown")).await?;
        *self=next;
        Ok(())
    }
}

/// DEV Gateway accounting is distinct from a Worker/kernel drain receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PairAdmissionObservation {
    Unknown,
    Busy,
    Quiescent,
}

#[derive(Default)]
struct TransportState {
    logical_mutations:HashMap<String,Weak<()>>,
    signed_fence:Option<SignedFence>,
    mcp_pair:Option<PendingMcpPair>,
    closed: bool,
    presence_repairs: HashSet<String>,
    auth: WorkerAuthService,
    broker: WorkerConnectionBroker,
    live: HashMap<String, LiveConnection>,
}

impl TransportState {
    fn mutation_drain_lease(&mut self,worker_id:&str)->Arc<()> {
        self.logical_mutations.retain(|_,lease|lease.strong_count()>0);
        let lease=self.logical_mutations.get(worker_id).and_then(Weak::upgrade).unwrap_or_else(||Arc::new(()));
        self.logical_mutations.insert(worker_id.to_owned(),Arc::downgrade(&lease));
        lease
    }
}

/// MutationBinding
///
/// @description Pin multi-step file mutations to the original principal, scoped target
/// and signed socket generation. This is not a filesystem lock.
struct MutationBinding {
    principal: AuthenticatedPrincipal,
    target: ResolvedTarget,
    handle: ConnectionHandle,
    _drain:Arc<()>,
}

impl MutationBinding {

    fn matches(&self,principal:&AuthenticatedPrincipal,target:&ResolvedTarget,handle:&ConnectionHandle) -> bool {

        self.handle==*handle && self.target.worker_id==target.worker_id
            && self.target.profile_id==target.profile_id
            && self.principal.principal_id==principal.principal_id
            && self.principal.client_id==principal.client_id
            && self.principal.owner_user_id==principal.owner_user_id
    }
}

/// WorkerEndpoint
///
/// @description Explicit disposable WebSocket transport. No default routes,
/// TLS configuration or enrollment HTTP are exposed. Internal fixture enqueue
/// requires an already authorized caller scope; no dispatch HTTP route.
/// All lifecycle paths lock transport state before the database connection.
pub struct WorkerEndpoint {
    database: Arc<DatabaseRuntime>,
    state: Mutex<TransportState>,
    outbound_budget: Arc<Semaphore>,
    control_budget: Arc<Semaphore>,
    stream_output_budget: Arc<Semaphore>,
    socket_tasks: Arc<Semaphore>,
    alert_slots: Arc<Semaphore>,
    alert_application_key: Option<zeroize::Zeroizing<String>>,
    cluster: Option<Arc<ClusterConfig>>,
}

impl WorkerEndpoint {

    /// new
    ///
    /// @description Consume an exclusive disposable database and clear stale
    /// presence before any socket can register. Refuse startup on write failure.
    pub async fn new(database: DatabaseRuntime) -> Option<Arc<Self>> {

        Self::new_with_application_key(database,None).await
    }

    pub(crate) async fn new_with_application_key(database:DatabaseRuntime,application_key:Option<String>) -> Option<Arc<Self>> {

        Self::new_with_cluster(database,application_key,None).await
    }

    /// new_with_cluster
    ///
    /// @description Construct the transport as a member of an active-active
    /// cluster. In cluster mode stale presence is not cleared at startup: a
    /// sibling gateway may legitimately own live Workers, and expired rows are
    /// pruned individually instead.
    pub(crate) async fn new_with_cluster(database:DatabaseRuntime,application_key:Option<String>,cluster:Option<Arc<ClusterConfig>>) -> Option<Arc<Self>> {

        if !database.accepts_gateway() {
            return None;
        }

        let mut state=TransportState::default();
        {
            let mut connection = database.connection()?.lock().await;
            if cluster.is_some() {
                gateway_ownership_repository::prune_expired(&mut connection,&wall_time()).await.ok()?;
            } else {
                worker_repository::reset_stale_presence(&mut connection,&wall_time()).await.ok()?;
            }
            if matches!(database.label(),"dev-owned"|"test-sqlite")
                && let Some(mut fence)=SignedFence::active(&mut connection).await.ok()? {
                fence.mark_unknown(&mut connection).await.ok()?;
                state.broker.fence_maintenance(&fence.approval.target,fence.approval.transaction).ok()?;
                state.signed_fence=Some(fence);
            }
        }

        let context = Arc::new(Self { database:Arc::new(database), state: Mutex::new(state), outbound_budget: Arc::new(Semaphore::new(OUTBOUND_GLOBAL_BYTES)), stream_output_budget: Arc::new(Semaphore::new(STREAM_OUTPUT_GLOBAL_BYTES)), control_budget: Arc::new(Semaphore::new(CONTROL_GLOBAL_BYTES)), socket_tasks: Arc::new(Semaphore::new(MAX_SOCKET_TASKS as usize)), alert_slots:Arc::new(Semaphore::new(MAX_ALERT_DELIVERIES)),alert_application_key:application_key.map(zeroize::Zeroizing::new), cluster });

        Some(context)
    }

    /// cluster
    ///
    /// @description Cluster identity of this process, or None for a standalone
    /// gateway. Routing decisions use this; it never grants authority.
    pub(crate) fn cluster(&self) -> Option<&Arc<ClusterConfig>> {

        self.cluster.as_ref()
    }

    pub fn router(self: &Arc<Self>) -> Router {

        Router::new()
            .route(worker_auth_service::CONNECT_PATH, get(upgrade))
            .with_state(self.clone())
    }



    /// shutdown
    ///
    /// @description Permanently stop admission, release all local jobs and
    /// streams, request normal server shutdown on live sockets, and persist
    /// offline presence. Unresolved database repairs can be retried.
    /// A normal shutdown is not an authoritative remote workload revocation.
    pub async fn shutdown(&self) -> Result<(),usize> {

        let mut state = self.state.lock().await;
        state.closed = true;
        state.mcp_pair.take();
        let live_connections = std::mem::take(&mut state.live);
        for (worker_id,live) in live_connections {
            let _ = live.stop.send(SocketClose::SHUTDOWN);
            state.broker.disconnect(&live.handle);
            // Cluster mode: release ownership immediately so a sibling gateway
            // can accept this Worker's reconnect as soon as it arrives, without
            // waiting for the ownership TTL to expire.
            if let Some(cluster) = self.cluster()
                && let Some(database) = self.database.connection()
            {
                let mut connection = database.lock().await;
                let _ = gateway_ownership_repository::release(&mut connection,&worker_id,&cluster.gateway_id,&live.handle.generation_id()).await;
            }
            state.presence_repairs.insert(worker_id);
        }
        state.broker = WorkerConnectionBroker::default();
        repair_presence(self,&mut state).await;

        if !state.presence_repairs.is_empty() {
            return Err(state.presence_repairs.len());
        }

        Ok(())
    }

    /// wait_for_socket_drain
    ///
    /// @description After closing admission, wait for all admitted upgrade
    /// callbacks (including replaced generations) to release their permits.
    /// Never hold the transport lock while waiting for socket completion.
    /// False means admission is still open or the bounded drain timed out.
    pub async fn wait_for_socket_drain(&self) -> bool {

        if !self.state.lock().await.closed {
            return false;
        }
        let drained = matches!(tokio::time::timeout(SOCKET_DRAIN_TIMEOUT,
            self.socket_tasks.acquire_many(MAX_SOCKET_TASKS)).await,Ok(Ok(_)));

        drained
    }

    /// reconcile_presence
    ///
    /// @description Retry failed offline writes without touching a newer
    /// authenticated generation. Returns unresolved repair count.
    pub async fn reconcile_presence(&self) -> usize {

        let mut state = self.state.lock().await;
        repair_presence(self,&mut state).await;
        state.presence_repairs.len()
    }

    /// transport_lock_is_held
    ///
    /// @description Fixture observation seam. Report whether the transport
    /// lock is currently held by someone else, without waiting for it. The race
    /// tests use this to observe that a business mutation holds the transport
    /// lock while parked on its database write, which is the exclusion property
    /// registration depends on. It observes a lock and grants no authority; it
    /// exists only on this disposable fixture endpoint, which the default
    /// application never constructs.
    pub fn transport_lock_is_held(&self) -> bool {

        self.state.try_lock().is_err()
    }

    /// probe_connection
    ///
    /// @description Send a real WebSocket Ping through the existing bounded
    /// control queue, then wait for its exact Pong on the same generation.
    /// No job/capability or Worker protocol change, and no lock across I/O.
    pub(crate) async fn probe_connection(&self,worker_id:&str,scope:&WorkerScope<'_>) -> serde_json::Value {

        let pending = self.begin_connection_probe(worker_id,scope).await;
        let (nonce,handle,receiver,deadline) = match pending {
            Ok(pending) => pending,
            Err(reason) => return probe_result(None,reason),
        };
        let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),receiver).await;
        let mut state = self.state.lock().await;
        let live = state.live.get_mut(worker_id).filter(|live| live.handle==handle);
        if let Some(live) = live
            && live.probe.as_ref().is_some_and(|probe|probe.nonce==nonce) {
                live.probe=None;
            }
        match result {
            Ok(Ok(latency)) if state.live.get(worker_id).is_some_and(|live|live.handle==handle) => probe_result(Some(latency),""),
            Ok(_) => probe_result(None,"worker_disconnected"),
            Err(_) => probe_result(None,"probe_timeout"),
        }
    }

    async fn begin_connection_probe(&self,worker_id:&str,scope:&WorkerScope<'_>)
        -> Result<(Vec<u8>,ConnectionHandle,oneshot::Receiver<u64>,Instant),&'static str> {

        use ring::rand::{SecureRandom,SystemRandom};
        let mut nonce=vec![0;CONNECTION_PROBE_NONCE_BYTES];
        SystemRandom::new().fill(&mut nonce).map_err(|_|"probe_failed")?;
        let mut state=self.state.lock().await;
        if state.closed {return Err("worker_offline");}
        let live=state.live.get(worker_id).ok_or("worker_offline")?;
        let handle=live.handle.clone();
        let mut connection=self.database.connection().ok_or("probe_failed")?.lock().await;
        let (worker,owner_status)=worker_repository::find_connect_identity(&mut connection,worker_id).await
            .map_err(|_|"probe_failed")?.ok_or("worker_offline")?;
        let allowed=match scope {
            WorkerScope::Admin=>worker.owner_user_id.is_none(),
            WorkerScope::Owner(owner)=>worker.owner_user_id.as_deref()==Some(*owner),
        };
        let now=Instant::now();
        if !allowed || state.broker.verify_current_identity(&handle,&worker,owner_status.as_deref(),now).is_err() {
            return Err("worker_offline");
        }
        let live=state.live.get_mut(worker_id).ok_or("worker_offline")?;
        if live.probe.as_ref().is_some_and(|probe|probe.deadline>now && !probe.reply.is_closed()) {
            return Err("probe_failed");
        }
        let slot=live.control.clone().try_reserve_owned().map_err(|_|"probe_failed")?;
        let budget=self.control_budget.clone().try_acquire_many_owned(CONNECTION_PROBE_NONCE_BYTES as u32)
            .map_err(|_|"probe_failed")?;
        let deadline=now+CONNECTION_PROBE_TIMEOUT;
        let (reply,receiver)=oneshot::channel();
        live.probe=Some(PendingConnectionProbe {nonce:nonce.clone(),started:now,deadline,reply});
        slot.send(QueuedJob {target:FrameTarget::ConnectionProbe,frame:nonce.clone(),deadline,_budget:budget});

        Ok((nonce,handle,receiver,deadline))
    }

    /// worker_online
    ///
    /// @description Report whether an enabled generation currently holds a
    /// live socket. Used only by the isolated browser lifecycle controller to
    /// enforce the baseline "enabled and online" prerequisite. Reads the same
    /// transport state lock as registration, so a concurrent disconnect cannot
    /// interleave between the check and the caller's next action.
    pub async fn worker_online(&self, worker_id: &str) -> bool {

        let state = self.state.lock().await;
        !state.closed && state.broker.is_online(worker_id, Instant::now())
    }

    /// worker_connected_anywhere
    ///
    /// @description Read-only deployment presence for list views in an
    /// active-active cluster: true when this process or a sibling gateway holds
    /// a live generation for the Worker. It never authorizes dispatch; local
    /// operations must still use the local generation checks.
    pub async fn worker_connected_anywhere(&self, worker_id: &str) -> bool {

        if self.worker_online(worker_id).await {
            return true;
        }
        if self.cluster.is_none() {
            return false;
        }
        let Some(database) = self.database.connection() else {
            return false;
        };
        let mut connection = database.lock().await;
        gateway_ownership_repository::owner(&mut connection, worker_id).await.ok().flatten().is_some()
    }

    /// runtime_report
    ///
    /// @description Copy the current generation's self-reported runtime
    /// metadata for the read-only admin update check. Returns None when no
    /// live generation is registered. The report is observation only; it never
    /// authorizes a release or an installation.
    pub async fn runtime_report(&self, worker_id: &str) -> Option<crate::services::worker_protocol::RuntimeReport> {

        let state = self.state.lock().await;
        let handle = state.broker.current_handle(worker_id)?;
        state.broker.runtime_report(handle, Instant::now()).cloned()
    }

    pub(crate) async fn live_runtime_reports(&self) -> HashMap<String, crate::services::worker_protocol::RuntimeReport> {
        let state = self.state.lock().await;
        state.broker.live_runtime_reports(Instant::now())
    }

    /// Serve one locally approved transaction on a dedicated loopback TLS
    /// listener. The regular worker/MCP routers never expose this endpoint.
    /// Only the local controller chooses the approval and listener; the wire
    /// carries no paths, commands, service names or approval inputs.
    /// Locally provision the one-shot MCP trigger before starting the listener.
    pub(crate) async fn provision_mcp_pair(
        &self, owner:Option<String>,client_id:String,approval_path:std::path::PathBuf,
        approval_sha256:String,
        signed_pin:Option<String>,
    )->Result<oneshot::Receiver<PairAdmission>,ExecutionError> {
        let denied=||ExecutionError::Broker(BrokerError::ForbiddenScope);
        if !matches!(self.database.label(),"dev-owned"|"test-sqlite")
            || client_id.is_empty() || client_id.len()>128 {
            return Err(denied());
        }
        let mut state=self.state.lock().await;
        if state.closed || state.mcp_pair.is_some() { return Err(denied()); }
        if let Some(acceptance_sha256)=signed_pin {
            if !worker_execution_service::valid_sha(&acceptance_sha256) {return Err(denied());}
            let approval=worker_execution_service::read_pair_fence(&approval_path,&approval_sha256)?;
            let mut db=self.database.connection().ok_or_else(denied)?.lock().await;
            if let Some(prior)=SignedFence::read(&mut db,approval.transaction).await? {
                if prior.approval!=approval || prior.owner!=owner || prior.client_id!=client_id
                    || prior.approval_sha256!=approval_sha256 || prior.acceptance_sha256!=acceptance_sha256
                    || state.signed_fence.as_ref().is_some_and(|f|f.approval.transaction!=approval.transaction) {
                    return Err(denied());
                }
                // A restored or settled transaction is never dispatched again.
                // Only its authenticated terminal heartbeat may settle it.
                let (_closed,receiver)=oneshot::channel();
                return Ok(receiver);
            }
            if state.signed_fence.is_some() {return Err(denied());}
            if state.live.get(&approval.target).is_some_and(|live|!live.streams.is_empty())
                || state.logical_mutations.get(&approval.target).is_some_and(|lease|lease.strong_count()>0) {
                return Err(ExecutionError::Broker(BrokerError::JobCapacity));
            }
            let (worker,owner_status)=worker_repository::find_connect_identity(&mut db,&approval.target)
                .await.map_err(ExecutionError::Database)?.ok_or_else(denied)?;
            let (peer,peer_owner_status)=worker_repository::find_connect_identity(&mut db,&approval.peer)
                .await.map_err(ExecutionError::Database)?.ok_or_else(denied)?;
            for (agent,status) in [(&worker,owner_status),(&peer,peer_owner_status)] {
                if agent.owner_user_id!=owner || !agent.enabled || agent.execution_mode=="hosted"
                    || agent.hosted_isolated || (owner.is_some() && status.as_deref()!=Some("active")) {
                    return Err(denied());
                }
            }
            let target_key=worker_auth_service::decode_public_key(&worker.public_key).map_err(|_|denied())?;
            let peer_key=worker_auth_service::decode_public_key(&peer.public_key).map_err(|_|denied())?;
            if target_key==peer_key {return Err(denied());}
            state.broker.fence_maintenance(&approval.target,approval.transaction).map_err(ExecutionError::Broker)?;
            let fence=SignedFence{approval,principal:None,target_key:Some(worker.public_key),owner:owner.clone(),accepted_commit:None,
                client_id:client_id.clone(),approval_sha256:approval_sha256.clone(),acceptance_sha256,terminal:None,unknown_reported:false};
            // A write failure may be ambiguous. Keep admission closed until
            // the owner reconciles the database; never reopen on that error.
            state.signed_fence=Some(fence.clone());
            fence.persist(&mut db,None).await?;
        } else if state.signed_fence.is_some() {return Err(denied());}
        let (sender,receiver)=oneshot::channel();
        state.mcp_pair=Some(PendingMcpPair {owner,client_id,approval_path,approval_sha256,
            deadline:Instant::now()+Duration::from_secs(90),sender});
        Ok(receiver)
    }

    /// Explicit MCP admission. A normal terminal grant is insufficient:
    /// exact owner, client, locally provisioned approval and live pair must
    /// all match. Persist an operation-specific audit before the one-shot send.
    pub(crate) async fn trigger_mcp_pair(
        &self, auth:Arc<McpToolAuth>, target:&str, transaction:uuid::Uuid,
    )->Result<serde_json::Value,ToolFailure> {
        let mut state=self.state.lock().await;
        let mut db=self.database.connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?.lock().await;
        let principal=mcp_tools::verify_terminal(&mut db,&auth).await?;
        let invocation=transaction.to_string();
        let scope=mcp_tools::fleet_scope(&principal)?;
        let challenge=if let Some(pair)=state.mcp_pair.as_ref().filter(|pair|
            !state.closed && Instant::now()<pair.deadline && !pair.sender.is_closed()
            && pair.owner==principal.owner_user_id && pair.client_id==principal.client_id) {
            worker_execution_service::begin_pair_reconnect(
                &mut db,&state.broker,&scope,&pair.approval_path,&pair.approval_sha256,Instant::now()
            ).await.ok().filter(|challenge|challenge.matches_request(transaction,target))
        } else { None };
        let challenge=challenge.filter(|challenge|state.signed_fence.as_ref()
            .is_none_or(|fence|fence.allows_challenge(&state,challenge,Instant::now())));
        let Some(challenge)=challenge else {
            crate::services::mcp_audit_service::code_mode_subcall(
                &mut db,&principal,"cross_update",&invocation,"denied",Some("CROSS_UPDATE_DENIED")).await
                .map_err(|_|ToolFailure("CODE_MODE_AUDIT_UNAVAILABLE"))?;
            return Err(ToolFailure("CROSS_UPDATE_DENIED"));
        };
        if let Some(mut fence)=state.signed_fence.clone() {
            if fence.principal.is_some() {return Err(ToolFailure("CROSS_UPDATE_DENIED"));}
            fence.target_key=Some(challenge.target_key().to_owned());
            fence.principal=Some(principal);
            fence.persist(&mut db,Some("admitted")).await.map_err(|_|ToolFailure("CODE_MODE_AUDIT_UNAVAILABLE"))?;
            state.signed_fence=Some(fence);
        } else {
            crate::services::mcp_audit_service::code_mode_subcall(
                &mut db,&principal,"cross_update",&invocation,"admitted",None).await
                .map_err(|_|ToolFailure("CODE_MODE_AUDIT_UNAVAILABLE"))?;
        }
        let pair=state.mcp_pair.take().ok_or(ToolFailure("CROSS_UPDATE_DENIED"))?;
        pair.sender.send((challenge,auth)).map_err(|_|ToolFailure("CODE_MODE_OUTCOME_UNKNOWN"))?;
        Ok(serde_json::json!({"transaction":transaction,"state":"admitted","accepted":false}))
    }

    pub async fn serve_pair_trial(
        self: &Arc<Self>,
        listener: tokio::net::TcpListener,
        tls: tokio_rustls::rustls::ServerConfig,
        scope: WorkerScope<'_>,
        approval_path: &std::path::Path,
        approval_sha256: &str,
    ) -> Result<(), ExecutionError> {
        self.serve_pair_trial_with_admission(listener,tls,scope,PinnedApproval {path:approval_path,sha256:approval_sha256},None,None).await
    }

    /// Explicit local owner runtime entrypoint for a preprovisioned MCP trial.
    /// The signed acceptance approval, if present, is a distinct pinned file.
    pub async fn serve_mcp_pair_trial(
        self:&Arc<Self>,listener:tokio::net::TcpListener,
        tls:tokio_rustls::rustls::ServerConfig,scope:WorkerScope<'_>,
        approval:PinnedApproval<'_>,client_id:&str,
        signed_approval:Option<(std::path::PathBuf,String)>,
    )->Result<(),ExecutionError> {
        let owner=match &scope {WorkerScope::Admin=>None,WorkerScope::Owner(owner)=>Some((*owner).to_owned())};
        let admission=self.provision_mcp_pair(owner,client_id.to_owned(),approval.path.to_owned(),approval.sha256.to_owned(),signed_approval.as_ref().map(|(_,pin)|pin.clone())).await?;
        self.serve_pair_trial_with_admission(listener,tls,scope,approval,Some(admission),signed_approval).await
    }

    pub(crate) async fn serve_pair_trial_with_admission(
        self: &Arc<Self>,
        listener: tokio::net::TcpListener,
        tls: tokio_rustls::rustls::ServerConfig,
        scope: WorkerScope<'_>,
        approval: PinnedApproval<'_>,
        admission:Option<oneshot::Receiver<PairAdmission>>,
        signed_approval:Option<(std::path::PathBuf,String)>,
    ) -> Result<(), ExecutionError> {
        let PinnedApproval {path:approval_path,sha256:approval_sha256}=approval;
        let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
        if !matches!(self.database.label(), "test-sqlite" | "dev-owned")
            || listener.local_addr().map_err(|_| denied())?.ip()
                != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
            return Err(denied());
        }
        if signed_approval.is_some() && admission.is_none() {return Err(denied());}
        let signed_transaction=if signed_approval.is_some() {
            Some(worker_execution_service::read_pair_fence(approval_path,approval_sha256)?.transaction)
        } else {None};
        let approval_path = approval_path.to_owned();
        let approval_sha256 = approval_sha256.to_owned();
        let owner = match scope {
            WorkerScope::Admin => None,
            WorkerScope::Owner(owner) => Some(owner.to_owned()),
        };
        let (reply, result) = oneshot::channel();
        let slot = Arc::new(Mutex::new(Some((reply,admission))));
        let context = self.clone();
        let router = Router::new().route("/fixture/updater/connect", get(move |upgrade: WebSocketUpgrade| {
            let slot = slot.clone();
            let context = context.clone();
            let owner = owner.clone();
            let approval_path = approval_path.clone();
            let approval_sha256 = approval_sha256.clone();
            let signed_approval=signed_approval.clone();
            async move {
                let Some((reply,admission)) = slot.lock().await.take() else {
                    return StatusCode::CONFLICT.into_response();
                };
                upgrade.max_message_size(4096).max_frame_size(4096).on_upgrade(move |socket| async move {
                    let scope = owner.as_deref().map_or(WorkerScope::Admin, WorkerScope::Owner);
                    let outcome = tokio::time::timeout(Duration::from_secs(90),
                        async {
                            // Capture the current generations only when the
                            // locally provisioned executor is ready to connect.
                            let (challenge,auth)=if let Some(admission)=admission {
                                let (challenge,auth)=admission.await
                                    .map_err(|_|ExecutionError::Broker(BrokerError::ForbiddenScope))?;
                                (challenge,Some(auth))
                            } else {
                                (context.begin_pair_reconnect(&scope,&approval_path,&approval_sha256).await?,None)
                            };
                            run_pair_socket(&context, socket, &scope, challenge,auth.as_deref(),signed_approval.as_ref()).await
                        }).await
                        .unwrap_or_else(|_| Err(ExecutionError::Broker(BrokerError::HeartbeatExpired)));
                    let _ = reply.send(outcome);
                }).into_response()
            }
        }));
        let listener = crate::gateway::DevTlsListener::new(listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(tls)));
        let outcome=tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(90), result) => {
                match result {
                    Ok(Ok(outcome))=>outcome,
                    Ok(Err(_))=>Err(denied()),
                    Err(_)=>Err(ExecutionError::Broker(BrokerError::HeartbeatExpired)),
                }
            }
            _ = axum::serve(listener, router).into_future() => Err(denied()),
        };
        if outcome.is_err() && let Some(transaction)=signed_transaction {
            let mut state=self.state.lock().await;
            if let Some(fence)=state.signed_fence.as_mut().filter(|f|f.approval.transaction==transaction)
                && let Some(connection)=self.database.connection() {
                let mut db=connection.lock().await;
                fence.mark_unknown(&mut db).await?;
            }
        }
        outcome
    }

    /// Send the one fixed proof request to the original live peer. The local
    /// controller never handles its private key. A missing/invalid result
    /// cannot grant a trial, and no mutation is sent through the job queue.
    async fn request_runtime_pair_proof(
        &self, scope: &WorkerScope<'_>, challenge: &worker_execution_service::PairChallenge,
        executor_proof: &[u8],
    ) -> Result<Vec<u8>,ExecutionError> {
        let denied=||ExecutionError::Broker(BrokerError::InvalidMessage);
        let receiver={
            let mut state=self.state.lock().await;
            let handle=challenge.peer();
            let live=state.live.get(handle.worker_id()).filter(|live|live.handle==*handle)
                .ok_or(ExecutionError::WorkerNotFound)?;
            let slot=live.control.clone().try_reserve_owned()
                .map_err(|_|ExecutionError::Broker(BrokerError::JobCapacity))?;
            let mut connection=self.database.connection().ok_or(ExecutionError::WorkerNotFound)?.lock().await;
            let prepared=worker_execution_service::prepare_runtime_pair_proof(
                &mut connection,&mut state.broker,scope,challenge,executor_proof,Instant::now()).await?;
            let budget=match self.control_budget.clone().try_acquire_many_owned(prepared.frame.len() as u32) {
                Ok(budget)=>budget,
                Err(_)=>{
                    state.broker.cancel_unsent_job(handle,&prepared.job_id);
                    return Err(ExecutionError::Broker(BrokerError::JobCapacity));
                }
            };
            slot.send(QueuedJob{target:FrameTarget::PairProof(prepared.job_id),frame:prepared.frame,
                deadline:prepared.deadline,_budget:budget});
            prepared.outcome
        };
        let result=tokio::time::timeout(Duration::from_secs(7),receiver).await
            .map_err(|_|denied())?.map_err(|_|denied())?;
        let JobOutcome::Success(value)=result else {return Err(denied())};
        let signature=value.as_object().filter(|object|object.len()==1)
            .and_then(|object|object.get("signature")).and_then(|value|value.as_str())
            .filter(|signature|signature.len()==128).ok_or_else(denied)?;
        hex::decode(signature).map_err(|_|denied())
    }

    /// Capture a read-only pair checkpoint under the existing lock order.
    /// Pins come from the local controller, never from a remote job.
    pub async fn begin_pair_reconnect(
        &self, scope: &WorkerScope<'_>, approval_path: &std::path::Path, approval_sha256: &str,
    ) -> Result<worker_execution_service::PairChallenge, ExecutionError> {
        let state = self.state.lock().await;
        if state.closed {
            return Err(ExecutionError::WorkerNotFound);
        }
        let mut connection = self.database.connection().ok_or(ExecutionError::WorkerNotFound)?.lock().await;
        worker_execution_service::begin_pair_reconnect(
            &mut connection, &state.broker, scope, approval_path, approval_sha256, Instant::now(),
        ).await
    }

    /// Verify the one-use challenge with the enrolled peer key before
    /// allowing any transaction-bound observation.
    pub async fn authorize_pair_trial(
        &self, scope: &WorkerScope<'_>, challenge: worker_execution_service::PairChallenge,
        proof: &[u8],
    ) -> Result<worker_execution_service::PairReconnect, ExecutionError> {
        self.authorize_pair_trial_with_fence(scope,challenge,proof,false,None).await
    }

    async fn authorize_pair_trial_with_fence(
        &self, scope: &WorkerScope<'_>, challenge: worker_execution_service::PairChallenge,
        proof: &[u8], require_fence: bool, auth: Option<&McpToolAuth>,
    ) -> Result<worker_execution_service::PairReconnect, ExecutionError> {

        let state = self.state.lock().await;
        if state.closed { return Err(ExecutionError::WorkerNotFound); }
        if require_fence && state.signed_fence.is_none() {
            return Err(ExecutionError::Broker(BrokerError::ForbiddenScope));
        }
        let mut connection = self.database.connection().ok_or(ExecutionError::WorkerNotFound)?.lock().await;
        let principal=match auth {
            Some(auth)=>Some(verify_pair_principal(&mut connection,scope,auth).await?),
            None=>None,
        };
        if let Some(fence)=state.signed_fence.as_ref()
            && (principal.is_none() || fence.principal!=principal
                || !fence.allows_challenge(&state,&challenge,Instant::now())) {
            return Err(ExecutionError::Broker(BrokerError::ForbiddenScope));
        }
        worker_execution_service::authorize_pair_trial(
            &mut connection, &state.broker, scope, challenge, proof, Instant::now(),
        ).await
    }

    /// Revalidate both identities and the exact live generations. Observation
    /// only: no service mutation, acceptance, or new remote dispatch.
    pub async fn observe_pair_reconnect(
        &self, scope: &WorkerScope<'_>, trial: &worker_execution_service::PairReconnect, transaction: uuid::Uuid,
    ) -> Result<(), ExecutionError> {
        let state = self.state.lock().await;
        if state.closed {
            return Err(ExecutionError::WorkerNotFound);
        }
        let mut connection = self.database.connection().ok_or(ExecutionError::WorkerNotFound)?.lock().await;
        worker_execution_service::observe_pair_reconnect(
            &mut connection, &state.broker, scope, trial, transaction, Instant::now(),
        ).await
    }

    /// mutation_lease
    ///
    /// @description Hold the transport-state lock for a lifecycle mutation and
    /// capture the exact registered generation, if any. Unlike
    /// `generation_lease`, this never returns None for an offline, expired or
    /// closed Worker: the caller still needs the transport lock to span its
    /// database transaction, otherwise a socket that registers after the write
    /// but before the disconnect could be closed with a stale reason. The
    /// captured handle is the registered socket even when its heartbeat has
    /// expired; that socket still exists and is the only one a disable or
    /// removal may close. A later registration is refused by the write's own
    /// committed enabled/removed state, never by closing a replacement id.
    /// A closed transport still returns the lease (the mutex stays held for
    /// the caller's transaction) but captures no handle: shutdown already
    /// signalled every socket, and a leftover broker entry can no longer be
    /// closed meaningfully. Registration cannot reappear while closed because
    /// `register` refuses once `closed` is set.
    pub async fn mutation_lease(&self, worker_id: &str) -> MutationLease<'_> {

        let state = self.state.lock().await;
        let closed = state.closed;
        if closed {
            let lease = MutationLease { _state: state, handle: None };
            return lease;
        }
        let handle = state.broker.current_handle(worker_id).cloned();
        MutationLease { _state: state, handle }
    }

    /// generation_lease
    ///
    /// @description Hold the transport-state lock together with the exact live
    /// generation observed for one Worker. While the lease is alive no
    /// registration can replace that generation, so a caller may take the
    /// database lock afterwards (the established transport -> database order)
    /// and commit a write that is bound to the generation it observed. Returns
    /// None when the Worker is closed or has no live generation.
    pub async fn generation_lease(&self, worker_id: &str) -> Option<GenerationLease<'_>> {

        let state = self.state.lock().await;
        if state.closed {
            return None;
        }
        let handle = state.broker.current_handle(worker_id)?.clone();
        let expires_at = Instant::now();
        if !state.broker.is_online(worker_id, expires_at) {
            return None;
        }
        let lease = GenerationLease { _state: state, handle };

        Some(lease)
    }

    /// current_generation
    ///
    /// @description Copy the exact live generation identity for one Worker, or
    /// None when it is closed, offline or expired. Callers capture this at
    /// admission and later pass it to `disconnect_generation` so a reconnect
    /// that replaced the socket is never closed with the old business reason.
    /// This reads only broker state under the transport lock; it performs no
    /// write and grants no authority.
    pub async fn current_generation(&self, worker_id: &str) -> Option<ConnectionHandle> {

        let state = self.state.lock().await;
        let closed = state.closed;
        if closed {
            return None;
        }
        state.broker.current_handle(worker_id).cloned()
    }

    /// disconnect_generation
    ///
    /// @description Close only the exact generation captured at admission. If
    /// the Worker reconnected and a replacement generation now owns the socket,
    /// the replacement is left untouched and this is a no-op returning false.
    /// Returns true only when that captured generation was actually removed.
    /// The caller persists first and must not hold a database or session lock:
    /// this takes the transport lock and then the database lock, matching the
    /// established order.
    pub async fn disconnect_generation(&self, handle: &ConnectionHandle, close: WorkerDisconnect) -> bool {

        let mut state = self.state.lock().await;
        let Some(live) = state.live.get(handle.worker_id()).filter(|live| &live.handle==handle) else {
            return false;
        };

        // Signal and remove the exact generation under the same lock.
        // A replacement cannot interleave between those operations.
        let _ = live.stop.send(close.socket_close());
        disconnect_locked(self,&mut state,handle).await;

        true
    }

    /// enqueue_authorized_job
    ///
    /// @description Internal fixture boundary only. The caller must derive
    /// the scope from an authenticated principal and authorize the operation.
    /// Prepare and enqueue under the same state/database lock order.
    pub async fn enqueue_authorized_job(
        &self,
        worker_id: &str,
        scope: &WorkerScope<'_>,
        request: JobRequest<'_>,
    ) -> Result<FixtureJob, EnqueueError> {

        let mut state = self.state.lock().await;
        let live = state.live.get(worker_id).ok_or(EnqueueError::Offline)?;
        let handle = live.handle.clone();
        let outbound = live.outbound.clone();
        let slot = outbound.try_reserve_owned().map_err(|error| {
            match error {
                mpsc::error::TrySendError::Full(_) => EnqueueError::Backpressure,
                mpsc::error::TrySendError::Closed(_) => EnqueueError::Offline,
            }
        })?;

        let mut connection = self.database.connection().ok_or(EnqueueError::Offline)?.lock().await;
        let prepared = worker_execution_service::prepare_authorized_job(
            &mut connection, &mut state.broker, &handle, scope, request, Instant::now(),
        ).await.map_err(EnqueueError::Execution)?;

        let budget = match self.outbound_budget.clone().try_acquire_many_owned(prepared.frame.len() as u32) {
            Ok(budget) => budget,
            Err(_) => {
                state.broker.cancel_unsent_job(&handle, &prepared.job_id);
                return Err(EnqueueError::Backpressure);
            }
        };

        let queued = QueuedJob {
            target: FrameTarget::Job(prepared.job_id.clone()), frame: prepared.frame,
            deadline: prepared.deadline, _budget: budget,
        };
        slot.send(queued);

        let job = FixtureJob { job_id: prepared.job_id, outcome: prepared.outcome };

        Ok(job)
    }




    /// execute_mcp_job
    ///
    /// @description Authenticate and authorize the selected target while
    /// holding the same database and generation locks through admission.
    /// No generic operation is accepted from the MCP caller.
    pub(crate) async fn execute_mcp_job(&self,auth: Arc<McpToolAuth>,request: McpJobRequest) -> Result<serde_json::Value,ToolFailure> {

        self.execute_mcp_stage(auth,request,None).await
    }

    /// execute_file_mutation
    ///
    /// @description One logical file mutation, with per-stage authorization
    /// and a single terminal audit. No lock is held across remote I/O.
    pub(crate) async fn execute_file_mutation(&self,auth:Arc<McpToolAuth>,mutation:FileMutationRequest) -> Result<serde_json::Value,ToolFailure> {

        let binding = {
            let mut state = self.state.lock().await;
            let mut connection = self.database.connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?.lock().await;
            let principal = mcp_tools::verify_terminal(&mut connection,&auth).await?;
            let scope = mcp_tools::fleet_scope(&principal)?;
            let target = mcp_tools::resolve_mcp_target(&mut connection,&scope,&mutation.target,&auth).await?;
            let live = state.live.get(&target.worker_id).ok_or(ToolFailure("WORKER_OFFLINE"))?;
            let handle = live.handle.clone();
            // Both capabilities are necessary for a verified mutation. Never
            // send a write whose required readback is already unavailable.
            let capabilities = state.broker.available_capabilities(&handle,Instant::now())
                .ok_or(ToolFailure("WORKER_OFFLINE"))?;
            if !["file.write","artifact.collect"].iter().all(|required| capabilities.iter().any(|capability| capability==required)) {
                return Err(ToolFailure("WORKER_CAPABILITY_DENIED"));
            }
            let drain=state.mutation_drain_lease(&target.worker_id);
            MutationBinding {principal,target,handle,_drain:drain}
        };
        let kind = mutation.write_kind();
        let result = self.run_file_mutation(&auth,&binding,&mutation).await;
        let state = self.state.lock().await;
        let mut connection = self.database.connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?.lock().await;
        let result = if result.is_ok() {
            let still_authorized = async {
                let principal = mcp_tools::verify_terminal(&mut connection,&auth).await?;
                let scope = mcp_tools::fleet_scope(&principal)?;
                let target = mcp_tools::resolve_mcp_target(&mut connection,&scope,&mutation.target,&auth).await?;
                let live = state.live.get(&target.worker_id).ok_or(ToolFailure("WORKER_OFFLINE"))?;
                if !binding.matches(&principal,&target,&live.handle) {
                    return Err(ToolFailure("WORKER_AUTHORITY_CHANGED"));
                }

                Ok(())
            }.await;
            if still_authorized.is_err() {
                Err(ToolFailure("FILE_MUTATION_OUTCOME_UNKNOWN"))
            } else {
                result
            }
        } else {
            result
        };
        mcp_tools::audit_job(&mut connection,&binding.principal,&binding.target,&kind,&result).await;

        result
    }

    /// run_file_mutation
    ///
    /// @description Read/check/write/readback on the same signed generation.
    /// Advisory check only: another writer can change the file between jobs.
    async fn run_file_mutation(&self,auth:&Arc<McpToolAuth>,binding:&MutationBinding,mutation:&FileMutationRequest) -> Result<serde_json::Value,ToolFailure> {

        let current = if mutation.needs_pre_read() {
            let artifact = self.execute_mcp_stage(auth.clone(),mutation.read_request(),Some(binding)).await?;
            Some(artifact)
        } else {
            None
        };
        let (job,prepared) = mutation.prepare_write(current)?;
        self.execute_mcp_stage(auth.clone(),job,Some(binding)).await?;
        let written = self.execute_mcp_stage(auth.clone(),mutation.read_request(),Some(binding)).await
            .map_err(|_| ToolFailure("FILE_MUTATION_OUTCOME_UNKNOWN"))?;
        let result = mutation.readback_result(&prepared,written,&binding.target.name)
            .map_err(|error| {
                if error.code()=="FILE_MUTATION_READBACK_MISMATCH" { error } else { ToolFailure("FILE_MUTATION_OUTCOME_UNKNOWN") }
            })?;

        Ok(result)
    }

    /// execute_mcp_stage
    ///
    /// @description Reuse the normal authorized dispatch for direct jobs
    /// and for each bound mutation stage. Bound jobs are audited as one
    /// logical operation by execute_file_mutation.
    async fn execute_mcp_stage(&self,auth: Arc<McpToolAuth>,request: McpJobRequest,binding:Option<&MutationBinding>) -> Result<serde_json::Value,ToolFailure> {

        let (job,target,principal) = {
            let mut state = self.state.lock().await;
            let mut connection = self.database.connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?.lock().await;
            let principal = mcp_tools::verify_terminal(&mut connection,&auth).await?;
            let scope = mcp_tools::fleet_scope(&principal)?;
            let target = mcp_tools::resolve_mcp_target(&mut connection,&scope,&request.target,&auth).await?;
            let live = state.live.get(&target.worker_id).ok_or(ToolFailure("WORKER_OFFLINE"))?;
            let handle = live.handle.clone();
            if binding.is_some_and(|binding| !binding.matches(&principal,&target,&handle)) {
                return Err(ToolFailure("WORKER_AUTHORITY_CHANGED"));
            }
            if matches!(request.kind,McpJobKind::FileMutation {..}) {
                let can_read_back = state.broker.available_capabilities(&handle,Instant::now())
                    .is_some_and(|capabilities| capabilities.iter().any(|capability| capability=="artifact.collect"));
                if !can_read_back {
                    return Err(ToolFailure("WORKER_CAPABILITY_DENIED"));
                }
            }
            let slot = live.outbound.clone().try_reserve_owned().map_err(|_| ToolFailure("WORKER_BACKPRESSURE"))?;
            let prepared = worker_execution_service::prepare_authorized_job(
                &mut connection,&mut state.broker,&handle,&scope,
                JobRequest {operation:request.kind.operation(),payload:request.payload,timeout_ms:request.timeout_ms},Instant::now(),
            ).await.map_err(|error| match error {
                ExecutionError::WorkerNotFound => ToolFailure("WORKER_OFFLINE"),
                ExecutionError::Database(_) => ToolFailure("DATABASE_UNAVAILABLE"),
                ExecutionError::Broker(BrokerError::CapabilityDenied) => ToolFailure("WORKER_CAPABILITY_DENIED"),
                ExecutionError::Broker(BrokerError::JobCapacity) => ToolFailure("WORKER_BUSY"),
                _ => ToolFailure("WORKER_AUTHORITY_CHANGED"),
            })?;
            let budget = match self.outbound_budget.clone().try_acquire_many_owned(prepared.frame.len() as u32) {
                Ok(budget) => budget,
                Err(_) => {
                    state.broker.cancel_unsent_job(&handle,&prepared.job_id);
                    return Err(ToolFailure("WORKER_BACKPRESSURE"));
                }
            };
            let queued = QueuedJob {
                target:FrameTarget::McpJob { id:prepared.job_id.clone(), auth:auth.clone(), target:request.target.clone(),
                    principal_id:principal.principal_id.clone(), client_id:principal.client_id.clone(), owner:principal.owner_user_id.clone(), profile_id:target.profile_id.clone() },frame:prepared.frame,
                deadline:prepared.deadline,_budget:budget,
            };
            slot.send(queued);
            (prepared.outcome,target,principal)
        };

        let mutation_write = matches!(request.kind,McpJobKind::FileMutation {..});
        let result = match tokio::time::timeout(Duration::from_millis(request.timeout_ms+3000),job).await {
            Ok(Ok(JobOutcome::Success(value))) => mcp_tools::job_result(&request.kind,&target,value),
            Ok(Ok(JobOutcome::Failure(error))) => Err(ToolFailure::worker_reported(error.as_ref().and_then(|error| error.code.as_deref()))),
            Ok(Ok(JobOutcome::NotDispatched)) => Err(ToolFailure("WORKER_AUTHORITY_CHANGED")),
            Ok(Ok(JobOutcome::TimedOut))|Err(_) => Err(ToolFailure("WORKER_JOB_TIMEOUT")),
            Ok(Err(_)) => Err(ToolFailure("WORKER_DISCONNECTED")),
        };

        let result = match result {
            Err(error) if mutation_write && matches!(error.code(),"WORKER_JOB_TIMEOUT"|"WORKER_DISCONNECTED"|"WORKER_INVALID_RESULT"|"WORKER_EXECUTION_FAILED") => {
                Err(ToolFailure("FILE_MUTATION_OUTCOME_UNKNOWN"))
            }
            result => result,
        };
        let authority = async {
            let state = if binding.is_some() { Some(self.state.lock().await) } else { None };
            let mut connection = self.database.connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?.lock().await;
            if binding.is_none() {
                mcp_tools::audit_job(&mut connection,&principal,&target,&request.kind,&result).await;
            }
            let current = mcp_tools::verify_terminal(&mut connection,&auth).await?;
            if current.owner_user_id!=principal.owner_user_id || current.principal_id!=principal.principal_id
                || current.client_id!=principal.client_id {
                return Err(ToolFailure("UNAUTHORIZED"));
            }
            let scope = mcp_tools::fleet_scope(&current)?;
            let current_target = mcp_tools::resolve_mcp_target(&mut connection,&scope,&request.target,&auth).await?;
            if current_target.worker_id!=target.worker_id || current_target.profile_id!=target.profile_id {
                return Err(ToolFailure("WORKER_AUTHORITY_CHANGED"));
            }
            if let Some(binding) = binding {
                let live = state.as_ref().and_then(|state| state.live.get(&current_target.worker_id))
                    .ok_or(ToolFailure("WORKER_OFFLINE"))?;
                if !binding.matches(&current,&current_target,&live.handle) {
                    return Err(ToolFailure("WORKER_AUTHORITY_CHANGED"));
                }
            }

            Ok(())
        }.await;
        if let Err(error) = authority {
            // A dispatched write may already have committed. Never imply
            // that a failed authority/result check rolled it back.
            if mutation_write {
                return Err(ToolFailure("FILE_MUTATION_OUTCOME_UNKNOWN"));
            }
            return Err(error);
        }

        result
    }

    /// enqueue_authorized_update_check
    ///
    /// @description A separate bounded reserve for the explicit admin-only
    /// read-only check. Not a general control or signed-release operation.
    pub async fn enqueue_authorized_update_check(
        &self,
        worker_id: &str,
        scope: &WorkerScope<'_>,
    ) -> Result<FixtureJob,EnqueueError> {

        let mut state = self.state.lock().await;
        let live = state.live.get(worker_id).ok_or(EnqueueError::Offline)?;
        let handle = live.handle.clone();
        let slot = live.control.clone().try_reserve_owned().map_err(|_| EnqueueError::Backpressure)?;
        let mut connection = self.database.connection().ok_or(EnqueueError::Offline)?.lock().await;
        let prepared = worker_execution_service::prepare_authorized_update_check(
            &mut connection,&mut state.broker,&handle,scope,Instant::now(),
        ).await.map_err(EnqueueError::Execution)?;

        let budget = match self.control_budget.clone().try_acquire_many_owned(prepared.frame.len() as u32) {
            Ok(budget) => budget,
            Err(_) => {
                state.broker.cancel_unsent_job(&handle,&prepared.job_id);
                return Err(EnqueueError::Backpressure);
            }
        };
        let queued = QueuedJob {
            target:FrameTarget::UpdateCheck(prepared.job_id.clone()),frame:prepared.frame,
            deadline:prepared.deadline,_budget:budget,
        };
        slot.send(queued);
        let job = FixtureJob {job_id:prepared.job_id,outcome:prepared.outcome};

        Ok(job)
    }

    /// enqueue_remote_uninstall
    ///
    /// @description Admit only the fixed owner/admin lifecycle control into
    /// the existing reserved queue, preserving session -> transport -> DB.
    /// The socket rechecks the same session and scope before sending it.
    pub(crate) async fn enqueue_remote_uninstall(
        &self,authorization:Arc<RemoteUninstallAuthorization>,worker_id:&str,expected_public_key:&str,
    ) -> Result<(ConnectionHandle,FixtureJob),AuthorizedMutationError> {

        if !Arc::ptr_eq(&self.database,&authorization.shared.database) {
            return Err(AuthorizedMutationError::Unavailable);
        }
        let mut sessions = authorization.shared.sessions.lock().await;
        let session = authorization.current_session(&mut sessions)?;
        let mut state = self.state.lock().await;
        let live = state.live.get(worker_id).ok_or(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline))?;
        let handle = live.handle.clone();
        let slot = live.control.clone().try_reserve_owned()
            .map_err(|_| AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallRejected))?;
        let mut connection = self.database.connection().ok_or(AuthorizedMutationError::Unavailable)?.lock().await;
        authorization.current_authority(&session,&mut connection).await?;
        let (worker,owner_status) = worker_repository::find_connect_identity(&mut connection,worker_id).await
            .map_err(|_| AuthorizedMutationError::Unavailable)?.ok_or(AuthorizedMutationError::Action(WorkerActionError::WorkerNotFound))?;
        if worker.public_key!=expected_public_key {
            return Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallRejected));
        }
        authorization.current_session(&mut sessions)?;
        let prepared = state.broker.prepare_self_uninstall(&handle,&worker,owner_status.as_deref(),
            &authorization.admission.worker_scope(),Instant::now())
            .map_err(|_| AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallRejected))?;
        let budget = match self.control_budget.clone().try_acquire_many_owned(prepared.frame.len() as u32) {
            Ok(budget) => budget,
            Err(_) => {
                state.broker.cancel_unsent_job(&handle,&prepared.job_id);
                return Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallRejected));
            }
        };
        let queued = QueuedJob {target:FrameTarget::RemoteUninstall {id:prepared.job_id.clone(),authorization:authorization.clone()},
            frame:prepared.frame,deadline:prepared.deadline,_budget:budget};
        slot.send(queued);
        let job = FixtureJob {job_id:prepared.job_id,outcome:prepared.outcome};

        Ok((handle,job))
    }

    /// open_authorized_stream
    ///
    /// @description Open one scoped, generation-bound shell attachment. The
    /// caller must derive the session key and scope from a verified principal.
    pub async fn open_authorized_stream(
        &self,
        worker_id: &str,
        scope: &WorkerScope<'_>,
        request: StreamRequest<'_>,
    ) -> Result<FixtureStream, StreamError> {

        let (id,message) = streams::open_message(request)?;
        let mut state = self.state.lock().await;
        let live = state.live.get(worker_id).ok_or(StreamError::Offline)?;
        let handle = live.handle.clone();
        let mut connection = self.database.connection().ok_or(StreamError::Offline)?.lock().await;
        authorize_stream(&state.broker,&mut connection,&handle,scope,true).await?;

        let total: usize = state.live.values().map(|live| live.streams.len()).sum();
        if total >= streams::MAX_STREAMS_GLOBAL || live.streams.len() >= streams::MAX_STREAMS_PER_WORKER {
            return Err(StreamError::Capacity);
        }

        let deadline = Instant::now() + streams::STREAM_ACK_TIMEOUT;
        let slot = live.outbound.clone().try_reserve_owned().map_err(|_| StreamError::Backpressure)?;
        let frame = self.prepare_stream_frame(&id,&message,deadline,false)?;
        let (sender,events) = mpsc::channel(streams::STREAM_EVENT_SLOTS);
        let live = state.live.get_mut(worker_id).ok_or(StreamError::Offline)?;
        live.streams.insert(id.clone(),StreamRecord {state:StreamState::Opening,deadline:Some(deadline),events:sender});
        slot.send(frame);

        let stream = FixtureStream {handle:StreamHandle {connection:handle,id},events};

        Ok(stream)
    }

    /// send_stream_command
    ///
    /// @description Recheck the same owner and connection on every input,
    /// resize or close. Backpressure does not mutate the stream state.
    pub async fn send_stream_command(
        &self,
        stream: &StreamHandle,
        scope: &WorkerScope<'_>,
        command: StreamCommand,
    ) -> Result<(),StreamError> {

        let closing = matches!(&command,StreamCommand::Close);
        let message = streams::command_message(&stream.id,command)?;
        let mut state = self.state.lock().await;
        let live = state.live.get(stream.connection.worker_id()).ok_or(StreamError::Offline)?;
        if live.handle != stream.connection {
            return Err(StreamError::Offline);
        }

        let record = live.streams.get(&stream.id).ok_or(StreamError::UnknownStream)?;
        if !matches!(record.state,StreamState::Connected) {
            return Err(StreamError::InvalidState);
        }

        let mut connection = self.database.connection().ok_or(StreamError::Offline)?.lock().await;
        authorize_stream(&state.broker,&mut connection,&stream.connection,scope,!closing).await?;
        let deadline = Instant::now() + streams::STREAM_ACK_TIMEOUT;
        let slot = live.outbound.clone().try_reserve_owned().map_err(|_| StreamError::Backpressure)?;
        let frame = self.prepare_stream_frame(&stream.id,&message,deadline,closing)?;

        if closing {
            let live = state.live.get_mut(stream.connection.worker_id()).ok_or(StreamError::Offline)?;
            let record = live.streams.get_mut(&stream.id).ok_or(StreamError::UnknownStream)?;
            record.state = StreamState::Closing;
            record.deadline = Some(deadline);
        }

        slot.send(frame);

        Ok(())
    }

    fn prepare_stream_frame(&self,id: &str,message: &OutboundMessage,deadline: Instant,closing: bool) -> Result<QueuedJob,StreamError> {

        let frame = worker_protocol::encode_message(message).map_err(|_| StreamError::InvalidInput)?;
        let budget = self.outbound_budget.clone().try_acquire_many_owned(frame.len() as u32)
            .map_err(|_| StreamError::Backpressure)?;
        let queued = QueuedJob {target:FrameTarget::Stream {id:id.to_owned(),closing},frame,deadline,_budget:budget};

        Ok(queued)
    }

    // Tests and future services may read the disposable database state.
    /// read_browser_page
    ///
    /// @description Caller holds the browser session lock. Maintain the
    /// sessions -> broker -> database ordering and use the same current
    /// Worker generation and identity snapshot for the page.
    pub(crate) async fn read_browser_page(
        &self,session:&crate::auth::memory_session_store::SessionPayload,
        admin:Option<&crate::auth::admin_identity_service::AdminIdentity>,view:&url::Url,
        policy:&crate::auth::oauth_consent_service::ConsentPolicy<'_>,application_key:Option<&str>,
    ) -> Result<crate::services::ui_state_service::BrowserPage,crate::services::ui_state_service::UiError> {

        let state = self.state.lock().await;
        let mut connection = self.database.connection().ok_or(crate::services::ui_state_service::UiError::Database)?.lock().await;
        let page = crate::services::ui_state_service::read_page(&mut connection,Some(&state.broker),session,admin,view,policy,application_key).await?;

        Ok(page)
    }

    /// database_arc
    ///
    /// @description Return the shared disposable database handle so an
    /// external fixture test can construct its own context over the exact same
    /// database. This exposes no authority; the runtime is already caller-owned.
    pub fn database_arc(&self) -> Arc<DatabaseRuntime> {

        self.database.clone()
    }

    pub(crate) fn shared_database(&self) -> Arc<DatabaseRuntime> {

        self.database.clone()
    }

    pub fn database(&self) -> &DatabaseRuntime {

        &self.database
    }
}

async fn upgrade(
    State(context): State<Arc<WorkerEndpoint>>,
    headers: HeaderMap,
    websocket: WebSocketUpgrade,
) -> Response {

    if headers.contains_key("origin") {
        return failure(StatusCode::FORBIDDEN, "WORKER_AUTH_INVALID");
    }

    let Some(worker_id) = single_header(&headers, "x-br-worker-id") else {
        return failure(StatusCode::UNAUTHORIZED, "WORKER_AUTH_INVALID");
    };
    let Some(timestamp) = single_header(&headers, "x-br-worker-timestamp") else {
        return failure(StatusCode::UNAUTHORIZED, "WORKER_AUTH_INVALID");
    };
    let Some(nonce) = single_header(&headers, "x-br-worker-nonce") else {
        return failure(StatusCode::UNAUTHORIZED, "WORKER_AUTH_INVALID");
    };
    let Some(signature) = single_header(&headers, "x-br-worker-signature") else {
        return failure(StatusCode::UNAUTHORIZED, "WORKER_AUTH_INVALID");
    };
    let request = ConnectRequest { worker_id, timestamp, nonce, signature };

    let mut state = context.state.lock().await;
    if state.closed {
        return failure(StatusCode::SERVICE_UNAVAILABLE,"WORKER_BROKER_CLOSED");
    }
    let Some(database) = context.database.connection() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "WORKER_OWNER_UNAVAILABLE");
    };
    let mut connection = database.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let proof = match state.auth.authenticate_connect(&mut connection, &request, now.timestamp_millis(), Instant::now()).await {
        Ok(proof) => proof,
        Err(error) => return auth_failure(error),
    };
    // Reserve before releasing admission lock: shutdown cannot overlook an
    // accepted upgrade whose callback has not yet started.
    let Ok(slot) = context.socket_tasks.clone().try_acquire_owned() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE,"WORKER_BROKER_BUSY");
    };
    drop(connection);
    drop(state);

    websocket
        .max_message_size(worker_protocol::MAX_MESSAGE_BYTES)
        .max_frame_size(worker_protocol::MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            run_socket(context, proof, socket).await;
        })
}

async fn run_socket(context: Arc<WorkerEndpoint>, proof: AuthenticatedWorker, mut socket: WebSocket) {

    let RegisteredSocket {handle, mut stop, mut outbound, mut control, mut cleanup} = match register(&context, proof).await {
        Ok(registered) => registered,
        Err(close) => {
            // Capacity and presence-write failures retain the generic retry
            // close. A revoked proof carries its authoritative business reason.
            let frame = if close.code == SocketClose::NORMAL.code {
                None
            } else {
                Some(CloseFrame {code:close.code,reason:close.reason.into()})
            };
            let _ = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Close(frame))).await;
            return;
        }
    };

    let connected = OutboundMessage::Connected {
        worker_id: handle.worker_id().to_owned(), server_time: wall_time(),
    };

    let mut deliveries = tokio::task::JoinSet::new();
    let mut close = SocketClose::NORMAL;
    if send_message(&mut socket, &connected).await {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + REVALIDATE_INTERVAL, REVALIDATE_INTERVAL);

        loop {
            let deadline = {
                let state = context.state.lock().await;
                let job_deadline = state.broker.next_job_deadline(&handle);
                let stream_deadline = state.live.get(handle.worker_id())
                    .filter(|live| live.handle == handle)
                    .and_then(|live| live.streams.values().filter_map(|record| record.deadline).min());
                job_deadline.into_iter().chain(stream_deadline).min()
            };

            // Prefer replacement/shutdown over accepting another old frame.
            tokio::select! {
                biased;
                _ = stop.changed() => { close = *stop.borrow(); break; },
                _ = deliveries.join_next(), if !deliveries.is_empty() => {}

                _ = interval.tick() => {
                    if let Err(reason) = revalidate(&context, &handle).await {
                        close = reason;
                        break;
                    }
                    let state = context.state.lock().await;
                    if stream_failed(&state,&handle,Instant::now()) { close = SocketClose::STREAM_FAILURE; break; }
                }
                _ = wait_for_deadline(deadline) => {
                    let mut state = context.state.lock().await;
                    let now = Instant::now();
                    state.broker.expire_generation_jobs(&handle, now);
                    if stream_failed(&state,&handle,now) { close = SocketClose::STREAM_FAILURE; break; }
                }
                queued = control.recv() => {
                    let Some(queued) = queued else { break; };
                    if let Err(reason) = send_queued_frame(&context,&handle,&mut socket,queued).await { close = reason; break; }
                }
                queued = outbound.recv() => {
                    let Some(queued) = queued else { break; };
                    if let Err(reason) = send_queued_frame(&context,&handle,&mut socket,queued).await { close = reason; break; }
                }
                incoming = socket.recv() => {
                    let Some(Ok(message)) = incoming else {
                        break;
                    };
                    let bytes = match message {
                        Message::Text(text) => text.as_bytes().to_vec(),
                        Message::Binary(bytes) => bytes.to_vec(),
                        Message::Close(_) => break,
                        Message::Ping(_) => continue,
                        Message::Pong(bytes) => {
                            settle_connection_probe(&context,&handle,&bytes).await;
                            continue;
                        }
                    };
                    let Ok(message) = worker_protocol::decode_message(&bytes) else {
                        break;
                    };
                    match message {
                        InboundMessage::Heartbeat { capabilities, runtime } => {
                            if let Err(reason) = heartbeat(&context, &handle, &capabilities, &runtime).await {
                                close = reason;
                                break;
                            }

                            let ack = OutboundMessage::HeartbeatAck { server_time: wall_time() };
                            if !send_message(&mut socket, &ack).await {
                                break;
                            }
                        }
                        event @ InboundMessage::ResourceAlert {..} => {
                            if matches!(context.database.as_ref(),DatabaseRuntime::DevGateway(_)) {
                                if let Ok(slot)=context.alert_slots.clone().try_acquire_owned() {
                                    let endpoint=context.clone();
                                    let generation=handle.clone();
                                    deliveries.spawn(async move {
                                        let _slot=slot;
                                        if deliver_resource_alert(&endpoint,&generation,&event).await.is_err() {
                                            eprintln!("[WORKER_ALERT] Telegram delivery failed");
                                        }
                                    });
                                } else {
                                    eprintln!("[WORKER_ALERT] Telegram delivery busy");
                                }
                            }
                        }
                        InboundMessage::Result { job_id, ok, result, error } => {
                            let outcome = if ok { JobOutcome::Success(result) } else { JobOutcome::Failure(error) };
                            if let Err(reason) = settle_result(&context, &handle, &job_id, outcome).await {
                                close = reason;
                                break;
                            }
                        }
                        InboundMessage::StreamState {stream_id,state} => {
                            if let Err(reason) = deliver_stream_event(&context,&handle,&stream_id,IncomingStreamEvent::State(state)).await { close = reason; break; }
                        }
                        InboundMessage::StreamOutput {stream_id,data} => {
                            if let Err(reason) = deliver_stream_event(&context,&handle,&stream_id,IncomingStreamEvent::Output(data)).await { close = reason; break; }
                        }
                        InboundMessage::StreamError {stream_id,error} => {
                            if let Err(reason) = deliver_stream_event(&context,&handle,&stream_id,IncomingStreamEvent::Error(error)).await { close = reason; break; }
                        }
                        InboundMessage::StreamClosed {stream_id,reason} => {
                            if let Err(reason) = deliver_stream_event(&context,&handle,&stream_id,IncomingStreamEvent::Closed(reason)).await { close = reason; break; }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    deliveries.shutdown().await;
    disconnect(&context, &handle).await;
    cleanup.handle = None;
    let close = final_close_reason(close,&stop);
    let frame = CloseFrame { code: close.code, reason: close.reason.into() };
    let _ = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Close(Some(frame)))).await;
}

/// deliver_resource_alert
///
/// @description Recheck the exact authenticated generation and resolve
/// current admin configuration before releasing locks for provider I/O.
/// No alert payload or credential is written to logs.
async fn deliver_resource_alert(context:&WorkerEndpoint,handle:&ConnectionHandle,event:&InboundMessage) -> Result<(),()> {

    let (delivery,text)={
        let state=context.state.lock().await;
        if state.closed {return Ok(());}
        let mut connection=context.database.connection().ok_or(())?.lock().await;
        let (worker,owner_status)=worker_repository::find_connect_identity(&mut connection,handle.worker_id()).await
            .map_err(|_|())?.ok_or(())?;
        if state.broker.verify_current_identity(handle,&worker,owner_status.as_deref(),Instant::now()).is_err() {
            return Ok(());
        }
        let Some(text)=crate::services::worker_resource_alert_service::message(event,&worker.name) else {return Ok(());};
        let keys=crate::services::telegram_secret_service::TelegramKeys {
            application_key:context.alert_application_key.as_deref().map(String::as_str),
            terminal_key:None,legacy_telegram_key:None,session_secret:None
        };
        let Some(delivery)=crate::services::worker_resource_alert_service::prepare_delivery(&mut connection,&keys).await? else {return Ok(());};
        (delivery,text)
    };
    delivery.send_message(&text).await.map_err(|_| ())
}

/// final_close_reason
///
/// @description A closed outbound queue can win select after stop.changed
/// was polled. After generation cleanup, retain the authoritative watch
/// value even if all watch senders have already been dropped.
fn final_close_reason(close: SocketClose, stop: &watch::Receiver<SocketClose>) -> SocketClose {

    let signalled = *stop.borrow();
    if signalled.code!=SocketClose::NORMAL.code {signalled} else {close}
}

async fn wait_for_deadline(deadline: Option<Instant>) {

    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline.into()).await;
    } else {
        std::future::pending::<()>().await;
    }
}


async fn send_queued_frame(
    context: &WorkerEndpoint,
    handle: &ConnectionHandle,
    socket: &mut WebSocket,
    queued: QueuedJob,
) -> Result<(),SocketClose> {

    if !authorize_queued_frame(context,handle,&queued).await? {
        return Ok(());
    }

    let remaining = queued.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        let mut state = context.state.lock().await;
        state.broker.expire_generation_jobs(handle,Instant::now());
        if matches!(queued.target,FrameTarget::Stream {..}) {
            return Err(SocketClose::STREAM_FAILURE);
        }
        return Ok(());
    }

    let message = if matches!(queued.target,FrameTarget::ConnectionProbe) {
        Message::Ping(queued.frame.into())
    } else {
        let text=String::from_utf8(queued.frame).map_err(|_|SocketClose::NORMAL)?;
        Message::Text(text.into())
    };
    let timeout = SEND_TIMEOUT.min(remaining);
    if !matches!(tokio::time::timeout(timeout,socket.send(message)).await,Ok(Ok(()))) {
        // A partial send is ambiguous; close without retry.
        return Err(SocketClose::NORMAL);
    }

    Ok(())
}

/// settle_connection_probe
///
/// @description Only the nonce on the current socket can settle its probe;
/// unsolicited Pong, a late Pong or a replacement generation cannot.
async fn settle_connection_probe(context:&WorkerEndpoint,handle:&ConnectionHandle,nonce:&[u8]) {

    let mut state=context.state.lock().await;
    let Some(live)=state.live.get_mut(handle.worker_id()).filter(|live|live.handle==*handle) else {return;};
    let now=Instant::now();
    if live.probe.as_ref().is_some_and(|probe|probe.nonce==nonce && probe.deadline>now)
        && let Some(probe)=live.probe.take() {
            let latency=now.duration_since(probe.started).as_millis() as u64;
            let _=probe.reply.send(latency);
        }
}

fn probe_result(latency:Option<u64>,reason:&str)->serde_json::Value {

    let reason=if latency.is_some() {None}else{Some(reason)};
    let result=serde_json::json!({"ok":latency.is_some(),"reason":reason,"latency_ms":latency});

    result
}

/// authorize_queued_frame
///
/// @description Recheck authority and settle an explicitly unsent denial
/// while the generation and database locks are still held. No retry.
async fn authorize_queued_frame(context: &WorkerEndpoint,handle: &ConnectionHandle,queued: &QueuedJob) -> Result<bool,SocketClose> {

    if let FrameTarget::RemoteUninstall {id,authorization} = &queued.target {
        return authorize_remote_uninstall_frame(context,handle,id,authorization,queued.deadline).await;
    }
    let mut state = context.state.lock().await;
    if state.closed {
        return Err(SocketClose::SHUTDOWN);
    }
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    verify_current(&state.broker,&mut connection,handle).await?;
    let now = Instant::now();
    let authorized = match &queued.target {
        FrameTarget::ConnectionProbe => state.live.get(handle.worker_id()).is_some_and(|live|
            live.handle==*handle && live.probe.as_ref().is_some_and(|probe|
                probe.nonce==queued.frame && probe.deadline>now && !probe.reply.is_closed())),
        FrameTarget::Job(id) => state.broker.job_is_pending(handle,id,now),
        FrameTarget::McpJob {id,auth,target,principal_id,client_id,owner,profile_id} => {
            let verified = mcp_tools::verify_terminal(&mut connection,auth).await;
            if let Ok(principal) = verified
                && let Ok(scope) = mcp_tools::fleet_scope(&principal)
            {
                principal.principal_id==*principal_id && principal.client_id==*client_id && principal.owner_user_id==*owner
                    && mcp_tools::resolve_mcp_target(&mut connection,&scope,target,auth).await.is_ok_and(|resolved| resolved.worker_id==handle.worker_id() && resolved.profile_id==*profile_id)
                    && state.broker.mcp_job_has_waiter(handle,id,now)
            } else {
                false
            }
        }
        FrameTarget::UpdateCheck(id) => {
            let (worker,owner_status) = worker_repository::find_connect_identity(&mut connection,handle.worker_id())
                .await.map_err(|_| SocketClose::UNAVAILABLE)?.ok_or(SocketClose::REMOVED)?;
            state.broker.job_is_pending(handle,id,now)
                && state.broker.verify_update_check(handle,&worker,owner_status.as_deref(),&WorkerScope::Admin,now).is_ok()
        }
        FrameTarget::PairProof(id) => state.broker.mcp_job_has_waiter(handle,id,now),
        FrameTarget::RemoteUninstall {..} => false,
        FrameTarget::Stream {id,closing} => state.live.get(handle.worker_id())
            .is_some_and(|live| live.handle==*handle && live.streams.contains_key(id))
            && (*closing || stream_capability_available(&state.broker,handle,now)),
    };
    if !authorized || Instant::now()>=queued.deadline {
        match &queued.target {
            FrameTarget::Job(id)|FrameTarget::McpJob {id,..}|FrameTarget::UpdateCheck(id)|FrameTarget::PairProof(id)|FrameTarget::RemoteUninstall {id,..} => {
                state.broker.reject_unsent_job(handle,id,Instant::now());
            }
            FrameTarget::ConnectionProbe => {},
            FrameTarget::Stream {..} => return Err(SocketClose::STREAM_FAILURE),
        }

        return Ok(false);
    }

    Ok(true)
}

/// authorize_remote_uninstall_frame
///
/// @description Check browser mutation authority before the fixed control
/// leaves the queue. Never invert session, transport and database lock order.
async fn authorize_remote_uninstall_frame(context:&WorkerEndpoint,handle:&ConnectionHandle,id:&str,
    authorization:&RemoteUninstallAuthorization,deadline:Instant) -> Result<bool,SocketClose> {

    let mut sessions = authorization.shared.sessions.lock().await;
    let session = authorization.current_session(&mut sessions);
    let mut state = context.state.lock().await;
    if state.closed {
        return Err(SocketClose::SHUTDOWN);
    }
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    let (worker,owner_status) = worker_repository::find_connect_identity(&mut connection,handle.worker_id()).await
        .map_err(|_| SocketClose::UNAVAILABLE)?.ok_or(SocketClose::REMOVED)?;
    let now = Instant::now();
    let authorized = if let Ok(session) = session {
        authorization.current_authority(&session,&mut connection).await.is_ok()
            && authorization.current_session(&mut sessions).is_ok()
            && state.broker.verify_self_uninstall(handle,&worker,owner_status.as_deref(),
                &authorization.admission.worker_scope(),now).is_ok()
            && state.broker.job_is_pending(handle,id,now)
            && Instant::now()<deadline
    } else { false };
    if !authorized {
        state.broker.reject_unsent_job(handle,id,Instant::now());
    }

    Ok(authorized)
}

// A canceled socket future cannot await cleanup in Drop. Schedule only the
// generation-bound local disconnect on the still-running fixture runtime.
struct SocketCleanup {
    context: Arc<WorkerEndpoint>,
    handle: Option<ConnectionHandle>,
}

impl Drop for SocketCleanup {

    fn drop(&mut self) {

        let Some(handle) = self.handle.take() else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let context = self.context.clone();
            runtime.spawn(async move {
                disconnect(&context,&handle).await;
            });
        }
    }
}

struct RegisteredSocket {
    handle: ConnectionHandle,
    stop: watch::Receiver<SocketClose>,
    outbound: mpsc::Receiver<QueuedJob>,
    control: mpsc::Receiver<QueuedJob>,
    cleanup: SocketCleanup,
}

async fn register(context: &Arc<WorkerEndpoint>, proof: AuthenticatedWorker) -> Result<RegisteredSocket,SocketClose> {

    let mut state = context.state.lock().await;
    if state.closed {
        return Err(SocketClose::SHUTDOWN);
    }
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    worker_auth_service::revalidate_authenticated(&mut connection,&proof).await.map_err(close_for_registration_auth_error)?;

    // Keep live identities plus failed presence writes bounded even under
    // repeated database errors. Existing identities may reconnect. Check
    // authority first so saturation cannot mask a committed revocation.
    if state.live.len()+state.presence_repairs.len()>=MAX_PRESENCE_REPAIRS
        && !state.live.contains_key(proof.worker_id())
        && !state.presence_repairs.contains(proof.worker_id())
    {
        return Err(SocketClose::NORMAL);
    }
    let registration = state.broker.register(proof,Instant::now()).map_err(|_| SocketClose::NORMAL)?;
    let handle = registration.current;
    let cleanup = SocketCleanup {context:context.clone(),handle:Some(handle.clone())};

    if let Some(previous) = state.live.remove(handle.worker_id()) {
        let _ = previous.stop.send(SocketClose::REPLACED);
    }

    state.presence_repairs.insert(handle.worker_id().to_owned());
    // Cluster mode: publish socket ownership before presence so a sibling
    // gateway routes this Worker here. A reconnect generation simply replaces
    // the previous row; the old generation's later release is a no-op.
    if let Some(cluster) = context.cluster()
        && gateway_ownership_repository::claim(&mut connection,handle.worker_id(),&cluster.gateway_id,&handle.generation_id(),&wall_time()).await.is_err()
    {
        return Err(SocketClose::UNAVAILABLE);
    }
    let updated = worker_repository::update_worker_presence(&mut connection,handle.worker_id(),true,&wall_time()).await;
    if !matches!(updated,Ok(1)) {
        if let Some(cluster) = context.cluster() {
            let _ = gateway_ownership_repository::release(&mut connection,handle.worker_id(),&cluster.gateway_id,&handle.generation_id()).await;
        }
        return Err(SocketClose::NORMAL);
    }

    state.presence_repairs.remove(handle.worker_id());
    let (stop,receiver) = watch::channel(SocketClose::NORMAL);
    let (outbound,queue) = mpsc::channel(OUTBOUND_QUEUE_SLOTS);
    let (control,control_queue) = mpsc::channel(CONTROL_QUEUE_SLOTS);
    state.live.insert(handle.worker_id().to_owned(),LiveConnection {
        handle:handle.clone(),stop,outbound,control,streams:HashMap::new(),probe:None,
    });
    let registered = RegisteredSocket {handle,stop:receiver,outbound:queue,control:control_queue,cleanup};

    Ok(registered)
}

/// close_for_registration_auth_error
///
/// @description Preserve revocation semantics when authority changes after
/// HTTP authentication but before the socket has a registered generation.
fn close_for_registration_auth_error(error: WorkerAuthError) -> SocketClose {

    match error {
        WorkerAuthError::UnknownWorker => SocketClose::REMOVED,
        WorkerAuthError::DisabledWorker => SocketClose::WORKER_DISABLED,
        WorkerAuthError::DisabledOwner => SocketClose::OWNER_DISABLED,
        WorkerAuthError::IdentityChanged => SocketClose::IDENTITY_CHANGED,
        WorkerAuthError::CapabilityRevoked => SocketClose::CAPABILITY_REVOKED,
        _ => SocketClose::UNAVAILABLE,
    }
}


async fn authorize_stream(
    broker: &WorkerConnectionBroker,
    connection: &mut laravel::db::sqlx::SqliteConnection,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    require_capability: bool,
) -> Result<(),StreamError> {

    let (worker,owner_status) = worker_repository::find_connect_identity(connection,handle.worker_id())
        .await.map_err(|_| StreamError::Offline)?.ok_or(StreamError::Offline)?;
    let now = Instant::now();
    broker.verify_current_identity(handle,&worker,owner_status.as_deref(),now)
        .map_err(|_| StreamError::Forbidden)?;
    let allowed = match scope {
        WorkerScope::Admin => worker.owner_user_id.is_none(),
        WorkerScope::Owner(owner) => worker.owner_user_id.as_deref()==Some(*owner),
    };
    if !allowed {
        return Err(StreamError::Forbidden);
    }

    if require_capability && !stream_capability_available(broker,handle,now)
    {
        return Err(StreamError::Forbidden);
    }

    Ok(())
}

fn stream_capability_available(broker: &WorkerConnectionBroker,handle: &ConnectionHandle,now: Instant) -> bool {

    broker.available_capabilities(handle,now)
        .is_some_and(|capabilities| capabilities.iter().any(|capability| capability=="shell.attach"))
}

enum IncomingStreamEvent {
    State(Option<String>),
    Output(String),
    Error(Option<worker_protocol::WorkerError>),
    Closed(Option<String>),
}

fn stream_failed(state: &TransportState,handle: &ConnectionHandle,now: Instant) -> bool {

    state.live.get(handle.worker_id()).filter(|live| live.handle==*handle)
        .is_some_and(|live| live.streams.values().any(|record| {
            record.events.is_closed() || record.deadline.is_some_and(|deadline| now>=deadline)
        }))
}

async fn deliver_stream_event(
    context: &WorkerEndpoint,
    handle: &ConnectionHandle,
    id: &str,
    incoming: IncomingStreamEvent,
) -> Result<(),SocketClose> {

    let mut state = context.state.lock().await;
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    verify_current(&state.broker,&mut connection,handle).await?;
    if !stream_capability_available(&state.broker,handle,Instant::now()) {
        return Err(SocketClose::STREAM_FAILURE);
    }
    let live = state.live.get_mut(handle.worker_id()).filter(|live| live.handle==*handle)
        .ok_or(SocketClose::REPLACED)?;
    let Some(record) = live.streams.get_mut(id) else {
        return Ok(());
    };

    let terminal = matches!(&incoming,IncomingStreamEvent::Error(_)|IncomingStreamEvent::Closed(_));
    let event = match incoming {
        IncomingStreamEvent::State(value) => {
            if value.as_deref()!=Some("CONNECTED") || !matches!(record.state,StreamState::Opening) {
                return Err(SocketClose::STREAM_FAILURE);
            }
            record.state = StreamState::Connected;
            record.deadline = None;
            StreamEvent::Connected
        }
        IncomingStreamEvent::Output(data) => {
            let bytes = streams::decode_output(&data).map_err(|_| SocketClose::STREAM_FAILURE)?;
            let budget = context.stream_output_budget.clone().try_acquire_many_owned(bytes.len() as u32)
                .map_err(|_| SocketClose::STREAM_FAILURE)?;
            StreamEvent::Output(StreamOutput {bytes,_budget:budget})
        }
        IncomingStreamEvent::Error(error) => {
            if error.as_ref().is_some_and(|error| error.code.as_ref().is_some_and(|code| code.len()>256)
                || error.message.as_ref().is_some_and(|message| message.len()>2048)) {
                return Err(SocketClose::STREAM_FAILURE);
            }
            StreamEvent::Error(error)
        }
        IncomingStreamEvent::Closed(reason) => {
            if reason.as_ref().is_some_and(|reason| reason.len()>256) {
                return Err(SocketClose::STREAM_FAILURE);
            }
            StreamEvent::Closed(reason)
        }
    };

    // Never silently lose terminal output or block all sockets on a slow reader.
    record.events.try_send(event).map_err(|_| SocketClose::STREAM_FAILURE)?;
    if terminal {
        live.streams.remove(id);
    }

    Ok(())
}

async fn revalidate(context: &WorkerEndpoint, handle: &ConnectionHandle) -> Result<(), SocketClose> {

    let state = context.state.lock().await;
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    verify_current(&state.broker, &mut connection, handle).await?;

    Ok(())
}

async fn verify_current(
    broker: &WorkerConnectionBroker,
    connection: &mut laravel::db::sqlx::SqliteConnection,
    handle: &ConnectionHandle,
) -> Result<(), SocketClose> {

    let (worker, owner_status) = worker_repository::find_connect_identity(connection, handle.worker_id())
        .await.map_err(|_| SocketClose::UNAVAILABLE)?.ok_or(SocketClose::REMOVED)?;
    broker.verify_current_identity(handle, &worker, owner_status.as_deref(), Instant::now())
        .map_err(close_for_broker_error)?;

    Ok(())
}

async fn heartbeat(
    context: &WorkerEndpoint,
    handle: &ConnectionHandle,
    capabilities: &serde_json::Value,
    runtime: &worker_protocol::HeartbeatRuntime,
) -> Result<(), SocketClose> {

    let mut state = context.state.lock().await;
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    verify_current(&state.broker, &mut connection, handle).await?;

    let wall = DateTime::<Utc>::from(SystemTime::now());
    state.broker.heartbeat(handle, capabilities, runtime, Instant::now(), wall)
        .map_err(close_for_broker_error)?;
    settle_signed_maintenance(&mut state,&mut connection,handle).await?;
    if state.live.get(handle.worker_id()).is_some_and(|live| !live.streams.is_empty())
        && !stream_capability_available(&state.broker,handle,Instant::now())
    {
        return Err(SocketClose::STREAM_FAILURE);
    }
    let timestamp = wall.to_rfc3339_opts(SecondsFormat::Millis, true);
    if let Some(cluster) = context.cluster()
        && gateway_ownership_repository::refresh(&mut connection, handle.worker_id(), &cluster.gateway_id, &handle.generation_id(), &timestamp).await
            .map_err(|_| SocketClose::UNAVAILABLE)? != 1
    {
        // Ownership moved to another gateway (or was pruned). This socket is
        // no longer the routing target, so close it instead of keeping a
        // duplicate generation alive against the shared database.
        return Err(SocketClose::NORMAL);
    }
    let updated = worker_repository::update_worker_presence(&mut connection, handle.worker_id(), true, &timestamp).await
        .map_err(|_| SocketClose::UNAVAILABLE)?;
    if updated != 1 {
        return Err(SocketClose::UNAVAILABLE);
    }

    Ok(())
}

// A report is authenticated observation of the local executor's durable
// outcome, not an independent signature verification by the Gateway.
async fn settle_signed_maintenance(state:&mut TransportState,connection:&mut laravel::db::sqlx::SqliteConnection,
    handle:&ConnectionHandle)->Result<(),SocketClose> {
    let Some(mut fence)=state.signed_fence.clone().filter(|f|f.approval.target==handle.worker_id()) else {return Ok(());};
    let Some(report)=state.broker.runtime_report(handle,Instant::now()) else {return Ok(());};
    let Some(outcome)=report.pair_maintenance.as_ref() else {return Ok(());};
    if outcome.transaction_id!=fence.approval.transaction.simple().to_string() || report.process_id.is_none() {return Ok(());}
    let (worker,_)=worker_repository::find_connect_identity(connection,handle.worker_id()).await
        .map_err(|_|SocketClose::UNAVAILABLE)?.ok_or(SocketClose::UNAVAILABLE)?;
    if worker.owner_user_id!=fence.owner || worker.execution_mode=="hosted" || worker.hosted_isolated {return Ok(());}
    if outcome.phase=="blocked" {return Ok(());}
    if fence.target_key.as_deref()!=Some(worker.public_key.as_str()) {return Ok(());}
    let phase=match outcome.phase.as_str() {
        "accepted" if fence.accepted_commit.is_some() && report.commit==fence.accepted_commit
            && report.version.as_deref()==Some(fence.approval.version.as_str())
            && report.executable_sha256.as_deref()==Some(fence.approval.artifact_sha256.as_str())=>"committed_reported",
        "rolled_back" if report.executable_sha256.as_deref()==Some(fence.approval.previous_sha256.as_str())=>"rolled_back_reported",
        "preparation_aborted" if fence.principal.is_none() && fence.accepted_commit.is_none()
            && outcome.approval_sha256.as_deref()==Some(fence.approval_sha256.as_str())
            && report.executable_sha256.as_deref()==Some(fence.approval.previous_sha256.as_str())=>"preparation_aborted",
        _=>return Ok(()),
    };
    let transaction=fence.approval.transaction;
    fence.terminal=Some(outcome.clone());
    fence.persist(connection,Some(phase)).await.map_err(|_|SocketClose::UNAVAILABLE)?;
    if fence.principal.is_none() {
        // No MCP admission took place. The exact local owner/image rolled
        // back preparation; consume its one-shot slot without inventing an
        // authenticated principal or a remote success.
        eprintln!("DEV_PAIR_LOCAL_TERMINAL {transaction} {phase}");
        state.mcp_pair.take();
    }
    state.broker.release_maintenance(handle.worker_id(),transaction).map_err(close_for_broker_error)?;
    state.signed_fence=None;
    Ok(())
}

async fn settle_result(context: &WorkerEndpoint, handle: &ConnectionHandle, job_id: &str, outcome: JobOutcome) -> Result<(), SocketClose> {

    let mut state = context.state.lock().await;
    let mut connection = context.database.connection().ok_or(SocketClose::UNAVAILABLE)?.lock().await;
    verify_current(&state.broker, &mut connection, handle).await?;
    state.broker.complete_job(handle, job_id, outcome, Instant::now());

    Ok(())
}

fn close_for_broker_error(error: BrokerError) -> SocketClose {

    match error {
        BrokerError::StaleConnection => SocketClose::REPLACED,
        BrokerError::HeartbeatExpired => SocketClose::EXPIRED,
        BrokerError::OwnerDisabled => SocketClose::OWNER_DISABLED,
        BrokerError::WorkerDisabled => SocketClose::WORKER_DISABLED,
        BrokerError::IdentityChanged => SocketClose::IDENTITY_CHANGED,
        BrokerError::CapabilityRevoked => SocketClose::CAPABILITY_REVOKED,
        _ => SocketClose::UNAVAILABLE,
    }
}

async fn disconnect(context: &WorkerEndpoint,handle: &ConnectionHandle) {

    let mut state = context.state.lock().await;
    disconnect_locked(context,&mut state,handle).await;
}

/// disconnect_locked
///
/// @description Remove only the current matching generation and reconcile
/// presence under the caller-owned transport lock.
async fn disconnect_locked(context: &WorkerEndpoint,state: &mut TransportState,handle: &ConnectionHandle) {

    if !state.broker.disconnect(handle) {
        return;
    }

    if state.live.get(handle.worker_id()).is_some_and(|live| &live.handle==handle) {
        state.live.remove(handle.worker_id());
    }
    // Cluster mode: drop ownership for this exact generation before the
    // offline presence write, so a sibling gateway cannot route here after the
    // socket is gone. A replaced generation leaves the newer row intact.
    if let Some(cluster) = context.cluster()
        && let Some(database) = context.database.connection()
    {
        let mut connection = database.lock().await;
        let _ = gateway_ownership_repository::release(&mut connection,handle.worker_id(),&cluster.gateway_id,&handle.generation_id()).await;
    }
    state.presence_repairs.insert(handle.worker_id().to_owned());
    repair_presence(context,state).await;
}

async fn repair_presence(context: &WorkerEndpoint,state: &mut TransportState) {

    if state.presence_repairs.is_empty() {
        return;
    }
    let Some(database) = context.database.connection() else {
        return;
    };
    let mut connection = database.lock().await;
    let worker_ids: Vec<String> = state.presence_repairs.iter().cloned().collect();
    for worker_id in worker_ids {
        if state.live.contains_key(&worker_id) {
            state.presence_repairs.remove(&worker_id);
            continue;
        }

        // Zero affected rows is also resolved: the Worker was deleted.
        let updated = worker_repository::update_worker_presence(&mut connection,&worker_id,false,&wall_time()).await;
        if updated.is_ok() {
            state.presence_repairs.remove(&worker_id);
        }
    }
}

async fn send_message(socket: &mut WebSocket, message: &OutboundMessage) -> bool {

    let Ok(bytes) = worker_protocol::encode_message(message) else {
        return false;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };

    matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Text(text.into()))).await, Ok(Ok(())))
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {

    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() {
        return None;
    }

    Some(value)
}

fn wall_time() -> String {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn auth_failure(error: WorkerAuthError) -> Response {

    let (status, code) = match error {
        WorkerAuthError::Expired => (StatusCode::UNAUTHORIZED, "WORKER_AUTH_EXPIRED"),
        WorkerAuthError::Replay => (StatusCode::UNAUTHORIZED, "WORKER_AUTH_REPLAY"),
        WorkerAuthError::ReplayCapacity => (StatusCode::TOO_MANY_REQUESTS, "WORKER_BUSY"),
        WorkerAuthError::DisabledWorker => (StatusCode::FORBIDDEN, "WORKER_DISABLED"),
        WorkerAuthError::DisabledOwner => (StatusCode::FORBIDDEN, "WORKER_OWNER_DISABLED"),
        WorkerAuthError::Database(_) => (StatusCode::SERVICE_UNAVAILABLE, "WORKER_OWNER_UNAVAILABLE"),
        _ => (StatusCode::UNAUTHORIZED, "WORKER_AUTH_INVALID"),
    };

    failure(status, code)
}

fn failure(status: StatusCode, code: &'static str) -> Response {

    (status, axum::Json(serde_json::json!({"code":code}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use laravel::db::sqlx::{self, Connection, SqliteConnection};
    use serde_json::json;

    #[tokio::test]
    async fn signed_checkpoint_survives_connection_restart_and_audits_once() {
        let directory=tempfile::tempdir().unwrap();
        let path=directory.path().join("checkpoint.sqlite");
        let options=laravel::db::sqlx::sqlite::SqliteConnectOptions::new().filename(&path).create_if_missing(true);
        let mut db=SqliteConnection::connect_with(&options).await.unwrap();
        crate::database::migrations::migrate_schema(&mut db).await.unwrap();
        let transaction=uuid::Uuid::new_v4();
        let target=uuid::Uuid::new_v4().to_string();
        let approval=worker_execution_service::PairApproval{transaction,target:target.clone(),peer:uuid::Uuid::new_v4().to_string(),
            previous_sha256:"a".repeat(64),peer_sha256:"b".repeat(64),version:"3.0.7".into(),artifact_sha256:"c".repeat(64)};
        let principal=AuthenticatedPrincipal {principal_id:"principal-fixture".into(),actor_id:"actor-fixture".into(),
            scopes:vec!["mcp_worker.terminal".into()],client_id:"fixture-client".into(),
            profile_id:"fixture-profile".into(),owner_user_id:None,client_name:"fixture".into()};
        let mut fence=SignedFence{approval,principal:None,target_key:Some("fixture-public-key".into()),owner:None,
            accepted_commit:None,client_id:principal.client_id.clone(),approval_sha256:"d".repeat(64),
            acceptance_sha256:"e".repeat(64),terminal:None,unknown_reported:false};
        fence.persist(&mut db,None).await.unwrap();
        fence.principal=Some(principal);
        fence.persist(&mut db,Some("admitted")).await.unwrap();
        fence.persist(&mut db,Some("admitted")).await.unwrap();
        db.close().await.unwrap();
        let mut db=SqliteConnection::connect_with(&options).await.unwrap();
        let restored=SignedFence::active(&mut db).await.unwrap().unwrap();
        assert_eq!(restored.approval.transaction,transaction);
        assert!(restored.principal.is_some());
        assert!(restored.accepted_commit.is_none());
        fence.accepted_commit=Some("f".repeat(40));
        fence.persist(&mut db,Some("signed_acceptance_authorized")).await.unwrap();
        db.close().await.unwrap();
        let db=SqliteConnection::connect_with(&options).await.unwrap();
        let endpoint=WorkerEndpoint::new(DatabaseRuntime::for_tests(db)).await.unwrap();
        {
            let state=endpoint.state.lock().await;
            assert!(state.broker.maintenance_fenced(&target));
            assert!(state.mcp_pair.is_none(),"restart must never re-admit a prior transaction");
            assert_eq!(state.signed_fence.as_ref().unwrap().accepted_commit,fence.accepted_commit);
        }
        let mut db=endpoint.database.connection().unwrap().lock().await;
        fence=SignedFence::active(&mut db).await.unwrap().unwrap();
        assert!(fence.unknown_reported);
        fence.mark_unknown(&mut db).await.unwrap();
        fence.terminal=Some(worker_protocol::PairMaintenance {
            transaction_id:transaction.simple().to_string(),phase:"accepted".into(),
            journal_sha256:Some("1".repeat(64)),recovery_sha256:Some("2".repeat(64)),
            acceptance_sha256:Some("3".repeat(64)),approval_sha256:None,
        });
        fence.persist(&mut db,Some("committed_reported")).await.unwrap();
        fence.persist(&mut db,Some("committed_reported")).await.unwrap();
        assert!(SignedFence::active(&mut db).await.unwrap().is_none());
        assert!(restored.persist(&mut db,Some("admitted")).await.is_err());
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM mcp_request_audit WHERE tool_name='cross_update'")
            .fetch_one(&mut *db).await.unwrap();
        assert_eq!(count,4);
    }

    #[tokio::test]
    async fn file_mutation_stage_cannot_follow_replacement_generation() {

        use base64::{Engine,engine::general_purpose::STANDARD};
        use ring::signature::{Ed25519KeyPair,KeyPair};
        let fixture:serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let timestamp = fixture["timestamp"].as_str().expect("timestamp");
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        sqlx::raw_sql(
            "INSERT INTO users (id,username,password_hash,role,status,principal_id,created_at,updated_at)
             VALUES ('owner-a','fixture','synthetic','user','active','principal:user:owner-a','2026-12-04','2026-12-04');
             INSERT INTO mcp_oauth_clients
             (id,client_id,client_secret_hash,display_name,principal_id,profile_id,owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
             VALUES ('client-row','fixture-client','synthetic','Fixture','principal:user:owner-a','profile-a','owner-a','[]','[\"mcp_worker.terminal\"]','2026-12-04','2026-12-04');"
        ).execute(&mut connection).await.expect("synthetic owner and client");
        let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8;32]).expect("synthetic key");
        let mut spki = vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
        spki.extend_from_slice(key.public_key().as_ref());
        let public_key = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(spki));
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
            VALUES (?,'Fixture',?,'[\"file.write\",\"artifact.collect\"]','owner-a','personal','2026-12-04','2026-12-04')")
            .bind(worker_id).bind(&public_key)
            .execute(&mut connection).await.expect("synthetic worker");
        let auth = Arc::new(McpToolAuth {
            token:zeroize::Zeroizing::new("synthetic-bound-mutation".to_owned()),
            resource:"https://example.invalid/mcp".to_owned(),strict_worker:false,
        });
        sqlx::query("INSERT INTO mcp_oauth_access_tokens
            (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
            VALUES ('fixture-access',?,'fixture-client','principal:user:owner-a','owner-a',?,'[\"mcp_worker.terminal\"]','2099-12-31T00:00:00Z','2026-12-04')")
            .bind(crate::auth::oauth_resource_service::hash_token(&auth.token)).bind(&auth.resource)
            .execute(&mut connection).await.expect("synthetic grant");

        let mut verifier = WorkerAuthService::default();
        let mut proofs = Vec::new();
        for nonce in ["fixture-mutation-first","fixture-mutation-second"] {
            let mut request = ConnectRequest {worker_id,timestamp,nonce,signature:""};
            let signature = STANDARD.encode(key.sign(worker_auth_service::canonical_connect_message(&request).as_bytes()).as_ref());
            request.signature = &signature;
            let proof = verifier.authenticate_connect(&mut connection,&request,timestamp.parse().expect("time"),Instant::now())
                .await.expect("signed proof");
            proofs.push(proof);
        }
        let second_proof = proofs.pop().expect("second proof");
        let first_proof = proofs.pop().expect("first proof");
        let principal = mcp_tools::verify_terminal(&mut connection,&auth).await.expect("grant");
        let scope = mcp_tools::fleet_scope(&principal).expect("scope");
        let target = mcp_tools::resolve_target(&mut connection,&scope,worker_id).await.expect("target");
        let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");
        let first = register(&context,first_proof).await.expect("first registration");
        let drain=context.state.lock().await.mutation_drain_lease(worker_id);
        let binding = MutationBinding {principal,target,handle:first.handle.clone(),_drain:drain};
        let directory=tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let approval_path=directory.path().canonicalize().unwrap().join("pair-approval.json");
        let peer_id=uuid::Uuid::new_v4().to_string();
        let transaction=uuid::Uuid::new_v4();
        let approval=serde_json::to_vec(&json!({"transaction":transaction,"target":worker_id,
            "peer":peer_id,"previous_sha256":"a".repeat(64),"peer_sha256":"b".repeat(64),
            "version":"3.0.7","artifact_sha256":"c".repeat(64)})).unwrap();
        std::fs::write(&approval_path,&approval).unwrap();
        std::fs::set_permissions(&approval_path,std::fs::Permissions::from_mode(0o444)).unwrap();
        let approval_pin:String=ring::digest::digest(&ring::digest::SHA256,&approval).as_ref().iter().map(|v|format!("{v:02x}")).collect();
        // No job or stream is pending during this logical operation gap.
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),approval_path.clone(),approval_pin.clone(),Some("d".repeat(64))).await.is_err());
        // Model the end of the advisory pre-read: the prepared write is bound
        // to that observation even when the same Worker ID reconnects.
        let mutation = mcp_tools::validate_file_mutation("file_patch",json!({
            "worker":worker_id,"path":"/fixture.txt","old_text":"old","new_text":"new"
        }).as_object().expect("arguments").clone()).expect("mutation");
        let (job,_) = mutation.prepare_write(Some(json!({
            "path":"/fixture.txt","real_path":"/fixture.txt","size":3,"mime_type":"text/plain",
            "sha256":crate::auth::oauth_resource_service::hash_token("old"),"is_text":true,"text":"old"
        }))).expect("prepared after pre-read");
        let mut replacement = register(&context,second_proof).await.expect("replacement registration");
        assert_ne!(first.handle,replacement.handle);
        let result = tokio::time::timeout(Duration::from_secs(3),async {
            tokio::select! {
                result = context.execute_mcp_stage(auth.clone(),job,Some(&binding)) => result,
                _ = replacement.outbound.recv() => panic!("replacement received stale mutation"),
            }
        }).await.expect("stage rejected");
        assert_eq!(result.expect_err("old generation denied").0,"WORKER_AUTHORITY_CHANGED");
        assert!(replacement.outbound.try_recv().is_err(),"no dispatched mutation");
        drop(binding);
        // Invalid local approval must not leave a durable fence, even when
        // the logical mutation has finished.
        let invalid_path=directory.path().canonicalize().unwrap().join("invalid-version.json");
        let mut invalid:serde_json::Value=serde_json::from_slice(&approval).unwrap();
        invalid["version"]=json!("03.0.7");
        let invalid_bytes=serde_json::to_vec(&invalid).unwrap();
        std::fs::write(&invalid_path,&invalid_bytes).unwrap();
        std::fs::set_permissions(&invalid_path,std::fs::Permissions::from_mode(0o444)).unwrap();
        let invalid_pin=hex::encode(ring::digest::digest(&ring::digest::SHA256,&invalid_bytes).as_ref());
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),invalid_path,invalid_pin,Some("d".repeat(64))).await.is_err());
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),approval_path.clone(),approval_pin.clone(),Some("bad".into())).await.is_err());
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),approval_path.clone(),approval_pin.clone(),Some("d".repeat(64))).await.is_err());
        {
            let state=context.state.lock().await;
            assert!(state.signed_fence.is_none());
            assert!(!state.broker.maintenance_fenced(worker_id));
            let mut db=context.database.connection().unwrap().lock().await;
            assert!(SignedFence::active(&mut db).await.unwrap().is_none());
            // Reusing the target key is not an independent peer enrollment.
            sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
                VALUES (?,'Maintenance',?,'[\"artifact.collect\"]','owner-a','personal','2026-12-04','2026-12-04')")
                .bind(&peer_id).bind(&public_key).execute(&mut *db).await.unwrap();
        }
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),approval_path.clone(),approval_pin.clone(),Some("d".repeat(64))).await.is_err());
        let peer_key=Ed25519KeyPair::from_seed_unchecked(&[43_u8;32]).unwrap();
        let mut peer_spki=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
        peer_spki.extend_from_slice(peer_key.public_key().as_ref());
        let peer_public_key=format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(peer_spki));
        let peer_proof={
            let mut db=context.database.connection().unwrap().lock().await;
            sqlx::query("UPDATE workers SET public_key=? WHERE id=?").bind(&peer_public_key).bind(&peer_id).execute(&mut *db).await.unwrap();
            let mut request=ConnectRequest {worker_id:&peer_id,timestamp,nonce:"fixture-pair-independent-peer",signature:""};
            let signature=STANDARD.encode(peer_key.sign(worker_auth_service::canonical_connect_message(&request).as_bytes()).as_ref());
            request.signature=&signature;
            verifier.authenticate_connect(&mut db,&request,timestamp.parse().unwrap(),Instant::now()).await.unwrap()
        };
        let peer_registration=register(&context,peer_proof).await.unwrap();
        // A real broker reservation blocks fence provisioning. Nothing is
        // dispatched, so cancel_unsent_job is valid cleanup for this fixture.
        let pending = {
            let mut state = context.state.lock().await;
            let mut db = context.database.connection().unwrap().lock().await;
            let (record,status) = worker_repository::find_connect_identity(&mut db,worker_id)
                .await.unwrap().unwrap();
            state.broker.prepare_job(&replacement.handle,&record,status.as_deref(),
                &WorkerScope::Owner("owner-a"),JobRequest {operation:"artifact.collect",
                    payload:serde_json::Map::new(),timeout_ms:5000},Instant::now()).unwrap()
        };
        assert!(context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),
            approval_path.clone(),approval_pin.clone(),Some("d".repeat(64))).await.is_err());
        assert!(context.state.lock().await.broker.cancel_unsent_job(&replacement.handle,&pending.job_id));
        drop(pending);
        let admission=context.provision_mcp_pair(Some("owner-a".into()),"fixture-client".into(),approval_path.clone(),approval_pin.clone(),Some("d".repeat(64))).await.unwrap();
        let report=|broker:&mut WorkerConnectionBroker,handle:&ConnectionHandle,pid:u32,digest:&str,blocked:bool|{
            let mut heartbeat=json!({"type":"heartbeat","version":"3.0.6","process_id":pid,"executable_sha256":digest});
            if blocked {
                heartbeat["pair_maintenance"]=json!({"transaction_id":transaction.simple().to_string(),"phase":"blocked",
                    "journal_sha256":null,"recovery_sha256":null,"acceptance_sha256":null});
            }
            let InboundMessage::Heartbeat {capabilities,runtime}=worker_protocol::decode_message(&serde_json::to_vec(&heartbeat).unwrap()).unwrap()
                else {panic!("heartbeat")};
            broker.heartbeat(handle,&capabilities,&runtime,Instant::now(),DateTime::<Utc>::from(SystemTime::now())).unwrap();
        };
        {
            let mut state=context.state.lock().await;
            report(&mut state.broker,&replacement.handle,101,&"a".repeat(64),false);
            report(&mut state.broker,&peer_registration.handle,201,&"b".repeat(64),false);
        }
        assert!(context.trigger_mcp_pair(auth.clone(),worker_id,transaction).await.is_err());
        {
            let mut state=context.state.lock().await;
            report(&mut state.broker,&replacement.handle,101,&"a".repeat(64),true);
        }
        let admitted=context.trigger_mcp_pair(auth.clone(),worker_id,transaction).await.unwrap();
        assert_eq!(admitted["accepted"],false);
        let (challenge,_)=admission.await.unwrap();
        let proof=peer_key.sign(challenge.message().as_bytes());
        {
            let mut state=context.state.lock().await;
            assert!(state.signed_fence.as_ref().unwrap().allows_challenge(&state,&challenge,Instant::now()));
            // Recheck accounting at grant time, not just at provisioning.
            let lease = state.mutation_drain_lease(worker_id);
            assert_eq!(state.signed_fence.as_ref().unwrap().admission_observation(&state,&challenge,Instant::now()),
                PairAdmissionObservation::Busy);
            drop(lease);
            assert_eq!(state.signed_fence.as_ref().unwrap().admission_observation(&state,&challenge,Instant::now()),
                PairAdmissionObservation::Quiescent);
            let mut unknown = state.signed_fence.as_ref().unwrap().clone();
            unknown.unknown_reported = true;
            assert_eq!(unknown.admission_observation(&state,&challenge,Instant::now()),
                PairAdmissionObservation::Unknown);
            assert_eq!(state.signed_fence.as_ref().unwrap().admission_observation(&state,&challenge,
                Instant::now()+Duration::from_secs(600)),PairAdmissionObservation::Unknown);
            // A stream still opening/connected/closing counts as busy.
            let (events,_receiver) = mpsc::channel(1);
            state.live.get_mut(worker_id).unwrap().streams.insert("fixture-stream".into(),
                StreamRecord {state:StreamState::Connected,deadline:None,events});
            assert_eq!(state.signed_fence.as_ref().unwrap().admission_observation(&state,&challenge,Instant::now()),
                PairAdmissionObservation::Busy);
            state.live.get_mut(worker_id).unwrap().streams.remove("fixture-stream");
            // Lose authenticated blocked evidence after admission, before grant.
            report(&mut state.broker,&replacement.handle,101,&"a".repeat(64),false);
            assert!(!state.signed_fence.as_ref().unwrap().allows_challenge(&state,&challenge,Instant::now()));
            // Restore the drain report, then revoke the original grant.
            // A still-valid image and peer proof cannot authorize it.
            report(&mut state.broker,&replacement.handle,101,&"a".repeat(64),true);
            let mut db=context.database.connection().unwrap().lock().await;
            sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='fixture-access'")
                .execute(&mut *db).await.unwrap();
        }
        assert!(context.authorize_pair_trial_with_fence(&WorkerScope::Owner("owner-a"),challenge,proof.as_ref(),true,Some(&auth)).await.is_err());
        assert!(context.trigger_mcp_pair(auth,worker_id,transaction).await.is_err());
        {
            let state=context.state.lock().await;
            assert!(state.broker.maintenance_fenced_for(worker_id,transaction));
            let mut db=context.database.connection().unwrap().lock().await;
            assert!(SignedFence::active(&mut db).await.unwrap().is_some());
            let admitted:i64=sqlx::query_scalar("SELECT count(*) FROM mcp_request_audit WHERE tool_name='cross_update' AND result='SUCCESS'")
                .fetch_one(&mut *db).await.unwrap();
            assert_eq!(admitted,1);
        }
        assert_eq!(context.shutdown().await,Ok(()));
    }

    #[tokio::test]
    async fn queue_slot_and_byte_budget_rejections_do_not_leak_pending_jobs() {

        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let timestamp = fixture["timestamp"].as_str().expect("timestamp");
        let request = ConnectRequest {
            worker_id, timestamp,
            nonce: fixture["nonce"].as_str().expect("nonce"),
            signature: fixture["signature"].as_str().expect("signature"),
        };

        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at)
            VALUES (?,'Fixture',?,'[\"workspace.exec\"]','2026-12-04','2026-12-04')")
            .bind(worker_id).bind(fixture["public_key"].as_str().expect("public key"))
            .execute(&mut connection).await.expect("seed fixture");

        let mut auth = WorkerAuthService::default();
        let proof = auth.authenticate_connect(&mut connection,&request,timestamp.parse().expect("fixture time"),Instant::now())
            .await.expect("verify fixture");
        let mut broker = WorkerConnectionBroker::default();
        let handle = broker.register(proof,Instant::now()).expect("register").current;
        let (stop,_stop_receiver) = watch::channel(SocketClose::NORMAL);
        let (outbound,mut queue) = mpsc::channel(OUTBOUND_QUEUE_SLOTS);
        let mut live = HashMap::new();
        let (control,mut control_queue) = mpsc::channel(CONTROL_QUEUE_SLOTS);
        live.insert(worker_id.to_owned(),LiveConnection {handle:handle.clone(),stop,outbound,control,streams:HashMap::new(),probe:None});

        const FIXTURE_BUDGET: usize = 1024;
        let context = WorkerEndpoint {
            database: Arc::new(DatabaseRuntime::for_tests(connection)),
            state: Mutex::new(TransportState {auth,broker,live,..TransportState::default()}),
            outbound_budget: Arc::new(Semaphore::new(FIXTURE_BUDGET)),
            stream_output_budget: Arc::new(Semaphore::new(FIXTURE_BUDGET)),
            control_budget: Arc::new(Semaphore::new(CONTROL_GLOBAL_BYTES)),
            socket_tasks: Arc::new(Semaphore::new(MAX_SOCKET_TASKS as usize)),
            alert_slots:Arc::new(Semaphore::new(MAX_ALERT_DELIVERIES)),alert_application_key:None,
            cluster:None,
        };
        // The same authenticated generation can resolve the baseline
        // notification configuration. Invalid synthetic credentials fail
        // locally, with no provider request; disabling removes delivery.
        let alert=worker_protocol::decode_message(br#"{"type":"resource_alert","code":"WORKER_MEMORY_EMERGENCY","phase":"task_start","memory_used_percent":91}"#)
            .expect("synthetic resource alert");
        assert_eq!(deliver_resource_alert(&context,&handle,&alert).await,Ok(()));
        {
            let mut connection=context.database.connection().expect("fixture DB").lock().await;
            sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('telegram.enabled','true','fixture'),('telegram.bot_token','invalid synthetic token','fixture'),('telegram.chat_id','123','fixture')")
                .execute(&mut *connection).await.expect("synthetic notification settings");
        }
        assert_eq!(deliver_resource_alert(&context,&handle,&alert).await,Err(()));
        {
            let mut connection=context.database.connection().expect("fixture DB").lock().await;
            sqlx::query("UPDATE system_settings SET value='false' WHERE key='telegram.enabled'")
                .execute(&mut *connection).await.expect("disable notification");
        }
        assert_eq!(deliver_resource_alert(&context,&handle,&alert).await,Ok(()));
        let scope = WorkerScope::Admin;
        let oversized = JobRequest {
            operation:"workspace.exec", timeout_ms:30000,
            payload:json!({"fixture":"x".repeat(FIXTURE_BUDGET)}).as_object().expect("object").clone(),
        };
        for _ in 0..20 {
            assert!(matches!(context.enqueue_authorized_job(worker_id,&scope,JobRequest {
                operation:oversized.operation,timeout_ms:oversized.timeout_ms,payload:oversized.payload.clone(),
            }).await,Err(EnqueueError::Backpressure)));
        }
        assert_eq!(context.outbound_budget.available_permits(),FIXTURE_BUDGET);

        let request = || JobRequest {operation:"workspace.exec",payload:serde_json::Map::new(),timeout_ms:30000};
        let first = context.enqueue_authorized_job(worker_id,&scope,request()).await.expect("first queued");
        let second = context.enqueue_authorized_job(worker_id,&scope,request()).await.expect("second queued");
        assert!(matches!(context.enqueue_authorized_job(worker_id,&scope,request()).await,Err(EnqueueError::Backpressure)));

        assert!(matches!(context.enqueue_authorized_update_check(worker_id,&scope).await,
            Err(EnqueueError::Execution(ExecutionError::Broker(BrokerError::UpdateCheckDenied)))));
        {
            let mut state = context.state.lock().await;
            let heartbeat = worker_protocol::decode_message(
                br#"{"type":"heartbeat","version":"2.0.0","commit":"702d72bf369e47dfff446fc90a141e0ef2c763da","update_check_protocol":1}"#,
            ).expect("supported runtime report");
            let InboundMessage::Heartbeat {capabilities,runtime} = heartbeat else {
                panic!("expected heartbeat");
            };
            state.broker.heartbeat(&handle,&capabilities,&runtime,Instant::now(),DateTime::<Utc>::from(SystemTime::now()))
                .expect("record fixture runtime");
        }
        let control_job = context.enqueue_authorized_update_check(worker_id,&scope).await.expect("reserved control queue");
        assert!(matches!(context.enqueue_authorized_update_check(worker_id,&scope).await,Err(EnqueueError::Backpressure)));
        let control_frame = control_queue.try_recv().expect("reserved frame");
        let control_wire: serde_json::Value = serde_json::from_slice(&control_frame.frame).expect("control JSON");
        assert_eq!(control_wire["operation"],"worker.update_check");
        assert_eq!(control_wire["payload"],json!({}));
        assert_eq!(control_wire["timeout_ms"],5000);
        drop(control_frame);
        assert_eq!(context.control_budget.available_permits(),CONTROL_GLOBAL_BYTES);
        {
            let mut state = context.state.lock().await;
            assert!(state.broker.cancel_unsent_job(&handle,&control_job.job_id));
        }
        assert!(control_job.outcome.await.is_err());

        let queued = queue.try_recv().expect("first frame");
        assert!(matches!(&queued.target,FrameTarget::Job(id) if id==&first.job_id));
        assert!(context.outbound_budget.available_permits()<FIXTURE_BUDGET);
        drop(queued);
        let queued = queue.try_recv().expect("second frame");
        assert!(matches!(&queued.target,FrameTarget::Job(id) if id==&second.job_id));
        drop(queued);
        assert_eq!(context.outbound_budget.available_permits(),FIXTURE_BUDGET);

        let mut state = context.state.lock().await;
        assert!(state.broker.cancel_unsent_job(&handle,&first.job_id));
        assert!(state.broker.cancel_unsent_job(&handle,&second.job_id));
        drop(state);
        assert!(first.outcome.await.is_err());
        assert!(second.outcome.await.is_err());

        // Queue a valid job, then narrow the advertised capability before
        // dequeue authorization. The transport has not touched a socket.
        let denied = context.enqueue_authorized_job(worker_id,&scope,request()).await.expect("queued job");
        {
            let mut state = context.state.lock().await;
            let heartbeat = worker_protocol::decode_message(br#"{"type":"heartbeat","capabilities":[]}"#).expect("narrowed report");
            let InboundMessage::Heartbeat {capabilities,runtime} = heartbeat else {
                panic!("expected heartbeat");
            };
            state.broker.heartbeat(&handle,&capabilities,&runtime,Instant::now(),DateTime::<Utc>::from(SystemTime::now()))
                .expect("record narrowed capability");
        }
        let queued = queue.try_recv().expect("unsent frame");
        assert!(matches!(authorize_queued_frame(&context,&handle,&queued).await,Ok(false)));
        drop(queued);
        assert!(matches!(denied.outcome.await.expect("explicit local denial"),JobOutcome::NotDispatched));
        assert_eq!(context.outbound_budget.available_permits(),FIXTURE_BUDGET);
        {
            let mut state = context.state.lock().await;
            let heartbeat = worker_protocol::decode_message(br#"{"type":"heartbeat","capabilities":["workspace.exec"]}"#).expect("restored report");
            let InboundMessage::Heartbeat {capabilities,runtime} = heartbeat else {
                panic!("expected heartbeat");
            };
            state.broker.heartbeat(&handle,&capabilities,&runtime,Instant::now(),DateTime::<Utc>::from(SystemTime::now()))
                .expect("restore fixture capability");
            assert!(state.broker.next_job_deadline(&handle).is_none());
        }

        // A synthetic grant is revoked after MCP admission but before send.
        const TOKEN: &str = "synthetic-unsent-fixture";
        const RESOURCE: &str = "https://example.invalid/mcp";
        {
            let mut connection = context.database.connection().expect("fixture").lock().await;
            sqlx::query("INSERT INTO mcp_oauth_clients
                (id,client_id,client_secret_hash,display_name,principal_id,profile_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
                VALUES ('fixture-client-row','fixture-client','synthetic','Fixture','principal-admin','profile-a','[]','[\"mcp_worker.terminal\"]','2026-12-04','2026-12-04')")
                .execute(&mut *connection).await.expect("synthetic client");
            sqlx::query("INSERT INTO mcp_oauth_access_tokens
                (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
                VALUES ('fixture-access',?,'fixture-client','principal-admin',NULL,?,'[\"mcp_worker.terminal\"]','2099-12-31T00:00:00Z','2026-12-04')")
                .bind(crate::auth::oauth_resource_service::hash_token(TOKEN)).bind(RESOURCE)
                .execute(&mut *connection).await.expect("synthetic grant");
        }
        let context = Arc::new(context);
        let auth = Arc::new(McpToolAuth {token:zeroize::Zeroizing::new(TOKEN.to_owned()),resource:RESOURCE.to_owned(),strict_worker:false});
        let canceled_context=context.clone();
        let canceled_auth=auth.clone();
        let canceled_args=json!({"worker":worker_id,"command":"fixture-canceled","timeout_ms":30000});
        let canceled_request=mcp_tools::validate_workspace(canceled_args.as_object().unwrap().clone()).expect("validated canceled request");
        let canceled=tokio::spawn(async move {canceled_context.execute_mcp_job(canceled_auth,canceled_request).await});
        let canceled_frame=tokio::time::timeout(Duration::from_secs(3),queue.recv()).await.expect("queued cancellation").expect("queued frame");
        canceled.abort();
        assert!(canceled.await.expect_err("canceled waiter").is_cancelled());
        assert!(matches!(authorize_queued_frame(&context,&handle,&canceled_frame).await,Ok(false)));
        drop(canceled_frame);
        assert!(context.state.lock().await.broker.next_job_deadline(&handle).is_none());

        let args = json!({"worker":worker_id,"command":"fixture-only","timeout_ms":30000});
        let request = mcp_tools::validate_workspace(args.as_object().expect("arguments").clone()).expect("validated request");
        let task_context = context.clone();
        let task = tokio::spawn(async move {task_context.execute_mcp_job(auth,request).await});
        let queued = tokio::time::timeout(Duration::from_secs(3),queue.recv()).await.expect("queued deadline").expect("MCP frame");
        {
            let mut connection = context.database.connection().expect("fixture").lock().await;
            sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='fixture-access'")
                .execute(&mut *connection).await.expect("revoke synthetic grant");
        }
        assert!(matches!(authorize_queued_frame(&context,&handle,&queued).await,Ok(false)));
        drop(queued);
        let denied = tokio::time::timeout(Duration::from_secs(1),task).await.expect("immediate denial").expect("handler");
        assert!(matches!(denied,Err(ToolFailure("UNAUTHORIZED"))));
        let state = context.state.lock().await;
        assert!(state.broker.next_job_deadline(&handle).is_none());
        assert_eq!(context.outbound_budget.available_permits(),FIXTURE_BUDGET);
    }

    #[tokio::test]
    async fn final_socket_close_retains_authoritative_signal_after_queue_closes() {

        let (sender,mut receiver) = watch::channel(SocketClose::NORMAL);
        let (outbound,mut queue) = mpsc::channel::<()>(1);
        let mut changed = Box::pin(receiver.changed());
        assert!(futures_util::poll!(&mut changed).is_pending());
        sender.send(SocketClose::WORKER_DISABLED).expect("signal disable");
        drop(sender);
        drop(outbound);
        assert!(queue.recv().await.is_none(),"closed queue ends the socket loop");
        drop(changed);

        let close = final_close_reason(SocketClose::NORMAL,&receiver);
        assert_eq!((close.code,close.reason),(4003,"worker-disabled"));
        let (_sender,receiver) = watch::channel(SocketClose::NORMAL);
        let close = final_close_reason(SocketClose::STREAM_FAILURE,&receiver);
        assert_eq!((close.code,close.reason),(1011,"stream-failed"));
    }

    #[tokio::test]
    async fn mutation_lease_holds_the_transport_lock_for_an_offline_worker() {

        // No socket is registered for this worker. The lease must still exist
        // (so the caller's database transaction is protected from a
        // registration) and must capture no handle.
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");

        let lease = context.mutation_lease(worker_id).await;
        assert!(lease.handle().is_none(),"an offline worker captures no handle");
        let blocked = tokio::time::timeout(Duration::from_millis(200), context.worker_online(worker_id)).await;
        assert!(blocked.is_err(),"the mutation lease must hold the transport lock");
        drop(lease);
        assert!(!context.worker_online(worker_id).await,"released lease unblocks the transport");
    }

    #[tokio::test]
    async fn mutation_lease_captures_an_expired_but_registered_handle() {

        // A registered generation whose broker entry has passed the heartbeat
        // window is still the exact socket owned by this worker. The online
        // generation lease refuses it (so profile-create cannot use it), but the
        // mutation lease must still return it so disable can close precisely
        // that socket instead of closing something by worker id. Registering
        // with a stale start instant models the expired-but-registered state
        // without waiting the real 75 second window.
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let timestamp = fixture["timestamp"].as_str().expect("timestamp");
        let request = ConnectRequest {
            worker_id,timestamp,
            nonce:fixture["nonce"].as_str().expect("nonce"),
            signature:fixture["signature"].as_str().expect("signature"),
        };
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at)
            VALUES (?,'Fixture',?,'[\"workspace.exec\"]','2026-12-04','2026-12-04')")
            .bind(worker_id).bind(fixture["public_key"].as_str().expect("public key"))
            .execute(&mut connection).await.expect("seed fixture");
        let mut auth = WorkerAuthService::default();
        let proof = auth.authenticate_connect(&mut connection,&request,timestamp.parse().expect("fixture time"),Instant::now())
            .await.expect("verify fixture");
        let mut broker = WorkerConnectionBroker::default();
        let registered_at = Instant::now() - Duration::from_secs(76);
        let handle = broker.register(proof,registered_at).expect("register").current;
        let (stop,_receiver) = watch::channel(SocketClose::EXPIRED);
        let (outbound,_outbound_receiver) = mpsc::channel(OUTBOUND_QUEUE_SLOTS);
        let (control,_control_receiver) = mpsc::channel(CONTROL_QUEUE_SLOTS);
        let mut live = HashMap::new();
        live.insert(worker_id.to_owned(),LiveConnection {
            handle:handle.clone(),stop,outbound,control,streams:HashMap::new(),probe:None,
        });
        let context = WorkerEndpoint {
            database:Arc::new(DatabaseRuntime::for_tests(connection)),
            state:Mutex::new(TransportState {auth,broker,live,..TransportState::default()}),
            outbound_budget:Arc::new(Semaphore::new(OUTBOUND_GLOBAL_BYTES)),
            stream_output_budget:Arc::new(Semaphore::new(STREAM_OUTPUT_GLOBAL_BYTES)),
            control_budget:Arc::new(Semaphore::new(CONTROL_GLOBAL_BYTES)),
            socket_tasks: Arc::new(Semaphore::new(MAX_SOCKET_TASKS as usize)),
            alert_slots:Arc::new(Semaphore::new(MAX_ALERT_DELIVERIES)),alert_application_key:None,
            cluster:None,
        };

        assert!(!context.worker_online(worker_id).await,"the fixture generation is expired");
        assert!(context.generation_lease(worker_id).await.is_none(),
            "the online lease must refuse an expired generation");
        let lease = context.mutation_lease(worker_id).await;
        assert_eq!(lease.handle(),Some(&handle),
            "the mutation lease must still capture the expired registered socket");
    }

    #[tokio::test]
    async fn socket_drain_waits_for_admitted_upgrade_and_releases_transport_lock() {

        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture DB");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("schema");
        let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");
        assert!(!context.wait_for_socket_drain().await,"open admission cannot be drained");
        let slot = context.socket_tasks.clone().try_acquire_owned().expect("admitted upgrade");
        assert_eq!(context.shutdown().await,Ok(()));
        let mut drain = Box::pin(context.wait_for_socket_drain());
        assert!(futures_util::poll!(&mut drain).is_pending(),"outstanding upgrade must delay drain");
        assert!(!context.transport_lock_is_held(),"socket cleanup must acquire transport lock");
        drop(slot);
        assert!(drain.await,"drain completes after upgrade exits");
        assert!(context.wait_for_socket_drain().await,"idempotent drain");
    }

    #[tokio::test]
    async fn mutation_lease_on_a_closed_transport_holds_the_lock_without_a_handle() {

        // Shutdown closes admission and drains live sockets. The mutation lease
        // must still be returned (the lock protects any in-flight transaction)
        // but must not surface a handle that disconnect_generation could never
        // close.
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");
        assert!(context.shutdown().await.is_ok(),"empty shutdown");

        let lease = context.mutation_lease(worker_id).await;
        assert!(lease.handle().is_none(),"a closed transport captures no handle");
        let blocked = tokio::time::timeout(Duration::from_millis(200), context.worker_online(worker_id)).await;
        assert!(blocked.is_err(),"the lease still holds the transport lock when closed");
    }

    #[tokio::test]
    async fn upgrade_registration_race_sends_authoritative_close_before_connected() {

        use futures_util::StreamExt;
        use tokio_tungstenite::{connect_async,tungstenite::Message as ClientMessage};

        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let timestamp = fixture["timestamp"].as_str().expect("timestamp");
        let request = ConnectRequest {
            worker_id,timestamp,
            nonce:fixture["nonce"].as_str().expect("nonce"),
            signature:fixture["signature"].as_str().expect("signature"),
        };

        for (mutation,saturated,expected_close) in [
            ("UPDATE workers SET enabled=0",false,Some((4003,"worker-disabled"))),
            ("UPDATE workers SET enabled=0; UPDATE users SET status='disabled'",false,Some((4003,"owner-disabled"))),
            ("UPDATE workers SET enabled=0, public_key='changed-fixture-key'",false,Some((4003,"worker-identity-changed"))),
            ("UPDATE workers SET enabled=0, owner_user_id=NULL",false,Some((4003,"worker-identity-changed"))),
            ("UPDATE workers SET enabled=0, capabilities_json='[]'",false,Some((4003,"worker-capability-revoked"))),
            ("DELETE FROM workers",false,Some((4004,"worker-removed"))),
            ("UPDATE workers SET enabled=0",true,Some((4003,"worker-disabled"))),
            ("",true,None),
        ] {
            let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
            crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
            sqlx::query("INSERT INTO users (id,username,password_hash,role,status,principal_id,created_at,updated_at)
                VALUES ('owner-a','fixture','synthetic','user','active','principal:user:owner-a','2026-12-04','2026-12-04')")
                .execute(&mut connection).await.expect("synthetic owner");
            sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at)
                VALUES (?,'Fixture',?,'[\"workspace.exec\"]','owner-a','2026-12-04','2026-12-04')")
                .bind(worker_id).bind(fixture["public_key"].as_str().expect("public key"))
                .execute(&mut connection).await.expect("synthetic worker");
            let mut auth = WorkerAuthService::default();
            let proof = auth.authenticate_connect(&mut connection,&request,timestamp.parse().expect("timestamp"),Instant::now())
                .await.expect("HTTP authentication succeeded");

            // Force the precise gap: the signed proof already exists, but
            // registration has not started. Exercise the real socket callback
            // through a fixture-only upgrade route, not a production test hook.
            if !mutation.is_empty() {
                sqlx::raw_sql(mutation).execute(&mut connection).await.expect("change fixture authority");
            }
            let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");
            if saturated {
                let mut state = context.state.lock().await;
                for index in 0..MAX_PRESENCE_REPAIRS {
                    state.presence_repairs.insert(format!("fixture-repair-{index}"));
                }
            }
            let pending = Arc::new(Mutex::new(Some(proof)));
            let endpoint = context.clone();
            let router = Router::new().route("/",get(move |websocket:WebSocketUpgrade| {
                let endpoint = endpoint.clone();
                let pending = pending.clone();
                async move {
                    let proof = pending.lock().await.take().expect("one fixture upgrade");
                    websocket.on_upgrade(move |socket| run_socket(endpoint,proof,socket))
                }
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture listener");
            let address = listener.local_addr().expect("fixture address");
            let server = tokio::spawn(async move {axum::serve(listener,router).await.expect("fixture server");});
            let (mut socket,_) = connect_async(format!("ws://{address}/")).await.expect("upgrade");
            let received = tokio::time::timeout(Duration::from_secs(3),socket.next())
                .await.expect("close deadline").expect("close message").expect("valid frame");
            let ClientMessage::Close(frame) = received else {
                panic!("expected registration rejection for {mutation}, got {received:?}");
            };
            let actual_close = frame.as_ref().map(|frame| (u16::from(frame.code),frame.reason.as_str()));
            assert_eq!(actual_close,expected_close,"{mutation}, saturated={saturated}");
            let state = context.state.lock().await;
            assert!(state.live.is_empty());
            assert!(!state.broker.is_online(worker_id,Instant::now()));
            let expected_repairs = if saturated {MAX_PRESENCE_REPAIRS} else {0};
            assert_eq!(state.presence_repairs.len(),expected_repairs);
            drop(state);
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn aborted_registration_owner_task_triggers_generation_cleanup() {

        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json"))
            .expect("synthetic signature fixture");
        let worker_id = fixture["id"].as_str().expect("worker id");
        let timestamp = fixture["timestamp"].as_str().expect("timestamp");
        let request = ConnectRequest {
            worker_id,timestamp,
            nonce:fixture["nonce"].as_str().expect("nonce"),
            signature:fixture["signature"].as_str().expect("signature"),
        };
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("migrate");
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at)
            VALUES (?,'Fixture',?,'[\"workspace.exec\"]','2026-12-04','2026-12-04')")
            .bind(worker_id).bind(fixture["public_key"].as_str().expect("public key"))
            .execute(&mut connection).await.expect("seed fixture");
        let mut auth = WorkerAuthService::default();
        let proof = auth.authenticate_connect(&mut connection,&request,timestamp.parse().expect("timestamp"),Instant::now())
            .await.expect("verify fixture");
        let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture");
        let task_context = context.clone();
        let (ready,registered) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _registration = register(&task_context,proof).await.expect("register");
            ready.send(()).expect("notify test");
            std::future::pending::<()>().await;
        });
        registered.await.expect("registered");
        task.abort();
        assert!(task.await.expect_err("aborted task").is_cancelled());

        tokio::time::timeout(Duration::from_secs(3),async {
            loop {
                let state = context.state.lock().await;
                let mut connection = context.database.connection().expect("fixture DB").lock().await;
                let presence: String = sqlx::query_scalar("SELECT status FROM workers WHERE id=?")
                    .bind(worker_id).fetch_one(&mut *connection).await.expect("presence");
                if state.live.is_empty() && !state.broker.is_online(worker_id,Instant::now()) && presence=="offline" {
                    break;
                }
                drop(connection);
                drop(state);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("cleanup deadline");
    }

}
