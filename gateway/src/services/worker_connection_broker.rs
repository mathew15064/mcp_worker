use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::services::worker_auth_service::AuthenticatedWorker;
use crate::services::worker_protocol::{self, HeartbeatRuntime, RuntimeReport, OutboundMessage, WorkerError};
use crate::repositories::worker_repository::{WorkerRecord, WorkerScope};

const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(75);
const MAX_CONNECTED_WORKERS: usize = 1024;
const MAX_PENDING_GLOBAL: usize = 256;
const MAX_PENDING_PER_WORKER: usize = 16;
const MAX_CONTROL_GLOBAL: usize = 16;
const MAX_CONTROL_PER_WORKER: usize = 4;
pub(crate) const UPDATE_CHECK_OPERATION: &str = "worker.update_check";
const PAIR_PROOF_OPERATION: &str = "worker.pair_proof";
const UPDATE_CHECK_TIMEOUT_MS: u64 = 5000;
const SELF_UNINSTALL_OPERATION: &str = "worker.self_uninstall";
const SELF_UNINSTALL_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 300_000;
const RESULT_GRACE_MS: u64 = 2_000;

/// ConnectionHandle
///
/// @description Identify one authenticated socket generation. An old socket
/// cannot mutate or remove a replacement connection with the same Worker ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionHandle {
    worker_id: String,
    generation: Uuid,
}

impl ConnectionHandle {

    pub fn worker_id(&self) -> &str {

        self.worker_id.as_str()
    }

    /// generation_id
    ///
    /// @description Opaque identity of this exact signed socket generation.
    /// Used only as the ownership token in the shared database; it is never
    /// derived from or exposed to the remote Worker.
    pub fn generation_id(&self) -> String {

        self.generation.to_string()
    }
}

struct Connection {
    handle: ConnectionHandle,
    owner_user_id: Option<String>,
    public_key: String,
    authorized_capabilities: Vec<String>,
    available_capabilities: Vec<String>,
    last_heartbeat: Instant,
    runtime_report: Option<RuntimeReport>,
    pending: HashMap<String, PendingJob>,
}

pub struct Registration {
    pub current: ConnectionHandle,
    pub replaced: Option<ConnectionHandle>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerError {
    Capacity,
    StaleConnection,
    HeartbeatExpired,
    AuthorityChanged,
    WorkerDisabled,
    OwnerDisabled,
    IdentityChanged,
    CapabilityRevoked,
    ForbiddenScope,
    CapabilityDenied,
    JobCapacity,
    InvalidMessage,
    UpdateCheckDenied,
}


struct PendingJob {
    operation: String,
    deadline: Instant,
    sender: oneshot::Sender<JobOutcome>,
}

pub enum JobOutcome {
    Success(Value),
    Failure(Option<WorkerError>),
    TimedOut,
    NotDispatched,
}

pub struct PreparedJob {
    pub job_id: String,
    pub frame: Vec<u8>,
    pub deadline: Instant,
    // A closed sender means the connection generation disappeared. Never
    // automatically retry a job after timeout or connection loss.
    pub outcome: oneshot::Receiver<JobOutcome>,
}

pub struct JobRequest<'a> {
    pub operation: &'a str,
    pub payload: Map<String, Value>,
    pub timeout_ms: u64,
}

#[derive(Default)]
pub struct WorkerConnectionBroker {
    connections: HashMap<String, Connection>,
    maintenance_fences:HashMap<String,Uuid>,
}

impl WorkerConnectionBroker {
    /// Freeze admission by identity, not by one connection generation.
    pub(crate) fn fence_maintenance(&mut self,id:&str,transaction:Uuid)->Result<(),BrokerError> {
        if self.maintenance_fences.contains_key(id)
            || self.connections.get(id).is_some_and(|c|!c.pending.is_empty()) {
            return Err(BrokerError::JobCapacity);
        }
        self.maintenance_fences.insert(id.into(),transaction);
        Ok(())
    }

    /// A runtime blocked report alone is not an independently provisioned fence.
    pub(crate) fn maintenance_fenced_for(&self,id:&str,transaction:Uuid)->bool {

        self.maintenance_fences.get(id)==Some(&transaction)
    }

    pub(crate) fn maintenance_fenced(&self,id:&str)->bool {
        self.maintenance_fences.contains_key(id) || self.connections.get(id)
            .and_then(|c|c.runtime_report.as_ref())
            .and_then(|r|r.pair_maintenance.as_ref()).is_some_and(|r|r.phase=="blocked")
    }

    pub(crate) fn release_maintenance(&mut self,id:&str,transaction:Uuid)->Result<(),BrokerError> {
        if self.maintenance_fences.get(id)!=Some(&transaction) {
            return Err(BrokerError::InvalidMessage);
        }
        self.maintenance_fences.remove(id);
        Ok(())
    }


    /// register
    ///
    /// @description Consume an authenticated identity and replace the old
    /// generation if present. Transport must close the returned old socket.
    /// Caller must revalidate current authorization before registration.
    pub fn register(
        &mut self,
        worker: AuthenticatedWorker,
        now: Instant,
    ) -> Result<Registration, BrokerError> {

        if !self.connections.contains_key(worker.worker_id())
            && self.connections.len() >= MAX_CONNECTED_WORKERS
        {
            return Err(BrokerError::Capacity);
        }

        let handle = ConnectionHandle {
            worker_id: worker.worker_id().to_owned(),
            generation: Uuid::new_v4(),
        };

        let connection = Connection {
            handle: handle.clone(),
            owner_user_id: worker.owner_user_id().map(str::to_owned),
            public_key: worker.public_key().to_owned(),
            authorized_capabilities: worker.capabilities().to_vec(),
            available_capabilities: worker.capabilities().to_vec(),
            last_heartbeat: now,
            runtime_report: None,
            pending: HashMap::new(),
        };

        let previous = self.connections.insert(handle.worker_id.clone(), connection);
        let registration = Registration {
            current: handle,
            replaced: previous.map(|connection| connection.handle),
        };

        Ok(registration)
    }

    /// heartbeat
    ///
    /// @description Refresh the current generation only, without changing
    /// persisted permissions. An expired generation cannot revive itself.
    pub fn heartbeat(
        &mut self,
        handle: &ConnectionHandle,
        advertised: &Value,
        runtime: &HeartbeatRuntime,
        now: Instant,
        reported_at: DateTime<Utc>,
    ) -> Result<(), BrokerError> {

        let connection = self.connections.get_mut(handle.worker_id())
            .filter(|connection| &connection.handle == handle)
            .ok_or(BrokerError::StaleConnection)?;

        if heartbeat_expired(connection, now) {
            return Err(BrokerError::HeartbeatExpired);
        }

        connection.available_capabilities = worker_protocol::available_capabilities(
            &connection.authorized_capabilities, &connection.available_capabilities, advertised,
        );
        connection.runtime_report = worker_protocol::runtime_report(runtime, reported_at);
        if let Some(report) = connection.runtime_report.as_mut()
            && report.process_id.is_some()
        {
            // Never accept a socket generation supplied by the remote peer.
            report.connection_id = Some(handle.generation.to_string());
        }
        connection.last_heartbeat = now;

        Ok(())
    }

    /// disconnect
    ///
    /// @description Remove a connection only if its generation still matches.
    pub fn disconnect(&mut self, handle: &ConnectionHandle) -> bool {

        let current = self.connections.get(handle.worker_id())
            .is_some_and(|connection| &connection.handle == handle);

        if !current {
            return false;
        }

        self.connections.remove(handle.worker_id());

        true
    }

    /// disconnect_owner
    ///
    /// @description Remove all sockets of a disabled owner. Return handles
    /// so the transport can close them; no other owner is affected.
    pub fn disconnect_owner(&mut self, owner_user_id: &str) -> Vec<ConnectionHandle> {

        let mut removed = Vec::new();
        self.connections.retain(|_, connection| {
            if connection.owner_user_id.as_deref() == Some(owner_user_id) {
                removed.push(connection.handle.clone());
                return false;
            }

            true
        });

        removed
    }

    /// expire_stale
    ///
    /// @description Remove generations silent longer than the baseline 75s.
    pub fn expire_stale(&mut self, now: Instant) -> Vec<ConnectionHandle> {

        let mut expired = Vec::new();
        self.connections.retain(|_, connection| {
            if heartbeat_expired(connection, now) {
                expired.push(connection.handle.clone());
                return false;
            }

            true
        });

        expired
    }

    /// verify_current_identity
    ///
    /// @description Recheck the exact socket identity before accepting
    /// heartbeat or other authorized work. Caller owns the database lock.
    pub(crate) fn verify_current_identity(
        &self,
        handle: &ConnectionHandle,
        worker: &WorkerRecord,
        owner_status: Option<&str>,
        now: Instant,
    ) -> Result<(), BrokerError> {

        let connection = self.connections.get(handle.worker_id())
            .filter(|connection| &connection.handle == handle)
            .ok_or(BrokerError::StaleConnection)?;

        if heartbeat_expired(connection, now) {
            return Err(BrokerError::HeartbeatExpired);
        }

        verify_identity(connection, worker, owner_status)?;

        Ok(())
    }

    /// prepare_job
    ///
    /// @description Prepare one bounded job only after a current database
    /// lookup by the execution service. Bind its completion to this generation.
    /// No actual send takes place here.
    pub(crate) fn prepare_job(
        &mut self,
        handle: &ConnectionHandle,
        worker: &WorkerRecord,
        owner_status: Option<&str>,
        scope: &WorkerScope<'_>,
        request: JobRequest<'_>,
        now: Instant,
    ) -> Result<PreparedJob, BrokerError> {

        if self.maintenance_fenced(handle.worker_id()) {return Err(BrokerError::JobCapacity);}
        self.expire_jobs(now);
        let pending_global: usize = self.connections.values().map(|connection| count_jobs(connection,false)).sum();
        let connection = self.connections.get_mut(handle.worker_id())
            .filter(|connection| &connection.handle == handle)
            .ok_or(BrokerError::StaleConnection)?;

        if heartbeat_expired(connection, now) {
            return Err(BrokerError::HeartbeatExpired);
        }

        verify_identity(connection, worker, owner_status).map_err(|_| BrokerError::AuthorityChanged)?;

        let owner_allowed = match scope {
            WorkerScope::Admin => worker.owner_user_id.is_none(),
            WorkerScope::Owner(owner) => worker.owner_user_id.as_deref() == Some(*owner),
        };
        if !owner_allowed {
            return Err(BrokerError::ForbiddenScope);
        }

        if is_control_operation(request.operation)
            || !connection.available_capabilities.iter().any(|capability| capability == request.operation)
        {
            return Err(BrokerError::CapabilityDenied);
        }

        if pending_global >= MAX_PENDING_GLOBAL || count_jobs(connection,false) >= MAX_PENDING_PER_WORKER {
            return Err(BrokerError::JobCapacity);
        }

        let timeout_ms = if request.timeout_ms == 0 { DEFAULT_TIMEOUT_MS } else {
            request.timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
        };
        let prepared = insert_pending_job(connection,request.operation,request.payload,timeout_ms,now)?;

        Ok(prepared)
    }

    /// Fixed, read-only signature request for a previously scoped live peer.
    /// No arbitrary operation or command is accepted here.
    pub(crate) fn prepare_pair_proof(
        &mut self, handle: &ConnectionHandle, worker: &WorkerRecord,
        owner_status: Option<&str>, message: &str, now: Instant,
    ) -> Result<PreparedJob,BrokerError> {
        self.verify_current_identity(handle,worker,owner_status,now)?;
        if self.maintenance_fenced(handle.worker_id()) {return Err(BrokerError::JobCapacity);}
        if message.len()>4096 || !message.starts_with("mcp-pair-trial-v1\n") {
            return Err(BrokerError::InvalidMessage);
        }
        self.expire_jobs(now);
        let pending_global:usize=self.connections.values().map(|c|count_jobs(c,true)).sum();
        let connection=self.connections.get_mut(handle.worker_id()).ok_or(BrokerError::StaleConnection)?;
        if pending_global>=MAX_CONTROL_GLOBAL || count_jobs(connection,true)>=MAX_CONTROL_PER_WORKER
            || connection.pending.values().any(|job|job.operation==PAIR_PROOF_OPERATION) {
            return Err(BrokerError::JobCapacity);
        }
        let mut payload=Map::new();
        payload.insert("message".into(),Value::String(message.into()));
        insert_pending_job(connection,PAIR_PROOF_OPERATION,payload,5000,now)
    }

    /// prepare_update_check
    ///
    /// @description Reserve only the fixed read-only update check for an
    /// authorized admin-owned non-hosted Worker reporting support. This
    /// never permits arbitrary control operations or a release replacement.
    pub(crate) fn prepare_update_check(
        &mut self,
        handle: &ConnectionHandle,
        worker: &WorkerRecord,
        owner_status: Option<&str>,
        scope: &WorkerScope<'_>,
        now: Instant,
    ) -> Result<PreparedJob,BrokerError> {

        self.verify_update_check(handle,worker,owner_status,scope,now)?;
        self.expire_jobs(now);
        let pending_global: usize = self.connections.values().map(|connection| count_jobs(connection,true)).sum();
        let connection = self.connections.get_mut(handle.worker_id()).ok_or(BrokerError::StaleConnection)?;
        if pending_global>=MAX_CONTROL_GLOBAL || count_jobs(connection,true)>=MAX_CONTROL_PER_WORKER {
            return Err(BrokerError::JobCapacity);
        }

        let prepared = insert_pending_job(connection,UPDATE_CHECK_OPERATION,Map::new(),UPDATE_CHECK_TIMEOUT_MS,now)?;

        Ok(prepared)
    }

    pub(crate) fn verify_update_check(
        &self,
        handle: &ConnectionHandle,
        worker: &WorkerRecord,
        owner_status: Option<&str>,
        scope: &WorkerScope<'_>,
        now: Instant,
    ) -> Result<(),BrokerError> {

        self.verify_current_identity(handle,worker,owner_status,now)?;
        if !matches!(scope,WorkerScope::Admin) || worker.owner_user_id.is_some()
            || worker.execution_mode=="hosted"
            || !self.runtime_report(handle,now).is_some_and(|report| report.update_check_supported)
        {
            return Err(BrokerError::UpdateCheckDenied);
        }

        Ok(())
    }


    /// prepare_self_uninstall
    ///
    /// @description Fixed lifecycle control, not a general command. The
    /// browser mutation service must authenticate the same owner/admin and
    /// this exact signed generation. Never accept a caller-supplied payload.
    pub(crate) fn prepare_self_uninstall(
        &mut self,handle:&ConnectionHandle,worker:&WorkerRecord,owner_status:Option<&str>,
        scope:&WorkerScope<'_>,now:Instant,
    ) -> Result<PreparedJob,BrokerError> {

        self.verify_self_uninstall(handle,worker,owner_status,scope,now)?;
        if self.maintenance_fenced(handle.worker_id()) {return Err(BrokerError::JobCapacity);}
        self.expire_jobs(now);
        let pending_global:usize = self.connections.values().map(|connection| count_jobs(connection,true)).sum();
        let connection = self.connections.get_mut(handle.worker_id()).ok_or(BrokerError::StaleConnection)?;
        if pending_global>=MAX_CONTROL_GLOBAL || count_jobs(connection,true)>=MAX_CONTROL_PER_WORKER
            || connection.pending.values().any(|job| job.operation==SELF_UNINSTALL_OPERATION)
        {
            return Err(BrokerError::JobCapacity);
        }
        let mut payload = Map::new();
        payload.insert("confirm".to_owned(),Value::String("REMOVE_THIS_WORKER".to_owned()));
        let prepared = insert_pending_job(connection,SELF_UNINSTALL_OPERATION,payload,SELF_UNINSTALL_TIMEOUT_MS,now)?;

        Ok(prepared)
    }

    pub(crate) fn verify_self_uninstall(
        &self,handle:&ConnectionHandle,worker:&WorkerRecord,owner_status:Option<&str>,
        scope:&WorkerScope<'_>,now:Instant,
    ) -> Result<(),BrokerError> {

        self.verify_current_identity(handle,worker,owner_status,now)?;
        let owner_allowed = match scope {
            WorkerScope::Admin => worker.owner_user_id.is_none(),
            WorkerScope::Owner(owner) => worker.owner_user_id.as_deref()==Some(*owner),
        };
        if !owner_allowed {
            return Err(BrokerError::ForbiddenScope);
        }

        Ok(())
    }

    /// job_is_pending
    ///
    /// @description Check that a queued job still belongs to the current
    /// live generation and has not expired before sending it.
    pub(crate) fn job_is_pending(&self, handle: &ConnectionHandle, job_id: &str, now: Instant) -> bool {

        self.connections.get(handle.worker_id()).is_some_and(|connection| {
            &connection.handle == handle && !heartbeat_expired(connection, now)
                && connection.pending.get(job_id).is_some_and(|job| now < job.deadline
                    && (is_control_operation(&job.operation) || connection.available_capabilities.contains(&job.operation)))
        })
    }

    /// A canceled MCP waiter must not authorize a frame that has not been sent.
    /// Already-sent jobs retain their existing deadline and uncertainty semantics.
    pub(crate) fn mcp_job_has_waiter(&self,handle:&ConnectionHandle,job_id:&str,now:Instant)->bool {
        self.job_is_pending(handle,job_id,now) && self.connections.get(handle.worker_id())
            .and_then(|connection|connection.pending.get(job_id)).is_some_and(|job|!job.sender.is_closed())
    }

    /// complete_job
    ///
    /// @description Only the currently registered generation can settle
    /// its own job. Duplicate, unknown and late results are ignored.
    pub fn complete_job(
        &mut self,
        handle: &ConnectionHandle,
        job_id: &str,
        outcome: JobOutcome,
        now: Instant,
    ) -> bool {

        let Some(connection) = self.connections.get_mut(handle.worker_id()) else {
            return false;
        };
        if &connection.handle != handle || heartbeat_expired(connection, now) {
            return false;
        }

        let Some(job) = connection.pending.remove(job_id) else {
            return false;
        };
        if now >= job.deadline {
            let _ = job.sender.send(JobOutcome::TimedOut);
            return false;
        }

        job.sender.send(outcome).is_ok()
    }

    /// expire_jobs
    ///
    /// @description Release timed-out pending slots. Dropped waiters stay counted until result/deadline. This is
    /// waiter cleanup, not proof that the remote operation stopped.
    pub fn expire_jobs(&mut self, now: Instant) -> usize {

        let mut removed = 0;
        for connection in self.connections.values_mut() {
            removed += expire_connection_jobs(connection, now);
        }

        removed
    }

    pub(crate) fn next_job_deadline(&self, handle: &ConnectionHandle) -> Option<Instant> {

        let connection = self.connections.get(handle.worker_id())?;
        if &connection.handle != handle {
            return None;
        }

        connection.pending.values().map(|job| job.deadline).min()
    }

    pub(crate) fn expire_generation_jobs(&mut self, handle: &ConnectionHandle, now: Instant) {

        if let Some(connection) = self.connections.get_mut(handle.worker_id())
            && &connection.handle == handle
        {
            expire_connection_jobs(connection, now);
        }
    }

    /// reject_unsent_job
    ///
    /// @description Settle only a dequeued frame that has not been sent.
    /// A current-generation caller receives an explicit local denial.
    pub(crate) fn reject_unsent_job(&mut self,handle: &ConnectionHandle,job_id: &str,now: Instant) {

        self.complete_job(handle,job_id,JobOutcome::NotDispatched,now);
    }

    /// cancel_unsent_job
    ///
    /// @description Transport may remove a job after a failed send. Do not
    /// use cancellation to reclaim capacity for a possibly running job.
    pub fn cancel_unsent_job(&mut self, handle: &ConnectionHandle, job_id: &str) -> bool {

        let Some(connection) = self.connections.get_mut(handle.worker_id()) else {
            return false;
        };
        if &connection.handle != handle {
            return false;
        }

        connection.pending.remove(job_id).is_some()
    }

    /// current_handle
    ///
    /// @description Obtain the current in-memory generation for an already
    /// scoped Worker. Callers must still verify current database authority.
    pub(crate) fn current_handle(&self,worker_id:&str) -> Option<&ConnectionHandle> {

        self.connections.get(worker_id).map(|connection| &connection.handle)
    }

    pub fn is_online(&self, worker_id: &str, now: Instant) -> bool {

        self.connections.get(worker_id)
            .is_some_and(|connection| !heartbeat_expired(connection, now))
    }

    pub fn available_capabilities(&self, handle: &ConnectionHandle, now: Instant) -> Option<&[String]> {

        let connection = self.connections.get(handle.worker_id())?;
        if &connection.handle != handle || heartbeat_expired(connection, now) {
            return None;
        }

        if self.maintenance_fenced(handle.worker_id()) {return Some(&[]);}
        Some(connection.available_capabilities.as_slice())
    }

    /// Gateway queue accounting only. Missing or expired generations are
    /// unknown; an empty queue does not prove that a timed-out remote job
    /// or an escaped descendant has stopped.
    pub(crate) fn pending_jobs_empty(&self, handle: &ConnectionHandle, now: Instant) -> Option<bool> {
        self.runtime_report(handle, now)?;
        let connection = self.connections.get(handle.worker_id())?;
        Some(connection.pending.is_empty())
    }

    pub fn runtime_report(&self, handle: &ConnectionHandle, now: Instant) -> Option<&RuntimeReport> {

        let connection = self.connections.get(handle.worker_id())?;
        if &connection.handle != handle || heartbeat_expired(connection, now) {
            return None;
        }

        connection.runtime_report.as_ref()
    }

    pub fn live_runtime_reports(&self, now: Instant) -> HashMap<String, RuntimeReport> {
        let mut out = HashMap::new();
        for (worker_id, connection) in &self.connections {
            if !heartbeat_expired(connection, now)
                && let Some(report) = connection.runtime_report.as_ref()
            {
                out.insert(worker_id.clone(), report.clone());
            }
        }
        out
    }
}

fn heartbeat_expired(connection: &Connection, now: Instant) -> bool {

    now.saturating_duration_since(connection.last_heartbeat) > HEARTBEAT_TIMEOUT
}

fn verify_identity(connection: &Connection, worker: &WorkerRecord, owner_status: Option<&str>) -> Result<(), BrokerError> {

    if worker.id != connection.handle.worker_id()
        || worker.owner_user_id != connection.owner_user_id
        || worker.public_key != connection.public_key
    {
        return Err(BrokerError::IdentityChanged);
    }

    let current_capabilities = worker_protocol::normalize_capabilities(&worker.capabilities);
    if connection.authorized_capabilities.iter().any(|grant| !current_capabilities.contains(grant)) {
        return Err(BrokerError::CapabilityRevoked);
    }

    if worker.owner_user_id.is_some() && owner_status != Some("active") {
        return Err(BrokerError::OwnerDisabled);
    }

    if !worker.enabled {
        return Err(BrokerError::WorkerDisabled);
    }

    Ok(())
}

fn expire_connection_jobs(connection: &mut Connection, now: Instant) -> usize {

    let expired: Vec<String> = connection.pending.iter()
        .filter(|(_, job)| now >= job.deadline)
        .map(|(id, _)| id.clone()).collect();
    let mut removed = 0;

    for job_id in expired {
        if let Some(job) = connection.pending.remove(&job_id) {
            let _ = job.sender.send(JobOutcome::TimedOut);
            removed += 1;
        }
    }

    removed
}

fn is_control_operation(operation:&str) -> bool {

    matches!(operation,UPDATE_CHECK_OPERATION|SELF_UNINSTALL_OPERATION|PAIR_PROOF_OPERATION)
}

fn count_jobs(connection: &Connection,control: bool) -> usize {

    connection.pending.values().filter(|job| is_control_operation(&job.operation)==control).count()
}

fn insert_pending_job(
    connection: &mut Connection,
    operation: &str,
    payload: Map<String,Value>,
    timeout_ms: u64,
    now: Instant,
) -> Result<PreparedJob,BrokerError> {

    let job_id = format!("job_{}",Uuid::new_v4());
    let message = OutboundMessage::Job {job_id:job_id.clone(),operation:operation.to_owned(),payload,timeout_ms};
    let frame = worker_protocol::encode_message(&message).map_err(|_| BrokerError::InvalidMessage)?;
    let (sender,outcome) = oneshot::channel();
    let deadline = now + Duration::from_millis(timeout_ms + RESULT_GRACE_MS);
    connection.pending.insert(job_id.clone(),PendingJob {operation:operation.to_owned(),deadline,sender});
    let prepared = PreparedJob {job_id,frame,deadline,outcome};

    Ok(prepared)
}
