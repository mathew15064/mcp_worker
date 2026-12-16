use std::time::Instant;
use std::path::{Path, PathBuf};
use ring::{digest, signature};
use serde::Deserialize;
use uuid::Uuid;

use laravel::db::sqlx::{self, SqliteConnection};

use crate::repositories::worker_repository::{self, WorkerScope};
use crate::services::worker_connection_broker::{
    BrokerError, ConnectionHandle, JobRequest, PreparedJob, WorkerConnectionBroker,
};

#[derive(Debug)]
pub enum ExecutionError {
    Database(sqlx::Error),
    WorkerNotFound,
    Broker(BrokerError),
}

/// prepare_authorized_job
///
/// @description Prepare a single generation-bound job after checking the
/// currently persisted Worker key, owner, enabled state and grants.
/// The caller must already have authorized the MCP tool and derived scope
/// from its authenticated principal. This function does not send a frame.
/// The caller must hold broker and database locks through transport enqueue.
pub async fn prepare_authorized_job(
    connection: &mut SqliteConnection,
    broker: &mut WorkerConnectionBroker,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    request: JobRequest<'_>,
    now: Instant,
) -> Result<PreparedJob, ExecutionError> {

    let (worker, owner_status) = worker_repository::find_connect_identity(connection, handle.worker_id())
        .await.map_err(ExecutionError::Database)?
        .ok_or(ExecutionError::WorkerNotFound)?;

    let prepared = broker.prepare_job(handle, &worker, owner_status.as_deref(), scope, request, now)
        .map_err(ExecutionError::Broker)?;

    Ok(prepared)
}

/// prepare_authorized_update_check
///
/// @description Only the fixed read-only check can use the control reserve.
/// The caller authorizes the admin action; no caller-supplied control payload.
pub async fn prepare_authorized_update_check(
    connection: &mut SqliteConnection,
    broker: &mut WorkerConnectionBroker,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    now: Instant,
) -> Result<PreparedJob,ExecutionError> {

    let (worker,owner_status) = worker_repository::find_connect_identity(connection,handle.worker_id())
        .await.map_err(ExecutionError::Database)?.ok_or(ExecutionError::WorkerNotFound)?;
    let prepared = broker.prepare_update_check(handle,&worker,owner_status.as_deref(),scope,now)
        .map_err(ExecutionError::Broker)?;

    Ok(prepared)
}


/// Exact tuple supplied by a trusted local owner controller. The independent
/// pin is not read from the approval document or a remote agent. No HTTP/MCP
/// route accepts this approval, and it is not OS lifecycle authorization.
#[derive(Clone,serde::Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PairApproval {
    pub(crate) transaction: Uuid,
    pub(crate) target: String,
    pub(crate) peer: String,
    pub(crate) previous_sha256: String,
    pub(crate) peer_sha256: String,
    pub(crate) version: String,
    pub(crate) artifact_sha256: String,
}

fn valid_sha(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Read a bounded local approval from the invoking owner's private directory.
/// A file supplied by a network agent or writable by other accounts is not
/// an approval source. This is local Gateway authority, not the target OS
/// owner's separate service authorization.
#[cfg(target_os = "linux")]
fn read_pair_approval(path: &Path, pin: &str) -> Result<Vec<u8>, ExecutionError> {
    use std::{fs::{self, OpenOptions}, io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}};
    let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
    let parent = path.parent().ok_or_else(denied)?;
    let uid = unsafe { libc::geteuid() };
    if !path.is_absolute() || !valid_sha(pin)
        || fs::canonicalize(path).map_err(|_| denied())? != path {
        return Err(denied());
    }
    let directory = fs::symlink_metadata(parent).map_err(|_| denied())?;
    if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o7777 != 0o700 {
        return Err(denied());
    }
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path).map_err(|_| denied())?;
    let info = file.metadata().map_err(|_| denied())?;
    if !info.is_file() || info.uid() != uid || info.nlink() != 1
        || info.mode() & 0o7777 != 0o444 || info.len() > 4096 {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    (&mut file).take(4097).read_to_end(&mut bytes).map_err(|_| denied())?;
    let named = fs::symlink_metadata(path).map_err(|_| denied())?;
    let after = fs::symlink_metadata(parent).map_err(|_| denied())?;
    if bytes.len() as u64 != info.len() || bytes.len() > 4096
        || (info.dev(),info.ino(),info.uid(),info.mode(),info.nlink()) !=
           (named.dev(),named.ino(),named.uid(),named.mode(),named.nlink())
        || (directory.dev(),directory.ino(),directory.uid(),directory.mode()) !=
           (after.dev(),after.ino(),after.uid(),after.mode()) {
        return Err(denied());
    }
    let observed: String = digest::digest(&digest::SHA256, &bytes)
        .as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    if observed != pin { return Err(denied()); }
    Ok(bytes)
}

#[cfg(not(target_os = "linux"))]
fn read_pair_approval(_path: &Path, _pin: &str) -> Result<Vec<u8>, ExecutionError> {
    Err(ExecutionError::Broker(BrokerError::CapabilityDenied))
}

pub(crate) fn read_pair_fence(path:&Path,pin:&str)->Result<PairApproval,ExecutionError> {
    let denied=||ExecutionError::Broker(BrokerError::InvalidMessage);
    let approval:PairApproval=serde_json::from_slice(&read_pair_approval(path,pin)?).map_err(|_|denied())?;
    if approval.transaction.is_nil() || approval.target==approval.peer
        || [&approval.target,&approval.peer].iter().any(|id|Uuid::parse_str(id).ok().is_none_or(|v|v.is_nil()||v.to_string()!=id.as_str()))
        || !valid_sha(&approval.previous_sha256)||!valid_sha(&approval.artifact_sha256)||!valid_sha(&approval.peer_sha256)
        || approval.previous_sha256==approval.artifact_sha256 {
        return Err(denied());
    }
    Ok(approval)
}

/// A challenge owns the checkpoint; it can be consumed only once.
pub struct PairChallenge {
    trial: PairReconnect,
    message: String,
}

impl PairChallenge {
    pub fn message(&self) -> &str { &self.message }
    pub(crate) fn peer(&self) -> &ConnectionHandle { &self.trial.peer }
    pub(crate) fn target_key(&self)->&str {&self.trial.target_key}
    pub(crate) fn matches_request(&self, transaction: Uuid, target: &str) -> bool {
        self.trial.transaction == transaction && self.trial.target.worker_id() == target
    }
}

/// Read-only reconnect checkpoint. The caller supplies independently verified
/// artifact pins; a successful observation never grants service control or
/// commits an installation. Keep the original identities and generations.
pub struct PairReconnect {
    transaction: Uuid,
    approval_path: PathBuf,
    approval_sha256: String,
    target: ConnectionHandle,
    peer: ConnectionHandle,
    target_key: String,
    peer_key: String,
    owner: Option<String>,
    old_pid: u32,
    previous_sha256: String,
    peer_pid: u32,
    peer_sha256: String,
    version: String,
    sha256: String,
    deadline: Instant,
}

impl PairReconnect {
    pub(crate) fn transaction(&self) -> Uuid { self.transaction }

    pub(crate) fn matches_report(&self, transaction: Uuid, artifact_sha256: &str) -> bool {
        self.transaction == transaction && self.sha256 == artifact_sha256
    }
}

#[derive(Debug,Default,PartialEq,Eq,serde::Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum SignedComponent {
    #[default]
    Worker,
    Updater,
}
impl SignedComponent {fn is_worker(&self)->bool{matches!(self,Self::Worker)}}

/// A second, independently pinned local approval is mandatory for a signed
/// acceptance. The trial approval alone only authorizes reconnect observation.
#[derive(Debug,PartialEq,Eq,serde::Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedReleaseTuple {
    version:String,
    commit:String,
    manifest_sha256:String,
}

#[derive(Debug,PartialEq,Eq,serde::Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedAcceptance {
    #[serde(default,skip_serializing_if="SignedComponent::is_worker")]
    component:SignedComponent,
    transaction:Uuid,
    target_id:String,
    peer_id:String,
    approval_sha256:String,
    artifact_sha256:String,
    release:SignedReleaseTuple,
    key_sha256:String,
}

impl SignedAcceptance {
    pub(crate) fn commit(&self)->&str {&self.release.commit}
}

/// A local approval file and its independently supplied digest belong together.
#[derive(Clone, Copy)]
pub struct PinnedApproval<'a> {
    pub path: &'a Path,
    pub sha256: &'a str,
}

pub(crate) async fn authorize_signed_acceptance(
    connection:&mut SqliteConnection,broker:&WorkerConnectionBroker,scope:&WorkerScope<'_>,
    trial:&PairReconnect,pinned_approval:PinnedApproval<'_>,request:&SignedAcceptance,now:Instant,
)->Result<(),ExecutionError> {
    let denied=||ExecutionError::Broker(BrokerError::InvalidMessage);
    let bytes=read_pair_approval(pinned_approval.path,pinned_approval.sha256)?;
    let approval:SignedAcceptance=serde_json::from_slice(&bytes).map_err(|_|denied())?;
    if &approval!=request || request.transaction!=trial.transaction
        || request.target_id!=trial.target.worker_id() || request.peer_id!=trial.peer.worker_id()
        || request.approval_sha256!=trial.approval_sha256
        || request.artifact_sha256!=trial.sha256 || request.release.version!=trial.version
        || request.release.commit.len()!=40
        || !request.release.commit.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !valid_sha(&request.release.manifest_sha256) || !valid_sha(&request.key_sha256) {
        return Err(denied());
    }
    observe_pair_reconnect(connection,broker,scope,trial,trial.transaction,now).await?;
    let target=broker.current_handle(trial.target.worker_id()).ok_or_else(denied)?;
    let report=broker.runtime_report(target,now).ok_or_else(denied)?;
    if report.commit.as_deref()!=Some(request.release.commit.as_str())
        || report.platform.as_deref()!=Some("linux/amd64")
        || !report.pair_maintenance.as_ref().is_some_and(|m|m.transaction_id==trial.transaction.simple().to_string()&&m.phase=="blocked") {
        return Err(denied());
    }
    Ok(())
}

/// Read the current persisted authority for a single authenticated generation.
async fn scoped_identity(
    connection: &mut SqliteConnection,
    broker: &WorkerConnectionBroker,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    now: Instant,
) -> Result<worker_repository::WorkerRecord, ExecutionError> {
    let (worker, owner_status) = worker_repository::find_connect_identity(connection, handle.worker_id())
        .await.map_err(ExecutionError::Database)?.ok_or(ExecutionError::WorkerNotFound)?;
    let allowed = match scope {
        WorkerScope::Admin => worker.owner_user_id.is_none(),
        WorkerScope::Owner(owner) => worker.owner_user_id.as_deref() == Some(*owner),
    };
    if !allowed || worker.execution_mode == "hosted" || worker.hosted_isolated {
        return Err(ExecutionError::Broker(BrokerError::ForbiddenScope));
    }
    broker.verify_current_identity(handle, &worker, owner_status.as_deref(), now)
        .map_err(ExecutionError::Broker)?;
    Ok(worker)
}

/// Snapshot both live agents before the independently authorized local trial.
pub(crate) async fn begin_pair_reconnect(
    connection: &mut SqliteConnection,
    broker: &WorkerConnectionBroker,
    scope: &WorkerScope<'_>,
    approval_path: &Path,
    approval_sha256: &str,
    now: Instant,
) -> Result<PairChallenge, ExecutionError> {
    let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
    let approval_bytes = read_pair_approval(approval_path, approval_sha256)?;
    let approved: PairApproval = serde_json::from_slice(&approval_bytes).map_err(|_| denied())?;
    let (target_id, peer_id, version, sha256) = (approved.target.as_str(), approved.peer.as_str(),
        approved.version.as_str(), approved.artifact_sha256.as_str());
    if approved.transaction.is_nil() || target_id == peer_id
        || [target_id,peer_id].iter().any(|id| Uuid::parse_str(id).ok()
            .is_none_or(|uuid| uuid.is_nil() || uuid.to_string() != *id))
        || version.len() > 64 || version.split('.').count() != 3
        || version.split('.').any(|part| part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit()))
        || !valid_sha(sha256) || !valid_sha(&approved.previous_sha256)
        || !valid_sha(&approved.peer_sha256) || sha256 == approved.previous_sha256 {
        return Err(denied());
    }
    let target = broker.current_handle(target_id).ok_or(ExecutionError::WorkerNotFound)?;
    let peer = broker.current_handle(peer_id).ok_or(ExecutionError::WorkerNotFound)?;
    let target_record = scoped_identity(connection, broker, target, scope, now).await?;
    let peer_record = scoped_identity(connection, broker, peer, scope, now).await?;
    let key = |pem: &str| crate::services::worker_auth_service::decode_public_key(pem)
        .map_err(|_| ExecutionError::Broker(BrokerError::IdentityChanged));
    if key(&target_record.public_key)? == key(&peer_record.public_key)? {
        return Err(ExecutionError::Broker(BrokerError::IdentityChanged));
    }
    let before = broker.runtime_report(target, now).ok_or_else(denied)?;
    let other = broker.runtime_report(peer, now).ok_or_else(denied)?;
    let old_pid = before.process_id.ok_or_else(denied)?;
    let peer_pid = other.process_id.ok_or_else(denied)?;
    if before.executable_sha256.as_deref() != Some(approved.previous_sha256.as_str())
        || other.executable_sha256.as_deref() != Some(approved.peer_sha256.as_str()) {
        return Err(denied());
    }
    let target_generation = before.connection_id.as_deref().ok_or_else(denied)?;
    let peer_generation = other.connection_id.as_deref().ok_or_else(denied)?;
    let message = format!("mcp-pair-trial-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        approved.transaction, target_id, peer_id, target_generation, peer_generation,
        approval_sha256, Uuid::new_v4());
    let trial = PairReconnect {
        transaction: approved.transaction,
        approval_path: approval_path.to_owned(), approval_sha256: approval_sha256.to_owned(),
        target: target.clone(), peer: peer.clone(),
        target_key: target_record.public_key, peer_key: peer_record.public_key,
        owner: target_record.owner_user_id, old_pid, previous_sha256: approved.previous_sha256, peer_pid,
        peer_sha256: approved.peer_sha256,
        version: version.to_owned(), sha256: sha256.to_owned(),
        deadline: now + std::time::Duration::from_secs(90),
    };
    Ok(PairChallenge {trial,message})
}

/// The local executor authenticates with the target key. The enrolled peer
/// must independently sign on its live WSS connection before a grant.
pub(crate) async fn prepare_runtime_pair_proof(
    connection: &mut SqliteConnection,
    broker: &mut WorkerConnectionBroker,
    scope: &WorkerScope<'_>,
    challenge: &PairChallenge,
    executor_proof: &[u8],
    now: Instant,
) -> Result<PreparedJob,ExecutionError> {
    let denied=||ExecutionError::Broker(BrokerError::InvalidMessage);
    let trial=&challenge.trial;
    if now>=trial.deadline || executor_proof.len()!=64 { return Err(denied()); }
    read_pair_approval(&trial.approval_path,&trial.approval_sha256)?;
    let target=scoped_identity(connection,broker,&trial.target,scope,now).await?;
    let peer=scoped_identity(connection,broker,&trial.peer,scope,now).await?;
    if target.public_key!=trial.target_key || peer.public_key!=trial.peer_key
        || target.owner_user_id!=trial.owner || peer.owner_user_id!=trial.owner {
        return Err(ExecutionError::Broker(BrokerError::IdentityChanged));
    }
    let public_key=crate::services::worker_auth_service::decode_public_key(&trial.target_key)
        .map_err(|_|denied())?;
    signature::UnparsedPublicKey::new(&signature::ED25519,public_key)
        .verify(challenge.message.as_bytes(),executor_proof).map_err(|_|denied())?;
    let (_,owner_status)=worker_repository::find_connect_identity(connection,trial.peer.worker_id())
        .await.map_err(ExecutionError::Database)?.ok_or(ExecutionError::WorkerNotFound)?;
    broker.prepare_pair_proof(&trial.peer,&peer,owner_status.as_deref(),&challenge.message,now)
        .map_err(ExecutionError::Broker)
}

/// Consume the challenge and verify that the exact live peer signed it.
/// Recheck both original identities and image observations before admitting
/// a trial. This authorizes observation only, not a stop/start or write.
pub(crate) async fn authorize_pair_trial(
    connection: &mut SqliteConnection,
    broker: &WorkerConnectionBroker,
    scope: &WorkerScope<'_>,
    challenge: PairChallenge,
    proof: &[u8],
    now: Instant,
) -> Result<PairReconnect, ExecutionError> {
    let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
    let trial = challenge.trial;
    if now >= trial.deadline || proof.len() != 64 { return Err(denied()); }
    read_pair_approval(&trial.approval_path, &trial.approval_sha256)?;
    let target = scoped_identity(connection, broker, &trial.target, scope, now).await?;
    let peer = scoped_identity(connection, broker, &trial.peer, scope, now).await?;
    if target.public_key != trial.target_key || peer.public_key != trial.peer_key
        || target.owner_user_id != trial.owner || peer.owner_user_id != trial.owner {
        return Err(ExecutionError::Broker(BrokerError::IdentityChanged));
    }
    let public_key = crate::services::worker_auth_service::decode_public_key(&trial.peer_key)
        .map_err(|_| denied())?;
    signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
        .verify(challenge.message.as_bytes(), proof).map_err(|_| denied())?;
    let before = broker.runtime_report(&trial.target, now).ok_or_else(denied)?;
    let other = broker.runtime_report(&trial.peer, now).ok_or_else(denied)?;
    if before.process_id != Some(trial.old_pid)
        || before.executable_sha256.as_deref() != Some(trial.previous_sha256.as_str())
        || other.process_id != Some(trial.peer_pid)
        || other.executable_sha256.as_deref() != Some(trial.peer_sha256.as_str()) {
        return Err(denied());
    }
    Ok(trial)
}

/// Observe the exact replacement generation while the original peer is live.
/// PID and hashes remain self-reports, not proof of local approval or of a
/// successful transaction. The caller must verify the actual local executable
/// and lifecycle separately before deciding whether to roll back.
pub(crate) async fn observe_pair_reconnect(
    connection: &mut SqliteConnection,
    broker: &WorkerConnectionBroker,
    scope: &WorkerScope<'_>,
    trial: &PairReconnect,
    transaction: Uuid,
    now: Instant,
) -> Result<(), ExecutionError> {
    let denied = || ExecutionError::Broker(BrokerError::InvalidMessage);
    if transaction != trial.transaction { return Err(denied()); }
    read_pair_approval(&trial.approval_path, &trial.approval_sha256)?;
    if now >= trial.deadline {
        return Err(ExecutionError::Broker(BrokerError::HeartbeatExpired));
    }
    let target = broker.current_handle(trial.target.worker_id()).ok_or(ExecutionError::WorkerNotFound)?;
    let target_record = scoped_identity(connection, broker, target, scope, now).await?;
    let peer_record = scoped_identity(connection, broker, &trial.peer, scope, now).await?;
    if target_record.public_key != trial.target_key || peer_record.public_key != trial.peer_key
        || target_record.owner_user_id != trial.owner || peer_record.owner_user_id != trial.owner {
        return Err(ExecutionError::Broker(BrokerError::IdentityChanged));
    }
    if target == &trial.target {
        return Err(ExecutionError::Broker(BrokerError::StaleConnection));
    }
    let report = broker.runtime_report(target, now).ok_or_else(denied)?;
    let peer = broker.runtime_report(&trial.peer, now).ok_or_else(denied)?;
    if report.process_id.is_none_or(|pid| pid == trial.old_pid)
        || report.version.as_deref() != Some(trial.version.as_str())
        || report.executable_sha256.as_deref() != Some(trial.sha256.as_str())
        || peer.process_id != Some(trial.peer_pid)
        || peer.executable_sha256.as_deref() != Some(trial.peer_sha256.as_str()) {
        return Err(denied());
    }
    Ok(())
}
