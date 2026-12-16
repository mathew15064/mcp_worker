use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use laravel::db::sqlx::SqliteConnection;
use tokio::sync::Mutex;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::{MemorySessionStore, SessionPayload};
use crate::auth::user_login_service;
use crate::database::runtime::DatabaseRuntime;
use crate::repositories::worker_repository::{self, WorkerProfile, WorkerRecord, WorkerScope};
use crate::services::worker_connection_broker::ConnectionHandle;
use crate::services::worker_lifecycle_service::{
    self as lifecycle, ProfileRequest, RemoveWorkerOutcome, RemoveWorkerRequest, WorkerLifecycleError,
};
use crate::worker_controller::{WorkerEndpoint, WorkerDisconnect};

/// WorkerActionKind
///
/// @description Typed browser action parsed from the lifecycle path segment.
/// Only the baseline action names are accepted; anything else is an unknown
/// action, never a default behavior.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WorkerActionKind {
    Enable,
    Disable,
    Rename,
    Remove,
    ForceRemove,
}

#[derive(Debug)]
pub enum WorkerActionError {
    UnknownAction,
    WorkerNotFound,
    ProfileNotFound,
    WorkerNotOnline,
    RemoteUninstallRejected,
    LocalUninstallRequired,
    RemoteUninstallOutcomeUnknown,
    InvalidWorkerName,
    InvalidProfileInput,
    WorkerNameConflict,
    ProfileNameConflict,
    Database(laravel::db::sqlx::Error),
}

impl From<laravel::db::sqlx::Error> for WorkerActionError {

    fn from(error: laravel::db::sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// AppliedWorkerAction
///
/// @description Result of one committed lifecycle action. It carries only
/// business data; the HTTP boundary owns flash text, redirects and status
/// codes. `disconnect_worker` is true after disable, remove and force-remove,
/// and false after enable or a rename, matching the baseline broker calls.
pub enum AppliedWorkerAction {
    Enabled { worker_id: String },
    Disabled { worker_id: String },
    Renamed { worker_id: String, name: String },
    Removed { worker_id: String, name: String },
    ForceRemoved { worker_id: String, name: String },
    RemoteUninstallRequired { worker_id: String, name: String },
}

impl AppliedWorkerAction {

    pub fn worker_id(&self) -> &str {

        (match self {
            Self::Enabled { worker_id }
            | Self::Disabled { worker_id }
            | Self::Renamed { worker_id, .. }
            | Self::Removed { worker_id, .. }
            | Self::ForceRemoved { worker_id, .. }
            | Self::RemoteUninstallRequired { worker_id, .. } => worker_id.as_str(),
        }) as _
    }

    /// disconnect_reason
    ///
    /// @description Return the authoritative close reason after a committed
    /// action, or None when the live socket must stay open. Disable and both
    /// removal paths close the generation; enable and rename do not.
    pub fn disconnect_reason(&self) -> Option<WorkerDisconnect> {

        match self {
            Self::Disabled { .. } => Some(WorkerDisconnect::Disabled),
            Self::Removed { .. } | Self::ForceRemoved { .. } => Some(WorkerDisconnect::Removed),
            Self::Enabled { .. } | Self::Renamed { .. } | Self::RemoteUninstallRequired { .. } => None,
        }
    }
}

/// MutationSurface
///
/// @description Which authorization rule the admitted mutation was authorized
/// under. The write-boundary recheck must apply the same rule, not a weaker one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MutationSurface {
    Account,
    Admin,
}

/// MutationAdmission
///
/// @description The exact session snapshot captured at admission. The write
/// boundary re-reads the current session store and database and requires both
/// to still match this snapshot before any mutation commits. Holding the
/// captured payload is what makes a logout or session replacement between
/// admission and commit detectable.
pub struct MutationAdmission {
    pub session_id: String,
    pub payload: SessionPayload,
    pub surface: MutationSurface,
    pub owner_user_id: Option<String>,
}

impl MutationAdmission {

    /// account
    ///
    /// @description Admission for an owner-scoped surface. The owner id is the
    /// re-validated database user id, never a submitted value.
    pub fn account(session_id: &str, payload: &SessionPayload, owner_user_id: &str) -> Self {

        Self {
            session_id: session_id.to_owned(),
            payload: payload.clone(),
            surface: MutationSurface::Account,
            owner_user_id: Some(owner_user_id.to_owned()),
        }
    }

    /// admin
    ///
    /// @description Admission for the configured-admin surface. No user owner
    /// is associated with an admin generation.
    pub fn admin(session_id: &str, payload: &SessionPayload) -> Self {

        Self {
            session_id: session_id.to_owned(),
            payload: payload.clone(),
            surface: MutationSurface::Admin,
            owner_user_id: None,
        }
    }

    /// worker_scope
    ///
    /// @description Resolve the repository authorization scope from the
    /// admitted surface. A missing account owner cannot silently widen to
    /// Admin: it degrades to an empty owner scope, which matches no Worker.
    pub fn worker_scope(&self) -> WorkerScope<'_> {

        match (&self.surface, self.owner_user_id.as_deref()) {
            (MutationSurface::Admin, _) => WorkerScope::Admin,
            (MutationSurface::Account, Some(owner)) => WorkerScope::Owner(owner),
            (MutationSurface::Account, None) => WorkerScope::Owner(""),
        }
    }
}

/// AuthorizedMutationError
///
/// @description Named failures from the write-boundary helper. Session and
/// authority failures are kept distinct from business action failures so the
/// controller can map them to the same HTTP contract it already uses, and a
/// database runtime that disappeared is never reported as a business conflict.
#[derive(Debug)]
pub enum AuthorizedMutationError {
    SessionRevoked,
    Action(WorkerActionError),
    Unavailable,
}

/// WorkerActionRequest
///
/// @description One lifecycle action request as admitted by the controller.
pub struct WorkerActionRequest<'a> {
    pub worker_id: &'a str,
    pub action: WorkerActionKind,
    pub submitted_name: Option<&'a str>,
}

/// AppliedMutation
///
/// @description A committed mutation together with the exact generation that
/// was registered when the write committed, or None when no socket was
/// registered. The controller passes that handle to `disconnect_generation`,
/// so a reconnect after commit is never closed with the stale reason, and an
/// offline Worker closes nothing by id.
pub struct AppliedMutation {
    pub applied: AppliedWorkerAction,
    pub live_generation: Option<ConnectionHandle>,
}

/// run_authorized_worker_action
///
/// @description Re-read the current session store and database authority at the
/// actual write boundary, then run one lifecycle action under the same database
/// lock. The sequence is: sessions lock, verify the entry still equals the
/// admission, acquire the always-held mutation lease (transport lock) and
/// capture the registered generation, take the database lock, re-check the
/// current user, then the transactional action. The lease holds the transport
/// lock through commit even when the Worker is offline or expired, so a socket
/// cannot register between the capture and the write. No network wait happens
/// while a session or database lock is held. The lease is released before the
/// caller disconnects the captured generation.
pub async fn run_authorized_worker_action(
    sessions: &Mutex<MemorySessionStore>,
    database: &DatabaseRuntime,
    worker: &WorkerEndpoint,
    admin: Option<&AdminIdentity>,
    admission: &MutationAdmission,
    request: &WorkerActionRequest<'_>,
    now: DateTime<Utc>,
) -> Result<AppliedMutation, AuthorizedMutationError> {

    let mut sessions = sessions.lock().await;
    let now_ms = current_time_millis();
    let current = require_current_session(admission, admin, &mut sessions, now_ms)?;

    // Hold the transport lock across the whole transaction. The lease exists
    // even when no socket is registered or the heartbeat has expired; that is
    // what keeps registration from interleaving with the write. Registration
    // takes this same transport lock, and after the disable or remove commits
    // its own database recheck refuses a new socket. Closing anything by id
    // afterwards would instead close a different, later generation.
    let lease = worker.mutation_lease(request.worker_id).await;
    let live_generation = lease.handle().cloned();

    let connection = database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let mut connection = connection.lock().await;
    require_current_authority(admission, &current, &mut connection).await?;
    let scope = admission.worker_scope();
    find_scoped_worker(&mut connection, &scope, request.worker_id).await
        .map_err(AuthorizedMutationError::Action)?;
    if sessions.get(&admission.session_id, current_time_millis()).is_none() {
        return Err(AuthorizedMutationError::SessionRevoked);
    }
    let applied = apply_worker_action(
        &mut connection, &scope, request.worker_id, request.action,
        request.submitted_name, now,
    ).await.map_err(AuthorizedMutationError::Action)?;
    drop(connection);
    drop(lease);
    drop(sessions);

    let mutation = AppliedMutation { applied, live_generation };

    Ok(mutation)
}

/// RemoteUninstallAuthorization
///
/// @description Preserve the authorized browser identity through the bounded
/// control queue; the socket task rechecks it before sending the fixed job.
pub(crate) struct RemoteUninstallAuthorization {
    pub(crate) shared:Arc<crate::oauth_consent_controller::FixtureConsentEndpoint>,
    admin:Option<AdminIdentity>,
    pub(crate) admission:MutationAdmission,
}

impl RemoteUninstallAuthorization {

    pub(crate) fn current_session(&self,sessions:&mut MemorySessionStore) -> Result<SessionPayload,AuthorizedMutationError> {

        require_current_session(&self.admission,self.admin.as_ref(),sessions,current_time_millis())
    }

    pub(crate) async fn current_authority(&self,session:&SessionPayload,connection:&mut SqliteConnection) -> Result<(),AuthorizedMutationError> {

        require_current_authority(&self.admission,session,connection).await
    }
}

/// run_remote_uninstall
///
/// @description An acknowledged removal is a separate two-stage action.
/// Validate scope and session before dispatch, await the signed result with
/// no locks, then revalidate the same identity before deleting its record.
/// Timeout/lost acknowledgement never deletes the row or retries the job.
pub(crate) async fn run_remote_uninstall(
    shared:Arc<crate::oauth_consent_controller::FixtureConsentEndpoint>,
    worker:&WorkerEndpoint,admin:Option<AdminIdentity>,admission:MutationAdmission,worker_id:&str,
) -> Result<AppliedMutation,AuthorizedMutationError> {

    let authorization = Arc::new(RemoteUninstallAuthorization {shared,admin,admission});
    let database = authorization.shared.database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let scope = authorization.admission.worker_scope();
    let (target,actor_id) = {
        let mut sessions = authorization.shared.sessions.lock().await;
        let session = authorization.current_session(&mut sessions)?;
        let mut connection = database.lock().await;
        authorization.current_authority(&session,&mut connection).await?;
        let target = find_scoped_worker(&mut connection,&scope,worker_id).await.map_err(AuthorizedMutationError::Action)?;
        let actor_id = match &scope {
            WorkerScope::Admin => session.get("username").and_then(serde_json::Value::as_str)
                .map(|username| format!("admin:{username}")),
            WorkerScope::Owner(owner) => crate::repositories::user_repository::find_by_id(&mut connection,owner).await
                .map_err(|_| AuthorizedMutationError::Unavailable)?.and_then(|record| record.user.principal_id),
        };
        authorization.current_session(&mut sessions)?;
        record_remote_uninstall(&mut connection,&target.name,actor_id.as_deref(),
            "WORKER_REMOTE_REMOVE_REQUESTED","ATTEMPT","REMOTE_UNINSTALL").await;
        (target,actor_id)
    };
    let queued = worker.enqueue_remote_uninstall(authorization.clone(),worker_id,&target.public_key).await;
    let (handle,job) = match queued {
        Ok(queued) => queued,
        Err(error) => {
            let mut connection = database.lock().await;
            let detail = if matches!(&error,AuthorizedMutationError::Action(WorkerActionError::LocalUninstallRequired)) {
                "WORKER_LOCAL_UNINSTALL_REQUIRED"
            } else {
                "WORKER_UNINSTALL_NOT_DISPATCHED"
            };
            record_remote_uninstall(&mut connection,&target.name,actor_id.as_deref(),
                "WORKER_REMOTE_REMOVE_FAILED","FAILED",detail).await;
            return Err(error);
        }
    };
    let outcome = tokio::time::timeout(Duration::from_secs(18),job.outcome).await;
    let failure = match outcome {
        Ok(Ok(crate::services::worker_connection_broker::JobOutcome::Success(value))) if value.get("code").and_then(serde_json::Value::as_str)==Some("UNINSTALLED") => None,
        Ok(Ok(crate::services::worker_connection_broker::JobOutcome::Success(_))) => Some(("WORKER_UNINSTALL_INVALID_ACK",WorkerActionError::RemoteUninstallOutcomeUnknown)),
        Ok(Ok(crate::services::worker_connection_broker::JobOutcome::Failure(Some(error))))
            if matches!(error.code.as_deref(),Some("WORKER_LOCAL_UNINSTALL_REQUIRED" | "WORKER_SERVICE_MANAGED" | "WORKER_OPERATION_UNSUPPORTED")) =>
            Some(("WORKER_LOCAL_UNINSTALL_REQUIRED",WorkerActionError::LocalUninstallRequired)),
        Ok(Ok(crate::services::worker_connection_broker::JobOutcome::Failure(_))) => Some(("WORKER_UNINSTALL_REJECTED",WorkerActionError::RemoteUninstallRejected)),
        Ok(Ok(crate::services::worker_connection_broker::JobOutcome::NotDispatched)) => Some(("WORKER_UNINSTALL_NOT_DISPATCHED",WorkerActionError::RemoteUninstallRejected)),
        _ => Some(("WORKER_UNINSTALL_OUTCOME_UNKNOWN",WorkerActionError::RemoteUninstallOutcomeUnknown)),
    };
    if let Some((detail,error)) = failure {
        let mut connection = database.lock().await;
        record_remote_uninstall(&mut connection,&target.name,actor_id.as_deref(),
            "WORKER_REMOTE_REMOVE_FAILED","FAILED",detail).await;
        return Err(AuthorizedMutationError::Action(error));
    }

    let finalized = finalize_remote_uninstall(&authorization,worker,&target,&handle).await;
    let mut connection = database.lock().await;
    match finalized {
        Ok(mutation) => {
            record_remote_uninstall(&mut connection,&target.name,actor_id.as_deref(),
                "WORKER_REMOTE_REMOVE_COMPLETED","SUCCESS","UNINSTALLED").await;
            Ok(mutation)
        }
        Err(_) => {
            record_remote_uninstall(&mut connection,&target.name,actor_id.as_deref(),
                "WORKER_REMOTE_REMOVE_FAILED","FAILED","WORKER_REMOVE_FINALIZE_FAILED").await;
            Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallOutcomeUnknown))
        }
    }
}

async fn finalize_remote_uninstall(
    authorization:&RemoteUninstallAuthorization,worker:&WorkerEndpoint,target:&WorkerRecord,handle:&ConnectionHandle,
) -> Result<AppliedMutation,AuthorizedMutationError> {

    let mut sessions = authorization.shared.sessions.lock().await;
    let session = authorization.current_session(&mut sessions)?;
    let lease = worker.mutation_lease(&target.id).await;
    if lease.handle().is_some_and(|current| current!=handle) {
        return Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallOutcomeUnknown));
    }
    let scope = authorization.admission.worker_scope();
    let database = authorization.shared.database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let mut connection = database.lock().await;
    authorization.current_authority(&session,&mut connection).await?;
    let current = find_scoped_worker(&mut connection,&scope,&target.id).await.map_err(AuthorizedMutationError::Action)?;
    if current.public_key!=target.public_key {
        return Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallOutcomeUnknown));
    }
    authorization.current_session(&mut sessions)?;
    let request = RemoveWorkerRequest {worker_id:&target.id,remote_uninstall_completed:true};
    let removed = lifecycle::remove_worker(&mut connection,&scope,&request).await
        .map_err(|error| AuthorizedMutationError::Action(map_lifecycle_error(error)))?;
    let RemoveWorkerOutcome::Removed(removed) = removed else {
        return Err(AuthorizedMutationError::Action(WorkerActionError::RemoteUninstallOutcomeUnknown));
    };
    let mutation = AppliedMutation {
        applied:AppliedWorkerAction::Removed {worker_id:removed.worker_id,name:removed.name},
        live_generation:lease.handle().cloned(),
    };

    Ok(mutation)
}

async fn record_remote_uninstall(
    connection:&mut SqliteConnection,name:&str,actor_id:Option<&str>,event_type:&str,outcome:&str,detail:&str,
) {

    use crate::repositories::terminal_audit_repository::{self,TerminalAudit};
    let id = uuid::Uuid::new_v4().to_string();
    let created_at = DateTime::<Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let audit = TerminalAudit {id:&id,profile_id:None,profile_name:name,actor_id,event_type,outcome,
        detail_code:Some(detail),created_at:&created_at};
    // Match the baseline best-effort audit; never retry a remote mutation
    // because recording its result failed.
    let _ = terminal_audit_repository::log(connection,&audit).await;
}

/// Admission-time session and live generation for a single profile creation.
pub struct ProfileCreateAdmission<'a> {
    pub mutation: &'a MutationAdmission,
    pub expected_generation: Option<&'a ConnectionHandle>,
}

/// run_authorized_profile_create
///
/// @description Re-validate at the write boundary, require the captured live
/// generation to still be current, then insert the profile under the database
/// lock. The lease is the transport lock, so a replacement that registered
/// after admission is detected instead of inserting against a stale socket.
pub async fn run_authorized_profile_create(
    sessions: &Mutex<MemorySessionStore>,
    database: &DatabaseRuntime,
    worker: &WorkerEndpoint,
    admin: Option<&AdminIdentity>,
    profile_admission: ProfileCreateAdmission<'_>,
    request: &ProfileRequest<'_>,
    now: DateTime<Utc>,
) -> Result<WorkerProfile, AuthorizedMutationError> {

    let ProfileCreateAdmission {mutation:admission,expected_generation}=profile_admission;
    let mut sessions = sessions.lock().await;
    let now_ms = current_time_millis();
    let current = require_current_session(admission, admin, &mut sessions, now_ms)?;

    // Resolve authorization scope first so a foreign or missing Worker is a
    // uniform not-found and never reveals live transport state.
    let connection = database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let mut connection = connection.lock().await;
    require_current_authority(admission, &current, &mut connection).await?;
    let scope = admission.worker_scope();
    find_scoped_worker(&mut connection, &scope, request.worker_id).await
        .map_err(AuthorizedMutationError::Action)?;
    drop(connection);

    // Hold the transport lock across the insert. The online prerequisite and
    // the exact generation identity are checked while no reconnect can
    // interleave, then the database lock is taken underneath the lease. This
    // is the transport -> database order, and no network wait happens here.
    let lease = worker.generation_lease(request.worker_id).await;
    let Some(lease) = lease else {
        return Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline));
    };
    // The caller observed a live generation at admission. If none existed then,
    // a socket that connected afterwards must not be used: the baseline refuses
    // a request that started while the Worker was offline, and accepting a late
    // connection would silently turn a rejected request into a committed
    // profile. A present expectation must still match the exact generation.
    let Some(expected_generation) = expected_generation else {
        return Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline));
    };
    if lease.handle() != expected_generation {
        return Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline));
    }

    let connection = database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let mut connection = connection.lock().await;
    require_current_authority(admission, &current, &mut connection).await?;
    if sessions.get(&admission.session_id, current_time_millis()).is_none() {
        return Err(AuthorizedMutationError::SessionRevoked);
    }
    let profile = create_profile_action(&mut connection, &scope, request, now)
        .await.map_err(AuthorizedMutationError::Action)?;
    drop(connection);
    drop(lease);
    drop(sessions);

    Ok(profile)
}

/// run_authorized_profile_delete
///
/// @description Re-validate at the write boundary, then delete one scoped
/// profile under the database lock. A session revoked after admission never
/// deletes a row.
pub async fn run_authorized_profile_delete(
    sessions: &Mutex<MemorySessionStore>,
    database: &DatabaseRuntime,
    admin: Option<&AdminIdentity>,
    admission: &MutationAdmission,
    profile_id: &str,
) -> Result<(), AuthorizedMutationError> {

    let mut sessions = sessions.lock().await;
    let now_ms = current_time_millis();
    let current = require_current_session(admission, admin, &mut sessions, now_ms)?;

    let connection = database.connection().ok_or(AuthorizedMutationError::Unavailable)?;
    let mut connection = connection.lock().await;
    require_current_authority(admission, &current, &mut connection).await?;
    let scope = admission.worker_scope();
    if sessions.get(&admission.session_id, current_time_millis()).is_none() {
        return Err(AuthorizedMutationError::SessionRevoked);
    }
    delete_profile_action(&mut connection, &scope, profile_id)
        .await.map_err(AuthorizedMutationError::Action)?;
    drop(connection);
    drop(sessions);

    Ok(())
}

/// authorize_flash_write
///
/// @description Produce the payload for a flash write only if the session still
/// exists. The controller must call this while holding the sessions lock and
/// must not call `set` when it returns None, so a mutation that completed after
/// a logout cannot resurrect the destroyed session.
pub fn authorize_flash_write(
    sessions: &mut MemorySessionStore,
    session_id: &str,
    now_ms: i64,
    success: Option<&str>,
    error: Option<&str>,
) -> Option<SessionPayload> {

    let mut payload = sessions.get(session_id, now_ms)?;
    if let Some(success) = success {
        payload.insert("flashSuccess".to_owned(), serde_json::Value::String(success.to_owned()));
    }
    if let Some(error) = error {
        payload.insert("flashError".to_owned(), serde_json::Value::String(error.to_owned()));
    }

    Some(payload)
}

/// require_current_session
///
/// @description Read the current session entry under the sessions lock and
/// require it to be the identical snapshot that was admitted. A logout or a
/// replaced entry fails here before any database work.
fn require_current_session(
    admission: &MutationAdmission,
    admin: Option<&AdminIdentity>,
    sessions: &mut MemorySessionStore,
    now_ms: i64,
) -> Result<SessionPayload, AuthorizedMutationError> {

    let current = sessions.get(&admission.session_id, now_ms)
        .ok_or(AuthorizedMutationError::SessionRevoked)?;
    let current_ref = &current;
    let admitted_ref = &admission.payload;
    let unchanged = current_ref.get("userId") == admitted_ref.get("userId")
        && current_ref.get("role") == admitted_ref.get("role")
        && current_ref.get("sessionVersion") == admitted_ref.get("sessionVersion")
        && current_ref.get("csrfToken") == admitted_ref.get("csrfToken")
        && current_ref.get("adminGeneration") == admitted_ref.get("adminGeneration")
        && current_ref.get("passkeyId") == admitted_ref.get("passkeyId")
        && current_ref.get("verifiedPasskey") == admitted_ref.get("verifiedPasskey");
    if !unchanged {
        return Err(AuthorizedMutationError::SessionRevoked);
    }

    let still_authorized = match admission.surface {
        MutationSurface::Admin => admin.is_some_and(|admin| admin.session_is_current(&current)),
        MutationSurface::Account => {
            let owner_matches = current.get("userId").and_then(|value| value.as_str())
                == admission.owner_user_id.as_deref()
                && current.get("authSource").and_then(|value| value.as_str()) == Some("database")
                && !crate::auth::memory_session_store::unverified_passkey(&current);
            if !owner_matches {
                return Err(AuthorizedMutationError::SessionRevoked);
            }
            true
        }
    };
    if !still_authorized {
        return Err(AuthorizedMutationError::SessionRevoked);
    }

    Ok(current)
}

/// require_current_authority
///
/// @description Re-read the current database authority for an account session
/// under the caller's database lock. A disabled account, a role change or a
/// session-version bump since admission is a revoked session.
async fn require_current_authority(
    admission: &MutationAdmission,
    current: &SessionPayload,
    connection: &mut SqliteConnection,
) -> Result<(), AuthorizedMutationError> {

    if admission.surface != MutationSurface::Account {
        return Ok(());
    }
    let user_id = current.get("userId").and_then(|value| value.as_str()).unwrap_or("");
    let role = current.get("role").and_then(|value| value.as_str()).unwrap_or("");
    let version = current.get("sessionVersion").and_then(|value| value.as_i64()).unwrap_or_default();
    let user = user_login_service::current_user(connection, user_id, role, version)
        .await.map_err(|_| AuthorizedMutationError::Unavailable)?;
    if user.is_none() {
        return Err(AuthorizedMutationError::SessionRevoked);
    }

    Ok(())
}

/// parse_worker_action
///
/// @description Map the exact baseline path segment to a typed action. An
/// unrecognized segment is an explicit unknown action so the controller can
/// answer 404 without touching the database.
pub fn parse_worker_action(segment: &str) -> Result<WorkerActionKind, WorkerActionError> {

    let action = match segment {
        "enable" => WorkerActionKind::Enable,
        "disable" => WorkerActionKind::Disable,
        "edit" => WorkerActionKind::Rename,
        "remove" => WorkerActionKind::Remove,
        "force-remove" => WorkerActionKind::ForceRemove,
        _ => return Err(WorkerActionError::UnknownAction),
    };

    Ok(action)
}

/// apply_worker_action
///
/// @description Apply a lifecycle action WITHOUT a write-boundary recheck.
/// Module-private: the browser controllers must call
/// `run_authorized_worker_action`, which re-reads the session store and current
/// authority under the write lock. Kept separate so the boundary helper can
/// compose it without duplicating the action dispatch.
async fn apply_worker_action(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    action: WorkerActionKind,
    submitted_name: Option<&str>,
    now: DateTime<Utc>,
) -> Result<AppliedWorkerAction, WorkerActionError> {

    let outcome = match action {
        WorkerActionKind::Enable => {
            let result = lifecycle::enable_worker(connection, scope, worker_id, now)
                .await
                .map_err(map_lifecycle_error)?;
            AppliedWorkerAction::Enabled { worker_id: result.worker.id }
        }
        WorkerActionKind::Disable => {
            let result = lifecycle::disable_worker(connection, scope, worker_id, now)
                .await
                .map_err(map_lifecycle_error)?;
            AppliedWorkerAction::Disabled { worker_id: result.worker.id }
        }
        WorkerActionKind::Rename => {
            let name = submitted_name.unwrap_or("").to_owned();
            let worker = lifecycle::rename_worker(connection, scope, worker_id, &name, now)
                .await
                .map_err(map_lifecycle_error)?;
            AppliedWorkerAction::Renamed { worker_id: worker.id, name: worker.name }
        }
        WorkerActionKind::Remove => {
            // This service cannot verify a live worker.self_uninstall
            // acknowledgement, so it never claims one. The lifecycle layer
            // reports the prerequisite without writing; the controller maps
            // that to a conflict instead of fabricating a remote removal.
            let request = RemoveWorkerRequest { worker_id, remote_uninstall_completed: false };
            let result = lifecycle::remove_worker(connection, scope, &request)
                .await
                .map_err(map_lifecycle_error)?;
            match result {
                RemoveWorkerOutcome::RemoteUninstallRequired(worker) => {
                    AppliedWorkerAction::RemoteUninstallRequired {
                        worker_id: worker.id,
                        name: worker.name,
                    }
                }
                RemoveWorkerOutcome::Removed(removed) => {
                    AppliedWorkerAction::Removed {
                        worker_id: removed.worker_id,
                        name: removed.name,
                    }
                }
            }
        }
        WorkerActionKind::ForceRemove => {
            let removed = lifecycle::force_remove_worker(connection, scope, worker_id)
                .await
                .map_err(map_lifecycle_error)?;
            AppliedWorkerAction::ForceRemoved {
                worker_id: removed.worker_id,
                name: removed.name,
            }
        }
    };

    Ok(outcome)
}

/// find_scoped_worker
///
/// @description Read one Worker inside the authorized scope so the caller can
/// answer not-found before any live transport check. Runs no SQL here; the
/// repository owns the bound scope predicate.
async fn find_scoped_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<WorkerRecord, WorkerActionError> {

    let worker = worker_repository::find_worker_by_id(connection, scope, worker_id)
        .await
        .map_err(WorkerActionError::Database)?;
    let worker = worker.ok_or(WorkerActionError::WorkerNotFound)?;

    Ok(worker)
}

/// create_profile_action
///
/// @description Delegate profile creation to the transactional lifecycle
/// service. The write-boundary helper has already answered not-found for a
/// foreign/missing Worker and verified the live generation; the lifecycle
/// layer still re-checks the enabled state inside the write transaction.
async fn create_profile_action(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    request: &ProfileRequest<'_>,
    now: DateTime<Utc>,
) -> Result<WorkerProfile, WorkerActionError> {

    let profile = lifecycle::create_profile(connection, scope, request, now)
        .await
        .map_err(map_lifecycle_error)?;

    Ok(profile)
}

/// delete_profile_action
///
/// @description Delete one owner- or admin-scoped profile. A zero-row delete
/// is a named not-found result, never a silent success.
async fn delete_profile_action(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    profile_id: &str,
) -> Result<(), WorkerActionError> {

    lifecycle::delete_profile(connection, scope, profile_id)
        .await
        .map_err(map_lifecycle_error)?;

    Ok(())
}

fn current_time_millis() -> i64 {

    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or_default()
}

fn map_lifecycle_error(error: WorkerLifecycleError) -> WorkerActionError {

    match error {
        WorkerLifecycleError::WorkerNotFound => WorkerActionError::WorkerNotFound,
        WorkerLifecycleError::ProfileNotFound => WorkerActionError::ProfileNotFound,
        WorkerLifecycleError::InvalidWorkerName => WorkerActionError::InvalidWorkerName,
        WorkerLifecycleError::WorkerNameConflict => WorkerActionError::WorkerNameConflict,
        WorkerLifecycleError::InvalidProfileName
        | WorkerLifecycleError::InvalidProfileDescription
        | WorkerLifecycleError::InvalidProfileWorkerId => WorkerActionError::InvalidProfileInput,
        WorkerLifecycleError::ProfileNameConflict => WorkerActionError::ProfileNameConflict,
        WorkerLifecycleError::WorkerNotEnabled => WorkerActionError::WorkerNotOnline,
        WorkerLifecycleError::Database(error) => WorkerActionError::Database(error),
        WorkerLifecycleError::Rollback { original, .. } => map_lifecycle_error(*original),
    }
}
