use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::{session_security, user_login_service};
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::services::worker_action_service::{self, AppliedWorkerAction, WorkerActionError};
use crate::services::worker_lifecycle_service::ProfileRequest;
use crate::worker_controller::WorkerEndpoint;

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const ACCOUNT_WORKERS_PATH: &str = "/account/workers";
const ADMIN_WORKERS_PATH: &str = "/admin/workers";

#[derive(Deserialize)]
struct WorkerActionForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct ProfileForm {
    worker_id: Option<String>,
    name: Option<String>,
    description: Option<String>,
    enabled: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct ProfileDeleteForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

struct ActionContext {
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: Option<AdminIdentity>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionScope {
    Account,
    Admin,
}

impl ActionScope {

    fn root(self) -> &'static str {

        (match self {
            Self::Account => ACCOUNT_WORKERS_PATH,
            Self::Admin => ADMIN_WORKERS_PATH,
        }) as _
    }
}

/// account_router
///
/// @description Register the isolated owner-scoped Worker lifecycle HTTP
/// routes over an explicit disposable database. Never registered by the
/// default binary and never trusts a caller-supplied owner.
pub fn account_router(
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
) -> Router {

    let context = Arc::new(ActionContext { shared, worker, admin: None });

    Router::new()
        .route("/account/workers/profiles", post(account_create_profile))
        .route("/account/workers/profiles/{id}/delete", post(account_delete_profile))
        .route("/account/workers/{id}/{action}", post(account_worker_action))
        .with_state(context)
}

/// admin_router
///
/// @description Register the isolated admin Worker lifecycle HTTP routes with
/// an explicit configured admin identity. An absent identity fails closed.
pub fn admin_router(
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: AdminIdentity,
) -> Router {

    let context = Arc::new(ActionContext { shared, worker, admin: Some(admin) });

    Router::new()
        .route("/admin/workers/profiles", post(admin_create_profile))
        .route("/admin/workers/profiles/{id}/delete", post(admin_delete_profile))
        .route("/admin/workers/{id}/{action}", post(admin_worker_action))
        .with_state(context)
}

async fn account_worker_action(
    State(context): State<Arc<ActionContext>>,
    Path((worker_id, action)): Path<(String, String)>,
    request: Request,
) -> Response {

    run_worker_action(&context, ActionScope::Account, &worker_id, &action, request).await
}

async fn admin_worker_action(
    State(context): State<Arc<ActionContext>>,
    Path((worker_id, action)): Path<(String, String)>,
    request: Request,
) -> Response {

    run_worker_action(&context, ActionScope::Admin, &worker_id, &action, request).await
}

async fn account_create_profile(State(context): State<Arc<ActionContext>>, request: Request) -> Response {

    run_create_profile(&context, ActionScope::Account, request).await
}

async fn admin_create_profile(State(context): State<Arc<ActionContext>>, request: Request) -> Response {

    run_create_profile(&context, ActionScope::Admin, request).await
}

async fn account_delete_profile(
    State(context): State<Arc<ActionContext>>,
    Path(profile_id): Path<String>,
    request: Request,
) -> Response {

    run_delete_profile(&context, ActionScope::Account, &profile_id, request).await
}

async fn admin_delete_profile(
    State(context): State<Arc<ActionContext>>,
    Path(profile_id): Path<String>,
    request: Request,
) -> Response {

    run_delete_profile(&context, ActionScope::Admin, &profile_id, request).await
}

/// run_worker_action
///
/// @description Authenticate the current session first, then parse and
/// validate the submitted form and action segment, then dispatch. An anonymous
/// or revoked session therefore answers 401/403 even when the request also
/// carries an unsupported content type or an unknown action, matching the
/// baseline middleware order. For an authenticated caller the existing
/// contract is preserved: a wrong content type is 415 and an unknown action is
/// 404. The body is read only after the session is verified because the CSRF
/// token lives in the form; authentication and CSRF still precede the action
/// dispatch and all database writes.
async fn run_worker_action(
    context: &ActionContext,
    scope: ActionScope,
    worker_id: &str,
    action_segment: &str,
    request: Request,
) -> Response {

    let (parts, body) = request.into_parts();
    let session = match authenticate_session(context, scope, &parts.headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };

    let form = match read_form::<WorkerActionForm>(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if !session_csrf_is_valid(&session, &parts.headers, form.csrf.as_deref()) {
        return failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token");
    }
    let submitted_name = form.name.as_deref();

    let action = match worker_action_service::parse_worker_action(action_segment) {
        Ok(action) => action,
        Err(error) => {
            let response = action_error_response(error);
            return response;
        }
    };

    let now = current_time();
    let admission = admission_from(&session);
    let action_request = worker_action_service::WorkerActionRequest {
        worker_id,
        action,
        submitted_name,
    };
    let result = worker_action_service::run_authorized_worker_action(
        &context.shared.sessions, &context.shared.database, &context.worker,
        context.admin.as_ref(), &admission, &action_request, now,
    ).await;

    let mut mutation = match result {
        Ok(mutation) => mutation,
        Err(error) => {
            let response = authorized_mutation_error_response(error);
            return response;
        }
    };
    if matches!(&mutation.applied,AppliedWorkerAction::RemoteUninstallRequired {..}) {
        if !matches!(context.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
            return failure(StatusCode::CONFLICT,"Worker must acknowledge remote uninstall first");
        }
        mutation = match worker_action_service::run_remote_uninstall(context.shared.clone(),&context.worker,
            context.admin.clone(),admission,worker_id).await {
            Ok(mutation) => mutation,
            Err(error) => return authorized_mutation_error_response(error),
        };
    }
    let applied = mutation.applied;
    let live_generation = mutation.live_generation;

    let message = success_message(&applied, action);
    let disconnect_reason = applied.disconnect_reason();
    let applied_worker_id = applied.worker_id().to_owned();
    if let Some(reason) = disconnect_reason {
        // Persist first, then close only the exact generation the mutation
        // lease observed at commit. A reconnect that replaced it is left
        // alive, and an offline Worker observed no handle so nothing is
        // closed by id: a later registration is refused by the committed
        // enabled/removed state instead. The transport lock is taken inside
        // disconnect_generation, so no database or session lock is held here.
        if let Some(handle) = live_generation {
            context.worker.disconnect_generation(&handle, reason).await;
        }
    }

    let destination = action_destination(scope, action, &applied_worker_id);
    store_flash_and_redirect(context, &session, &destination, Some(&message), None).await
}

/// run_create_profile
///
/// @description Authenticate the session first, then read the bounded form and
/// verify CSRF, then validate. Scope is resolved before the online prerequisite
/// so a foreign or missing Worker is a uniform 404 and never reveals live
/// transport state. Only an in-scope Worker can reach the "enabled and online"
/// 409 check. For an anonymous caller a wrong content type or malformed body is
/// 401/403, while an authenticated caller still gets the baseline 415/400.
async fn run_create_profile(context: &ActionContext, scope: ActionScope, request: Request) -> Response {

    let (parts, body) = request.into_parts();
    let session = match authenticate_session(context, scope, &parts.headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };

    let form = match read_form::<ProfileForm>(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if !session_csrf_is_valid(&session, &parts.headers, form.csrf.as_deref()) {
        return failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token");
    }

    let worker_id = form.worker_id.as_deref().unwrap_or("");
    let name = form.name.as_deref().unwrap_or("");
    let description = form.description.as_deref().unwrap_or("");
    let enabled = form.enabled.as_deref() == Some("true");

    // Capture the exact live generation at admission. The write-boundary
    // helper re-checks that this generation is still current while holding the
    // transport lock, so a Worker that disconnected or reconnected in between
    // cannot receive a profile against a stale socket.
    let expected_generation = context.worker.current_generation(worker_id).await;

    let now = current_time();
    let admission = admission_from(&session);
    let profile_request = ProfileRequest { name, description, worker_id, enabled };
    let result = worker_action_service::run_authorized_profile_create(
        &context.shared.sessions, &context.shared.database, &context.worker,
        context.admin.as_ref(), worker_action_service::ProfileCreateAdmission {
            mutation:&admission,expected_generation:expected_generation.as_ref(),
        }, &profile_request, now,
    ).await;

    let message = match result {
        Ok(_) => "Execution target created through the active Worker.",
        Err(error) => {
            let response = authorized_mutation_error_response(error);
            return response;
        }
    };

    let destination = scope.root().to_owned();
    store_flash_and_redirect(context, &session, &destination, Some(message), None).await
}

/// run_delete_profile
///
/// @description Authenticate the session first, then read the bounded form and
/// verify CSRF, then delete. An anonymous caller with a wrong content type or
/// malformed body is 401/403; an authenticated caller still gets the baseline
/// 415/400. A foreign or missing profile is 404 and performs no write.
async fn run_delete_profile(
    context: &ActionContext,
    scope: ActionScope,
    profile_id: &str,
    request: Request,
) -> Response {

    let (parts, body) = request.into_parts();
    let session = match authenticate_session(context, scope, &parts.headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };

    let form = match read_form::<ProfileDeleteForm>(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if !session_csrf_is_valid(&session, &parts.headers, form.csrf.as_deref()) {
        return failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token");
    }

    let admission = admission_from(&session);
    let result = worker_action_service::run_authorized_profile_delete(
        &context.shared.sessions, &context.shared.database, context.admin.as_ref(),
        &admission, profile_id,
    ).await;

    if let Err(error) = result {
        let response = authorized_mutation_error_response(error);
        return response;
    }

    let message = if scope == ActionScope::Account {
        "Worker Profile deleted."
    } else {
        "Execution target deleted. The Worker remains enrolled."
    };
    let destination = scope.root().to_owned();
    store_flash_and_redirect(context, &session, &destination, Some(message), None).await
}

/// AuthorizedSession
///
/// @description A verified server-side session bound to the authorized owner
/// or admin actor. It is not derived from any submitted field.
struct AuthorizedSession {
    session_id: String,
    payload: serde_json::Map<String, serde_json::Value>,
    scope: ActionScope,
    owner_user_id: Option<String>,
}

/// AuthorizationError
///
/// @description Named failures from the database-backed account check. The
/// session cookie itself is handled directly by `authenticate_session`, which
/// answers 401 before this enum is involved.
enum AuthorizationError {
    Forbidden,
    Unavailable,
}

/// authenticate_session
///
/// @description Verify the signed session cookie and the current identity for
/// the requested surface without reading the request body, then answer
/// 401/403 before any content-type or action parsing. The caller supplies the
/// form CSRF token afterwards because the token lives in the body; the
/// identity check still precedes all database writes and dispatch.
async fn authenticate_session(
    context: &ActionContext,
    scope: ActionScope,
    headers: &HeaderMap,
) -> Result<AuthorizedSession, Response> {

    let cookie = match oauth_consent_controller::signed_session_cookie(headers) {
        Some(cookie) => cookie,
        None => return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED")),
    };
    let session_id = match context.shared.signer.verify(&cookie) {
        Ok(session_id) => session_id,
        Err(_) => return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED")),
    };
    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = current_time().timestamp_millis();
    let payload = match sessions.get(session_id, now_ms) {
        Some(payload) => payload,
        None => return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED")),
    };
    drop(sessions);

    let owner_user_id = match scope {
        ActionScope::Admin => {
            let authorized = context.admin.as_ref()
                .is_some_and(|admin| admin.session_is_current(&payload));
            if !authorized {
                return Err(failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token"));
            }
            None
        }
        ActionScope::Account => match verify_database_user(context, &payload).await {
            Ok(owner_user_id) => Some(owner_user_id),
            Err(AuthorizationError::Forbidden) => {
                return Err(failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token"));
            }
            Err(AuthorizationError::Unavailable) => return Err(unavailable()),
        },
    };

    let session = AuthorizedSession {
        session_id: session_id.to_owned(),
        payload,
        scope,
        owner_user_id,
    };

    Ok(session)
}

/// session_csrf_is_valid
///
/// @description Check the submitted CSRF token against the stored session
/// token. Accepts the form field or the header exactly like the combined
/// original check; the session entry was already verified by
/// `authenticate_session`, so the submitted values grant no trust.
fn session_csrf_is_valid(
    session: &AuthorizedSession,
    headers: &HeaderMap,
    body_csrf: Option<&str>,
) -> bool {

    let stored_csrf = session.payload.get("csrfToken").and_then(|value| value.as_str());
    let header_csrf = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());
    session_security::verify_csrf(stored_csrf, body_csrf, header_csrf)
}

/// verify_database_user
///
/// @description Re-read the current database user for a stored session snapshot.
/// A disabled account, changed role/version or passkey/env session is denied.
async fn verify_database_user(
    context: &ActionContext,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, AuthorizationError> {

    if payload.get("authSource").and_then(|value| value.as_str()) != Some("database")
        || crate::auth::memory_session_store::unverified_passkey(payload)
    {
        return Err(AuthorizationError::Forbidden);
    }

    let user_id = payload.get("userId").and_then(|value| value.as_str())
        .ok_or(AuthorizationError::Forbidden)?;
    let role = payload.get("role").and_then(|value| value.as_str())
        .ok_or(AuthorizationError::Forbidden)?;
    let session_version = payload.get("sessionVersion").and_then(|value| value.as_i64())
        .ok_or(AuthorizationError::Forbidden)?;
    let connection = context.shared.database.connection().ok_or(AuthorizationError::Unavailable)?;
    let mut connection = connection.lock().await;
    let user = user_login_service::current_user(&mut connection, user_id, role, session_version)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
    let user = user.ok_or(AuthorizationError::Forbidden)?;

    Ok(user.id)
}

/// admission_from
///
/// @description Build the write-boundary admission from the already-authorized
/// session. The owner id and surface come from the verified session object, so
/// no request field can widen them.
fn admission_from(session: &AuthorizedSession) -> worker_action_service::MutationAdmission {

    match session.scope {
        ActionScope::Admin => worker_action_service::MutationAdmission::admin(
            &session.session_id, &session.payload,
        ),
        ActionScope::Account => worker_action_service::MutationAdmission::account(
            &session.session_id, &session.payload, session.owner_user_id.as_deref().unwrap_or(""),
        ),
    }
}

/// authorized_mutation_error_response
///
/// @description Map a write-boundary failure to the existing HTTP contract. A
/// revoked session or authority is the same 403 the earlier authorization
/// uses, so a browser cannot distinguish which check refused it.
fn authorized_mutation_error_response(
    error: worker_action_service::AuthorizedMutationError,
) -> Response {

    match error {
        worker_action_service::AuthorizedMutationError::SessionRevoked => {
            failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token")
        }
        worker_action_service::AuthorizedMutationError::Unavailable => unavailable(),
        worker_action_service::AuthorizedMutationError::Action(error) => action_error_response(error),
    }
}

fn success_message(applied: &AppliedWorkerAction, action: worker_action_service::WorkerActionKind) -> String {

    match (action, applied) {
        (_, AppliedWorkerAction::Enabled { .. }) => "Worker enabled. Checking outbound connection…".to_owned(),
        (_, AppliedWorkerAction::Disabled { .. }) => "Worker disabled.".to_owned(),
        (_, AppliedWorkerAction::Renamed { .. }) => "Worker name updated.".to_owned(),
        (_, AppliedWorkerAction::Removed { .. }) => "Worker removed remotely. mcp_worker Worker was uninstalled from the target machine and its server record was deleted.".to_owned(),
        (_, AppliedWorkerAction::ForceRemoved { .. }) => {
            "Worker force deleted. Local Worker files may remain on the target machine.".to_owned()
        }
        (_, AppliedWorkerAction::RemoteUninstallRequired { .. }) => String::new(),
    }
}

fn action_destination(
    scope: ActionScope,
    action: worker_action_service::WorkerActionKind,
    worker_id: &str,
) -> String {

    let root = scope.root();
    if action != worker_action_service::WorkerActionKind::Enable {
        return root.to_owned();
    }

    // Baseline sends the browser back to a live connection check after enabling.
    // Mirror encodeURIComponent for the unreserved characters it deliberately
    // leaves intact (notably the UUID hyphens).
    const URI_COMPONENT_SAFE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.');
    let encoded = percent_encoding::utf8_percent_encode(worker_id, URI_COMPONENT_SAFE);
    let destination = format!("{root}?check={encoded}");

    destination
}

async fn store_flash_and_redirect(
    context: &ActionContext,
    session: &AuthorizedSession,
    destination: &str,
    success: Option<&str>,
    error: Option<&str>,
) -> Response {

    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = current_time().timestamp_millis();
    // Never recreate a destroyed session: `set` would resurrect one that a
    // concurrent logout removed after the mutation committed. Only update an
    // entry that still exists.
    let payload = worker_action_service::authorize_flash_write(
        &mut sessions, &session.session_id, now_ms, success, error,
    );
    let Some(payload) = payload else {
        drop(sessions);
        return redirect(destination);
    };
    if sessions.set(&session.session_id, &payload, now_ms, None).is_err() {
        return unavailable();
    }
    drop(sessions);

    redirect(destination)
}

async fn read_form<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<T, Response> {

    if crate::media_type(headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Invalid form content type"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid form body"))?;
    let form = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid form body"))?;

    Ok(form)
}

fn action_error_response(error: WorkerActionError) -> Response {

    match error {
        WorkerActionError::UnknownAction | WorkerActionError::WorkerNotFound | WorkerActionError::ProfileNotFound => {
            failure(StatusCode::NOT_FOUND, "Worker action target not found")
        }
        WorkerActionError::WorkerNotOnline => failure(StatusCode::CONFLICT, "Worker not online"),
        WorkerActionError::LocalUninstallRequired => failure(StatusCode::CONFLICT,"Remote uninstall is unavailable for this Worker. The machine owner must uninstall it locally. No Worker record was deleted."),
        WorkerActionError::RemoteUninstallRejected => failure(StatusCode::CONFLICT,"Worker remote uninstall rejected"),
        WorkerActionError::RemoteUninstallOutcomeUnknown => failure(StatusCode::CONFLICT,"Worker uninstall outcome or record finalization is uncertain; refresh before taking any further action"),
        WorkerActionError::WorkerNameConflict
        | WorkerActionError::ProfileNameConflict
        | WorkerActionError::InvalidWorkerName
        | WorkerActionError::InvalidProfileInput => failure(StatusCode::CONFLICT, "Worker action rejected"),
        WorkerActionError::Database(error) => {
            let _ = error;
            unavailable()
        }
    }
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn redirect(destination: &str) -> Response {

    let Ok(location) = destination.parse() else {
        return unavailable();
    };
    let mut response = StatusCode::SEE_OTHER.into_response();
    response.headers_mut().insert(header::LOCATION, location);
    response.headers_mut().insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
}

fn failure(status: StatusCode, message: &'static str) -> Response {

    let mut response = (status, axum::Json(serde_json::json!({"error": message}))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));

    response
}

fn unavailable() -> Response {

    failure(StatusCode::SERVICE_UNAVAILABLE, "Worker action unavailable")
}
