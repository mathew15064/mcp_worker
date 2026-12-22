//! Isolated fixture HTTP actions for owner-scoped OAuth clients (owner: account-clients).
//!
//! Mirrors the Node baseline `/account/clients` list and create routes and the
//! `/account/clients/:id/:action` lifecycle route against a disposable
//! database and in-memory session store. It is never registered by the
//! default application.
//!
//! Every request needs a current database-user session. POSTs also need a
//! bounded form body and a valid CSRF token. The owner identity always comes
//! from the re-validated current database user, never from a submitted field.
//! Because this port has no HTML renderer, GET returns the same owner-scoped
//! projection as JSON, plus the session CSRF token, the pending one-time
//! secret and the consumed flash message. This is the only HTTP route for the
//! path; the unrelated `/api/ui/state` read keeps its own `secret: null`
//! contract and is not replaced here.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::memory_session_store::SessionPayload;
use crate::auth::{session_security, user_login_service};
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::mcp_oauth_repository::{self, ClientListScope, PublicClient};
use crate::services::admin_client_service::{
    self, AdminClientError, ClientAction, NewOwnedConfidentialClient, OwnedClientActionOutcome,
};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
// Baseline formList splits on whitespace and commas; a repeated field is also
// accepted because each repeated value is split here.
const ACCOUNT_SCOPE_SEPARATORS: [char; 5] = [' ', ',', '\t', '\n', '\r'];
const ACCOUNT_CLIENTS_PATH: &str = "/account/clients";
const USER_ROLE: &str = "user";
const CSRF_FAILURE_MESSAGE: &str = "Invalid or missing CSRF token. Reload the page and try again.";
const CREATE_SUCCESS_MESSAGE: &str = "OAuth client created.";
const CREATE_PUBLIC_SUCCESS_MESSAGE: &str = "OAuth public client created. No client secret is issued.";
const ROTATE_SUCCESS_MESSAGE: &str = "Client secret rotated.";
const ENABLE_SUCCESS_MESSAGE: &str = "OAuth client enable completed.";
const DISABLE_SUCCESS_MESSAGE: &str = "OAuth client disable completed.";
const REVOKE_SUCCESS_MESSAGE: &str = "OAuth client revoke completed.";
const DELETE_SUCCESS_MESSAGE: &str = "OAuth client delete completed.";
const CLIENT_NOT_FOUND_MESSAGE: &str = "OAuth client not found.";
const UNKNOWN_ACTION_MESSAGE: &str = "Unknown client action.";
const INVALID_REQUEST_MESSAGE: &str = "Invalid client request";
const UNAUTHORIZED_MESSAGE: &str = "Authentication required";
const FORBIDDEN_MESSAGE: &str = "Invalid session";
const UNAVAILABLE_MESSAGE: &str = "Account action unavailable";
const FLASH_SUCCESS_KEY: &str = "flashSuccess";
const FLASH_ERROR_KEY: &str = "flashError";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";
const CSRF_SESSION_KEY: &str = "csrfToken";

// Baseline form/validation messages surfaced through the flash redirect.
const MESSAGE_INVALID_DISPLAY_NAME: &str = "Client display name is required.";
const MESSAGE_INVALID_REDIRECT: &str =
    "At least one redirect URI is required; use HTTPS (or HTTP loopback) without userinfo or fragments.";
const MESSAGE_INVALID_IDENTITY: &str = "User-owned clients require a user principal identity.";
const MESSAGE_CONFLICT: &str = "OAuth client already exists.";
const MESSAGE_CREATION_FAILED: &str = "OAuth client creation failed.";
const MESSAGE_ACTION_FAILED: &str = "OAuth client action failed.";

// Baseline account creation always grants read and only lets the form add
// terminal execution or offline refresh on top of it.
const READ_SCOPE: &str = "mcp_worker.read";
const TERMINAL_SCOPE: &str = "mcp_worker.terminal";
const OFFLINE_ACCESS_SCOPE: &str = "offline_access";

// The create form carries single-valued fields plus a repeated `scopes` field.
// serde_urlencoded rejects a repeated key for a struct field, so the pairs are
// parsed manually to match the baseline formString/formList semantics.
struct ClientCreateForm {
    display_name: String,
    redirect_uris: String,
    scopes: Vec<String>,
    csrf: Option<String>,
    /// `confidential` (default) or `public`; empty means confidential.
    client_type: String,
}

impl ClientCreateForm {

    fn from_pairs(pairs: Vec<(String, String)>) -> Self {

        let mut display_name = String::new();
        let mut redirect_uris = String::new();
        let mut scopes = Vec::new();
        let mut csrf = None;
        let mut client_type = String::new();

        for (key, value) in pairs {
            match key.as_str() {
                "display_name" => display_name = value,
                "redirect_uris" => redirect_uris = value,
                "_csrf" => csrf = Some(value),
                "client_type" => client_type = value,
                "scopes" => {
                    // A repeated field and a whitespace/comma separated value
                    // are both accepted, matching the baseline formList helper.
                    for scope in value.split(ACCOUNT_SCOPE_SEPARATORS) {
                        let scope = scope.trim();
                        if !scope.is_empty() {
                            scopes.push(scope.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }

        Self { display_name, redirect_uris, scopes, csrf, client_type }
    }
}

#[derive(Deserialize)]
struct ClientActionForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// OneTimeSecret
///
/// @description Browser projection of the session one-time secret. The raw
/// secret is shown once and never persisted; the key names match the baseline
/// page secret object.
#[derive(Serialize, Deserialize)]
struct OneTimeSecret {
    #[serde(rename = "clientId")]
    client_id: String,
    #[serde(rename = "clientSecret")]
    client_secret: String,
}

#[derive(Serialize)]
struct FlashView {
    success: String,
    error: String,
}

/// ClientListResponse
///
/// @description JSON replacement for the baseline list page: the owner-scoped
/// clients, the pending one-time secret (or null), the session CSRF token and
/// the consumed flash message.
#[derive(Serialize)]
struct ClientListResponse {
    clients: Vec<PublicClient>,
    secret: Option<OneTimeSecret>,
    #[serde(rename = "csrfToken")]
    csrf_token: String,
    flash: FlashView,
}

struct SessionIdentity {
    user_id: String,
    role: String,
    session_version: i64,
}

/// router
///
/// @description Mount the owner-scoped OAuth client list, create and lifecycle
/// routes over the disposable fixture database and session store. Callers must
/// merge this router only into the isolated test application.
pub fn router(shared: Arc<FixtureConsentEndpoint>) -> Router {

    Router::new()
        .route(ACCOUNT_CLIENTS_PATH, get(list_clients).post(create_client))
        .route("/account/clients/{id}/{action}", post(apply_action))
        .with_state(shared)
}

async fn list_clients(State(context): State<Arc<FixtureConsentEndpoint>>, request: Request) -> Response {

    let mut response = run_list_clients(&context, request).await;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn create_client(State(context): State<Arc<FixtureConsentEndpoint>>, request: Request) -> Response {

    let mut response = run_create_client(&context, request).await;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn apply_action(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    Path((record_id, action_segment)): Path<(String, String)>,
    request: Request,
) -> Response {

    let mut response = run_apply_action(&context, &record_id, &action_segment, request).await;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

/// run_list_clients
///
/// @description Authorize the current database user and return only that
/// owner's clients. The pending one-time secret and flash message are consumed
/// and removed from the session in the same read, exactly like the baseline
/// page render.
async fn run_list_clients(context: &FixtureConsentEndpoint, request: Request) -> Response {

    let (parts, _body) = request.into_parts();
    let cookie = match oauth_consent_controller::signed_session_cookie(&parts.headers) {
        Some(cookie) => cookie,
        None => return unauthorized(),
    };
    let session_id = match context.signer.verify(&cookie) {
        Ok(session_id) => session_id,
        Err(_) => return unauthorized(),
    };

    let now = current_time();
    let now_ms = now.timestamp_millis();
    let mut sessions = context.sessions.lock().await;
    let mut payload = match sessions.get(session_id, now_ms) {
        Some(payload) => payload,
        None => return unauthorized(),
    };
    let identity = match session_identity(&payload) {
        Ok(identity) => identity,
        Err(response) => return response,
    };

    let connection = match context.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    let user = match user_login_service::current_user(
        &mut connection, &identity.user_id, &identity.role, identity.session_version,
    ).await {
        Ok(Some(user)) => user,
        Ok(None) => return forbidden(),
        Err(_) => return unavailable(),
    };
    let clients = match mcp_oauth_repository::list_public_clients(
        &mut connection, ClientListScope::Owner(&user.id),
    ).await {
        Ok(clients) => clients,
        Err(_) => return unavailable(),
    };
    drop(connection);

    let csrf_token = payload.get(CSRF_SESSION_KEY).and_then(Value::as_str)
        .unwrap_or_default().to_owned();
    let secret = consume_one_time_secret(&mut payload);
    let flash = consume_flash(&mut payload);
    if sessions.set(session_id, &payload, now_ms, None).is_err() {
        return unavailable();
    }
    drop(sessions);

    let body = ClientListResponse { clients, secret, csrf_token, flash };
    json_response(StatusCode::OK, body)
}

/// run_create_client
///
/// @description Authorize the current database user, parse and CSRF-check the
/// create form, then create a confidential client owned by that user. The
/// owner, principal and profile come from the re-validated user; no submitted
/// field can select another owner. Baseline answers every create outcome with
/// a 303 redirect to the list, carrying a success or error flash.
async fn run_create_client(context: &FixtureConsentEndpoint, request: Request) -> Response {

    let (parts, body) = request.into_parts();
    let cookie = match oauth_consent_controller::signed_session_cookie(&parts.headers) {
        Some(cookie) => cookie,
        None => return unauthorized(),
    };
    let session_id = match context.signer.verify(&cookie) {
        Ok(session_id) => session_id,
        Err(_) => return unauthorized(),
    };

    // Parse the bounded form BEFORE any lock so a slow body never blocks the
    // session store or the single SQLite writer. Error precedence is otherwise
    // unchanged: a malformed body is still the same 400 it always was, while a
    // stale database identity still answers 403 at the write boundary below.
    let form = match read_create_form(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };

    let now = current_time();
    let now_ms = now.timestamp_millis();

    // Admission: session snapshot (401), database-user identity (403) and CSRF
    // (403), then freeze the exact snapshot for the write boundary.
    let admission = {
        let mut sessions = context.sessions.lock().await;
        let payload = match sessions.get(session_id, now_ms) {
            Some(payload) => payload,
            None => return unauthorized(),
        };
        if let Err(response) = session_identity(&payload) {
            return response;
        }
        if let Err(response) = check_csrf(&payload, form.csrf.as_deref(), &parts.headers) {
            return response;
        }
        SessionMutationAdmission::capture(session_id, &payload)
    };

    // Write boundary: re-read the session under a held sessions lock, then take
    // the database lock, re-check the current user and create the client while
    // both are held.
    let mut guard = match mutation_boundary_service::begin_session_mutation(
        &context.sessions, &admission,
    ).await {
        Ok(guard) => guard,
        Err(error) => return boundary_failure(error),
    };
    let identity = match session_identity(guard.payload()) {
        Ok(identity) => identity,
        Err(response) => return response,
    };

    let connection = match context.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    let user = match user_login_service::current_user(
        &mut connection, &identity.user_id, &identity.role, identity.session_version,
    ).await {
        Ok(Some(user)) => user,
        Ok(None) => return forbidden(),
        Err(_) => return unavailable(),
    };

    // A user-owned client is required to carry a user principal. Baseline
    // requireUser already refuses an identity without one; keep the same
    // fail-closed behavior rather than inventing a principal.
    let principal_id = match user.principal_id.as_deref().filter(|value| !value.is_empty()) {
        Some(principal_id) => principal_id,
        None => return forbidden(),
    };
    let profile_id = user.profile_id.as_deref().unwrap_or("");

    let is_public = match form.client_type.trim().to_ascii_lowercase().as_str() {
        "" | "confidential" => false,
        "public" => true,
        _ => return failure(StatusCode::BAD_REQUEST, INVALID_REQUEST_MESSAGE),
    };
    let redirect_uris = split_redirect_lines(&form.redirect_uris);
    let allowed_scopes = account_scopes(&form.scopes);
    let input = NewOwnedConfidentialClient {
        display_name: &form.display_name,
        owner_user_id: &user.id,
        principal_id,
        profile_id,
        redirect_uris,
        allowed_scopes,
        is_public,
    };

    if let Err(error) = guard.ensure_live() {
        return boundary_failure(error);
    }
    let created = admin_client_service::create_owned_confidential_client(
        &mut connection, &input, now,
    ).await;
    drop(connection);

    let payload = guard.payload_mut();
    match created {
        Ok(created) => {
            if let Some(raw_secret) = created.raw_secret {
                store_one_time_secret(payload, created.public.client_id, raw_secret);
            }
            payload.insert(FLASH_SUCCESS_KEY.into(), Value::String(if created.public.is_public {
                CREATE_PUBLIC_SUCCESS_MESSAGE.into()
            } else {
                CREATE_SUCCESS_MESSAGE.into()
            }));
        }
        Err(error) => {
            let message = create_error_message(error);
            payload.insert(FLASH_ERROR_KEY.into(), Value::String(message));
        }
    }

    // The guard holds the sessions lock and only writes the entry it validated,
    // so a session replaced after admission never receives the one-time secret.
    match guard.commit_payload() {
        // The mutation already finished; an expired session cannot retain
        // the secret, but must not turn a committed action into a retryable error.
        Ok(()) | Err(MutationBoundaryError::SessionGone) => redirect(ACCOUNT_CLIENTS_PATH),
        Err(_) => unavailable(),
    }
}

/// run_apply_action
///
/// @description Authorize the current database user, parse and CSRF-check the
/// action form, then apply one lifecycle action only to that owner's client.
/// A foreign and a missing client are a uniform 404 and reveal nothing about
/// existence; an unknown action is also 404. Rotate stores a one-time secret;
/// every applied action redirects with a flash.
async fn run_apply_action(
    context: &FixtureConsentEndpoint,
    record_id: &str,
    action_segment: &str,
    request: Request,
) -> Response {

    let (parts, body) = request.into_parts();
    let cookie = match oauth_consent_controller::signed_session_cookie(&parts.headers) {
        Some(cookie) => cookie,
        None => return unauthorized(),
    };
    let session_id = match context.signer.verify(&cookie) {
        Ok(session_id) => session_id,
        Err(_) => return unauthorized(),
    };

    // Parse the bounded form BEFORE any lock, as in the create route.
    let form = match read_action_form(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };

    let now = current_time();
    let now_ms = now.timestamp_millis();

    // Admission: session snapshot, database-user identity and CSRF.
    let admission = {
        let mut sessions = context.sessions.lock().await;
        let payload = match sessions.get(session_id, now_ms) {
            Some(payload) => payload,
            None => return unauthorized(),
        };
        if let Err(response) = session_identity(&payload) {
            return response;
        }
        if let Err(response) = check_csrf(&payload, form.csrf.as_deref(), &parts.headers) {
            return response;
        }
        SessionMutationAdmission::capture(session_id, &payload)
    };

    // Write boundary: re-read and hold the sessions lock across the write.
    let mut guard = match mutation_boundary_service::begin_session_mutation(
        &context.sessions, &admission,
    ).await {
        Ok(guard) => guard,
        Err(error) => return boundary_failure(error),
    };
    let identity = match session_identity(guard.payload()) {
        Ok(identity) => identity,
        Err(response) => return response,
    };

    let connection = match context.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    let user = match user_login_service::current_user(
        &mut connection, &identity.user_id, &identity.role, identity.session_version,
    ).await {
        Ok(Some(user)) => user,
        Ok(None) => return forbidden(),
        Err(_) => return unavailable(),
    };

    // Baseline resolves ownership before the action segment: a foreign or
    // missing client is "not found" even when the action is unknown, so this
    // 404 never confirms another owner's client exists.
    if let Err(error) = admin_client_service::find_owned_client(
        &mut connection, record_id, &user.id,
    ).await {
        let response = action_error_response(error);
        return response;
    }

    let action = match ClientAction::parse(action_segment) {
        Some(action) => action,
        None => return failure(StatusCode::NOT_FOUND, UNKNOWN_ACTION_MESSAGE),
    };

    // The service re-checks ownership before the write under the same
    // connection lock, so a concurrent ownership change still fails closed.
    if let Err(error) = guard.ensure_live() {
        return boundary_failure(error);
    }
    let outcome = admin_client_service::apply_owned_client_action(
        &mut connection, record_id, &user.id, action, now,
    ).await;
    drop(connection);

    let payload = guard.payload_mut();
    match outcome {
        Ok(outcome) => {
            let message = match outcome {
                OwnedClientActionOutcome::Rotated { public, raw_secret } => {
                    store_one_time_secret(payload, public.client_id, raw_secret);
                    ROTATE_SUCCESS_MESSAGE
                }
                OwnedClientActionOutcome::Completed => action_success_message(action),
            };
            payload.insert(FLASH_SUCCESS_KEY.into(), Value::String(message.into()));
        }
        Err(AdminClientError::ClientNotFound) => {
            // Ownership can disappear between the pre-check and the write only
            // under a concurrent delete; keep the uniform not-found contract.
            return failure(StatusCode::NOT_FOUND, CLIENT_NOT_FOUND_MESSAGE);
        }
        Err(error) => {
            // Baseline catches an action failure, stores an error flash and
            // still redirects. Never surface an internal detail to the browser.
            let message = action_error_message(error);
            payload.insert(FLASH_ERROR_KEY.into(), Value::String(message));
        }
    }

    // The guard writes only the validated entry, so a rotated secret is never
    // leaked into a session that was replaced after admission.
    match guard.commit_payload() {
        // The mutation already finished; an expired session cannot retain
        // the secret, but must not turn a committed action into a retryable error.
        Ok(()) | Err(MutationBoundaryError::SessionGone) => redirect(ACCOUNT_CLIENTS_PATH),
        Err(_) => unavailable(),
    }
}

/// boundary_failure
///
/// @description Map a write-boundary failure to the status contract these
/// account actions already use: a destroyed session is 401; a replaced entry
/// is 403; a store failure is 503. No flash or one-time secret is written.
fn boundary_failure(error: MutationBoundaryError) -> Response {

    match error {
        MutationBoundaryError::SessionGone => unauthorized(),
        MutationBoundaryError::SessionChanged => forbidden(),
        MutationBoundaryError::StoreFailed => unavailable(),
    }
}

fn session_identity(payload: &SessionPayload) -> Result<SessionIdentity, Response> {

    let is_database_session = payload.get("authSource").and_then(Value::as_str) == Some("database")
        && !crate::auth::memory_session_store::unverified_passkey(payload);
    if !is_database_session {
        return Err(forbidden());
    }

    let user_id = payload.get("userId").and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let role = payload.get("role").and_then(Value::as_str);
    let session_version = payload.get("sessionVersion").and_then(Value::as_i64);

    let (Some(user_id), Some(role), Some(session_version)) = (user_id, role, session_version) else {
        return Err(forbidden());
    };
    if role != USER_ROLE {
        return Err(forbidden());
    }

    let identity = SessionIdentity {
        user_id: user_id.to_owned(),
        role: role.to_owned(),
        session_version,
    };

    Ok(identity)
}

fn check_csrf(
    payload: &SessionPayload,
    body_token: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), Response> {

    let stored = payload.get(CSRF_SESSION_KEY).and_then(Value::as_str);
    let header_token = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());

    if !session_security::verify_csrf(stored, body_token, header_token) {
        return Err(csrf_rejected());
    }

    Ok(())
}

/// store_one_time_secret
///
/// @description Hold the raw secret in the server-side session until the next
/// list read consumes it. This mirrors the baseline `oauthOneTimeSecret` key so
/// create and rotate share one consume path; a serialization failure stores
/// null and never a partial value.
fn store_one_time_secret(
    payload: &mut SessionPayload,
    client_id: String,
    client_secret: String,
) {

    let secret = OneTimeSecret { client_id, client_secret };
    let stored_secret = match serde_json::to_value(secret) {
        Ok(stored_secret) => stored_secret,
        Err(_) => Value::Null,
    };
    payload.insert(ONE_TIME_SECRET_KEY.into(), stored_secret);
}

fn consume_one_time_secret(payload: &mut SessionPayload) -> Option<OneTimeSecret> {

    // Removal is unconditional so a malformed stored value cannot be shown
    // again; a value that no longer parses is treated as absent.
    let stored = payload.remove(ONE_TIME_SECRET_KEY)?;
    serde_json::from_value::<OneTimeSecret>(stored).ok()
}

fn consume_flash(payload: &mut SessionPayload) -> FlashView {

    let success = payload.remove(FLASH_SUCCESS_KEY)
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    let error = payload.remove(FLASH_ERROR_KEY)
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    FlashView { success, error }
}

fn create_error_message(error: AdminClientError) -> String {

    let message = match error {
        AdminClientError::InvalidDisplayName => MESSAGE_INVALID_DISPLAY_NAME,
        AdminClientError::InvalidRedirect => MESSAGE_INVALID_REDIRECT,
        AdminClientError::ReservedPrincipal | AdminClientError::InvalidPrincipal => {
            MESSAGE_INVALID_IDENTITY
        }
        AdminClientError::Conflict => MESSAGE_CONFLICT,
        _ => MESSAGE_CREATION_FAILED,
    };

    message.to_owned()
}

fn action_success_message(action: ClientAction) -> &'static str {

    // The baseline interpolates the raw action segment; these fixed labels are
    // the only five actions ClientAction::parse accepts.
    (match action {
        ClientAction::Rotate => ROTATE_SUCCESS_MESSAGE,
        ClientAction::Enable => ENABLE_SUCCESS_MESSAGE,
        ClientAction::Disable => DISABLE_SUCCESS_MESSAGE,
        ClientAction::Revoke => REVOKE_SUCCESS_MESSAGE,
        ClientAction::Delete => DELETE_SUCCESS_MESSAGE,
    }) as _
}

fn action_error_response(error: AdminClientError) -> Response {

    match error {
        AdminClientError::ClientNotFound => {
            failure(StatusCode::NOT_FOUND, CLIENT_NOT_FOUND_MESSAGE)
        }
        _ => failure(StatusCode::SERVICE_UNAVAILABLE, MESSAGE_ACTION_FAILED),
    }
}

fn action_error_message(error: AdminClientError) -> String {

    // Only the missing-client case is exposed; every other failure is an
    // internal detail and becomes the generic action message.
    let message = match error {
        AdminClientError::ClientNotFound => CLIENT_NOT_FOUND_MESSAGE,
        _ => MESSAGE_ACTION_FAILED,
    };

    message.to_owned()
}

async fn read_create_form(headers: &HeaderMap, body: axum::body::Body) -> Result<ClientCreateForm, Response> {

    let bytes = read_form_bytes(headers, body).await?;
    let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| bad_request())?;
    let form = ClientCreateForm::from_pairs(pairs);

    Ok(form)
}

async fn read_action_form(headers: &HeaderMap, body: axum::body::Body) -> Result<ClientActionForm, Response> {

    let bytes = read_form_bytes(headers, body).await?;
    let form = serde_urlencoded::from_bytes(&bytes).map_err(|_| bad_request())?;

    Ok(form)
}

async fn read_form_bytes(headers: &HeaderMap, body: axum::body::Body) -> Result<axum::body::Bytes, Response> {

    if crate::media_type(headers) != Some(FORM_MEDIA_TYPE) {
        return Err(bad_request());
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await.map_err(|_| bad_request())?;

    Ok(bytes)
}

fn account_scopes(submitted: &[String]) -> Vec<String> {

    // Match the baseline account route exactly: read is always granted and
    // listed first, and only the terminal and offline_access scopes may be
    // added from the form. The service filters again before persisting.
    let mut scopes = vec![READ_SCOPE.to_owned()];
    for scope in submitted {
        let scope = scope.trim();
        if scope == TERMINAL_SCOPE || scope == OFFLINE_ACCESS_SCOPE {
            scopes.push(scope.to_owned());
        }
    }

    scopes
}

fn split_redirect_lines(value: &str) -> Vec<String> {

    // Baseline splits on `\r?\n`, trims each line and drops empty ones; the
    // service rejects duplicates and unsafe URIs.
    value.split('\n')
        .map(|line| line.trim_end_matches('\r').trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect()
}

fn redirect(destination: &str) -> Response {

    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(location) = HeaderValue::from_str(destination) {
        response.headers_mut().insert(header::LOCATION, location);
    }

    response
}

fn json_response<T: Serialize>(status: StatusCode, body: T) -> Response {

    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn unauthorized() -> Response {

    failure(StatusCode::UNAUTHORIZED, UNAUTHORIZED_MESSAGE)
}

fn forbidden() -> Response {

    failure(StatusCode::FORBIDDEN, FORBIDDEN_MESSAGE)
}

fn csrf_rejected() -> Response {

    failure(StatusCode::FORBIDDEN, CSRF_FAILURE_MESSAGE)
}

fn bad_request() -> Response {

    failure(StatusCode::BAD_REQUEST, INVALID_REQUEST_MESSAGE)
}

fn unavailable() -> Response {

    failure(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE_MESSAGE)
}

fn failure(status: StatusCode, message: &'static str) -> Response {

    (status, Json(serde_json::json!({"error": message}))).into_response()
}
