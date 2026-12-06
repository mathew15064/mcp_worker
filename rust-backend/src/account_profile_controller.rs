//! Isolated fixture HTTP actions for the signed-in account profile (owner: account-profile).
//!
//! Mirrors the Node baseline `/account/profile` and `/account/password` routes
//! against a disposable database and in-memory session store. It is never
//! registered by the default application.

use std::sync::Arc;
use std::time::SystemTime;

use axum::{Json, Router};
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::auth::memory_session_store::SessionPayload;
use crate::auth::{session_security, user_login_service};
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::services::account_profile_service::{self, AccountProfileError};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const CLEAR_SESSION_COOKIE: &str =
    "mcp_worker.sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax";
const ACCOUNT_FALLBACK_DESTINATION: &str = "/account/clients";
const PROFILE_UPDATED_MESSAGE: &str = "Profile updated.";
const CSRF_FAILURE_MESSAGE: &str = "Invalid or missing CSRF token. Reload the page and try again.";
const USER_ROLE: &str = "user";

#[derive(Deserialize)]
struct ProfileForm {
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(rename = "return_to")]
    return_to: Option<String>,
    // Baseline forms submit `return_to`; accept the camelCase spelling used by
    // the JSON fixture harness as well.
    #[serde(rename = "returnTo")]
    return_to_camel: Option<String>,
}

#[derive(Deserialize)]
struct PasswordForm {
    #[serde(default)]
    password: String,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

struct SessionIdentity {
    user_id: String,
    role: String,
    session_version: i64,
}

/// router
///
/// @description Mount the authenticated account profile and password actions
/// over the disposable fixture database and session store. Callers must merge
/// this router only into the isolated test application.
pub fn router(shared: Arc<FixtureConsentEndpoint>) -> Router {

    Router::new()
        .route("/account/profile", get(profile_redirect).post(update_profile))
        .route("/account/password", post(change_password))
        .with_state(shared)
}

async fn profile_redirect() -> Response {

    // The baseline GET view is a pure redirect; it has no side effects.
    match redirect(StatusCode::FOUND, ACCOUNT_FALLBACK_DESTINATION) {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn update_profile(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match handle_update_profile(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn change_password(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match handle_change_password(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn handle_update_profile(
    context: &FixtureConsentEndpoint,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let cookie = oauth_consent_controller::signed_session_cookie(&parts.headers)
        .ok_or_else(unauthorized)?;
    let session_id = context.signer.verify(&cookie).map_err(|_| unauthorized())?;

    // Parse the bounded form BEFORE taking any lock, so a slow body never
    // blocks the session store or the single SQLite writer.
    if media_type(&parts.headers) != Some(FORM_MEDIA_TYPE) {
        return Err(bad_request("Invalid profile request"));
    }
    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| bad_request("Invalid profile request"))?;
    let form: ProfileForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| bad_request("Invalid profile request"))?;

    let now = DateTime::<Utc>::from(SystemTime::now());
    let now_ms = now.timestamp_millis();

    // Admission: read the live session, require a database-user identity and
    // check CSRF, then freeze the exact snapshot for the write boundary.
    let admission = {
        let mut sessions = context.sessions.lock().await;
        let payload = sessions.get(session_id, now_ms).ok_or_else(unauthorized)?;
        session_identity(&payload)?;
        check_csrf(&payload, form.csrf.as_deref(), &parts.headers)?;
        SessionMutationAdmission::capture(session_id, &payload)
    };

    // Write boundary: re-read the session under a held sessions lock, then take
    // the database lock and write while both are held. A logout or replacement
    // after admission is refused with the existing status contract.
    let mut guard = match mutation_boundary_service::begin_session_mutation(
        &context.sessions, &admission,
    ).await {
        Ok(guard) => guard,
        Err(error) => return Err(account_boundary_failure(error)),
    };
    let identity = session_identity(guard.payload())?;

    let connection = context.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let user = user_login_service::current_user(
        &mut connection, &identity.user_id, &identity.role, identity.session_version,
    ).await.map_err(|_| unavailable())?;
    if user.is_none() {
        return Err(unauthorized());
    }

    guard.ensure_live().map_err(account_boundary_failure)?;
    match account_profile_service::update_profile(
        &mut connection, &identity.user_id, &form.display_name, &form.email, now,
    ).await {
        Ok(updated) => {
            let payload = guard.payload_mut();
            payload.insert("username".into(), Value::String(updated.username));
            let display_name = updated.display_name.unwrap_or_default();
            payload.insert("displayName".into(), Value::String(display_name));
            payload.insert("flashSuccess".into(), Value::String(PROFILE_UPDATED_MESSAGE.into()));
            match guard.commit_payload() {
                Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
                Err(_) => return Err(unavailable()),
            }

            let requested_return_to = form.return_to.as_deref().or(form.return_to_camel.as_deref());
            let destination = account_return_to(requested_return_to);
            let response = redirect(StatusCode::SEE_OTHER, &destination)?;
            Ok(response)
        }
        Err(error) => {
            let (status, message) = profile_error(error);
            // Keep the baseline flash for the next account page render even
            // though this fixture answers the action itself with a status.
            let payload = guard.payload_mut();
            payload.insert("flashError".into(), Value::String(message.into()));
            match guard.commit_payload() {
                Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
                Err(_) => return Err(unavailable()),
            }

            Err(failure(status, message))
        }
    }
}

async fn handle_change_password(
    context: &FixtureConsentEndpoint,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let cookie = oauth_consent_controller::signed_session_cookie(&parts.headers)
        .ok_or_else(unauthorized)?;
    let session_id = context.signer.verify(&cookie).map_err(|_| unauthorized())?;

    // Parse the bounded form BEFORE taking any lock.
    if media_type(&parts.headers) != Some(FORM_MEDIA_TYPE) {
        return Err(bad_request("Invalid password request"));
    }
    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| bad_request("Invalid password request"))?;
    let form: PasswordForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| bad_request("Invalid password request"))?;

    let now = DateTime::<Utc>::from(SystemTime::now());
    let now_ms = now.timestamp_millis();

    // Admission: session, database-user identity and CSRF, then freeze.
    let admission = {
        let mut sessions = context.sessions.lock().await;
        let payload = sessions.get(session_id, now_ms).ok_or_else(unauthorized)?;
        session_identity(&payload)?;
        check_csrf(&payload, form.csrf.as_deref(), &parts.headers)?;
        SessionMutationAdmission::capture(session_id, &payload)
    };

    let mut guard = match mutation_boundary_service::begin_session_mutation(
        &context.sessions, &admission,
    ).await {
        Ok(guard) => guard,
        Err(error) => return Err(account_boundary_failure(error)),
    };
    let identity = session_identity(guard.payload())?;
    let password = Zeroizing::new(form.password);

    let connection = context.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let user = user_login_service::current_user(
        &mut connection, &identity.user_id, &identity.role, identity.session_version,
    ).await.map_err(|_| unavailable())?;
    if user.is_none() {
        return Err(unauthorized());
    }

    guard.ensure_live().map_err(account_boundary_failure)?;
    match account_profile_service::change_password(
        &mut connection, &identity.user_id, &password, now,
    ).await {
        Ok(()) => {
            // A password change invalidates every existing session and token.
            guard.destroy();
            let mut response = redirect(StatusCode::SEE_OTHER, "/login")?;
            response.headers_mut().insert(
                header::SET_COOKIE, HeaderValue::from_static(CLEAR_SESSION_COOKIE),
            );

            Ok(response)
        }
        Err(error) => {
            let (status, message) = password_error(error);
            // Match the profile path: a flash-write failure is surfaced rather
            // than silently swallowed, so the caller never sees a success-shaped
            // session with a lost error message.
            let payload = guard.payload_mut();
            payload.insert("flashError".into(), Value::String(message.into()));
            match guard.commit_payload() {
                Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
                Err(_) => return Err(unavailable()),
            }

            Err(failure(status, message))
        }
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

    let stored = payload.get("csrfToken").and_then(Value::as_str);
    let header_token = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());

    if !session_security::verify_csrf(stored, body_token, header_token) {
        return Err(csrf_rejected());
    }

    Ok(())
}

// Preserve the baseline account return path: only a local `/account/...` path
// other than the password form is honored; every other value falls back.
fn account_return_to(requested: Option<&str>) -> String {

    let value = requested.unwrap_or("");

    if !value.starts_with("/account/")
        || value.starts_with("//")
        || value.contains('\\')
        || value == "/account/password"
    {
        return ACCOUNT_FALLBACK_DESTINATION.to_owned();
    }

    let Ok(base) = Url::parse("http://localhost") else {
        return ACCOUNT_FALLBACK_DESTINATION.to_owned();
    };
    let Ok(target) = base.join(value) else {
        return ACCOUNT_FALLBACK_DESTINATION.to_owned();
    };
    if target.origin() != base.origin() || !target.path().starts_with("/account/") {
        return ACCOUNT_FALLBACK_DESTINATION.to_owned();
    }

    let mut destination = target.path().to_owned();
    if let Some(query) = target.query() {
        destination.push('?');
        destination.push_str(query);
    }

    destination
}

fn profile_error(error: AccountProfileError) -> (StatusCode, &'static str) {

    match error {
        AccountProfileError::InvalidDisplayName => (
            StatusCode::BAD_REQUEST,
            "Display name is required and must be at most 120 characters.",
        ),
        AccountProfileError::InvalidEmail => (
            StatusCode::BAD_REQUEST,
            "A valid email address is required.",
        ),
        AccountProfileError::EmailInUse => (StatusCode::CONFLICT, "Email is already in use."),
        AccountProfileError::UserNotFound => (StatusCode::NOT_FOUND, "User not found."),
        AccountProfileError::WeakPassword => (
            StatusCode::BAD_REQUEST,
            "Password must be between 10 and 256 characters.",
        ),
        AccountProfileError::Password(_)
        | AccountProfileError::Database(_)
        | AccountProfileError::Rollback { .. } => (StatusCode::SERVICE_UNAVAILABLE, "Request failed"),
    }
}

fn password_error(error: AccountProfileError) -> (StatusCode, &'static str) {

    match error {
        AccountProfileError::WeakPassword => (
            StatusCode::BAD_REQUEST,
            "Password must be between 10 and 256 characters.",
        ),
        AccountProfileError::UserNotFound => (StatusCode::NOT_FOUND, "User not found."),
        AccountProfileError::InvalidDisplayName
        | AccountProfileError::InvalidEmail
        | AccountProfileError::EmailInUse
        | AccountProfileError::Password(_)
        | AccountProfileError::Database(_)
        | AccountProfileError::Rollback { .. } => (StatusCode::SERVICE_UNAVAILABLE, "Request failed"),
    }
}

fn media_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}

fn redirect(status: StatusCode, destination: &str) -> Result<Response, Response> {

    let location = HeaderValue::from_str(destination).map_err(|_| unavailable())?;
    let mut response = status.into_response();
    response.headers_mut().insert(header::LOCATION, location);

    Ok(response)
}

/// account_boundary_failure
///
/// @description Map a write-boundary failure to the status contract these
/// account actions already use: a destroyed session is 401; a replaced entry
/// is 403; a store failure is 503. No flash is written on failure.
fn account_boundary_failure(error: MutationBoundaryError) -> Response {

    match error {
        MutationBoundaryError::SessionGone => unauthorized(),
        MutationBoundaryError::SessionChanged => forbidden(),
        MutationBoundaryError::StoreFailed => unavailable(),
    }
}

fn unauthorized() -> Response {

    failure(StatusCode::UNAUTHORIZED, "Authentication required")
}

fn forbidden() -> Response {

    failure(StatusCode::FORBIDDEN, "Invalid session")
}

// Baseline CSRF middleware answers 403 with this exact message. The fixture
// keeps the JSON envelope for the harness but must match the text.
fn csrf_rejected() -> Response {

    failure(StatusCode::FORBIDDEN, CSRF_FAILURE_MESSAGE)
}

fn unavailable() -> Response {

    failure(StatusCode::SERVICE_UNAVAILABLE, "Account action unavailable")
}

fn bad_request(message: &'static str) -> Response {

    failure(StatusCode::BAD_REQUEST, message)
}

fn failure(status: StatusCode, message: &'static str) -> Response {

    (status, Json(serde_json::json!({"error": message}))).into_response()
}
