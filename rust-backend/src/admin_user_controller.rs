//! Isolated fixture HTTP actions for admin user administration (owner: admin-users).
//!
//! Every action requires a signed server-side session whose payload is a
//! current configured admin, and every form POST additionally requires the
//! session CSRF token. Responses use status codes for failures and a 303
//! redirect plus session flash on success, matching the baseline admin flow.
//! This router is never registered by the default application.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::SessionPayload;
use crate::auth::session_security;
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::services::admin_user_service::{
    self, ActionResult, CreateUserError, CreateUserInput, PolicyError, UserActionError,
};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission, SessionMutationGuard,
};

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const ADMIN_USERS_LOCATION: &str = "/admin/users";
const CSRF_FIELD_NAME: &str = "_csrf";
const CSRF_HEADER_NAME: &str = "x-csrf-token";
const MESSAGE_REQUEST_FAILED: &str = "Request failed.";

struct AdminUserContext {
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

struct AdminSession {
    session_id: String,
    csrf_token: Option<String>,
    // The exact admitted payload, kept so the write boundary can re-read the
    // live entry and require it to be unchanged.
    payload: SessionPayload,
}

impl AdminSession {

    fn admission(&self) -> SessionMutationAdmission {

        SessionMutationAdmission::capture(&self.session_id, &self.payload)
    }
}

/// router
///
/// @description Mount the complete admin user-administration surface against
/// one explicitly supplied disposable context. No default application wiring.
pub fn router(shared: Arc<FixtureConsentEndpoint>, admin: AdminIdentity) -> Router {

    let context = Arc::new(AdminUserContext { shared, admin });

    Router::new()
        .route("/admin/users", get(list_users).post(create_user))
        .route("/admin/registration", post(set_registration_policy))
        .route("/admin/personal-enrollment", post(set_personal_enrollment_policy))
        .route("/admin/users/{user_id}/{action_name}", post(apply_user_action))
        .with_state(context)
}

async fn list_users(
    State(context): State<Arc<AdminUserContext>>,
    request: Request,
) -> Response {

    match list_users_response(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn create_user(
    State(context): State<Arc<AdminUserContext>>,
    request: Request,
) -> Response {

    match create_user_response(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn set_registration_policy(
    State(context): State<Arc<AdminUserContext>>,
    request: Request,
) -> Response {

    policy_response(
        &context, request, admin_user_service::REGISTRATION_POLICY_KEY,
        "Registration policy updated.",
    ).await
}

async fn set_personal_enrollment_policy(
    State(context): State<Arc<AdminUserContext>>,
    request: Request,
) -> Response {

    policy_response(
        &context, request, admin_user_service::PERSONAL_ENROLLMENT_POLICY_KEY,
        "Personal Worker enrollment policy updated.",
    ).await
}

async fn apply_user_action(
    State(context): State<Arc<AdminUserContext>>,
    Path((user_id, action_name)): Path<(String, String)>,
    request: Request,
) -> Response {

    match apply_user_action_response(&context, request, &user_id, &action_name).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn list_users_response(
    context: &AdminUserContext,
    request: Request,
) -> Result<Response, Response> {

    let (parts, _body) = request.into_parts();
    require_admin_session(context, &parts.headers).await?;

    let connection = database_connection(context)?;
    let mut connection = connection.lock().await;
    let users = admin_user_service::list_users(&mut connection)
        .await
        .map_err(|_| internal_error())?;
    drop(connection);

    let body = json!({ "users": users });
    let response = json_response(StatusCode::OK, body);

    Ok(response)
}

async fn create_user_response(
    context: &AdminUserContext,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let admin_session = require_admin_session(context, &parts.headers).await?;
    let fields = read_post_form(&admin_session, &parts.headers, body).await?;

    let username = single_field(&fields, "username").map_err(|_| invalid_form_error())?;
    let email = single_field(&fields, "email").map_err(|_| invalid_form_error())?;
    let display_name = single_field(&fields, "display_name").map_err(|_| invalid_form_error())?;
    let password = single_field(&fields, "password").map_err(|_| invalid_form_error())?;

    let input = CreateUserInput {
        username: username.as_deref().unwrap_or(""),
        email: email.as_deref().unwrap_or(""),
        display_name: display_name.as_deref().unwrap_or(""),
        password: password.as_deref().unwrap_or(""),
    };

    let connection = database_connection(context)?;
    let now = current_time();
    // Re-read the live session under a held sessions lock before the database
    // write, so a logout or replacement after admission is refused.
    let mut guard = begin_admin_write(context, &admin_session).await?;
    let mut connection = connection.lock().await;
    guard.ensure_live().map_err(boundary_failure)?;
    let create_result = admin_user_service::create_user(&mut connection, &input, now).await;
    drop(connection);

    if let Err(error) = create_result {
        let response = create_user_error_response(&mut guard, error);
        return Err(response);
    }

    match guard.record_flash(Some("Active user created."), None) {
        Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
        Err(_) => return Err(internal_error()),
    }

    let response = redirect_to_users();

    Ok(response)
}

async fn apply_user_action_response(
    context: &AdminUserContext,
    request: Request,
    user_id: &str,
    action_name: &str,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let admin_session = require_admin_session(context, &parts.headers).await?;
    let fields = read_post_form(&admin_session, &parts.headers, body).await?;

    let password = single_field(&fields, "password").map_err(|_| invalid_form_error())?;

    let connection = database_connection(context)?;
    let now = current_time();
    // Hold the sessions lock across the write and the flash update so the
    // admitted session cannot be destroyed or replaced in between.
    let mut guard = begin_admin_write(context, &admin_session).await?;
    let mut connection = connection.lock().await;
    guard.ensure_live().map_err(boundary_failure)?;
    let action_result = admin_user_service::apply_user_action(
        &mut connection, user_id, action_name, password.as_deref(), now,
    ).await;
    drop(connection);

    let outcome = match action_result {
        Ok(outcome) => outcome,
        Err(error) => {
            let response = user_action_error_response(&mut guard, error);
            return Err(response);
        }
    };

    match outcome {
        ActionResult::Completed => {
            match guard.record_flash(Some("User action completed."), None) {
                Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
                Err(_) => return Err(internal_error()),
            }
            let response = redirect_to_users();
            Ok(response)
        }
        ActionResult::PersonalEnrollmentLimitReset => {
            // The service already confirmed the target is an active user role
            // before returning this outcome. Clear the real account budget the
            // issuance route consumes; the reset is a no-op for an untracked
            // account, matching the baseline `store.resetKey`.
            {
                let mut limiter = context.shared.personal_enrollment_limiter.lock()
                    .map_err(|_| internal_error())?;
                limiter.reset(user_id);
            }
            match guard.record_flash(Some("Personal enrollment limit reset for this user."), None) {
                Ok(()) | Err(MutationBoundaryError::SessionGone) => {}
                Err(_) => return Err(internal_error()),
            }
            let response = redirect_to_users();
            Ok(response)
        }
    }
}

async fn policy_response(
    context: &AdminUserContext,
    request: Request,
    policy_key: &str,
    success_message: &str,
) -> Response {

    let (admin_session, enabled) = match read_policy_request(context, request).await {
        Ok(admin_session_and_flag) => admin_session_and_flag,
        Err(response) => return response,
    };

    let connection = match database_connection(context) {
        Ok(connection) => connection,
        Err(response) => return response,
    };
    let now = current_time();
    let mut guard = match begin_admin_write(context, &admin_session).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let mut connection = connection.lock().await;
    if let Err(error) = guard.ensure_live() {
        return boundary_failure(error);
    }
    let write_result = admin_user_service::set_boolean_policy(
        &mut connection, policy_key, enabled, now,
    ).await;
    drop(connection);

    if let Err(error) = write_result {
        return policy_error_response(&mut guard, error);
    }

    match guard.record_flash(Some(success_message), None) {
        Ok(()) | Err(MutationBoundaryError::SessionGone) => redirect_to_users(),
        Err(_) => internal_error(),
    }
}

async fn read_policy_request(
    context: &AdminUserContext,
    request: Request,
) -> Result<(AdminSession, bool), Response> {

    let (parts, body) = request.into_parts();
    let admin_session = require_admin_session(context, &parts.headers).await?;
    let fields = read_post_form(&admin_session, &parts.headers, body).await?;

    // Baseline formFlag: only the exact string "true" enables the policy.
    let enabled_value = single_field(&fields, "enabled").map_err(|_| invalid_form_error())?;
    let enabled = enabled_value.as_deref() == Some("true");

    let action = (admin_session, enabled);

    Ok(action)
}

/// require_admin_session
///
/// @description Resolve the signed cookie and require a current configured
/// admin session. A missing, unsigned or expired cookie is unauthenticated
/// (401); a valid live session belonging to a non-admin is forbidden (403).
async fn require_admin_session(
    context: &AdminUserContext,
    headers: &HeaderMap,
) -> Result<AdminSession, Response> {

    let cookie = oauth_consent_controller::signed_session_cookie(headers)
        .ok_or_else(unauthorized)?;
    let session_id = context.shared.signer.verify(&cookie)
        .map_err(|_| unauthorized())?;

    let now_ms = current_time_millis();
    let mut sessions = context.shared.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms).ok_or_else(unauthorized)?;

    if !context.admin.session_is_current(&payload) {
        return Err(forbidden());
    }

    let csrf_token = payload.get("csrfToken")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let admin_session = AdminSession {
        session_id: session_id.to_owned(),
        csrf_token,
        payload,
    };

    Ok(admin_session)
}

/// read_post_form
///
/// @description Enforce the form POST contract before any database work:
/// exact form media type, bounded body, and a valid session CSRF token taken
/// from the `_csrf` field or the `x-csrf-token` header.
async fn read_post_form(
    admin_session: &AdminSession,
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<Vec<(String, String)>, Response> {

    if content_type(headers) != Some(FORM_MEDIA_TYPE) {
        return Err(bad_request("Expected a form-encoded request."));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES)
        .await
        .map_err(|_| bad_request("Request body is too large."))?;
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&bytes)
        .into_owned()
        .collect();

    let submitted_csrf = csrf_from_form(&fields);
    let header_csrf = headers.get(CSRF_HEADER_NAME)
        .and_then(|value| value.to_str().ok());
    let stored_csrf = admin_session.csrf_token.as_deref();

    if !session_security::verify_csrf(stored_csrf, submitted_csrf.as_deref(), header_csrf) {
        return Err(forbidden());
    }

    Ok(fields)
}

fn csrf_from_form(fields: &[(String, String)]) -> Option<String> {

    let mut submitted = None;
    for (name, value) in fields {
        if name != CSRF_FIELD_NAME {
            continue;
        }

        // The baseline turns repeated fields into an array, which is not a
        // string token. Treat a duplicate as an invalid (but not absent) token.
        if submitted.is_some() {
            return Some(String::new());
        }

        submitted = Some(value.clone());
    }

    submitted
}

fn single_field(
    fields: &[(String, String)],
    field_name: &str,
) -> Result<Option<String>, ()> {

    let mut found = None;
    for (name, value) in fields {
        if name != field_name {
            continue;
        }

        // Repeated values are a non-scalar form value; the baseline rejects
        // them instead of silently taking the first or last occurrence.
        if found.is_some() {
            return Err(());
        }

        found = Some(value.clone());
    }

    Ok(found)
}

fn content_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
}

fn database_connection(
    context: &AdminUserContext,
) -> Result<&tokio::sync::Mutex<laravel::db::sqlx::SqliteConnection>, Response> {

    // The runtime only exposes a connection for an operational TestSqlite or
    // FixtureReady database. Unconfigured and Degraded states yield 503.
    let connection = context.shared.database.connection().ok_or_else(unavailable)?;

    Ok(connection)
}

/// begin_admin_write
///
/// @description Re-read the live session immediately before a mutating write
/// and hold the sessions lock until the caller finishes the database write and
/// the flash update. A destroyed session maps to the existing 401 contract; a
/// replaced entry or a stale admin generation maps to the existing 403 one.
async fn begin_admin_write<'a>(
    context: &'a AdminUserContext,
    admin_session: &AdminSession,
) -> Result<SessionMutationGuard<'a>, Response> {

    let admission = admin_session.admission();
    let guard = match mutation_boundary_service::begin_admin_mutation(
        &context.shared.sessions, &context.admin, &admission,
    ).await {
        Ok(guard) => guard,
        Err(error) => {
            let response = boundary_failure(error);
            return Err(response);
        }
    };

    Ok(guard)
}

fn boundary_failure(error: MutationBoundaryError) -> Response {

    match error {
        MutationBoundaryError::SessionGone => unauthorized(),
        MutationBoundaryError::SessionChanged => forbidden(),
        MutationBoundaryError::StoreFailed => internal_error(),
    }
}

fn create_user_error_response(
    guard: &mut SessionMutationGuard<'_>,
    error: CreateUserError,
) -> Response {

    let (status, message) = map_create_user_error(&error);

    // A flash write can only fail if the validated session vanished between
    // the boundary recheck and this call, which the held lock prevents. Ignore
    // the result so the business error is still reported.
    if message != MESSAGE_REQUEST_FAILED {
        let _ = guard.record_flash(None, Some(message));
    }

    let body = json!({ "error": message });
    json_response(status, body)
}

fn user_action_error_response(
    guard: &mut SessionMutationGuard<'_>,
    error: UserActionError,
) -> Response {

    let (status, message) = map_user_action_error(&error);

    if message != MESSAGE_REQUEST_FAILED {
        let _ = guard.record_flash(None, Some(message));
    }

    let mut body = json!({ "error": message });
    if matches!(error, UserActionError::UnknownAction) {
        body["code"] = Value::String("UNKNOWN_USER_ACTION".to_owned());
    }

    json_response(status, body)
}

fn policy_error_response(
    guard: &mut SessionMutationGuard<'_>,
    error: PolicyError,
) -> Response {

    let message = error.message();
    if message != MESSAGE_REQUEST_FAILED {
        let _ = guard.record_flash(None, Some(message));
    }

    let body = json!({ "error": message });
    json_response(StatusCode::INTERNAL_SERVER_ERROR, body)
}

fn map_create_user_error(error: &CreateUserError) -> (StatusCode, &'static str) {

    match error {
        CreateUserError::InvalidUsername
        | CreateUserError::InvalidDisplayName
        | CreateUserError::InvalidEmail
        | CreateUserError::WeakPassword => (StatusCode::BAD_REQUEST, error.message()),
        CreateUserError::AlreadyExists => (StatusCode::CONFLICT, error.message()),
        CreateUserError::PasswordHash(_)
        | CreateUserError::Database(_)
        | CreateUserError::Rollback { .. } => (StatusCode::INTERNAL_SERVER_ERROR, MESSAGE_REQUEST_FAILED),
    }
}

fn map_user_action_error(error: &UserActionError) -> (StatusCode, &'static str) {

    match error {
        UserActionError::UnknownAction
        | UserActionError::UserNotFound => (StatusCode::NOT_FOUND, error.message()),
        UserActionError::WeakPassword => (StatusCode::BAD_REQUEST, error.message()),
        UserActionError::PasswordHash(_)
        | UserActionError::TokenRevocation(_)
        | UserActionError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, MESSAGE_REQUEST_FAILED),
    }
}

fn redirect_to_users() -> Response {

    let mut response = StatusCode::SEE_OTHER.into_response();
    response.headers_mut().insert(header::LOCATION, HeaderValue::from_static(ADMIN_USERS_LOCATION));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn json_response(status: StatusCode, body: Value) -> Response {

    let mut response = (status, axum::Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn unauthorized() -> Response {

    json_response(StatusCode::UNAUTHORIZED, json!({ "error": "Authentication required." }))
}

fn forbidden() -> Response {

    json_response(StatusCode::FORBIDDEN, json!({ "error": "Access denied." }))
}

fn bad_request(message: &'static str) -> Response {

    json_response(StatusCode::BAD_REQUEST, json!({ "error": message }))
}

fn invalid_form_error() -> Response {

    json_response(StatusCode::BAD_REQUEST, json!({ "error": "Invalid form field." }))
}

fn internal_error() -> Response {

    json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": MESSAGE_REQUEST_FAILED }))
}

fn unavailable() -> Response {

    json_response(StatusCode::SERVICE_UNAVAILABLE, json!({ "error": "Database is unavailable." }))
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn current_time_millis() -> i64 {

    let now = current_time();
    now.timestamp_millis()
}
