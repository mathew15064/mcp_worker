//! Isolated fixture HTTP actions for Worker enrollment and fleet status (owner: enrollment).
//!
//! These routers are explicit disposable fixtures. They are never registered
//! by the default application, never load environment admin credentials and
//! expose an enrollment token only through a JSON reply or a one-time browser
//! session handoff. It is stored hashed in SQLite and never logged.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::{MemorySessionStore, SessionPayload};
use crate::auth::session_security;
use crate::auth::user_login_service;
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::worker_repository::WorkerScope;
use crate::services::worker_enrollment_http_service::{
    self, EnrollmentHttpError, OnlineProbes, WorkerStatusView,
};
use crate::services::worker_lifecycle_service::IssuedEnrollment;
use crate::worker_controller::WorkerEndpoint;

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const MAX_QUERY_BYTES: usize = 8192;
const MAX_CHECK_ID_BYTES: usize = 128;
const DEFAULT_TTL_SECONDS: i64 = 600;
// The browser form flow stores the one-time token here for exactly one
// workers page render, matching the baseline `workerEnrollment` session key.
const WORKER_ENROLLMENT_KEY: &str = "workerEnrollment";
const ACCOUNT_WORKERS_PATH: &str = "/account/workers";
const ACCOUNT_WORKERS_INSTALL_PATH: &str = "/account/workers?tab=install";
const ADMIN_WORKERS_PATH: &str = "/admin/workers";
const ADMIN_WORKERS_INSTALL_PATH: &str = "/admin/workers?tab=install";

struct EnrollmentHttpContext {
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: Option<AdminIdentity>,
}

#[derive(Deserialize)]
struct EnrollmentForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    ttl_seconds: Option<String>,
    #[serde(rename = "return_to")]
    return_to: Option<String>,
}

struct ParsedEnrollmentForm {
    form: EnrollmentForm,
    header_csrf_token: Option<String>,
    browser_handoff: bool,
}

/// IssuedEnrollmentReply
///
/// @description The two verified response contracts of the issuance actions.
/// A JSON client receives the raw token once in the response body; a browser
/// form submit receives the token through the session and a redirect back to
/// the workers page. Both branches run after the same authentication, CSRF and
/// issuance checks, so the wire choice never changes authorization.
enum IssuedEnrollmentReply {
    JsonBody(serde_json::Value),
    SessionHandoff { location: &'static str },
}

struct DatabaseIdentity {
    user_id: String,
    role: String,
    session_version: i64,
}

/// account_router
///
/// @description Mount the owner-scoped fleet status and personal enrollment
/// actions over the exact disposable database shared with the Worker transport.
/// A mismatched or non-test database fails closed for every route.
pub fn account_router(
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
) -> Router {

    let context = EnrollmentHttpContext {
        shared,
        worker,
        admin: None,
    };
    let context = Arc::new(context);

    if !fixture_databases_match(&context) {
        return closed_router();
    }

    Router::new()
        .route(
            "/account/workers/connection-status",
            get(account_connection_status),
        )
        .route("/account/workers/enrollment", post(account_enrollment))
        .with_state(context)
}

/// admin_router
///
/// @description Mount the admin fleet status and unowned enrollment actions.
/// Only an explicitly configured admin identity may pass the signed session
/// check. A mismatched or non-test database fails closed for every route.
pub fn admin_router(
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: AdminIdentity,
) -> Router {

    let context = EnrollmentHttpContext {
        shared,
        worker,
        admin: Some(admin),
    };
    let context = Arc::new(context);

    if !fixture_databases_match(&context) {
        return closed_router();
    }

    Router::new()
        .route(
            "/admin/workers/connection-status",
            get(admin_connection_status),
        )
        .route("/admin/workers/enrollment", post(admin_enrollment))
        .with_state(context)
}

async fn account_connection_status(
    State(context): State<Arc<EnrollmentHttpContext>>,
    request: Request,
) -> Response {

    let mut response = match read_account_fleet(&context, request).await {
        Ok(body) => Json(body).into_response(),
        Err(response) => response,
    };
    mark_no_store(&mut response);

    response
}

async fn admin_connection_status(
    State(context): State<Arc<EnrollmentHttpContext>>,
    request: Request,
) -> Response {

    let mut response = match read_admin_fleet(&context, request).await {
        Ok(body) => Json(body).into_response(),
        Err(response) => response,
    };
    mark_no_store(&mut response);

    response
}

async fn account_enrollment(
    State(context): State<Arc<EnrollmentHttpContext>>,
    request: Request,
) -> Response {

    let mut response = match issue_account_enrollment(&context, request).await {
        Ok(IssuedEnrollmentReply::JsonBody(body)) => {
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Ok(IssuedEnrollmentReply::SessionHandoff { location }) => {
            see_other(location).into_response()
        }
        Err(response) => response,
    };
    mark_no_store(&mut response);

    response
}

async fn admin_enrollment(
    State(context): State<Arc<EnrollmentHttpContext>>,
    request: Request,
) -> Response {

    let mut response = match issue_admin_enrollment(&context, request).await {
        Ok(IssuedEnrollmentReply::JsonBody(body)) => {
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Ok(IssuedEnrollmentReply::SessionHandoff { location }) => {
            see_other(location).into_response()
        }
        Err(response) => response,
    };
    mark_no_store(&mut response);

    response
}

async fn read_account_fleet(
    context: &EnrollmentHttpContext,
    request: Request,
) -> Result<serde_json::Value, Response> {

    let session_id = signed_session_id(context, request.headers())?;
    let payload = read_session_payload(context, &session_id).await?;
    let identity = database_identity(&payload).ok_or_else(forbidden)?;
    let check_id = requested_check_id(request.uri().query())?;

    let connection = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let current = user_login_service::current_user(
        &mut connection,
        &identity.user_id,
        &identity.role,
        identity.session_version,
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(forbidden)?;
    drop(connection);

    let scope = WorkerScope::Owner(&current.id);
    let body=read_fleet_with_probe(context,&session_id,&payload,&scope,check_id.as_deref()).await?;

    Ok(body)
}

async fn read_admin_fleet(
    context: &EnrollmentHttpContext,
    request: Request,
) -> Result<serde_json::Value, Response> {

    let session_id = signed_session_id(context, request.headers())?;
    let payload = read_session_payload(context, &session_id).await?;
    let admin = context.admin.as_ref().ok_or_else(forbidden)?;
    if !admin.session_is_current(&payload) {
        return Err(forbidden());
    }
    let check_id = requested_check_id(request.uri().query())?;

    let body=read_fleet_with_probe(context,&session_id,&payload,&WorkerScope::Admin,check_id.as_deref()).await?;

    Ok(body)
}

async fn issue_account_enrollment(
    context: &EnrollmentHttpContext,
    request: Request,
) -> Result<IssuedEnrollmentReply, Response> {

    let session_id = signed_session_id(context, request.headers())?;
    let parsed = read_enrollment_form(request).await?;

    // One session lock spans CSRF verification, issuance and the optional
    // handoff write, so a concurrent logout cannot invalidate the identity
    // between the checks or resurrect a destroyed session.
    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let payload = sessions.get(&session_id, now_ms).ok_or_else(unauthorized)?;
    verify_enrollment_csrf(&payload, &parsed)?;
    let identity = database_identity(&payload).ok_or_else(forbidden)?;

    let connection = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let current = user_login_service::current_user(
        &mut connection,
        &identity.user_id,
        &identity.role,
        identity.session_version,
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(forbidden)?;
    let requested_ttl_seconds = requested_ttl_seconds(parsed.form.ttl_seconds.as_deref());
    let now = DateTime::<Utc>::from(SystemTime::now());
    // The session may have expired while waiting for the database lock.
    if sessions.get(&session_id, now.timestamp_millis()).is_none() {
        return Err(unauthorized());
    }
    // Baseline personal enrollment is limited per account (five per hour), not
    // per transport address, so distinct users on one network keep separate
    // budgets. The lock is short and does not span the database write.
    let personal_decision = {
        let mut limiter = context.shared.personal_enrollment_limiter.lock()
            .map_err(|_| unavailable())?;
        limiter.check(&current.id, Instant::now())
    };
    if !personal_decision.allowed {
        let response = personal_enrollment_limited_response(personal_decision);
        return Err(response);
    }
    let issued = worker_enrollment_http_service::issue_personal_enrollment(
        &mut connection,
        &current.id,
        requested_ttl_seconds,
        now,
    )
    .await
    .map_err(enrollment_error_response)?;
    let reply = if parsed.browser_handoff {
        // Store the one-time token only in the session that is still live
        // under the held lock, then redirect to the validated same-root page.
        let handoff_payload = payload.clone();
        store_session_enrollment(&mut sessions, &session_id, &handoff_payload, &issued)?;
        let location = account_handoff_location(parsed.form.return_to.as_deref());
        IssuedEnrollmentReply::SessionHandoff { location }
    } else {
        let body = enrollment_body(&issued);
        IssuedEnrollmentReply::JsonBody(body)
    };
    // This is the only place the raw token is materialized. Dropping the
    // zeroizing wrapper after the response or session value is built clears it.
    drop(issued);

    Ok(reply)
}

async fn issue_admin_enrollment(
    context: &EnrollmentHttpContext,
    request: Request,
) -> Result<IssuedEnrollmentReply, Response> {

    let session_id = signed_session_id(context, request.headers())?;
    let parsed = read_enrollment_form(request).await?;

    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let payload = sessions.get(&session_id, now_ms).ok_or_else(unauthorized)?;
    verify_enrollment_csrf(&payload, &parsed)?;
    let admin = context.admin.as_ref().ok_or_else(forbidden)?;
    if !admin.session_is_current(&payload) {
        return Err(forbidden());
    }

    let connection = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let requested_ttl_seconds = requested_ttl_seconds(parsed.form.ttl_seconds.as_deref());
    let now = DateTime::<Utc>::from(SystemTime::now());
    // The session may have expired while waiting for the database lock.
    if sessions.get(&session_id, now.timestamp_millis()).is_none() {
        return Err(unauthorized());
    }
    let issued = worker_enrollment_http_service::issue_admin_enrollment(
        &mut connection,
        requested_ttl_seconds,
        now,
    )
    .await
    .map_err(enrollment_error_response)?;
    let reply = if parsed.browser_handoff {
        let handoff_payload = payload.clone();
        store_session_enrollment(&mut sessions, &session_id, &handoff_payload, &issued)?;
        let location = admin_handoff_location(parsed.form.return_to.as_deref());
        IssuedEnrollmentReply::SessionHandoff { location }
    } else {
        let body = enrollment_body(&issued);
        IssuedEnrollmentReply::JsonBody(body)
    };
    drop(issued);

    Ok(reply)
}

/// store_session_enrollment
///
/// @description Write the one-time enrollment token into the browser session
/// using the same shape as the baseline `setWorkerEnrollment`: an object with
/// `token` and `expires_at`. Recheck expiry after issuance: an already committed
/// token must not revive an expired session or turn into a retryable failure.
/// The raw token is never logged.
fn store_session_enrollment(
    sessions: &mut MemorySessionStore,
    session_id: &str,
    base_payload: &SessionPayload,
    issued: &IssuedEnrollment,
) -> Result<(), Response> {

    let stored = serde_json::json!({
        "token": issued.token.as_str(),
        "expires_at": issued.expires_at,
    });
    let mut payload = base_payload.clone();
    payload.insert(WORKER_ENROLLMENT_KEY.into(), stored);
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    if sessions.get(session_id,now_ms).is_none() {
        return Ok(());
    }
    sessions.set(session_id, &payload, now_ms, None)
        .map_err(|_| unavailable())?;

    Ok(())
}

/// account_handoff_location
///
/// @description Accept only the exact baseline install-tab target, otherwise
/// fall back to the plain owner workers page. A submitted value is never used
/// as a redirect target, so an external or malformed value cannot redirect.
fn account_handoff_location(requested: Option<&str>) -> &'static str {

    (match requested {
        Some(ACCOUNT_WORKERS_INSTALL_PATH) => ACCOUNT_WORKERS_INSTALL_PATH,
        _ => ACCOUNT_WORKERS_PATH,
    }) as _
}

/// admin_handoff_location
///
/// @description Admin counterpart of `account_handoff_location`; the same
/// exact-match rule keeps an arbitrary `return_to` from becoming a redirect.
fn admin_handoff_location(requested: Option<&str>) -> &'static str {

    (match requested {
        Some(ADMIN_WORKERS_INSTALL_PATH) => ADMIN_WORKERS_INSTALL_PATH,
        _ => ADMIN_WORKERS_PATH,
    }) as _
}

/// read_fleet_with_probe
///
/// @description Probe only an enabled, connected member of the authorized
/// fleet. After the network wait recheck browser authority and fleet membership
/// before returning the measured result; no session/DB lock across Ping/Pong.
async fn read_fleet_with_probe(context:&EnrollmentHttpContext,session_id:&str,admitted:&SessionPayload,
    scope:&WorkerScope<'_>,check_id:Option<&str>) -> Result<serde_json::Value,Response> {

    let mut views=collect_fleet(context,scope,wall_time()).await?;
    let mut probe=serde_json::Value::Null;
    if let Some(id)=check_id.filter(|id|views.iter().any(|view|view.id==*id && view.enabled && view.connected)) {
        probe=context.worker.probe_connection(id,scope).await;
        probe["id"]=serde_json::json!(id);
        views=collect_fleet(context,scope,wall_time()).await?;
        if !views.iter().any(|view|view.id==id && view.enabled) {probe=serde_json::Value::Null;}
    }
    let mut sessions=context.shared.sessions.lock().await;
    let current=sessions.get(session_id,wall_time().timestamp_millis()).ok_or_else(unauthorized)?;
    for key in ["userId","role","sessionVersion","authSource","adminGeneration","passkeyId","verifiedPasskey"] {
        if current.get(key)!=admitted.get(key) {return Err(forbidden());}
    }
    let mut connection=context.shared.database.connection().ok_or_else(unavailable)?.lock().await;
    let identity=crate::services::ui_state_service::current_identity(&mut connection,&current,context.admin.as_ref())
        .await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let allowed=match scope {
        WorkerScope::Admin=>identity.role=="admin",
        WorkerScope::Owner(owner)=>identity.role=="user" && identity.id==*owner,
    };
    if !allowed || sessions.get(session_id,wall_time().timestamp_millis()).is_none() {return Err(forbidden());}
    let body=serde_json::json!({"workers":views,"probe":probe});

    Ok(body)
}

async fn collect_fleet(
    context: &EnrollmentHttpContext,
    scope: &WorkerScope<'_>,
    now: DateTime<Utc>,
) -> Result<Vec<WorkerStatusView>, Response> {

    let connection = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let member_ids = worker_enrollment_http_service::fleet_member_ids(&mut connection, scope)
        .await
        .map_err(|_| unavailable())?;
    drop(connection);

    // Probe the transport between the two database reads. Never hold the
    // database lock while waiting on the Worker transport state lock.
    let mut probes = OnlineProbes::new(now);
    for worker_id in member_ids {
        let online = context.worker.worker_online(&worker_id).await;
        if online {
            probes.record(&worker_id);
        }
    }

    let connection = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = connection.lock().await;
    let views = worker_enrollment_http_service::fleet_status(&mut connection, scope, &probes, now)
        .await
        .map_err(|_| unavailable())?;

    Ok(views)
}

async fn read_enrollment_form(request: Request) -> Result<ParsedEnrollmentForm, Response> {

    let header_csrf_token = request.headers()
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    // A browser form submit (`text/html`) receives the one-time token through
    // the session and a redirect. An explicit JSON caller, and a caller that
    // sends no Accept header at all, keeps the 201 body contract. Both are the
    // same authenticated action, so the choice only selects the response shape.
    let browser_handoff = browser_handoff_requested(request.headers());
    let (parts, body) = request.into_parts();

    if media_type(&parts.headers) != Some("application/x-www-form-urlencoded") {
        return Err(bad_request("Invalid enrollment request"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| bad_request("Invalid enrollment request"))?;
    let form: EnrollmentForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| bad_request("Invalid enrollment request"))?;
    let parsed = ParsedEnrollmentForm { form, header_csrf_token, browser_handoff };

    Ok(parsed)
}

/// browser_handoff_requested
///
/// @description Decide the response contract from the Accept header only. A
/// caller that explicitly asks for JSON, or sends no Accept header, keeps the
/// exact 201 body; `text/html`, or any other value without `application/json`,
/// selects the browser session handoff and 303.
fn browser_handoff_requested(headers: &HeaderMap) -> bool {

    let Some(accept) = headers.get(header::ACCEPT).and_then(|value| value.to_str().ok()) else {
        // No Accept at all: the existing fixture/harness JSON consumers must
        // keep the 201 body contract, so absence is treated as JSON.
        return false;
    };
    accept.contains("text/html") || !accept.contains("application/json")
}

fn verify_enrollment_csrf(
    payload: &SessionPayload,
    parsed: &ParsedEnrollmentForm,
) -> Result<(), Response> {

    let stored = payload.get("csrfToken").and_then(|value| value.as_str());
    let verified = session_security::verify_csrf(
        stored,
        parsed.form.csrf.as_deref(),
        parsed.header_csrf_token.as_deref(),
    );
    if !verified {
        return Err(forbidden());
    }

    Ok(())
}

fn database_identity(payload: &SessionPayload) -> Option<DatabaseIdentity> {

    if payload.get("authSource").and_then(|value| value.as_str()) != Some("database")
        || crate::auth::memory_session_store::unverified_passkey(payload)
    {
        return None;
    }

    let user_id = payload.get("userId").and_then(|value| value.as_str())?;
    let role = payload.get("role").and_then(|value| value.as_str())?;
    let session_version = payload.get("sessionVersion").and_then(|value| value.as_i64())?;
    let identity = DatabaseIdentity {
        user_id: user_id.to_owned(),
        role: role.to_owned(),
        session_version,
    };

    Some(identity)
}

async fn read_session_payload(
    context: &EnrollmentHttpContext,
    session_id: &str,
) -> Result<SessionPayload, Response> {

    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let payload = sessions.get(session_id, now_ms).ok_or_else(unauthorized)?;

    Ok(payload)
}

fn signed_session_id(
    context: &EnrollmentHttpContext,
    headers: &HeaderMap,
) -> Result<String, Response> {

    let cookie = oauth_consent_controller::signed_session_cookie(headers)
        .ok_or_else(unauthorized)?;
    let session_id = context.shared.signer.verify(&cookie)
        .map_err(|_| unauthorized())?;

    Ok(session_id.to_owned())
}

fn requested_check_id(query: Option<&str>) -> Result<Option<String>, Response> {

    let Some(query) = query else {
        return Ok(None);
    };
    if query.len() > MAX_QUERY_BYTES {
        return Err(bad_request("Invalid fleet query"));
    }

    let mut check_id = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key != "check" {
            continue;
        }
        if check_id.is_some() || value.len() > MAX_CHECK_ID_BYTES {
            return Err(bad_request("Invalid fleet query"));
        }
        check_id = Some(value.into_owned());
    }

    Ok(check_id)
}

fn requested_ttl_seconds(submitted: Option<&str>) -> i64 {

    let Some(submitted) = submitted else {
        return DEFAULT_TTL_SECONDS;
    };
    submitted.trim().parse::<i64>().unwrap_or(DEFAULT_TTL_SECONDS)
}

fn enrollment_body(issued: &IssuedEnrollment) -> serde_json::Value {

    let token = issued.token.as_str();
    let body = serde_json::json!({
        "enrollment": {
            "id": issued.id,
            "token": token,
            "owner_user_id": issued.owner_user_id,
            "expires_at": issued.expires_at,
        }
    });

    body
}

fn fixture_databases_match(context: &EnrollmentHttpContext) -> bool {

    let shared_is_test = context.shared.database.accepts_gateway();
    let worker_is_test = context.worker.database().accepts_gateway();
    let same_database = Arc::ptr_eq(&context.shared.database, &context.worker.shared_database());

    shared_is_test && worker_is_test && same_database
}

fn closed_router() -> Router {

    Router::new().fallback(|| async { unavailable() })
}

fn mark_no_store(response: &mut Response) {

    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// see_other
///
/// @description Build the baseline post/redirect/get response for a browser
/// form submit. `Location` is always one of the fixed same-root constants, so
/// no caller-supplied value reaches the redirect target.
fn see_other(location: &'static str) -> Response {

    let mut response = StatusCode::SEE_OTHER.into_response();
    response.headers_mut().insert(header::LOCATION, HeaderValue::from_static(location));

    response
}

fn enrollment_error_response(error: EnrollmentHttpError) -> Response {

    let (status, code, message) = match error {
        EnrollmentHttpError::EnrollmentDisabled => (
            StatusCode::FORBIDDEN,
            "PERSONAL_ENROLLMENT_DISABLED",
            "Personal Worker enrollment is disabled by the administrator.",
        ),
        EnrollmentHttpError::OwnerRequired => (
            StatusCode::BAD_REQUEST,
            "WORKER_OWNER_REQUIRED",
            "A user owner is required.",
        ),
        EnrollmentHttpError::OwnerDisabled => (
            StatusCode::FORBIDDEN,
            "WORKER_OWNER_DISABLED",
            "An active user is required for personal enrollment.",
        ),
        EnrollmentHttpError::TokenLimit => (
            StatusCode::TOO_MANY_REQUESTS,
            "WORKER_ENROLLMENT_LIMIT",
            "At most three unexpired enrollment tokens are allowed.",
        ),
        EnrollmentHttpError::WorkerLimit => (
            StatusCode::CONFLICT,
            "WORKER_PERSONAL_LIMIT",
            "At most ten personal Workers are allowed.",
        ),
        EnrollmentHttpError::InvalidTime
        | EnrollmentHttpError::Randomness
        | EnrollmentHttpError::Serialization(_)
        | EnrollmentHttpError::Database(_)
        | EnrollmentHttpError::Rollback { .. }
        | EnrollmentHttpError::Unexpected(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "WORKER_ENROLLMENT_UNAVAILABLE",
            "Enrollment is temporarily unavailable.",
        ),
    };
    failure(status, code, message)
}

fn media_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}

fn wall_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn bad_request(message: &'static str) -> Response {

    failure(StatusCode::BAD_REQUEST, "INVALID_REQUEST", message)
}

fn unauthorized() -> Response {

    failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED", "Sign in to continue.")
}

fn forbidden() -> Response {

    failure(StatusCode::FORBIDDEN, "ACCESS_DENIED", "Invalid session or CSRF token")
}

fn unavailable() -> Response {

    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_UNAVAILABLE",
        "Database unavailable",
    )
}

fn failure(status: StatusCode, code: &'static str, message: &'static str) -> Response {

    (status, Json(serde_json::json!({"error": message, "code": code}))).into_response()
}

/// personal_enrollment_limited_response
///
/// @description Answer the account-scoped personal enrollment budget with the
/// same observable contract the shared rate limiter uses: 429, `Retry-After`
/// and the standard `RateLimit-*` headers, with no stored token.
fn personal_enrollment_limited_response(decision: crate::auth::enrollment_limiter::PersonalEnrollmentDecision) -> Response {

    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": "Too many requests. Please try again later.",
            "code": "PERSONAL_ENROLLMENT_RATE_LIMITED",
        })),
    ).into_response();
    response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(decision.reset_seconds));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert("ratelimit-limit", HeaderValue::from(crate::auth::enrollment_limiter::PERSONAL_REQUESTS_PER_WINDOW));
    response.headers_mut().insert("ratelimit-remaining", HeaderValue::from(decision.remaining));
    response.headers_mut().insert("ratelimit-reset", HeaderValue::from(decision.reset_seconds));

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_enrollment_cannot_revive_an_expired_session() {

        let mut sessions = MemorySessionStore::new(None);
        let payload = SessionPayload::new();
        let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        sessions.set("expired-fixture",&payload,now_ms-1000,Some(1)).expect("expired session");
        let issued = IssuedEnrollment {
            id:"fixture-enrollment".into(),token:zeroize::Zeroizing::new("synthetic-token".into()),
            owner_user_id:Some("fixture-owner".into()),expires_at:"2026-12-07T00:00:00Z".into(),
        };
        assert!(store_session_enrollment(&mut sessions,"expired-fixture",&payload,&issued).is_ok());
        assert!(sessions.get("expired-fixture",now_ms).is_none(),"handoff must not revive expired session");
    }
}
