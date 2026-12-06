//! Isolated fixture public registration routes (owner: registration).
//!
//! Mirrors the baseline `GET /register`, `POST /register` and
//! `GET /registration-pending` browser flow against a disposable database and
//! the shared in-memory session store. Every response is `Cache-Control:
//! no-store`. This router is never registered by the default application.
//!
//! Turnstile divergence: this fixture has no live provider verifier and never
//! performs provider network calls. When `turnstile.enabled` is configured,
//! POST /register fails closed with a typed `CHALLENGE_UNAVAILABLE` and creates
//! no user, instead of verifying a real browser token. The page metadata still
//! reports the fixture challenge as disabled because there is no widget.

use std::sync::Arc;

use tokio::sync::Mutex;
use std::time::SystemTime;

use axum::Json;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use crate::auth::memory_session_store::MemorySessionStore;
use crate::auth::{rate_limiter, session_security};
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::services::admin_user_service::CreateUserInput;
use crate::services::{admin_settings_service,ui_state_service};
use crate::services::registration_service::{self, RegistrationError};

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const SESSION_AGE_SECONDS: u64 = 24 * 60 * 60;
const CSRF_FIELD_NAME: &str = "_csrf";
const CSRF_HEADER_NAME: &str = "x-csrf-token";
const REGISTRATION_PENDING_PATH: &str = "/registration-pending";
const CHALLENGE_UNAVAILABLE_CODE: &str = "CHALLENGE_UNAVAILABLE";
const REGISTRATION_CLOSED_MESSAGE: &str = "Registration is closed.";
const REGISTRATION_UNAVAILABLE_MESSAGE: &str = "Registration is unavailable.";
const INVALID_FORM_MESSAGE: &str = "Invalid form field.";
const REQUEST_TOO_LARGE_MESSAGE: &str = "Request body is too large.";
const FORM_REQUIRED_MESSAGE: &str = "Expected a form-encoded request.";

struct RegistrationSession {
    csrf_token: Option<String>,
    new_cookie: Option<HeaderValue>,
}

/// router
///
/// @description Mount the public registration surface over one explicitly
/// supplied disposable context. No default application wiring.
pub fn router(shared: Arc<FixtureConsentEndpoint>) -> Router {

    // The baseline applies a dedicated five-per-hour sign-up limiter to the
    // POST only. It is independent from OAuth dynamic client registration.
    let limiter = Arc::new(Mutex::new(rate_limiter::RateLimiter::signup()));
    // The baseline limiter guards the POST only. Applying it to the whole
    // method router would also charge the public GET page against the hourly
    // sign-up budget.
    let register_post = axum::routing::post(register_user)
        .layer(axum::middleware::from_fn_with_state(limiter, rate_limiter::enforce));
    let register_route = get(register_page).merge(register_post);
    Router::new()
        .route("/register", register_route)
        .route("/registration-pending", get(registration_pending))
        .with_state(shared)
}

async fn register_page(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match register_page_response(&context, request.headers()).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn register_user(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match register_user_response(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn registration_pending(State(context):State<Arc<FixtureConsentEndpoint>>,headers:HeaderMap) -> Response {

    let mut response=if crate::legacy_auth_html::requested(&context.database,&headers) {
        axum::response::Html(crate::legacy_auth_html::pending()).into_response()
    } else {
        Json(json!({"status":"pending"})).into_response()
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn register_page_response(
    context: &FixtureConsentEndpoint,
    headers: &HeaderMap,
) -> Result<Response, Response> {

    let connection = context.database.connection().ok_or_else(registration_unavailable)?;
    let now_ms = current_time_millis();

    // Fixture lock order is sessions then database for browser handlers.
    let mut sessions = context.sessions.lock().await;
    let session = resolve_registration_session(context, &mut sessions, headers, now_ms).await?;
    let Some(csrf_token) = session.csrf_token else {
        return Err(registration_unavailable());
    };

    let (open,turnstile) = {
        let mut connection = connection.lock().await;
        let open = registration_service::registration_open(&mut connection).await.map_err(map_registration_error)?;
        let turnstile = if let Some(key) = context.application_key.as_deref() {
            let issuer = admin_settings_service::runtime_public_base(&mut connection,&context.issuer).await
                .map_err(|_| registration_unavailable())?;
            ui_state_service::public_challenge(&mut connection,Some(key),&issuer).await
                .map_err(|_| registration_unavailable())?
        } else { json!({"enabled":false,"siteKey":""}) };
        (open,turnstile)
    };
    let body = json!({
        "open":open,
        "csrfToken":csrf_token,
        "turnstile":turnstile,
    });
    let mut response=if crate::legacy_auth_html::requested(&context.database,headers) {
        axum::response::Html(crate::legacy_auth_html::register(&csrf_token,open,&turnstile,"")).into_response()
    } else {
        Json(body).into_response()
    };
    if let Some(cookie) = session.new_cookie {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }

    Ok(response)
}

async fn register_user_response(
    context: &FixtureConsentEndpoint,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let connection = context.database.connection().ok_or_else(registration_closed)?;

    // Baseline checks the open policy before any user creation. Reading the
    // policy and writing the user are separate operations; the baseline has
    // the same narrow policy-change window.
    let open = {
        let mut connection = connection.lock().await;
        registration_service::registration_open(&mut connection)
            .await.map_err(map_registration_error)?
    };
    if !open {
        return Err(registration_closed());
    }

    if content_type(&parts.headers) != Some(FORM_MEDIA_TYPE) {
        return Err(bad_request(FORM_REQUIRED_MESSAGE));
    }

    let wants_json = accepts_json(&parts.headers);
    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| bad_request(REQUEST_TOO_LARGE_MESSAGE))?;
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&bytes)
        .into_owned()
        .collect();

    let now = current_time();
    let now_ms = now.timestamp_millis();

    // Hold the session lock until the write finishes so a concurrent logout
    // cannot destroy the session between the CSRF check and the insert.
    let mut sessions = context.sessions.lock().await;
    let session = resolve_registration_session(context, &mut sessions, &parts.headers, now_ms).await?;

    let submitted_csrf = csrf_from_form(&fields);
    let header_csrf = parts.headers.get(CSRF_HEADER_NAME)
        .and_then(|value| value.to_str().ok());
    if !session_security::verify_csrf(
        session.csrf_token.as_deref(), submitted_csrf.as_deref(), header_csrf,
    ) {
        let mut response = forbidden();
        attach_new_cookie(&mut response, session.new_cookie);
        return Err(response);
    }

    let username = single_field(&fields, "username").map_err(|_| invalid_form())?;
    let email = single_field(&fields, "email").map_err(|_| invalid_form())?;
    let display_name = single_field(&fields, "display_name").map_err(|_| invalid_form())?;
    let password = single_field(&fields, "password").map_err(|_| invalid_form())?;

    let input = CreateUserInput {
        username: username.as_deref().unwrap_or(""),
        email: email.as_deref().unwrap_or(""),
        display_name: display_name.as_deref().unwrap_or(""),
        password: password.as_deref().unwrap_or(""),
    };

    let database = connection;
    let mut connection = database.lock().await;
    if let Some(key) = context.application_key.as_deref() {
        let challenge = admin_settings_service::browser_challenge(&mut connection).await.map_err(|_| registration_unavailable())?;
        if let Some(challenge) = challenge {
            let cookie = oauth_consent_controller::signed_session_cookie(&parts.headers).ok_or_else(forbidden)?;
            let session_id = context.signer.verify(&cookie).map_err(|_| forbidden())?;
            let payload = sessions.get(session_id,current_time_millis()).ok_or_else(forbidden)?;
            let issuer = admin_settings_service::runtime_public_base(&mut connection,&context.issuer).await
                .map_err(|_| registration_unavailable())?;
            let verifier = challenge.verifier(key,&issuer).map_err(|_| registration_unavailable())?;
            let token = zeroize::Zeroizing::new(single_field(&fields,"cf-turnstile-response").map_err(|_| invalid_form())?.unwrap_or_default());
            drop(connection);
            drop(sessions);
            let success = verifier.verify(&token,crate::auth::turnstile_service::Purpose::Register).await.is_ok();
            sessions = context.sessions.lock().await;
            if sessions.get(session_id,current_time_millis()).as_ref()!=Some(&payload) {
                return Err(forbidden());
            }
            connection = database.lock().await;
            let current = admin_settings_service::browser_challenge(&mut connection).await.map_err(|_| registration_unavailable())?;
            let current_issuer = admin_settings_service::runtime_public_base(&mut connection,&context.issuer).await
                .map_err(|_| registration_unavailable())?;
            if current.as_ref()!=Some(&challenge) || current_issuer!=issuer {
                return Err(forbidden());
            }
            admin_settings_service::record_turnstile_attempt(&mut connection,success,None,current_time()).await
                .map_err(|_| registration_unavailable())?;
            if !success {
                return Err(bad_request("Cloudflare Turnstile verification failed. Please retry the challenge."));
            }
            if !registration_service::registration_open(&mut connection).await.map_err(map_registration_error)? {
                return Err(registration_closed());
            }
        }
    } else {
        registration_service::ensure_challenge_available(&mut connection).await.map_err(map_registration_error)?;
    }
    let create_result = registration_service::create_pending_user(&mut connection,&input,current_time()).await;

    if let Err(error) = create_result {
        return Err(map_registration_error(error));
    }

    let response = if wants_json {
        let body = json!({ "redirectTo": REGISTRATION_PENDING_PATH });
        json_response(StatusCode::CREATED, body)
    } else {
        redirect(StatusCode::SEE_OTHER, REGISTRATION_PENDING_PATH)?
    };

    Ok(response)
}

/// resolve_registration_session
///
/// @description Return the CSRF token of the current browser session. If no
/// live session exists, establish a fresh anonymous session like the login
/// page so the caller receives a usable cookie; a submitted token cannot match
/// such a new token, which still fails closed.
async fn resolve_registration_session(
    context: &FixtureConsentEndpoint,
    sessions: &mut MemorySessionStore,
    headers: &HeaderMap,
    now_ms: i64,
) -> Result<RegistrationSession, Response> {

    let cookie = oauth_consent_controller::signed_session_cookie(headers);
    let session_id = cookie.as_deref().and_then(|value| context.signer.verify(value).ok());

    if let Some(session_id) = session_id
        && let Some(payload) = sessions.get(session_id, now_ms)
    {
        let csrf_token = payload.get("csrfToken")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if csrf_token.is_some() {
            let session = RegistrationSession { csrf_token, new_cookie: None };
            return Ok(session);
        }

        // Do not reuse an identity-less or malformed session payload.
        sessions.destroy(session_id);
    }

    let anonymous = session_security::establish_anonymous_session(sessions, now_ms)
        .map_err(|_| registration_unavailable())?;
    let new_cookie = session_cookie(context, &anonymous.id)?;
    let session = RegistrationSession {
        csrf_token: Some(anonymous.csrf_token),
        new_cookie: Some(new_cookie),
    };

    Ok(session)
}

fn csrf_from_form(fields: &[(String, String)]) -> Option<String> {

    let mut submitted = None;
    for (name, value) in fields {
        if name != CSRF_FIELD_NAME {
            continue;
        }

        // A repeated field is a non-scalar form value, not a string token.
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

        // Repeated values are a non-scalar form value; reject them instead of
        // silently taking the first or last occurrence.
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

fn accepts_json(headers: &HeaderMap) -> bool {

    headers.get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"))
}

fn session_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> Result<HeaderValue, Response> {

    let signed = context.signer.sign(session_id).map_err(|_| registration_unavailable())?;
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let value = format!("mcp_worker.sid={encoded}; Path=/; Max-Age={SESSION_AGE_SECONDS}; HttpOnly; Secure; SameSite=Lax");
    let header = HeaderValue::from_str(&value).map_err(|_| registration_unavailable())?;

    Ok(header)
}

fn attach_new_cookie(response: &mut Response, new_cookie: Option<HeaderValue>) {

    if let Some(cookie) = new_cookie {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
}

fn map_registration_error(error: RegistrationError) -> Response {

    if matches!(error, RegistrationError::ChallengeUnavailable) {
        let body = json!({
            "error": error.message(),
            "code": CHALLENGE_UNAVAILABLE_CODE,
        });
        return json_response(StatusCode::SERVICE_UNAVAILABLE, body);
    }

    if error.is_validation_failure() {
        let body = json!({ "error": error.message() });
        return json_response(StatusCode::BAD_REQUEST, body);
    }

    let body = json!({ "error": error.message() });
    json_response(StatusCode::SERVICE_UNAVAILABLE, body)
}

fn redirect(status: StatusCode, destination: &str) -> Result<Response, Response> {

    let location = HeaderValue::from_str(destination).map_err(|_| registration_unavailable())?;
    let mut response = status.into_response();
    response.headers_mut().insert(header::LOCATION, location);

    Ok(response)
}

fn json_response(status: StatusCode, body: Value) -> Response {

    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn registration_closed() -> Response {

    json_response(StatusCode::FORBIDDEN, json!({ "error": REGISTRATION_CLOSED_MESSAGE }))
}

fn registration_unavailable() -> Response {

    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "error": REGISTRATION_UNAVAILABLE_MESSAGE }),
    )
}

fn forbidden() -> Response {

    json_response(StatusCode::FORBIDDEN, json!({ "error": "Invalid or missing CSRF token." }))
}

fn bad_request(message: &'static str) -> Response {

    json_response(StatusCode::BAD_REQUEST, json!({ "error": message }))
}

fn invalid_form() -> Response {

    bad_request(INVALID_FORM_MESSAGE)
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn current_time_millis() -> i64 {

    current_time().timestamp_millis()
}
