use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::auth::{oauth_consent_service, session_security};
use crate::auth::memory_session_store::MemorySessionStore;
use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::oauth_consent_service::{
    AuthorizationRequest, ConsentDecision, ConsentError, ConsentPolicy, PublicRegistration, UserSession, ConsentActor,
};
use crate::auth::session_security::SessionSigner;
use crate::database::runtime::DatabaseRuntime;

const JSON_LIMIT_BYTES: usize = 1024 * 1024;
const FORM_LIMIT_BYTES: usize = 64 * 1024;

/// Explicit test context. Never registered by the default binary.
pub struct FixtureConsentEndpoint {
    pub database: Arc<DatabaseRuntime>,
    pub sessions: Mutex<MemorySessionStore>,
    pub signer: SessionSigner,
    pub resource: String,
    pub issuer: String,
    pub code_ttl_seconds: i64,
    pub application_key: Option<zeroize::Zeroizing<String>>,
    // One process-wide account budget for personal enrollment, shared by every
    // router composed over this endpoint. The issuance route consumes it and
    // the admin reset route clears the same instance, so a reset cannot claim
    // success against a detached copy. Runtime-safe mutex (never across await).
    pub personal_enrollment_limiter:
        Arc<std::sync::Mutex<crate::auth::enrollment_limiter::PersonalEnrollmentLimiter>>,
}

impl FixtureConsentEndpoint {

    /// with_worker
    ///
    /// @description Construct the disposable browser session context over
    /// the same owned database as the isolated Worker transport.
    pub fn with_worker(
        worker:&crate::worker_controller::WorkerEndpoint,
        sessions:MemorySessionStore,signer:SessionSigner,issuer:String,code_ttl_seconds:i64,
    ) -> Self {

        let resource = format!("{issuer}/mcp");
        Self {
            database:worker.shared_database(),sessions:Mutex::new(sessions),signer,
            resource,issuer,code_ttl_seconds,application_key:None,
            personal_enrollment_limiter:Arc::new(std::sync::Mutex::new(
                crate::auth::enrollment_limiter::PersonalEnrollmentLimiter::new(),
            )),
        }
    }
}

#[derive(Deserialize)]
struct ConsentForm {
    client_id: String,
    redirect_uri: String,
    resource: String,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    action: String,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// register
///
/// @description Exercise bounded public registration in the isolated router.
pub async fn register(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match register_client(&context, request).await {
        Ok(client) => (StatusCode::CREATED, Json(client)).into_response(),
        Err(response) => response,
    };

    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

/// authorize
///
/// @description Accept a consent form only from a signed, current server-side
/// session with a valid CSRF token. Default application does not expose it.
pub async fn authorize(
    State(context): State<Arc<FixtureConsentEndpoint>>,
    request: Request,
) -> Response {

    authorize_response(&context,None,request).await
}

/// authorize_response
///
/// @description Shared consent HTTP boundary. Admin authentication is only
/// available in the combined fixture with an explicit configured identity.
pub(crate) async fn authorize_response(context:&FixtureConsentEndpoint,admin:Option<&AdminIdentity>,request:Request) -> Response {

    let mut response = match authorize_client(context,admin,request).await {
        Ok(location) => match HeaderValue::from_str(&location) {
            Ok(value) => {
                let mut redirect = StatusCode::FOUND.into_response();
                redirect.headers_mut().insert(header::LOCATION, value);
                redirect
            }
            Err(_) => failure(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        },
        Err(response) => response,
    };

    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));

    response
}

async fn register_client(
    context: &FixtureConsentEndpoint,
    request: Request,
) -> Result<oauth_consent_service::RegisteredClient, Response> {

    let connection = context.database.connection()
        .ok_or_else(|| failure(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"))?;

    if content_type(request.headers()) != Some("application/json") {
        return Err(failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_client_metadata"));
    }

    let bytes = to_bytes(request.into_body(), JSON_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?;
    let input: PublicRegistration = serde_json::from_slice(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?;

    let mut connection = connection.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let client = oauth_consent_service::register_public_client(&mut connection, &input, now)
        .await.map_err(map_error)?;

    Ok(client)
}

async fn authorize_client(
    context: &FixtureConsentEndpoint,
    admin:Option<&AdminIdentity>,
    request: Request,
) -> Result<String, Response> {

    let connection = context.database.connection()
        .ok_or_else(|| failure(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"))?;

    let (parts, body) = request.into_parts();
    let cookie = signed_session_cookie(&parts.headers)
        .ok_or_else(|| failure(StatusCode::FORBIDDEN, "access_denied"))?;
    let session_id = context.signer.verify(&cookie)
        .map_err(|_| failure(StatusCode::FORBIDDEN, "access_denied"))?;

    if content_type(&parts.headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::BAD_REQUEST, "invalid_request"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let form: ConsentForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid_request"))?;

    // Lock ordering is sessions then database for this fixture handler.
    // Hold the session lock until authorization finishes, so concurrent
    // logout cannot destroy the session between consent checks and the write.
    let mut sessions = context.sessions.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let session = sessions.get(session_id, now.timestamp_millis())
        .ok_or_else(|| failure(StatusCode::FORBIDDEN, "access_denied"))?;

    let stored_csrf = session.get("csrfToken").and_then(|value| value.as_str());
    let header_csrf = parts.headers.get("x-csrf-token").and_then(|value| value.to_str().ok());

    if !session_security::verify_csrf(stored_csrf, form.csrf.as_deref(), header_csrf) {
        return Err(failure(StatusCode::FORBIDDEN, "access_denied"));
    }

    let actor = match admin.and_then(|identity| identity.verify_session(&session)) {
        Some(proof) => ConsentActor::Admin(proof),
        None => {
            let user_id = session.get("userId").and_then(|value| value.as_str())
                .ok_or_else(|| failure(StatusCode::FORBIDDEN,"access_denied"))?;
            let role = session.get("role").and_then(|value| value.as_str())
                .ok_or_else(|| failure(StatusCode::FORBIDDEN,"access_denied"))?;
            let session_version = session.get("sessionVersion").and_then(|value| value.as_i64())
                .ok_or_else(|| failure(StatusCode::FORBIDDEN,"access_denied"))?;
            if session.get("authSource").and_then(|value| value.as_str())!=Some("database")
                || crate::auth::memory_session_store::unverified_passkey(&session)
            {
                return Err(failure(StatusCode::FORBIDDEN,"access_denied"));
            }
            ConsentActor::User(UserSession {user_id,role,session_version})
        }
    };
    let authorization = AuthorizationRequest {
        client_id: &form.client_id,
        redirect_uri: &form.redirect_uri,
        response_type: "code",
        scope: form.scope.as_deref(),
        state: form.state.as_deref(),
        challenge: &form.code_challenge,
        challenge_method: &form.code_challenge_method,
        resource: &form.resource,
    };

    let decision = match form.action.as_str() {
        "allow" => ConsentDecision::Allow,
        "deny" => ConsentDecision::Deny,
        _ => return Err(failure(StatusCode::BAD_REQUEST, "invalid_request")),
    };

    let mut connection = connection.lock().await;
    let (issuer,code_ttl_seconds) = if matches!(context.database.as_ref(),DatabaseRuntime::DevGateway(_)) {
        let issuer = crate::services::admin_settings_service::runtime_public_base(&mut connection,&context.issuer).await
            .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE,"temporarily_unavailable"))?;
        let ttl = crate::services::admin_settings_service::runtime_code_lifetime(&mut connection).await
            .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE,"temporarily_unavailable"))?;
        (issuer,ttl)
    } else {
        (context.issuer.clone(),context.code_ttl_seconds)
    };
    let resource = format!("{issuer}/mcp");
    let policy = ConsentPolicy {resource:&resource,issuer:&issuer,code_ttl_seconds};
    let now = DateTime::<Utc>::from(SystemTime::now());
    if sessions.get(session_id, now.timestamp_millis()).is_none() {
        return Err(failure(StatusCode::FORBIDDEN, "access_denied"));
    }
    let location = oauth_consent_service::authorize(
        &mut connection, &actor, &authorization, &policy, decision, now,
    ).await.map_err(map_error)?;

    Ok(location)
}

fn content_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}

pub(crate) fn signed_session_cookie(headers: &HeaderMap) -> Option<String> {

    let mut session_cookie = None;

    for header_value in headers.get_all(header::COOKIE) {
        let cookies = header_value.to_str().ok()?;

        for cookie in cookies.split(';') {
            let Some((name, value)) = cookie.trim().split_once('=') else {
                continue;
            };

            if name != session_security::COOKIE_NAME {
                continue;
            }

            if session_cookie.is_some() || value.len() > 512 {
                return None;
            }

            let decoded = percent_decode_str(value).decode_utf8().ok()?;
            session_cookie = Some(decoded.into_owned());
        }
    }

    session_cookie
}

pub(crate) fn consent_error_status(error: ConsentError) -> (StatusCode,&'static str) {

    match error {
        ConsentError::InvalidMetadata => (StatusCode::BAD_REQUEST, "invalid_client_metadata"),
        ConsentError::InvalidRedirect => (StatusCode::BAD_REQUEST, "invalid_redirect_uri"),
        ConsentError::InvalidScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
        ConsentError::InvalidClient => (StatusCode::BAD_REQUEST, "invalid_client"),
        ConsentError::UnauthorizedClient => (StatusCode::BAD_REQUEST, "unauthorized_client"),
        ConsentError::InvalidResponseType => (StatusCode::BAD_REQUEST, "unsupported_response_type"),
        ConsentError::InvalidPkce => (StatusCode::BAD_REQUEST, "invalid_request"),
        ConsentError::InvalidResource => (StatusCode::BAD_REQUEST, "invalid_target"),
        ConsentError::InvalidSession | ConsentError::Forbidden => (StatusCode::FORBIDDEN, "access_denied"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "server_error"),
    }
}

fn map_error(error:ConsentError) -> Response {

    let (status,code) = consent_error_status(error);
    failure(status,code)
}

fn failure(status: StatusCode, code: &'static str) -> Response {

    (status, Json(serde_json::json!({"error": code}))).into_response()
}
