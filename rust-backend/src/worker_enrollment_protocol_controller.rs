//! Worker enrollment HTTP endpoint for the Rust candidate.
//!
//! Mounts `POST /worker/v1/enroll` over a caller-supplied database runtime and
//! a per-IP rate limiter. The handler owns HTTP concerns only: body size,
//! content type, client address, status/error mapping and response shaping.
//! Token validation, single-use consumption, quotas and Worker insertion stay
//! in `worker_lifecycle_service` so the controller cannot drift from the
//! service rules. The plaintext enrollment token is never logged or echoed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use axum::body::to_bytes;
use axum::extract::DefaultBodyLimit;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use laravel::db::sqlx::SqliteConnection;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::auth::enrollment_limiter::{
    self, EnrollmentLimitDecision, EnrollmentLimiter,
};
use crate::database::runtime::DatabaseRuntime;
use crate::repositories::worker_repository::WorkerScope;
use crate::services::worker_lifecycle_service::{
    self, EnrolledWorker, EnrollmentError, EnrollmentRequest, ProfileRequest,
    WorkerLifecycleError,
};

const ENROLL_PATH: &str = "/worker/v1/enroll";
const CONNECT_PATH: &str = "/worker/v1/connect";
const JSON_MEDIA_TYPE: &str = "application/json";
const JSON_LIMIT_BYTES: usize = 64 * 1024;
const PROFILE_NAME_LIMIT: usize = 90;
const PROFILE_NAME_FALLBACK: &str = "Worker";
const INVALID_REQUEST_MESSAGE: &str = "Invalid worker enrollment request.";
const UNAVAILABLE_MESSAGE: &str = "SQLite must be ready before workers can enroll.";
const RATE_LIMIT_MESSAGE: &str = "Too many requests. Please try again later.";

struct EnrollmentProtocolContext {
    database: Arc<DatabaseRuntime>,
    limiter: Arc<Mutex<EnrollmentLimiter>>,
}

// The baseline trusts the Express-parsed body and lets the enrollment service
// perform authoritative validation. Missing fields default to empty values so
// the service validation order (name, public key, token) is preserved.
#[derive(Deserialize)]
struct EnrollmentBody {
    #[serde(default)]
    token: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    capabilities: Value,
    #[serde(default)]
    create_profile: Option<Value>,
    #[serde(default)]
    profile_name: Option<Value>,
}

// Named business failure plus the exact HTTP status the baseline answers with.
struct EnrollmentFailure {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

/// router
///
/// @description Build a fresh isolated enrollment router. Each call owns an
/// independent rate limiter so one fixture application cannot exhaust another
/// test's budget. The database is only borrowed, never opened implicitly.
pub fn router(database: Arc<DatabaseRuntime>) -> Router {

    let limiter = EnrollmentLimiter::new();
    let context = EnrollmentProtocolContext {
        database,
        limiter: Arc::new(Mutex::new(limiter)),
    };
    let context = Arc::new(context);
    Router::new()
        .route(ENROLL_PATH, post(enroll_worker))
        .layer(DefaultBodyLimit::max(JSON_LIMIT_BYTES))
        .with_state(context)
}

async fn enroll_worker(
    State(context): State<Arc<EnrollmentProtocolContext>>,
    request: Request,
) -> Response {

    // The baseline keys the budget on the transport peer. A missing peer must
    // fail closed instead of sharing one bucket between unknown callers.
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0);
    let Some(peer) = peer else {
        let response = failure_response(StatusCode::BAD_REQUEST, "WORKER_REQUEST_INVALID", "A client address is required.");
        return response;
    };

    let decision = {
        let mut limiter = context.limiter.lock().await;
        limiter.check(peer.ip(), Instant::now())
    };
    if !decision.allowed {
        let response = limited_response(decision);
        return response;
    }

    let mut response = match handle_enrollment(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    attach_rate_limit_headers(&mut response, decision);
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn handle_enrollment(
    context: &EnrollmentProtocolContext,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();

    if media_type(&parts.headers) != Some(JSON_MEDIA_TYPE) {
        let response = failure_response(StatusCode::BAD_REQUEST, "WORKER_ENROLLMENT_INVALID", INVALID_REQUEST_MESSAGE);
        return Err(response);
    }
    let bytes = to_bytes(body, JSON_LIMIT_BYTES).await.map_err(|_| {
        failure_response(StatusCode::PAYLOAD_TOO_LARGE, "WORKER_REQUEST_TOO_LARGE", "Request body is too large.")
    })?;
    let body: EnrollmentBody = serde_json::from_slice(&bytes).map_err(|_| {
        failure_response(StatusCode::BAD_REQUEST, "WORKER_ENROLLMENT_INVALID", INVALID_REQUEST_MESSAGE)
    })?;

    let database_state = database_state_code(&context.database);
    let Some(connection) = context.database.connection() else {
        let response = service_unavailable_response(database_state);
        return Err(response);
    };

    let requested_capabilities = body.capabilities.as_array().map(Vec::as_slice).unwrap_or(&[]);
    let enrollment_request = EnrollmentRequest {
        token: &body.token,
        name: &body.name,
        public_key: &body.public_key,
        capabilities: requested_capabilities,
    };
    let requested_profile_name = body.profile_name.as_ref().and_then(Value::as_str);
    let wants_profile = matches!(body.create_profile, Some(Value::Bool(true)));
    let now = DateTime::<Utc>::from(SystemTime::now());

    let mut connection = connection.lock().await;
    let worker = worker_lifecycle_service::enroll(&mut connection, &enrollment_request, now)
        .await
        .map_err(enrollment_error_response)?;

    // The baseline creates the optional profile after the Worker insert, still
    // before any connect handshake, so an offline Worker may own a profile.
    // Both writes are separate transactions in the baseline and here.
    let profile = if wants_profile {
        create_enrollment_profile(&mut connection, &worker, requested_profile_name, now)
            .await
            .map_err(profile_error_response)?
    } else {
        Value::Null
    };
    drop(connection);

    let response_body = json!({
        "worker_id": worker.id,
        "name": worker.name,
        "capabilities": worker.capabilities,
        "connect_path": CONNECT_PATH,
        "profile": profile,
    });
    let response = (StatusCode::CREATED, Json(response_body)).into_response();

    Ok(response)
}

async fn create_enrollment_profile(
    connection: &mut SqliteConnection,
    worker: &EnrolledWorker,
    requested_name: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Value, EnrollmentFailure> {

    let base_name = profile_base_name(requested_name, &worker.name);
    let suffix: String = worker.id.replace('-', "").chars().take(8).collect();
    let candidates = [base_name.clone(), format!("{base_name}-{suffix}")];
    let description = format!("Auto-created during enrollment for {}", worker.name);
    let scope = match worker.owner_user_id.as_deref() {
        Some(owner_user_id) => WorkerScope::Owner(owner_user_id),
        None => WorkerScope::Admin,
    };

    for candidate in candidates {
        let profile_request = ProfileRequest {
            name: &candidate,
            description: &description,
            worker_id: &worker.id,
            enabled: true,
        };
        let result = worker_lifecycle_service::create_profile(connection, &scope, &profile_request, now).await;

        let profile = match result {
            Ok(profile) => profile,
            Err(WorkerLifecycleError::ProfileNameConflict) => continue,
            Err(error) => {
                let failure = profile_failure(error);
                return Err(failure);
            }
        };
        let summary = json!({
            "id": profile.id,
            "name": profile.name,
        });

        return Ok(summary);
    }

    let failure = EnrollmentFailure {
        status: StatusCode::CONFLICT,
        code: "WORKER_PROFILE_NAME_CONFLICT",
        message: "Unable to allocate a unique Worker Profile alias.",
    };

    Err(failure)
}

fn profile_base_name(requested_name: Option<&str>, worker_name: &str) -> String {

    // Baseline uses `requestedName || worker.name`, so only an absent or empty
    // string falls back to the Worker name, not an all-whitespace value.
    let source = match requested_name {
        Some(value) if !value.is_empty() => value,
        _ => worker_name,
    };
    let mut cleaned = String::new();
    let mut utf16_length = 0;
    for character in source.trim().chars() {
        let is_c0_or_del = character <= '\u{1f}' || character == '\u{7f}';
        if is_c0_or_del {
            continue;
        }
        let character_utf16_length = character.len_utf16();
        if utf16_length + character_utf16_length > PROFILE_NAME_LIMIT {
            break;
        }
        cleaned.push(character);
        utf16_length += character_utf16_length;
    }
    if cleaned.is_empty() {
        return PROFILE_NAME_FALLBACK.to_owned();
    }

    cleaned
}

fn enrollment_error_response(error: EnrollmentError) -> Response {

    let failure = enrollment_failure(error);
    failure_response(failure.status, failure.code, failure.message)
}

fn enrollment_failure(error: EnrollmentError) -> EnrollmentFailure {

    match error {
        EnrollmentError::InvalidToken => EnrollmentFailure {
            status: StatusCode::UNAUTHORIZED,
            code: "WORKER_ENROLLMENT_INVALID",
            message: "Invalid or already used worker enrollment token.",
        },
        EnrollmentError::ExpiredToken => EnrollmentFailure {
            status: StatusCode::UNAUTHORIZED,
            code: "WORKER_ENROLLMENT_EXPIRED",
            message: "Worker enrollment token has expired.",
        },
        EnrollmentError::InvalidName => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_NAME_INVALID",
            message: "Worker name must be 1-100 safe characters.",
        },
        EnrollmentError::InvalidPublicKey => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_PUBLIC_KEY_INVALID",
            message: "Worker public key must be a valid Ed25519 public key.",
        },
        EnrollmentError::OwnerRequired => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_OWNER_REQUIRED",
            message: "Worker enrollment requires an owner.",
        },
        EnrollmentError::OwnerDisabled => EnrollmentFailure {
            status: StatusCode::FORBIDDEN,
            code: "WORKER_OWNER_DISABLED",
            message: "Worker owner is not active.",
        },
        EnrollmentError::TokenLimit => EnrollmentFailure {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "WORKER_ENROLLMENT_LIMIT",
            message: "At most three unexpired enrollment tokens are allowed.",
        },
        EnrollmentError::WorkerLimit => EnrollmentFailure {
            status: StatusCode::CONFLICT,
            code: "WORKER_PERSONAL_LIMIT",
            message: "At most ten personal Workers are allowed.",
        },
        EnrollmentError::InvalidMode => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_ENROLLMENT_INVALID",
            message: "Worker enrollment mode is invalid.",
        },
        EnrollmentError::NameConflict => EnrollmentFailure {
            status: StatusCode::CONFLICT,
            code: "WORKER_NAME_CONFLICT",
            message: "A worker with this name already exists.",
        },
        EnrollmentError::Randomness
        | EnrollmentError::InvalidTime
        | EnrollmentError::Serialization(_) => EnrollmentFailure {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "WORKER_ENROLLMENT_FAILED",
            message: "Worker enrollment failed.",
        },
        EnrollmentError::Database(_) | EnrollmentError::Rollback { .. } => EnrollmentFailure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "WORKER_ENROLLMENT_UNAVAILABLE",
            message: "Worker enrollment is temporarily unavailable.",
        },
    }
}

fn profile_failure(error: WorkerLifecycleError) -> EnrollmentFailure {

    match error {
        WorkerLifecycleError::WorkerNotFound => EnrollmentFailure {
            status: StatusCode::NOT_FOUND,
            code: "WORKER_NOT_FOUND",
            message: "Worker not found.",
        },
        WorkerLifecycleError::ProfileNotFound => EnrollmentFailure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "WORKER_PROFILE_UNAVAILABLE",
            message: "Worker profile is temporarily unavailable.",
        },
        WorkerLifecycleError::InvalidWorkerName | WorkerLifecycleError::WorkerNameConflict => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_NAME_INVALID",
            message: "Worker name must be 1-100 safe characters.",
        },
        WorkerLifecycleError::InvalidProfileName => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_PROFILE_NAME_INVALID",
            message: "Worker profile name must be 1-100 safe characters.",
        },
        WorkerLifecycleError::InvalidProfileDescription => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_PROFILE_DESCRIPTION_INVALID",
            message: "Worker profile description is too long.",
        },
        WorkerLifecycleError::InvalidProfileWorkerId => EnrollmentFailure {
            status: StatusCode::BAD_REQUEST,
            code: "WORKER_PROFILE_WORKER_INVALID",
            message: "Worker identity is invalid.",
        },
        WorkerLifecycleError::WorkerNotEnabled => EnrollmentFailure {
            status: StatusCode::CONFLICT,
            code: "WORKER_DISABLED",
            message: "Worker identity is disabled.",
        },
        WorkerLifecycleError::ProfileNameConflict => EnrollmentFailure {
            status: StatusCode::CONFLICT,
            code: "WORKER_PROFILE_NAME_CONFLICT",
            message: "A worker profile with this name already exists.",
        },
        WorkerLifecycleError::Database(_) | WorkerLifecycleError::Rollback { .. } => EnrollmentFailure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "WORKER_PROFILE_UNAVAILABLE",
            message: "Worker profile is temporarily unavailable.",
        },
    }
}

fn profile_error_response(failure: EnrollmentFailure) -> Response {

    failure_response(failure.status, failure.code, failure.message)
}

fn database_state_code(database: &DatabaseRuntime) -> &'static str {

    // Baseline exposes the database manager state verbatim in `code`.
    (match database {
        DatabaseRuntime::Unconfigured => "UNCONFIGURED",
        DatabaseRuntime::TestSqlite(_) => "TEST_SQLITE",
        DatabaseRuntime::FixtureReady(_) | DatabaseRuntime::DevGateway(_) => "READY",
        DatabaseRuntime::Degraded(_) => "DEGRADED",
    }) as _
}

fn service_unavailable_response(database_state: &'static str) -> Response {

    let body = json!({
        "error": "temporarily_unavailable",
        "code": database_state,
        "message": UNAVAILABLE_MESSAGE,
    });
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}

fn limited_response(decision: EnrollmentLimitDecision) -> Response {

    let body = json!({
        "error": "slow_down",
        "error_description": RATE_LIMIT_MESSAGE,
    });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(decision.reset_seconds));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    attach_rate_limit_headers(&mut response, decision);

    response
}

fn failure_response(status: StatusCode, code: &'static str, message: &'static str) -> Response {

    let body = json!({
        "error": "worker_enrollment_failed",
        "code": code,
        "message": message,
    });
    (status, Json(body)).into_response()
}

// Standard `RateLimit-*` headers only, matching standardHeaders:true and
// legacyHeaders:false in the baseline. Retry-After is added on the 429.
fn attach_rate_limit_headers(response: &mut Response, decision: EnrollmentLimitDecision) {

    response.headers_mut().insert("ratelimit-limit", HeaderValue::from(enrollment_limiter::REQUESTS_PER_WINDOW));
    response.headers_mut().insert("ratelimit-remaining", HeaderValue::from(decision.remaining));
    response.headers_mut().insert("ratelimit-reset", HeaderValue::from(decision.reset_seconds));
    let policy = format!("{};w={}", enrollment_limiter::REQUESTS_PER_WINDOW, enrollment_limiter::WINDOW_SECONDS);
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        response.headers_mut().insert("ratelimit-policy", policy);
    }
}

fn media_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}
