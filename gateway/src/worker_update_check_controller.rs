//! Isolated fixture admin update-check route (owner: update-check).
//!
//! Mounts exactly `POST /admin/workers/{id}/update-check` over a caller-owned
//! disposable database and Worker transport. It is never registered by the
//! default application. The route is a read-only observation: it accepts no
//! URL, command, payload or operation from the request, never installs a
//! release and never reports `updateAvailable: true`.
//!
//! Only a current admin session may reach the business service. User sessions
//! are a uniform 403 and anonymous or unsigned requests are a uniform 401 (the
//! signed route never redirects). Every response, including errors, carries
//! `Cache-Control: no-store`.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::session_security;
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::worker_repository::WorkerScope;
use crate::services::worker_connection_broker::JobOutcome;
use crate::services::worker_execution_service::ExecutionError;
use crate::services::worker_update_check_service::{
    self, RuntimeReport, UpdateCheckError, UpdateCheckOutcome, UpdateCheckRunner,
};
use crate::worker_controller::{EnqueueError, FixtureJob, WorkerEndpoint};

const UPDATE_CHECK_PATH: &str = "/admin/workers/{id}/update-check";
const LOGIN_REQUIRED_MESSAGE: &str = "Authentication required";
const ADMIN_SESSION_REQUIRED_MESSAGE: &str = "Admin session required";
const CSRF_FAILURE_MESSAGE: &str = "Invalid or missing CSRF token";
const LOGIN_REQUIRED_CODE: &str = "LOGIN_REQUIRED";
const ADMIN_REQUIRED_CODE: &str = "ADMIN_REQUIRED";
const CSRF_REQUIRED_CODE: &str = "CSRF_REQUIRED";
const DATABASE_UNAVAILABLE_MESSAGE: &str = "Database is not operational";
const UPDATE_CHECK_UNAVAILABLE_MESSAGE: &str = "Worker update check is unavailable";
const UPDATE_CHECK_TIMEOUT_MESSAGE: &str = "Worker update check timed out";
const UPDATE_CHECK_UNAVAILABLE_CODE: &str = "WORKER_UPDATE_CHECK_UNAVAILABLE";
const UPDATE_CHECK_TIMEOUT_CODE: &str = "WORKER_JOB_TIMEOUT";
const WORKER_NOT_FOUND_CODE: &str = "WORKER_NOT_FOUND";
const WORKER_OFFLINE_CODE: &str = "WORKER_OFFLINE";

// The broker expires its fixed control job at 5000 ms plus a 2000 ms result
// grace. This outer bound is only a backstop so a stalled socket task can
// never hang the HTTP handler; it is deliberately longer than the broker
// deadline so a broker `TimedOut` settles first and maps to 504 only if the
// oneshot itself never resolves.
const OUTCOME_TIMEOUT: Duration = Duration::from_millis(8000);

struct UpdateCheckContext {
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: AdminIdentity,
}

/// router
///
/// @description Mount the isolated admin update-check route. A mismatched or
/// non-test database fails closed for every request so the business service and
/// the transport can never observe different database state.
pub fn router(
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: AdminIdentity,
) -> Router {

    let context = Arc::new(UpdateCheckContext {
        shared,
        worker,
        admin,
    });

    if !fixture_databases_match(&context) {
        return closed_router();
    }

    Router::new()
        .route(UPDATE_CHECK_PATH, post(update_check))
        .with_state(context)
}

async fn update_check(
    State(context): State<Arc<UpdateCheckContext>>,
    Path(worker_id): Path<String>,
    request: Request,
) -> Response {

    run_update_check_request(&context, &worker_id, request).await
}

/// run_update_check_request
///
/// @description Authenticate the current admin session, load the Worker in
/// Admin scope under a short database lock, then probe the live generation and
/// dispatch through the service with the database lock released. No lock is
/// held while awaiting the Worker result, so the sessions -> transport ->
/// database order is never inverted and the handler cannot deadlock with a
/// concurrent heartbeat or disconnect.
async fn run_update_check_request(
    context: &UpdateCheckContext,
    worker_id: &str,
    request: Request,
) -> Response {

    match authorize_admin(context, request.headers()).await {
        Ok(()) => {}
        Err(response) => return response,
    }

    let loaded = load_worker(context, worker_id).await;
    let worker = match loaded {
        Ok(worker) => worker,
        Err(response) => return response,
    };

    let runner = FixtureUpdateCheckRunner {
        worker: context.worker.clone(),
        outcome_timeout: OUTCOME_TIMEOUT,
    };
    let outcome = worker_update_check_service::run_update_check(&worker, &runner).await;
    match outcome {
        Ok(outcome) => outcome_response(outcome),
        Err(error) => error_response(error),
    }
}

/// authorize_admin
///
/// @description Resolve the signed cookie to the current server-side session,
/// require a current admin generation, and verify the CSRF token from the
/// `X-CSRF-Token` header. The route takes no body, so no body token is read.
/// Anonymous, unsigned or expired requests are a uniform 401; a user session,
/// stale admin generation or bad CSRF token is a uniform 403. A successful
/// check returns only `()` because the business service needs no actor data.
async fn authorize_admin(
    context: &UpdateCheckContext,
    headers: &HeaderMap,
) -> Result<(), Response> {

    let Some(cookie) = oauth_consent_controller::signed_session_cookie(headers) else {
        return Err(unauthorized());
    };
    let Ok(session_id) = context.shared.signer.verify(&cookie) else {
        return Err(unauthorized());
    };
    let now_ms = current_time().timestamp_millis();
    let mut sessions = context.shared.sessions.lock().await;
    let Some(payload) = sessions.get(session_id, now_ms) else {
        return Err(unauthorized());
    };
    drop(sessions);

    if !context.admin.session_is_current(&payload) {
        return Err(admin_forbidden());
    }

    let stored_csrf = payload.get("csrfToken").and_then(Value::as_str);
    let header_csrf = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());
    if !session_security::verify_csrf(stored_csrf, None, header_csrf) {
        return Err(csrf_forbidden());
    }

    Ok(())
}

/// load_worker
///
/// @description Read the Worker record in Admin scope under one short database
/// lock and map every failure to a ready response. This is the only database
/// work the handler performs; the lock is dropped before the transport runs.
async fn load_worker(
    context: &UpdateCheckContext,
    worker_id: &str,
) -> Result<crate::repositories::worker_repository::WorkerRecord, Response> {

    let Some(connection) = context.shared.database.connection() else {
        return Err(unavailable());
    };
    let mut connection = connection.lock().await;
    let loaded = worker_update_check_service::load_admin_worker(&mut connection, worker_id).await;
    drop(connection);

    let worker = match loaded {
        Ok(worker) => worker,
        Err(error) => return Err(error_response(error)),
    };

    Ok(worker)
}

/// FixtureUpdateCheckRunner
///
/// @description Transport adapter over the frozen Worker fixture. It uses only
/// the three read-only/authorized primitives: online probe, runtime snapshot and
/// the fixed admin update-check enqueue. The operation and its empty payload are
/// chosen inside the fixture enqueue; nothing from the request is forwarded.
struct FixtureUpdateCheckRunner {
    worker: Arc<WorkerEndpoint>,
    outcome_timeout: Duration,
}

impl UpdateCheckRunner for FixtureUpdateCheckRunner {

    async fn worker_online(&self, worker_id: &str) -> bool {

        self.worker.worker_online(worker_id).await
    }

    async fn runtime_report(&self, worker_id: &str) -> Option<RuntimeReport> {

        self
            .worker
            .runtime_report(worker_id)
            .await
            .map(RuntimeReport::from)
    }

    async fn dispatch_update_check(
        &self,
        worker_id: &str,
        _scope: &WorkerScope<'_>,
    ) -> Result<JobOutcome, UpdateCheckError> {

        // The scope is fixed to Admin by the service. Enqueue also rechecks
        // the current enabled/key/owner state, the non-hosted mode and the
        // runtime `update_check_supported` self-report before any frame is sent.
        let scope = WorkerScope::Admin;
        let job = self
            .worker
            .enqueue_authorized_update_check(worker_id, &scope)
            .await
            .map_err(map_enqueue_error)?;

        let outcome = await_bounded_outcome(job, self.outcome_timeout).await?;

        Ok(outcome)
    }
}

/// await_bounded_outcome
///
/// @description Await the fixed control job with an outer bound so a stalled
/// socket task can never hang the HTTP handler. The broker already settles its
/// own deadline; this is only a backstop and never retries the operation.
async fn await_bounded_outcome(
    job: FixtureJob,
    outcome_timeout: Duration,
) -> Result<JobOutcome, UpdateCheckError> {

    let outcome = match tokio::time::timeout(outcome_timeout, job.outcome).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_)) => return Err(UpdateCheckError::Unavailable),
        Err(_) => return Err(UpdateCheckError::TimedOut),
    };

    Ok(outcome)
}

fn map_enqueue_error(error: EnqueueError) -> UpdateCheckError {

    match error {
        EnqueueError::Offline => UpdateCheckError::WorkerOffline,
        EnqueueError::Backpressure => UpdateCheckError::Unavailable,
        EnqueueError::Execution(execution) => map_execution_error(execution),
    }
}

fn map_execution_error(error: ExecutionError) -> UpdateCheckError {

    match error {
        ExecutionError::Database(error) => UpdateCheckError::Database(error),
        ExecutionError::WorkerNotFound => UpdateCheckError::WorkerOffline,
        ExecutionError::Broker(_) => UpdateCheckError::Unavailable,
    }
}

/// outcome_response
///
/// @description Serialize the two successful baseline projections. Both always
/// include `updateAvailable: false`; there is no code path that can emit any
/// other value.
fn outcome_response(outcome: UpdateCheckOutcome) -> Response {

    let body = match outcome {
        UpdateCheckOutcome::LegacyWorker { runtime } => serde_json::json!({
            "code": "LEGACY_WORKER",
            "runtime": runtime_value(runtime),
            "updateAvailable": false,
        }),
        UpdateCheckOutcome::NoApprovedPackage { runtime, local_check } => serde_json::json!({
            "code": "NO_APPROVED_PACKAGE",
            "runtime": runtime_value(runtime),
            "localCheck": local_check,
            "updateAvailable": false,
        }),
    };
    json_response(StatusCode::OK, body)
}

/// runtime_value
///
/// @description Serialize the runtime observation for the response. The
/// baseline always includes `runtime` with `null` when no live report exists,
/// so the key is never dropped and never fabricated.
fn runtime_value(runtime: Option<RuntimeReport>) -> Value {

    match runtime {
        Some(report) => serde_json::to_value(report).unwrap_or(Value::Null),
        None => Value::Null,
    }
}

fn error_response(error: UpdateCheckError) -> Response {

    match error {
        UpdateCheckError::WorkerNotFound => json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"code": WORKER_NOT_FOUND_CODE}),
        ),
        UpdateCheckError::WorkerOffline => json_response(
            StatusCode::CONFLICT,
            serde_json::json!({"code": WORKER_OFFLINE_CODE}),
        ),
        // The baseline rejects a broker deadline as a job-timeout error, which
        // its generic handler answers with 503. Return that status so a timed
        // out control operation is never presented as a successful check.
        UpdateCheckError::TimedOut => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": UPDATE_CHECK_TIMEOUT_MESSAGE,
                "code": UPDATE_CHECK_TIMEOUT_CODE,
            }),
        ),
        UpdateCheckError::Database(_) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": DATABASE_UNAVAILABLE_MESSAGE,
                "code": UPDATE_CHECK_UNAVAILABLE_CODE,
            }),
        ),
        UpdateCheckError::Unavailable => unavailable(),
    }
}

fn json_response(status: StatusCode, body: Value) -> Response {

    let mut response = (status, Json(body)).into_response();
    apply_no_store(&mut response);

    response
}

fn unauthorized() -> Response {

    json_response(
        StatusCode::UNAUTHORIZED,
        serde_json::json!({"error": LOGIN_REQUIRED_MESSAGE, "code": LOGIN_REQUIRED_CODE}),
    )
}

fn admin_forbidden() -> Response {

    json_response(
        StatusCode::FORBIDDEN,
        serde_json::json!({"error": ADMIN_SESSION_REQUIRED_MESSAGE, "code": ADMIN_REQUIRED_CODE}),
    )
}

fn csrf_forbidden() -> Response {

    json_response(
        StatusCode::FORBIDDEN,
        serde_json::json!({"error": CSRF_FAILURE_MESSAGE, "code": CSRF_REQUIRED_CODE}),
    )
}

fn unavailable() -> Response {

    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({
            "error": UPDATE_CHECK_UNAVAILABLE_MESSAGE,
            "code": UPDATE_CHECK_UNAVAILABLE_CODE,
        }),
    )
}

fn closed_router() -> Router {

    Router::new().fallback(|| async { unavailable() })
}

fn apply_no_store(response: &mut Response) {

    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn fixture_databases_match(context: &UpdateCheckContext) -> bool {

    let shared_is_test = context.shared.database.accepts_gateway();
    let worker_is_test = context.worker.database().accepts_gateway();
    let same_database = Arc::ptr_eq(
        &context.shared.database,
        &context.worker.shared_database(),
    );

    shared_is_test && worker_is_test && same_database
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

#[cfg(test)]
#[path = "worker_update_check_controller_tests.rs"]
mod tests;
