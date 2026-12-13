//! Admin update-check business actions (owner: update-check).
//!
//! Read-only orchestration for `POST /admin/workers/{id}/update-check`. The
//! service owns the business sequence: scope lookup, enabled/online
//! precondition, runtime support decision, fixed control dispatch and untrusted
//! result sanitization. It contains no HTTP or axum types so the pure shaping
//! rules stay unit-testable. Never returns an affirmative update.

use std::future::Future;

use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;
use serde_json::Value;

use crate::repositories::worker_repository::{self, WorkerRecord, WorkerScope};
use crate::services::worker_connection_broker::JobOutcome;

const LOCAL_CHECK_UNKNOWN: &str = "UNKNOWN";
const LOCAL_CHECK_SIGNED_INSTALL_PRESENT: &str = "SIGNED_INSTALL_PRESENT";
const LOCAL_CHECK_MIGRATION_REQUIRED: &str = "MIGRATION_REQUIRED";
const LOCAL_CHECK_NATIVE_INSTALLER_REQUIRED: &str = "NATIVE_INSTALLER_REQUIRED";
const LOCAL_CHECK_INVALID_ORIGIN: &str = "INVALID_ORIGIN";

/// Allowed local observation codes reported by the Worker update check. Any
/// other value is untrusted and becomes `UNKNOWN`. This list is exactly the
/// baseline allowlist; a new code must be added here deliberately.
const ALLOWED_LOCAL_CHECKS: [&str; 4] = [
    LOCAL_CHECK_SIGNED_INSTALL_PRESENT,
    LOCAL_CHECK_MIGRATION_REQUIRED,
    LOCAL_CHECK_NATIVE_INSTALLER_REQUIRED,
    LOCAL_CHECK_INVALID_ORIGIN,
];

/// UpdateCheckError
///
/// @description Named business failures for the read-only admin check. The
/// controller maps each variant to the baseline HTTP status and code; the
/// service never returns an HTTP type.
#[derive(Debug)]
pub enum UpdateCheckError {
    WorkerNotFound,
    WorkerOffline,
    TimedOut,
    Database(sqlx::Error),
    Unavailable,
}

/// RuntimeReport
///
/// @description A bounded copy of the volatile broker runtime self-report.
/// It is observation only, never release approval or authorization.
#[derive(Clone, serde::Serialize)]
pub struct RuntimeReport {
    pub version: Option<String>,
    pub commit: Option<String>,
    pub platform: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub update_check_supported: bool,
    pub reported_at: String,
}

impl From<crate::services::worker_protocol::RuntimeReport> for RuntimeReport {

    fn from(report: crate::services::worker_protocol::RuntimeReport) -> Self {

        Self {
            version: report.version,
            commit: report.commit,
            platform: report.platform,
            uptime_seconds: report.uptime_seconds,
            update_check_supported: report.update_check_supported,
            reported_at: report.reported_at,
        }
    }
}

/// UpdateCheckRunner
///
/// @description The transport capabilities this service needs from the
/// isolated Worker endpoint. Implemented by an adapter so the service stays
/// free of the concrete fixture type and can be tested with injected values.
pub trait UpdateCheckRunner {
    fn worker_online<'a>(
        &'a self,
        worker_id: &'a str,
    ) -> impl Future<Output = bool> + Send + 'a;

    fn runtime_report<'a>(
        &'a self,
        worker_id: &'a str,
    ) -> impl Future<Output = Option<RuntimeReport>> + Send + 'a;

    fn dispatch_update_check<'a>(
        &'a self,
        worker_id: &'a str,
        scope: &'a WorkerScope<'a>,
    ) -> impl Future<Output = Result<JobOutcome, UpdateCheckError>> + Send + 'a;
}

/// UpdateCheckOutcome
///
/// @description One of the two successful baseline projections. `Legacy` is
/// returned when the Worker does not advertise update-check support; `Checked`
/// carries the sanitized local observation. Neither can assert that an update
/// is available.
pub enum UpdateCheckOutcome {
    LegacyWorker { runtime: Option<RuntimeReport> },
    NoApprovedPackage { runtime: Option<RuntimeReport>, local_check: &'static str },
}

/// run_update_check
///
/// @description Authorized admin business sequence for the fixed read-only
/// update check, starting from a Worker already resolved in Admin scope. The
/// controller must have loaded the record under a short database lock and
/// released it before calling here, so no database lock is held while the
/// transport probe or dispatch awaits. The caller must have already verified
/// the current admin session.
pub async fn run_update_check<R: UpdateCheckRunner>(
    worker: &WorkerRecord,
    runner: &R,
) -> Result<UpdateCheckOutcome, UpdateCheckError> {

    let worker_id = worker.id.as_str();

    // The repository scope filter already excludes owned Workers, so only an
    // admin-owned legacy Worker reaches this precondition check.
    require_enabled_and_online(worker, runner, worker_id).await?;

    let runtime = runner.runtime_report(worker_id).await;
    let supported = runtime
        .as_ref()
        .is_some_and(|report| report.update_check_supported);
    if !supported {
        let outcome = UpdateCheckOutcome::LegacyWorker { runtime };

        return Ok(outcome);
    }

    let dispatch_scope = WorkerScope::Admin;
    let outcome = runner.dispatch_update_check(worker_id, &dispatch_scope).await?;

    // The baseline rejects the dispatch promise on its own deadline, which the
    // generic handler answers as a job-timeout failure, not as a successful
    // "no package" observation. Preserve that: a timed-out control operation
    // is a typed failure, never a 200 projection.
    if matches!(outcome, JobOutcome::TimedOut) {
        return Err(UpdateCheckError::TimedOut);
    }
    let local_check = local_check_from_outcome(&outcome);
    let refreshed = runner.runtime_report(worker_id).await;
    let checked = UpdateCheckOutcome::NoApprovedPackage {
        runtime: refreshed,
        local_check,
    };

    Ok(checked)
}

/// load_admin_worker
///
/// @description Read one Worker restricted to Admin scope (ownerless only) for
/// the admin update check. Baseline distinguishes a genuinely absent Worker
/// (404) from a present but disabled one (409): the Admin-scope predicate is on
/// ownership only, so an ownerless disabled Worker is still returned here and
/// the service answers 409 afterwards. A missing or personally owned Worker is
/// the same `WorkerNotFound`, so ownership is never revealed. The caller must
/// hold the database lock only for this read and release it before any
/// transport call.
pub async fn load_admin_worker(
    connection: &mut SqliteConnection,
    worker_id: &str,
) -> Result<WorkerRecord, UpdateCheckError> {

    let scope = WorkerScope::Admin;
    let found = worker_repository::find_worker_by_id(connection, &scope, worker_id)
        .await
        .map_err(UpdateCheckError::Database)?;
    let worker = match found {
        Some(worker) => worker,
        None => return Err(UpdateCheckError::WorkerNotFound),
    };

    Ok(worker)
}

/// sanitize_local_check
///
/// @description Map an untrusted Worker result object to one of the fixed
/// allowlisted local observation codes, or `UNKNOWN`. A non-object result, a
/// missing/non-string `code`, or any out-of-set value becomes `UNKNOWN`. This
/// is observation hygiene, not release verification.
pub fn sanitize_local_check(result: &Value) -> &'static str {

    let Some(object) = result.as_object() else {
        return LOCAL_CHECK_UNKNOWN;
    };
    let Some(code) = object.get("code").and_then(Value::as_str) else {
        return LOCAL_CHECK_UNKNOWN;
    };
    let allowed = ALLOWED_LOCAL_CHECKS
        .iter()
        .find(|allowed| **allowed == code);
    (match allowed {
        Some(allowed) => *allowed,
        None => LOCAL_CHECK_UNKNOWN,
    }) as _
}

/// local_check_from_outcome
///
/// @description Project a job outcome into the local observation code. Only a
/// successful Worker result is sanitized; a timeout, failure, dropped waiter
/// or unsent frame is an unobserved result and becomes `UNKNOWN`.
fn local_check_from_outcome(outcome: &JobOutcome) -> &'static str {

    (match outcome {
        JobOutcome::Success(result) => sanitize_local_check(result),
        JobOutcome::Failure(_) | JobOutcome::TimedOut | JobOutcome::NotDispatched => LOCAL_CHECK_UNKNOWN,
    }) as _
}

/// require_enabled_and_online
///
/// @description Enforce the baseline "enabled and online" prerequisite as a
/// single 409 business failure. The enabled flag comes from the freshly read
/// record; online comes from the current transport generation only.
async fn require_enabled_and_online<R: UpdateCheckRunner>(
    worker: &WorkerRecord,
    runner: &R,
    worker_id: &str,
) -> Result<(), UpdateCheckError> {

    if !worker.enabled {
        return Err(UpdateCheckError::WorkerOffline);
    }

    let online = runner.worker_online(worker_id).await;
    if !online {
        return Err(UpdateCheckError::WorkerOffline);
    }

    Ok(())
}
