//! Worker enrollment and fleet status business actions (owner: enrollment).
//!
//! The controller owns HTTP concerns; this module owns policy, TTL
//! normalization, token issuance and the fleet projection. It never logs or
//! returns a plaintext token after the single issuance response is built.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;
use serde::Serialize;
use serde_json::Value;

use crate::repositories::settings_repository;
use crate::repositories::worker_repository::{self, WorkerScope};
use crate::services::worker_lifecycle_service::{
    self, EnrollmentError, EnrollmentGrant, EnrollmentType, IssuedEnrollment,
};

const PERSONAL_ENROLLMENT_SETTING: &str = "workers.personal_enrollment.enabled";
const DEFAULT_TTL_SECONDS: i64 = 600;
const MIN_TTL_SECONDS: i64 = 60;
const MAX_TTL_SECONDS: i64 = 3600;
// A probe observation older than this is not evidence of a live socket.
const MAX_PROBE_AGE_SECONDS: i64 = 30;

#[derive(Debug)]
pub enum EnrollmentHttpError {
    EnrollmentDisabled,
    OwnerRequired,
    OwnerDisabled,
    TokenLimit,
    WorkerLimit,
    InvalidTime,
    Randomness,
    Serialization(serde_json::Error),
    Database(sqlx::Error),
    Rollback {
        original: Box<EnrollmentError>,
        rollback: sqlx::Error,
    },
    Unexpected(EnrollmentError),
}

#[derive(Debug)]
pub enum FleetError {
    Database(sqlx::Error),
}

impl From<sqlx::Error> for FleetError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

#[derive(Serialize)]
pub struct WorkerStatusView {
    pub id: String,
    pub enabled: bool,
    pub connected: bool,
    pub last_seen_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_report: Option<Value>,
}

/// OnlineProbes
///
/// @description Snapshot of transport probes captured by the controller just
/// before the fleet projection. A probe is only trusted briefly, so a stale
/// observation cannot keep a disconnected Worker reported as connected.
pub struct OnlineProbes {
    probed_at: DateTime<Utc>,
    online_worker_ids: HashSet<String>,
}

impl OnlineProbes {

    pub fn new(probed_at: DateTime<Utc>) -> Self {

        Self {
            probed_at,
            online_worker_ids: HashSet::new(),
        }
    }

    pub fn record(&mut self, worker_id: &str) {

        self.online_worker_ids.insert(worker_id.to_owned());
    }

    pub fn contains(&self, worker_id: &str) -> bool {

        self.online_worker_ids.contains(worker_id)
    }

    fn is_recent(&self, now: DateTime<Utc>) -> bool {

        let age_seconds = now.signed_duration_since(self.probed_at).num_seconds();
        (0..=MAX_PROBE_AGE_SECONDS).contains(&age_seconds)
    }
}

/// personal_enrollment_enabled
///
/// @description Read the personal enrollment policy. An absent setting keeps
/// the baseline default of enabled; only the baseline spellings "1" and
/// "true" enable it. Database failures are not masked as a default.
pub async fn personal_enrollment_enabled(
    connection: &mut SqliteConnection,
) -> Result<bool, EnrollmentHttpError> {

    let stored = settings_repository::get(connection, PERSONAL_ENROLLMENT_SETTING)
        .await
        .map_err(EnrollmentHttpError::Database)?;
    let enabled = match stored.as_deref() {
        None => true,
        Some(value) => matches!(value, "1" | "true"),
    };

    Ok(enabled)
}

/// issue_personal_enrollment
///
/// @description Issue a single-use token owned by the given user. The policy,
/// owner validation and quota checks stay in the same issuance path so a
/// disabled policy can never race into a stored token. The caller must have
/// already authenticated the owner through a current database session.
pub async fn issue_personal_enrollment(
    connection: &mut SqliteConnection,
    owner_user_id: &str,
    requested_ttl_seconds: i64,
    now: DateTime<Utc>,
) -> Result<IssuedEnrollment, EnrollmentHttpError> {

    if !personal_enrollment_enabled(connection).await? {
        return Err(EnrollmentHttpError::EnrollmentDisabled);
    }

    let ttl_seconds = normalize_ttl_seconds(requested_ttl_seconds);
    let grant = EnrollmentGrant {
        owner_user_id: Some(owner_user_id),
        enrollment_type: EnrollmentType::Personal,
        ttl_seconds,
    };
    let issued = worker_lifecycle_service::issue_token(connection, &grant, now)
        .await
        .map_err(map_issue_error)?;

    Ok(issued)
}

/// issue_admin_enrollment
///
/// @description Issue an admin enrollment token. The baseline admin token is
/// unowned like a legacy enrollment, so an enrolling Worker stays in the
/// Admin fleet instead of inheriting a user owner.
pub async fn issue_admin_enrollment(
    connection: &mut SqliteConnection,
    requested_ttl_seconds: i64,
    now: DateTime<Utc>,
) -> Result<IssuedEnrollment, EnrollmentHttpError> {

    let ttl_seconds = normalize_ttl_seconds(requested_ttl_seconds);
    let grant = EnrollmentGrant {
        owner_user_id: None,
        enrollment_type: EnrollmentType::Legacy,
        ttl_seconds,
    };
    let issued = worker_lifecycle_service::issue_token(connection, &grant, now)
        .await
        .map_err(map_issue_error)?;

    Ok(issued)
}

/// fleet_member_ids
///
/// @description List the authorized fleet member IDs so the controller can
/// probe each live transport without holding the database lock. The scope is
/// enforced by the repository query, never by caller-supplied IDs.
pub async fn fleet_member_ids(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
) -> Result<Vec<String>, FleetError> {

    let workers = worker_repository::list_workers(connection, scope).await?;
    let mut ids = Vec::new();

    for worker in workers {
        ids.push(worker.id);
    }

    Ok(ids)
}

/// fleet_status
///
/// @description Project the authorized fleet with the connections observed by
/// the controller. A Worker is connected only when its database record is
/// enabled and a recent transport probe found it online; persisted status or
/// last_seen_at alone never establishes connectivity. The runtime report is
/// owned by the broker fixture and is not exposed to this layer, so it stays
/// absent rather than fabricated.
pub async fn fleet_status(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    online_probes: &OnlineProbes,
    now: DateTime<Utc>,
) -> Result<Vec<WorkerStatusView>, FleetError> {

    let workers = worker_repository::list_workers(connection, scope).await?;
    let probes_are_recent = online_probes.is_recent(now);
    let mut views = Vec::new();

    for worker in workers {
        let probed_online = probes_are_recent && online_probes.contains(&worker.id);
        let connected = worker.enabled && probed_online;
        let view = WorkerStatusView {
            id: worker.id,
            enabled: worker.enabled,
            connected,
            last_seen_at: worker.last_seen_at,
            runtime_report: None,
        };
        views.push(view);
    }

    Ok(views)
}

fn normalize_ttl_seconds(requested_ttl_seconds: i64) -> i64 {

    if requested_ttl_seconds == 0 {
        DEFAULT_TTL_SECONDS
    } else {
        requested_ttl_seconds.clamp(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
    }
}

fn map_issue_error(error: EnrollmentError) -> EnrollmentHttpError {

    match error {
        EnrollmentError::OwnerRequired => EnrollmentHttpError::OwnerRequired,
        EnrollmentError::OwnerDisabled => EnrollmentHttpError::OwnerDisabled,
        EnrollmentError::TokenLimit => EnrollmentHttpError::TokenLimit,
        EnrollmentError::WorkerLimit => EnrollmentHttpError::WorkerLimit,
        EnrollmentError::InvalidTime => EnrollmentHttpError::InvalidTime,
        EnrollmentError::Randomness => EnrollmentHttpError::Randomness,
        EnrollmentError::Serialization(error) => EnrollmentHttpError::Serialization(error),
        EnrollmentError::Database(error) => EnrollmentHttpError::Database(error),
        EnrollmentError::Rollback { original, rollback } => {
            EnrollmentHttpError::Rollback { original, rollback }
        }
        unexpected => EnrollmentHttpError::Unexpected(unexpected),
    }
}
