use laravel::db::sqlx;
use laravel::db::sqlx::{Row, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteRow;

const STATUS_ONLINE: &str = "online";
const STATUS_OFFLINE: &str = "offline";

/// WorkerScope
///
/// @description Represent a scope already authorized by the calling service.
/// Admin fleet views exclude personally owned Workers, matching baseline.
pub enum WorkerScope<'a> {
    Admin,
    Owner(&'a str),
}

pub struct WorkerRecord {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub capabilities: Vec<serde_json::Value>,
    pub owner_user_id: Option<String>,
    pub hosted_isolated: bool,
    pub execution_mode: String,
    pub enabled: bool,
    pub status: String,
    pub last_seen_at: Option<String>,
}

pub struct WorkerWithOwner {
    pub worker: WorkerRecord,
    pub owner_status: Option<String>,
    pub owner_username: Option<String>,
}

pub struct WorkerProfile {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub worker_id: String,
    pub worker_name: String,
    pub worker_status: String,
    pub worker_last_seen_at: Option<String>,
    pub owner_user_id: Option<String>,
    pub execution_mode: String,
    pub hosted_isolated: bool,
    pub enabled: bool,
}

pub struct NewWorkerProfile<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub worker_id: &'a str,
    pub enabled: bool,
    pub created_at: &'a str,
}

/// find_worker_by_id
///
/// @description Read one immutable Worker identity in an authorized scope.
pub async fn find_worker_by_id(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<Option<WorkerRecord>, sqlx::Error> {

    let row = sqlx::query(
        "SELECT * FROM workers WHERE id = ? AND owner_user_id IS ?",
    )
    .bind(worker_id)
    .bind(owner_id(scope))
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let worker = map_worker(&row)?;

    Ok(Some(worker))
}

/// find_connect_identity
///
/// @description Lookup by immutable ID for signature verification only.
/// The authentication service must verify signature and current owner status.
pub async fn find_connect_identity(
    connection: &mut SqliteConnection,
    worker_id: &str,
) -> Result<Option<(WorkerRecord, Option<String>)>, sqlx::Error> {

    let row = sqlx::query(
        "SELECT w.*, u.status AS owner_status FROM workers w
         LEFT JOIN users u ON u.id = w.owner_user_id WHERE w.id = ?",
    )
    .bind(worker_id)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let worker = map_worker(&row)?;
    let owner_status = row.try_get("owner_status")?;
    let identity = (worker, owner_status);

    Ok(Some(identity))
}

/// list_workers
///
/// @description List only Workers belonging to the authorized fleet scope.
pub async fn list_workers(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
) -> Result<Vec<WorkerRecord>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT * FROM workers WHERE owner_user_id IS ?
         ORDER BY LOWER(name), name",
    )
    .bind(owner_id(scope))
    .fetch_all(connection)
    .await?;

    let mut workers = Vec::new();

    for row in rows {
        let worker = map_worker(&row)?;
        workers.push(worker);
    }

    Ok(workers)
}

/// list_workers_with_owner
///
/// @description List the authorized fleet with the real current owner status
/// and username so the UI can show who owns each Worker and reject a disabled
/// owner instead of assuming one. Scope is enforced in SQL like list_workers.
pub async fn list_workers_with_owner(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
) -> Result<Vec<WorkerWithOwner>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT w.*, u.status AS owner_status, u.username AS owner_username
         FROM workers w LEFT JOIN users u ON u.id = w.owner_user_id
         WHERE w.owner_user_id IS ?
         ORDER BY LOWER(w.name), w.name",
    )
    .bind(owner_id(scope))
    .fetch_all(connection)
    .await?;

    let mut workers = Vec::new();

    for row in rows {
        let worker = map_worker(&row)?;
        let entry = WorkerWithOwner {
            worker,
            owner_status: row.try_get("owner_status")?,
            owner_username: row.try_get("owner_username")?,
        };
        workers.push(entry);
    }

    Ok(workers)
}

/// list_profiles
///
/// @description Preserve legacy execution profiles and combine profile and
/// Worker enabled flags. Scope is resolved from the joined Worker.
pub async fn list_profiles(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
) -> Result<Vec<WorkerProfile>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT p.id,p.name,p.description,p.worker_id,p.enabled,
                w.name AS worker_name,w.status AS worker_status,w.enabled AS worker_enabled,
                w.last_seen_at AS worker_last_seen_at,w.owner_user_id,w.hosted_isolated,w.execution_mode
         FROM worker_profiles p JOIN workers w ON w.id = p.worker_id
         WHERE w.owner_user_id IS ? ORDER BY LOWER(p.name),p.name",
    )
    .bind(owner_id(scope))
    .fetch_all(connection)
    .await?;

    let mut profiles = Vec::new();

    for row in rows {
        let profile = map_profile(&row)?;
        profiles.push(profile);
    }

    Ok(profiles)
}

/// set_worker_enabled
///
/// @description Update the requested fleet member only; disabling also marks
/// it offline. The service must disconnect the authenticated broker socket.
pub async fn set_worker_enabled(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    enabled: bool,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let enabled_flag = i64::from(enabled);
    let write_result = sqlx::query(
        "UPDATE workers SET enabled = ?,
         status = CASE WHEN ? = 1 THEN status ELSE 'offline' END,
         updated_at = ? WHERE id = ? AND owner_user_id IS ?",
    )
    .bind(enabled_flag)
    .bind(enabled_flag)
    .bind(updated_at)
    .bind(worker_id)
    .bind(owner_id(scope))
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// update_worker_name
///
/// @description Rename one Worker inside the authorized fleet scope. The
/// owner predicate is part of the SQL so a caller string cannot widen access.
/// A case-insensitive owner-scoped unique index still reports conflicts.
pub async fn update_worker_name(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    name: &str,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE workers SET name = ?, updated_at = ?
         WHERE id = ? AND owner_user_id IS ?",
    )
    .bind(name)
    .bind(updated_at)
    .bind(worker_id)
    .bind(owner_id(scope))
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// delete_worker
///
/// @description Delete one Worker record in the authorized fleet scope.
/// Profiles are removed by the schema's ON DELETE CASCADE with foreign keys
/// enabled. The service must finish any required remote uninstall first.
pub async fn delete_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "DELETE FROM workers WHERE id = ? AND owner_user_id IS ?",
    )
    .bind(worker_id)
    .bind(owner_id(scope))
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// insert_profile
///
/// @description Insert an execution profile only when its Worker is enabled
/// inside the authorized fleet scope. The INSERT ... SELECT keeps owner and
/// enabled checks in SQL, so a caller cannot attach a profile to a foreign or
/// disabled Worker. The caller resolves the unique-name conflict.
pub async fn insert_profile(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    profile: &NewWorkerProfile<'_>,
) -> Result<u64, sqlx::Error> {

    let enabled_flag = i64::from(profile.enabled);
    let write_result = sqlx::query(
        "INSERT INTO worker_profiles
         (id, name, description, worker_id, tmux_session, enabled, created_at, updated_at)
         SELECT ?, ?, ?, id, '', ?, ?, ?
         FROM workers WHERE id = ? AND owner_user_id IS ? AND enabled = 1",
    )
    .bind(profile.id)
    .bind(profile.name)
    .bind(profile.description)
    .bind(enabled_flag)
    .bind(profile.created_at)
    .bind(profile.created_at)
    .bind(profile.worker_id)
    .bind(owner_id(scope))
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// delete_profile
///
/// @description Delete one profile when its owning Worker belongs to the
/// authorized fleet scope. Ownership is resolved from the joined Worker row.
pub async fn delete_profile(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    profile_id: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "DELETE FROM worker_profiles WHERE id = ? AND worker_id IN
         (SELECT id FROM workers WHERE owner_user_id IS ?)",
    )
    .bind(profile_id)
    .bind(owner_id(scope))
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// find_profile_by_id
///
/// @description Reload one profile after a write to return hydrated data.
/// Scope is enforced from the joined Worker's owner.
pub async fn find_profile_by_id(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    profile_id: &str,
) -> Result<Option<WorkerProfile>, sqlx::Error> {

    let row = sqlx::query(
        "SELECT p.id,p.name,p.description,p.worker_id,p.enabled,
                w.name AS worker_name,w.status AS worker_status,w.enabled AS worker_enabled,
                w.last_seen_at AS worker_last_seen_at,w.owner_user_id,w.hosted_isolated,w.execution_mode
         FROM worker_profiles p JOIN workers w ON w.id = p.worker_id
         WHERE p.id = ? AND w.owner_user_id IS ?",
    )
    .bind(profile_id)
    .bind(owner_id(scope))
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let profile = map_profile(&row)?;

    Ok(Some(profile))
}

/// update_worker_presence
///
/// @description Record normalized presence for an already authenticated
/// Worker. Reject stale online heartbeats for a disabled database record.
pub async fn update_worker_presence(
    connection: &mut SqliteConnection,
    worker_id: &str,
    online: bool,
    seen_at: &str,
) -> Result<u64, sqlx::Error> {

    let status = if online { STATUS_ONLINE } else { STATUS_OFFLINE };
    let write_result = sqlx::query(
        "UPDATE workers SET status = ?, last_seen_at = ?, updated_at = ?
         WHERE id = ? AND (? = 'offline' OR enabled = 1)",
    )
    .bind(status)
    .bind(seen_at)
    .bind(seen_at)
    .bind(worker_id)
    .bind(status)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// reset_stale_presence
///
/// @description Clear persisted online status when starting an exclusive,
/// empty broker. Preserve last_seen_at: startup is not a Worker heartbeat.
/// Caller must own the disposable database and prevent concurrent brokers.
pub(crate) async fn reset_stale_presence(connection: &mut SqliteConnection,updated_at: &str) -> Result<u64,sqlx::Error> {

    let result = sqlx::query("UPDATE workers SET status=?,updated_at=? WHERE status=?")
        .bind(STATUS_OFFLINE).bind(updated_at).bind(STATUS_ONLINE)
        .execute(connection).await?;
    let affected_rows = result.rows_affected();

    Ok(affected_rows)
}

fn owner_id<'a>(scope: &'a WorkerScope<'a>) -> Option<&'a str> {

    match scope {
        WorkerScope::Admin => None,
        WorkerScope::Owner(owner_user_id) => Some(*owner_user_id),
    }
}

fn map_worker(row: &SqliteRow) -> Result<WorkerRecord, sqlx::Error> {

    let capabilities_json: String = row.try_get("capabilities_json")?;
    let capabilities = serde_json::from_str::<Vec<serde_json::Value>>(&capabilities_json)
        .unwrap_or_default();
    let enabled: i64 = row.try_get("enabled")?;
    let hosted_isolated: i64 = row.try_get("hosted_isolated")?;

    let worker = WorkerRecord {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        public_key: row.try_get("public_key")?,
        capabilities,
        owner_user_id: row.try_get("owner_user_id")?,
        hosted_isolated: hosted_isolated == 1,
        execution_mode: row.try_get("execution_mode")?,
        enabled: enabled == 1,
        status: row.try_get("status")?,
        last_seen_at: row.try_get("last_seen_at")?,
    };

    Ok(worker)
}

fn map_profile(row: &SqliteRow) -> Result<WorkerProfile, sqlx::Error> {

    let enabled: i64 = row.try_get("enabled")?;
    let worker_enabled: i64 = row.try_get("worker_enabled")?;
    let hosted_isolated: i64 = row.try_get("hosted_isolated")?;

    let profile = WorkerProfile {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        worker_id: row.try_get("worker_id")?,
        worker_name: row.try_get("worker_name")?,
        worker_status: row.try_get("worker_status")?,
        worker_last_seen_at: row.try_get("worker_last_seen_at")?,
        owner_user_id: row.try_get("owner_user_id")?,
        execution_mode: row.try_get("execution_mode")?,
        hosted_isolated: hosted_isolated == 1,
        enabled: enabled == 1 && worker_enabled == 1,
    };

    Ok(profile)
}
