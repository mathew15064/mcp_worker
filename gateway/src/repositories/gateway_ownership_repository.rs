//! Worker socket ownership for an active-active gateway cluster.
//!
//! Exactly one gateway process holds a Worker's registered socket generation
//! at a time. The row is advisory routing state, refreshed on every heartbeat
//! and scoped by the exact signed generation, so a stale process can never
//! clear or steal a newer socket.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use laravel::db::sqlx::{self, SqliteConnection};

pub const OWNERSHIP_TTL_SECONDS: u64 = 75;

/// claim
///
/// @description Record that this gateway now owns the socket generation. A
/// reconnect (new generation) replaces the previous owner atomically.
pub async fn claim(connection: &mut SqliteConnection, worker_id: &str, gateway_id: &str, generation: &str, updated_at: &str) -> Result<(), sqlx::Error> {

    sqlx::query(
        "INSERT INTO worker_gateway (worker_id,gateway_id,generation,updated_at) VALUES (?,?,?,?)
         ON CONFLICT(worker_id) DO UPDATE SET gateway_id=excluded.gateway_id,generation=excluded.generation,updated_at=excluded.updated_at",
    )
    .bind(worker_id)
    .bind(gateway_id)
    .bind(generation)
    .bind(updated_at)
    .execute(connection)
    .await?;

    Ok(())
}

/// refresh
///
/// @description Extend ownership only when the row still names this exact
/// gateway and generation. A replaced socket cannot refresh the new owner.
pub async fn refresh(connection: &mut SqliteConnection, worker_id: &str, gateway_id: &str, generation: &str, updated_at: &str) -> Result<u64, sqlx::Error> {

    let result = sqlx::query(
        "UPDATE worker_gateway SET updated_at=? WHERE worker_id=? AND gateway_id=? AND generation=?",
    )
    .bind(updated_at)
    .bind(worker_id)
    .bind(gateway_id)
    .bind(generation)
    .execute(connection)
    .await?;

    Ok(result.rows_affected())
}

/// release
///
/// @description Drop ownership for this exact generation only. A socket that
/// was already replaced must not remove the newer owner's row.
pub async fn release(connection: &mut SqliteConnection, worker_id: &str, gateway_id: &str, generation: &str) -> Result<u64, sqlx::Error> {

    let result = sqlx::query(
        "DELETE FROM worker_gateway WHERE worker_id=? AND gateway_id=? AND generation=?",
    )
    .bind(worker_id)
    .bind(gateway_id)
    .bind(generation)
    .execute(connection)
    .await?;

    Ok(result.rows_affected())
}

/// owner
///
/// @description Current owner gateway of a Worker, or None when no live
/// generation is recorded or the last heartbeat is older than the lease.
pub async fn owner(connection: &mut SqliteConnection, worker_id: &str) -> Result<Option<String>, sqlx::Error> {

    let cutoff = lease_cutoff();
    let gateway: Option<String> = sqlx::query_scalar(
        "SELECT gateway_id FROM worker_gateway WHERE worker_id=? AND updated_at>=?",
    )
    .bind(worker_id)
    .bind(cutoff)
    .fetch_optional(connection)
    .await?;

    Ok(gateway)
}

/// live_owners
///
/// @description Set of Worker IDs whose live socket is owned by any gateway.
pub async fn live_owners(connection: &mut SqliteConnection) -> Result<std::collections::HashSet<String>, sqlx::Error> {

    let cutoff = lease_cutoff();
    let ids: Vec<String> = sqlx::query_scalar("SELECT worker_id FROM worker_gateway WHERE updated_at>=?")
        .bind(cutoff)
        .fetch_all(connection)
        .await?;

    Ok(ids.into_iter().collect())
}

/// owned_by
///
/// @description Whether this exact gateway and generation still owns a Worker.
pub async fn owned_by(connection: &mut SqliteConnection, worker_id: &str, gateway_id: &str, generation: &str) -> Result<bool, sqlx::Error> {

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM worker_gateway WHERE worker_id=? AND gateway_id=? AND generation=?",
    )
    .bind(worker_id)
    .bind(gateway_id)
    .bind(generation)
    .fetch_one(connection)
    .await?;

    Ok(count != 0)
}

/// prune_expired
///
/// @description Remove rows whose owner stopped heartbeating, and mark their
/// Workers offline. Called at startup so a crashed gateway does not leave a
/// stale online status behind. Only rows that are already expired are touched,
/// so a concurrently live gateway is never affected.
pub async fn prune_expired(connection: &mut SqliteConnection, updated_at: &str) -> Result<Vec<String>, sqlx::Error> {

    let cutoff = lease_cutoff();
    let expired: Vec<(String, String)> = sqlx::query_as(
        "SELECT worker_id, gateway_id FROM worker_gateway WHERE updated_at<?",
    )
    .bind(&cutoff)
    .fetch_all(&mut *connection)
    .await?;

    for (worker_id, gateway_id) in &expired {
        sqlx::query("DELETE FROM worker_gateway WHERE worker_id=? AND gateway_id=? AND updated_at<?")
            .bind(worker_id)
            .bind(gateway_id)
            .bind(&cutoff)
            .execute(&mut *connection)
            .await?;
        sqlx::query("UPDATE workers SET status='offline',updated_at=? WHERE id=? AND status='online' AND NOT EXISTS (SELECT 1 FROM worker_gateway WHERE worker_id=workers.id)")
            .bind(updated_at)
            .bind(worker_id)
            .execute(&mut *connection)
            .await?;
    }

    Ok(expired.into_iter().map(|(worker_id, _)| worker_id).collect())
}

/// lease_cutoff
///
/// @description RFC 3339 timestamp that separates live ownership from stale.
fn lease_cutoff() -> String {

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let cutoff = now.saturating_sub(Duration::from_secs(OWNERSHIP_TTL_SECONDS));
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(cutoff.as_millis() as i64)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default()
}
