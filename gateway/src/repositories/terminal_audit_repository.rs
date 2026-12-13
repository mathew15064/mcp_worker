use laravel::db::sqlx;
use laravel::db::sqlx::{Row, SqliteConnection};

pub struct TerminalAudit<'a> {
    pub id: &'a str,
    pub profile_id: Option<&'a str>,
    pub profile_name: &'a str,
    pub actor_id: Option<&'a str>,
    pub event_type: &'a str,
    pub outcome: &'a str,
    pub detail_code: Option<&'a str>,
    pub created_at: &'a str,
}

pub struct TerminalAuditRecord {
    pub id: String,
    pub terminal_profile_id: Option<String>,
    pub profile_name_snapshot: String,
    pub actor_id: Option<String>,
    pub event_type: String,
    pub outcome: String,
    pub detail_code: Option<String>,
    pub created_at: String,
}

/// log
///
/// @description Preserve historical profile names even if the legacy terminal
/// profile does not exist. Worker profile IDs must not be treated as foreign
/// keys into the legacy terminal_profiles table.
pub async fn log(
    connection: &mut SqliteConnection,
    audit: &TerminalAudit<'_>,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "INSERT INTO terminal_connection_audit
         (id, terminal_profile_id, profile_name_snapshot, actor_id, event_type,
          outcome, detail_code, created_at)
         VALUES (?, (SELECT id FROM terminal_profiles WHERE id = ?), ?, ?, ?, ?, ?, ?)",
    )
    .bind(audit.id)
    .bind(audit.profile_id)
    .bind(audit.profile_name)
    .bind(audit.actor_id)
    .bind(audit.event_type)
    .bind(audit.outcome)
    .bind(audit.detail_code)
    .bind(audit.created_at)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// find_recent_for_profiles
///
/// @description Retrieve latest legacy terminal audit rows. Preserve all
/// timestamp ties rather than silently choosing an arbitrary event.
pub async fn find_recent_for_profiles(
    connection: &mut SqliteConnection,
) -> Result<Vec<TerminalAuditRecord>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT a.* FROM terminal_connection_audit a
         INNER JOIN (
            SELECT terminal_profile_id, MAX(created_at) AS latest
            FROM terminal_connection_audit WHERE terminal_profile_id IS NOT NULL
            GROUP BY terminal_profile_id
         ) x ON x.terminal_profile_id = a.terminal_profile_id AND x.latest = a.created_at
         ORDER BY a.terminal_profile_id, a.id",
    )
    .fetch_all(connection)
    .await?;

    let mut audits = Vec::new();

    for row in rows {
        let audit = TerminalAuditRecord {
            id: row.try_get("id")?,
            terminal_profile_id: row.try_get("terminal_profile_id")?,
            profile_name_snapshot: row.try_get("profile_name_snapshot")?,
            actor_id: row.try_get("actor_id")?,
            event_type: row.try_get("event_type")?,
            outcome: row.try_get("outcome")?,
            detail_code: row.try_get("detail_code")?,
            created_at: row.try_get("created_at")?,
        };
        audits.push(audit);
    }

    Ok(audits)
}
