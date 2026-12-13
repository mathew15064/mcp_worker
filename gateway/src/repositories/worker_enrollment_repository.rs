use laravel::db::sqlx;
use laravel::db::sqlx::{Row, SqliteConnection};

pub struct EnrollmentToken {
    pub id: String,
    pub owner_user_id: Option<String>,
    pub enrollment_type: String,
    pub expires_at: String,
    pub used_at: Option<String>,
}

pub struct NewEnrollmentToken<'a> {
    pub id: &'a str,
    pub token_hash: &'a str,
    pub owner_user_id: Option<&'a str>,
    pub enrollment_type: &'a str,
    pub expires_at: &'a str,
    pub created_at: &'a str,
}

pub struct NewWorker<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub public_key: &'a str,
    pub capabilities_json: &'a str,
    pub owner_user_id: Option<&'a str>,
    pub execution_mode: &'a str,
    pub created_at: &'a str,
}

/// insert_token
///
/// @description Store only the enrollment token hash. Caller owns transaction.
pub async fn insert_token(connection: &mut SqliteConnection, token: &NewEnrollmentToken<'_>) -> Result<(), sqlx::Error> {

    sqlx::query("INSERT INTO worker_enrollment_tokens
        (id,token_hash,owner_user_id,enrollment_type,expires_at,created_at)
        VALUES (?,?,?,?,?,?)")
        .bind(token.id).bind(token.token_hash).bind(token.owner_user_id)
        .bind(token.enrollment_type).bind(token.expires_at).bind(token.created_at)
        .execute(connection).await?;

    Ok(())
}

pub async fn find_token(connection: &mut SqliteConnection, token_hash: &str) -> Result<Option<EnrollmentToken>, sqlx::Error> {

    let row = sqlx::query("SELECT id,owner_user_id,enrollment_type,expires_at,used_at
        FROM worker_enrollment_tokens WHERE token_hash=?")
        .bind(token_hash).fetch_optional(connection).await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let token = EnrollmentToken {
        id: row.try_get("id")?,
        owner_user_id: row.try_get("owner_user_id")?,
        enrollment_type: row.try_get("enrollment_type")?,
        expires_at: row.try_get("expires_at")?,
        used_at: row.try_get("used_at")?,
    };

    Ok(Some(token))
}

pub async fn count_active_personal_tokens(connection: &mut SqliteConnection, owner_id: &str, now: &str) -> Result<i64, sqlx::Error> {

    let count = sqlx::query_scalar("SELECT COUNT(*) FROM worker_enrollment_tokens
        WHERE owner_user_id=? AND enrollment_type='personal'
        AND used_at IS NULL AND expires_at>?")
        .bind(owner_id).bind(now).fetch_one(connection).await?;

    Ok(count)
}

pub async fn count_personal_workers(connection: &mut SqliteConnection, owner_id: &str) -> Result<i64, sqlx::Error> {

    let count = sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE owner_user_id=? AND execution_mode='personal'")
        .bind(owner_id).fetch_one(connection).await?;

    Ok(count)
}

pub async fn consume_token(connection: &mut SqliteConnection, id: &str, used_at: &str) -> Result<bool, sqlx::Error> {

    let write = sqlx::query("UPDATE worker_enrollment_tokens SET used_at=? WHERE id=? AND used_at IS NULL")
        .bind(used_at).bind(id).execute(connection).await?;
    let consumed = write.rows_affected() == 1;

    Ok(consumed)
}

pub async fn insert_worker(connection: &mut SqliteConnection, worker: &NewWorker<'_>) -> Result<(), sqlx::Error> {

    sqlx::query("INSERT INTO workers
        (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
        VALUES (?,?,?,?,?,?,1,'offline',?,?)")
        .bind(worker.id).bind(worker.name).bind(worker.public_key).bind(worker.capabilities_json)
        .bind(worker.owner_user_id).bind(worker.execution_mode).bind(worker.created_at).bind(worker.created_at)
        .execute(connection).await?;

    Ok(())
}
