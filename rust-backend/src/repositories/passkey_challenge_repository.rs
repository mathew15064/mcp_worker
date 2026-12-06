use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Row, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteRow;

const MAX_CHALLENGES: i64 = 5000;
const CHALLENGE_TTL_MS: i64 = 300_000;

#[derive(Clone, Copy)]
pub enum Operation {
    Register,
    Login,
}

impl Operation {

    fn as_str(self) -> &'static str {

        (match self {
            Self::Register => "register",
            Self::Login => "login",
        }) as _
    }
}

pub struct ChallengeInput<'a> {
    pub request_id: &'a str,
    pub session_binding: &'a str,
    pub operation: Operation,
    pub owner_id: Option<&'a str>,
    pub owner_binding: Option<&'a str>,
    pub user_handle: Option<&'a str>,
    pub challenge: &'a str,
    pub origin: &'a str,
    pub rp_id: &'a str,
}

pub struct Challenge {
    pub request_id: String,
    pub session_binding: String,
    pub operation: String,
    pub owner_id: Option<String>,
    pub owner_binding: Option<String>,
    pub user_handle: Option<String>,
    pub challenge: String,
    pub origin: String,
    pub rp_id: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub enum ChallengeError {
    CapacityReached,
    ExpiryOverflow,
    Database(sqlx::Error),
    Rollback {
        original: Box<ChallengeError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for ChallengeError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// create_challenge
///
/// @description Replace the challenge for the same session and operation,
/// remove expired entries, enforce the global cap, and insert atomically.
/// The service supplies random request IDs and HMAC session bindings.
pub async fn create_challenge(
    connection: &mut SqliteConnection,
    input: &ChallengeInput<'_>,
    now_ms: i64,
) -> Result<(), ChallengeError> {

    let expires_at = now_ms.checked_add(CHALLENGE_TTL_MS)
        .ok_or(ChallengeError::ExpiryOverflow)?;
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    if let Err(error) = create_in_transaction(&mut transaction, input, now_ms, expires_at).await {
        if let Err(rollback) = transaction.rollback().await {
            let rollback_error = ChallengeError::Rollback {
                original: Box::new(error),
                rollback,
            };

            return Err(rollback_error);
        }

        return Err(error);
    }

    transaction.commit().await?;

    Ok(())
}

/// consume_challenge
///
/// @description Atomically remove and return a challenge only for its
/// original session, operation and unexpired lifetime. Consumption does not
/// prove a WebAuthn assertion; cryptographic verification remains mandatory.
pub async fn consume_challenge(
    connection: &mut SqliteConnection,
    request_id: &str,
    session_binding: &str,
    operation: Operation,
    now_ms: i64,
) -> Result<Option<Challenge>, sqlx::Error> {

    if !valid_request_id(request_id) {
        return Ok(None);
    }

    let row = sqlx::query(
        "DELETE FROM passkey_challenges
         WHERE request_id = ? AND session_binding = ? AND operation = ? AND expires_at > ?
         RETURNING *",
    )
    .bind(request_id)
    .bind(session_binding)
    .bind(operation.as_str())
    .bind(now_ms)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let challenge = map_challenge(&row)?;

    Ok(Some(challenge))
}

async fn create_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    input: &ChallengeInput<'_>,
    now_ms: i64,
    expires_at: i64,
) -> Result<(), ChallengeError> {

    sqlx::query(
        "DELETE FROM passkey_challenges WHERE expires_at <= ?
         OR (session_binding = ? AND operation = ?)",
    )
    .bind(now_ms)
    .bind(input.session_binding)
    .bind(input.operation.as_str())
    .execute(&mut **transaction)
    .await?;

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey_challenges")
        .fetch_one(&mut **transaction)
        .await?;

    if count >= MAX_CHALLENGES {
        return Err(ChallengeError::CapacityReached);
    }

    sqlx::query(
        "INSERT INTO passkey_challenges
         (request_id,session_binding,operation,owner_id,owner_binding,user_handle,
          challenge,origin,rp_id,expires_at)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(input.request_id)
    .bind(input.session_binding)
    .bind(input.operation.as_str())
    .bind(input.owner_id)
    .bind(input.owner_binding)
    .bind(input.user_handle)
    .bind(input.challenge)
    .bind(input.origin)
    .bind(input.rp_id)
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

fn valid_request_id(request_id: &str) -> bool {

    if request_id.len() != 48 {
        return false;
    }

    for character in request_id.bytes() {
        if !character.is_ascii_digit() && !(b'a'..=b'f').contains(&character) {
            return false;
        }
    }

    true
}

fn map_challenge(row: &SqliteRow) -> Result<Challenge, sqlx::Error> {

    let challenge = Challenge {
        request_id: row.try_get("request_id")?,
        session_binding: row.try_get("session_binding")?,
        operation: row.try_get("operation")?,
        owner_id: row.try_get("owner_id")?,
        owner_binding: row.try_get("owner_binding")?,
        user_handle: row.try_get("user_handle")?,
        challenge: row.try_get("challenge")?,
        origin: row.try_get("origin")?,
        rp_id: row.try_get("rp_id")?,
        expires_at: row.try_get("expires_at")?,
    };

    Ok(challenge)
}
