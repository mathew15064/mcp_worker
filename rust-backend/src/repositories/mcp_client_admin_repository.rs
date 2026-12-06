//! Admin-only OAuth client repository queries (owner: admin-clients).
//!
//! All SQL for admin OAuth client management lives in this module. Business
//! authorization, secret generation and response shaping stay in the service.

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Row, Sqlite, SqliteConnection, Transaction};
use laravel::db::sqlx::sqlite::SqliteRow;

use crate::repositories::mcp_oauth_repository::{PublicClient, RevokedTokenCounts};

const STATUS_ACTIVE: &str = "active";
const STATUS_DISABLED: &str = "disabled";
const STATUS_REVOKED: &str = "revoked";

/// ClientStatus
///
/// @description Typed OAuth client lifecycle states. The database CHECK
/// constraint accepts exactly these three values.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientStatus {
    Active,
    Disabled,
    Revoked,
}

impl ClientStatus {

    /// as_str
    ///
    /// @description Map the business status to the stored TEXT value.
    pub fn as_str(self) -> &'static str {

        (match self {
            Self::Active => STATUS_ACTIVE,
            Self::Disabled => STATUS_DISABLED,
            Self::Revoked => STATUS_REVOKED,
        }) as _
    }
}

/// ClientTokenError
///
/// @description Typed failures of the transactional token-revocation helpers.
/// Rollback keeps the original failure so callers can report the real cause.
#[derive(Debug)]
pub enum ClientTokenError {
    ClientNotFound,
    Database(sqlx::Error),
    Rollback {
        original: Box<ClientTokenError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for ClientTokenError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// find_client_by_record_id
///
/// @description Load one client by its database record ID using the shared
/// browser-visible projection. The caller maps a missing row to its own
/// not-found contract; the secret hash is never selected or exposed.
/// Crate-visible because `PublicClient` is crate-visible; the public HTTP
/// surface is served by the controller, not this repository.
pub(crate) async fn find_client_by_record_id(
    connection: &mut SqliteConnection,
    record_id: &str,
) -> Result<Option<PublicClient>, sqlx::Error> {

    if record_id.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT id, client_id, display_name, principal_id, profile_id, owner_user_id,
                status, allowed_scopes_json, redirect_uris_json, last_authorized_at, is_public
         FROM mcp_oauth_clients WHERE id = ?",
    )
    .bind(record_id)
    .fetch_optional(connection)
    .await?;

    let client = row.as_ref().map(map_public_client).transpose()?;

    Ok(client)
}

/// find_client_by_record_id_for_owner
///
/// @description Load one client only when the record ID and owner both match.
/// A foreign client and a missing client are indistinguishable to the caller,
/// so a user-scoped route can answer 404 without leaking another owner's
/// client. The secret hash is never selected.
pub(crate) async fn find_client_by_record_id_for_owner(
    connection: &mut SqliteConnection,
    record_id: &str,
    owner_user_id: &str,
) -> Result<Option<PublicClient>, sqlx::Error> {

    if record_id.is_empty() || owner_user_id.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT id, client_id, display_name, principal_id, profile_id, owner_user_id,
                status, allowed_scopes_json, redirect_uris_json, last_authorized_at, is_public
         FROM mcp_oauth_clients WHERE id = ? AND owner_user_id = ?",
    )
    .bind(record_id)
    .bind(owner_user_id)
    .fetch_optional(connection)
    .await?;

    let client = row.as_ref().map(map_public_client).transpose()?;

    Ok(client)
}

/// update_client_status
///
/// @description Set the lifecycle status of one client record and return the
/// affected row count so the service can detect a concurrent delete.
pub async fn update_client_status(
    connection: &mut SqliteConnection,
    record_id: &str,
    status: ClientStatus,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_clients SET status = ?, updated_at = ? WHERE id = ?",
    )
    .bind(status.as_str())
    .bind(updated_at)
    .bind(record_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// update_client_secret_hash
///
/// @description Replace only the stored secret hash. The raw secret is never
/// passed to the repository; callers hash it before this function.
pub async fn update_client_secret_hash(
    connection: &mut SqliteConnection,
    record_id: &str,
    client_secret_hash: &str,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE id = ?",
    )
    .bind(client_secret_hash)
    .bind(updated_at)
    .bind(record_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// revoke_all_tokens_for_client
///
/// @description Revoke every currently valid access and refresh token of one
/// client in a single writer transaction. The client row is untouched so the
/// revoke action can keep the client visible with status 'revoked'.
pub async fn revoke_all_tokens_for_client(
    connection: &mut SqliteConnection,
    client_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, ClientTokenError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let outcome = revoke_tokens_in_transaction(&mut transaction, client_id, revoked_at).await;

    let counts = match outcome {
        Ok(counts) => counts,
        Err(error) => {
            let error = rollback_in_transaction(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await?;

    Ok(counts)
}

/// delete_client_with_tokens
///
/// @description Revoke the client's access and refresh tokens, then delete the
/// client row in one writer transaction. Any failure rolls both changes back,
/// so the row and its live tokens always agree. The caller must already have
/// authorized the deletion.
pub async fn delete_client_with_tokens(
    connection: &mut SqliteConnection,
    record_id: &str,
    client_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, ClientTokenError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let outcome = delete_in_transaction(&mut transaction, record_id, client_id, revoked_at).await;

    let counts = match outcome {
        Ok(counts) => counts,
        Err(error) => {
            let error = rollback_in_transaction(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await?;

    Ok(counts)
}

async fn delete_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    record_id: &str,
    client_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, ClientTokenError> {

    let counts = revoke_tokens_in_transaction(transaction, client_id, revoked_at).await?;

    let deletion = sqlx::query("DELETE FROM mcp_oauth_clients WHERE id = ?")
        .bind(record_id)
        .execute(&mut **transaction)
        .await
        .map_err(ClientTokenError::Database)?;

    if deletion.rows_affected() != 1 {
        return Err(ClientTokenError::ClientNotFound);
    }

    Ok(counts)
}

async fn revoke_tokens_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    client_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, ClientTokenError> {

    // The explicit ClientTokenError return type keeps this helper composable
    // with both callers; `?` here would otherwise infer sqlx::Error and break
    // the rollback error type at the transaction boundary.
    let access = sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET revoked_at = ?
         WHERE client_id = ? AND revoked_at IS NULL",
    )
    .bind(revoked_at)
    .bind(client_id)
    .execute(&mut **transaction)
    .await
    .map_err(ClientTokenError::Database)?;

    let refresh = sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET revoked_at = ?
         WHERE client_id = ? AND revoked_at IS NULL",
    )
    .bind(revoked_at)
    .bind(client_id)
    .execute(&mut **transaction)
    .await
    .map_err(ClientTokenError::Database)?;

    let counts = RevokedTokenCounts {
        access_revoked: access.rows_affected(),
        refresh_revoked: refresh.rows_affected(),
    };

    Ok(counts)
}

async fn rollback_in_transaction(
    transaction: Transaction<'_, Sqlite>,
    original: ClientTokenError,
) -> ClientTokenError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => ClientTokenError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

fn map_public_client(row: &SqliteRow) -> Result<PublicClient, sqlx::Error> {

    let allowed_scopes_json: String = row.try_get("allowed_scopes_json")?;
    let redirect_uris_json: String = row.try_get("redirect_uris_json")?;
    let is_public: i64 = row.try_get("is_public")?;
    let client = PublicClient {
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        display_name: row.try_get("display_name")?,
        principal_id: row.try_get("principal_id")?,
        profile_id: row.try_get("profile_id")?,
        owner_user_id: row.try_get("owner_user_id")?,
        status: row.try_get("status")?,
        allowed_scopes: parse_string_array(&allowed_scopes_json),
        redirect_uris: parse_string_array(&redirect_uris_json),
        last_authorized_at: row.try_get("last_authorized_at")?,
        is_public: is_public == 1,
    };

    Ok(client)
}

fn parse_string_array(json_text: &str) -> Vec<String> {

    // Match the baseline hydrate helpers: malformed or non-array JSON means
    // no values, never invented authorization.
    let parsed = serde_json::from_str::<serde_json::Value>(json_text);
    let Ok(serde_json::Value::Array(items)) = parsed else {
        return Vec::new();
    };

    let mut strings = Vec::new();
    for item in items {
        if let serde_json::Value::String(value) = item {
            strings.push(value);
        }
    }

    strings
}
