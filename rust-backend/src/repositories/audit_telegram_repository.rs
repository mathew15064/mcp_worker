//! Per-user Telegram settings storage and audit detail queries
//! (owner: audit-telegram).
//!
//! The Node baseline has no per-user Telegram table. `userTelegramSettingsService`
//! stores the three values in `system_settings` under the user-scoped prefix
//! `user.<user id>.telegram`: `.enabled`, `.chat_id` and `.bot_token`. This
//! repository mirrors that exact key scheme so existing installations keep
//! reading and writing the same rows. No schema change is required.
//!
//! The audit detail query is a read-only projection of the baseline
//! `findAuditLogById` join. Payloads are stored JSON text; the service, not
//! this repository, owns the defence-in-depth redaction pass.

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Row, SqliteConnection};

use crate::repositories::settings_repository::{self, Setting};

const USER_TELEGRAM_NAMESPACE: &str = "user";
const USER_TELEGRAM_SECTION: &str = "telegram";
const SETTING_ENABLED: &str = "enabled";
const SETTING_CHAT_ID: &str = "chat_id";
const SETTING_BOT_TOKEN: &str = "bot_token";

/// AuditDetailRow
///
/// @description One stored request audit joined to its OAuth client display
/// name. Nullable columns stay optional so the API can emit JSON null exactly
/// as the baseline does.
pub struct AuditDetailRow {
    pub id: String,
    pub request_id: String,
    pub client_id: Option<String>,
    pub client_display_name: Option<String>,
    pub principal_id: Option<String>,
    pub actor_id: Option<String>,
    pub mcp_method: String,
    pub tool_name: Option<String>,
    pub result: String,
    pub http_status: i64,
    pub duration_ms: i64,
    pub created_at: String,
    pub request_payload: Option<String>,
    pub response_payload: Option<String>,
    pub request_truncated: i64,
    pub response_truncated: i64,
}

/// UserTelegramRow
///
/// @description Raw per-user Telegram settings. The stored token is returned
/// as-is so callers can report presence; it must never be serialized to an
/// HTTP response or written to a log.
pub struct UserTelegramRow {
    pub enabled: bool,
    pub chat_id: String,
    pub stored_token: Option<String>,
}

/// TelegramWriteError
///
/// @description Typed outcome of the atomic settings write. `Rollback` keeps
/// the original database failure distinct from a second failure while
/// releasing the writer transaction, so the service can report both honestly.
#[derive(Debug)]
pub enum TelegramWriteError {
    Database(sqlx::Error),
    Rollback {
        original: Box<sqlx::Error>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for TelegramWriteError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// find_audit_detail
///
/// @description Read one audit row and its client display name with a bound
/// identifier. The baseline joins on the historical `client_id`, which may be
/// null or refer to a client that no longer exists; the LEFT JOIN preserves
/// the audit row in both cases.
pub async fn find_audit_detail(
    connection: &mut SqliteConnection,
    audit_id: &str,
) -> Result<Option<AuditDetailRow>, sqlx::Error> {

    let row = sqlx::query(
        "SELECT a.id, a.request_id, a.client_id, a.principal_id, a.actor_id,
                a.mcp_method, a.tool_name, a.result, a.http_status, a.duration_ms,
                a.created_at, a.request_payload, a.response_payload,
                a.request_truncated, a.response_truncated,
                c.display_name AS client_display_name
         FROM mcp_request_audit a
         LEFT JOIN mcp_oauth_clients c ON c.client_id = a.client_id
         WHERE a.id = ? LIMIT 1",
    )
    .bind(audit_id)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let detail = AuditDetailRow {
        id: row.try_get("id")?,
        request_id: row.try_get("request_id")?,
        client_id: row.try_get("client_id")?,
        client_display_name: row.try_get("client_display_name")?,
        principal_id: row.try_get("principal_id")?,
        actor_id: row.try_get("actor_id")?,
        mcp_method: row.try_get("mcp_method")?,
        tool_name: row.try_get("tool_name")?,
        result: row.try_get("result")?,
        http_status: row.try_get("http_status")?,
        duration_ms: row.try_get("duration_ms")?,
        created_at: row.try_get("created_at")?,
        request_payload: row.try_get("request_payload")?,
        response_payload: row.try_get("response_payload")?,
        request_truncated: row.try_get("request_truncated")?,
        response_truncated: row.try_get("response_truncated")?,
    };

    Ok(Some(detail))
}

/// read_user_telegram
///
/// @description Read one user's own Telegram settings with the baseline
/// `user.<id>.telegram.*` keys in a single statement. Absent keys fall back to
/// the baseline defaults: disabled, empty chat id and no stored token.
pub async fn read_user_telegram(
    connection: &mut SqliteConnection,
    user_id: &str,
) -> Result<UserTelegramRow, sqlx::Error> {

    let keys = user_telegram_keys(user_id);
    let rows = sqlx::query("SELECT key, value FROM system_settings WHERE key IN (?, ?, ?)")
        .bind(&keys.enabled)
        .bind(&keys.chat_id)
        .bind(&keys.bot_token)
        .fetch_all(connection)
        .await?;

    let mut enabled_value = String::new();
    let mut chat_id = String::new();
    let mut token_value = String::new();
    for row in rows {
        let key: String = row.try_get("key")?;
        let value: String = row.try_get("value")?;
        if key == keys.enabled {
            enabled_value = value;
        } else if key == keys.chat_id {
            chat_id = value;
        } else if key == keys.bot_token {
            token_value = value;
        }
    }

    let enabled = enabled_value == "true" || enabled_value == "1";
    let stored_token = if token_value.is_empty() {
        None
    } else {
        Some(token_value)
    };
    let settings = UserTelegramRow { enabled, chat_id, stored_token };

    Ok(settings)
}

/// save_user_telegram
///
/// @description Persist enabled and chat id together, and write the encrypted
/// token only when one was supplied. An empty submission leaves any existing
/// `bot_token` row untouched instead of clearing it. The values land in one
/// `BEGIN IMMEDIATE` transaction so a failure cannot leave half of the user's
/// configuration updated.
pub async fn save_user_telegram(
    connection: &mut SqliteConnection,
    user_id: &str,
    enabled: bool,
    chat_id: &str,
    encrypted_token: Option<&str>,
    updated_at: &str,
) -> Result<(), TelegramWriteError> {

    let keys = user_telegram_keys(user_id);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = save_user_telegram_in_transaction(
        &mut transaction,
        &keys,
        enabled,
        chat_id,
        encrypted_token,
        updated_at,
    )
    .await;

    match result {
        Ok(()) => {
            transaction.commit().await?;
            Ok(())
        }
        Err(original) => {
            let error = rollback(transaction, original).await;
            Err(error)
        }
    }
}

async fn save_user_telegram_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    keys: &UserTelegramKeys,
    enabled: bool,
    chat_id: &str,
    encrypted_token: Option<&str>,
    updated_at: &str,
) -> Result<(), sqlx::Error> {

    let enabled_value = if enabled { "true" } else { "false" };
    let enabled_setting = Setting {
        key: keys.enabled.clone(),
        value: enabled_value.to_owned(),
        updated_at: updated_at.to_owned(),
    };
    settings_repository::set(&mut *transaction, &enabled_setting).await?;

    let chat_setting = Setting {
        key: keys.chat_id.clone(),
        value: chat_id.to_owned(),
        updated_at: updated_at.to_owned(),
    };
    settings_repository::set(&mut *transaction, &chat_setting).await?;

    if let Some(token) = encrypted_token {
        let token_setting = Setting {
            key: keys.bot_token.clone(),
            value: token.to_owned(),
            updated_at: updated_at.to_owned(),
        };
        settings_repository::set(&mut *transaction, &token_setting).await?;
    }

    Ok(())
}

async fn rollback(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: sqlx::Error,
) -> TelegramWriteError {

    match transaction.rollback().await {
        Ok(()) => TelegramWriteError::Database(original),
        Err(rollback_error) => TelegramWriteError::Rollback {
            original: Box::new(original),
            rollback: rollback_error,
        },
    }
}

struct UserTelegramKeys {
    enabled: String,
    chat_id: String,
    bot_token: String,
}

// The baseline userTelegramSettingsService keys() helper builds exactly this
// prefix. Keep it one place so reads and writes cannot drift apart.
fn user_telegram_keys(user_id: &str) -> UserTelegramKeys {

    let prefix = format!("{}.{}.{}", USER_TELEGRAM_NAMESPACE, user_id, USER_TELEGRAM_SECTION);
    UserTelegramKeys {
        enabled: format!("{}.{}", prefix, SETTING_ENABLED),
        chat_id: format!("{}.{}", prefix, SETTING_CHAT_ID),
        bot_token: format!("{}.{}", prefix, SETTING_BOT_TOKEN),
    }
}
