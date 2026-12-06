//! Admin audit detail and account Telegram business actions (owner: audit-telegram).
//!
//! The audit detail view returns the stored, already-sanitized payload, but a
//! second defence-in-depth pass removes anything that still looks like a
//! credential. The Telegram actions mirror the baseline per-user settings:
//! the bot token is only ever stored through `telegram_secret_service` and is
//! never returned. The test action reports that live delivery is unavailable
//! instead of claiming a message was sent.

use std::sync::OnceLock;

use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::repositories::audit_telegram_repository::{
    self, AuditDetailRow, TelegramWriteError,
};
use crate::services::telegram_secret_service::{self, TelegramKeys, TelegramSecretError};

const MAX_DEPTH: usize = 14;
const MAX_CHAT_ID_UTF16_UNITS: usize = 128;
const REDACTED: &str = "[REDACTED]";
const MAX_DEPTH_MARKER: &str = "[MAX_DEPTH]";

#[derive(Debug)]
pub enum AuditError {
    NotFound,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for AuditError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

#[derive(Debug)]
pub enum TelegramError {
    InvalidChatId,
    SecretUnavailable,
    NotConfigured,
    DeliveryUnavailable,
    Database(sqlx::Error),
    Rollback {
        original: Box<sqlx::Error>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for TelegramError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// AuditDetailView
///
/// @description Exact admin audit detail contract. Field order matches the
/// baseline response and every column is present even when its stored value is
/// null. Payloads are redacted strings, never typed business objects.
#[derive(Serialize)]
pub struct AuditDetailView {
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
    pub request_truncated: bool,
    pub response_truncated: bool,
}

/// UserTelegramView
///
/// @description Public account Telegram projection. It intentionally has no
/// token field; only a presence flag leaves this module.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTelegramView {
    pub enabled: bool,
    pub chat_id: String,
    pub has_token: bool,
}

/// TelegramInput
///
/// @description Parsed account form values. The token is borrowed so the
/// caller keeps ownership and can zeroize it after the service returns.
pub struct TelegramInput<'a> {
    pub enabled: bool,
    pub chat_id: &'a str,
    pub bot_token: &'a str,
}

/// audit_detail
///
/// @description Load one audit row by identifier and return the exact admin
/// projection. The row itself must already be sanitized at capture time; the
/// redaction pass below is a second line of defence for stored payloads that
/// predate capture-time sanitization or were written by another path.
pub async fn audit_detail(
    connection: &mut SqliteConnection,
    audit_id: &str,
) -> Result<AuditDetailView, AuditError> {

    let row = audit_telegram_repository::find_audit_detail(connection, audit_id).await?;
    let Some(row) = row else {
        return Err(AuditError::NotFound);
    };

    let view = audit_detail_view(row);

    Ok(view)
}

/// read_user_telegram
///
/// @description Read the current user's own Telegram configuration. Only the
/// presence of a stored token is exposed, never its value.
pub async fn read_user_telegram(
    connection: &mut SqliteConnection,
    user_id: &str,
) -> Result<UserTelegramView, TelegramError> {

    let row = audit_telegram_repository::read_user_telegram(connection, user_id).await?;
    let has_token = token_present(row.stored_token.as_deref());
    let view = UserTelegramView {
        enabled: row.enabled,
        chat_id: row.chat_id,
        has_token,
    };

    Ok(view)
}

/// save_user_telegram
///
/// @description Validate the chat id, encrypt a newly supplied token with the
/// configured application key, and persist the values atomically. An empty
/// token keeps the previously stored token instead of clearing it. The view
/// returned to the caller contains no secret.
pub async fn save_user_telegram(
    connection: &mut SqliteConnection,
    user_id: &str,
    input: &TelegramInput<'_>,
    keys: &TelegramKeys<'_>,
    now: DateTime<Utc>,
) -> Result<UserTelegramView, TelegramError> {

    let chat_id = normalize_chat_id(input.chat_id)?;
    let token = input.bot_token.trim();
    let encrypted_token = if token.is_empty() {
        None
    } else {
        let encrypted = telegram_secret_service::encrypt(token, keys)
            .map_err(map_secret_error)?;
        Some(encrypted)
    };

    let updated_at = format_time(now);
    let write_result = audit_telegram_repository::save_user_telegram(
        connection,
        user_id,
        input.enabled,
        &chat_id,
        encrypted_token.as_deref(),
        &updated_at,
    )
    .await;
    match write_result {
        Ok(()) => {}
        Err(error) => {
            let error = map_write_error(error);
            return Err(error);
        }
    }

    let view = read_user_telegram(connection, user_id).await?;

    Ok(view)
}

/// telegram_test_outcome
///
/// @description Report the honest outcome of the account test action. The
/// fixture has no live Telegram transport: configured credentials yield a
/// typed delivery-unavailable error, which the controller maps to an explicit
/// 503 instead of a fabricated success.
pub async fn telegram_test_outcome(
    connection: &mut SqliteConnection,
    user_id: &str,
) -> Result<(), TelegramError> {

    let row = audit_telegram_repository::read_user_telegram(connection, user_id).await?;
    let token_configured = token_present(row.stored_token.as_deref());
    let chat_configured = !row.chat_id.trim().is_empty();
    if !token_configured || !chat_configured {
        return Err(TelegramError::NotConfigured);
    }

    Err(TelegramError::DeliveryUnavailable)
}

/// prepare_telegram_test
///
/// @description Resolve only the current authorized user's credentials.
pub async fn prepare_telegram_test(
    connection:&mut SqliteConnection,user_id:&str,keys:&TelegramKeys<'_>,
) -> Result<crate::services::telegram_delivery_service::TelegramDelivery,TelegramError> {

    let row = audit_telegram_repository::read_user_telegram(connection,user_id).await?;
    if !token_present(row.stored_token.as_deref()) || row.chat_id.trim().is_empty() {
        return Err(TelegramError::NotConfigured);
    }
    let token = telegram_secret_service::decrypt(row.stored_token.as_deref(),keys).map_err(map_secret_error)?;
    let delivery = crate::services::telegram_delivery_service::TelegramDelivery::new(token,row.chat_id);

    Ok(delivery)
}

fn audit_detail_view(row: AuditDetailRow) -> AuditDetailView {

    let request_payload = redact_stored_payload(row.request_payload);
    let response_payload = redact_stored_payload(row.response_payload);
    AuditDetailView {
        id: row.id,
        request_id: row.request_id,
        client_id: row.client_id,
        client_display_name: row.client_display_name,
        principal_id: row.principal_id,
        actor_id: row.actor_id,
        mcp_method: row.mcp_method,
        tool_name: row.tool_name,
        result: row.result,
        http_status: row.http_status,
        duration_ms: row.duration_ms,
        created_at: row.created_at,
        request_payload,
        response_payload,
        request_truncated: row.request_truncated != 0,
        response_truncated: row.response_truncated != 0,
    }
}

fn token_present(stored_token: Option<&str>) -> bool {

    stored_token.is_some_and(|value| !value.trim().is_empty())
}

fn normalize_chat_id(value: &str) -> Result<String, TelegramError> {

    let chat_id = value.trim();
    let control_character = chat_id.chars().any(|character| character.is_control());
    if chat_id.encode_utf16().count() > MAX_CHAT_ID_UTF16_UNITS || control_character {
        return Err(TelegramError::InvalidChatId);
    }

    let normalized = chat_id.to_owned();

    Ok(normalized)
}

fn map_secret_error(error: TelegramSecretError) -> TelegramError {

    // Only the encryption configuration can make token storage impossible
    // here; the service already rejected an empty token before calling in.
    match error {
        TelegramSecretError::MissingToken
        | TelegramSecretError::TokenTooLarge
        | TelegramSecretError::InvalidKey
        | TelegramSecretError::InvalidEnvelope
        | TelegramSecretError::UnsupportedVersion
        | TelegramSecretError::EncryptionFailed
        | TelegramSecretError::DecryptionFailed => TelegramError::SecretUnavailable,
    }
}

fn map_write_error(error: TelegramWriteError) -> TelegramError {

    match error {
        TelegramWriteError::Database(original) => TelegramError::Database(original),
        TelegramWriteError::Rollback { original, rollback } => {
            TelegramError::Rollback { original, rollback }
        }
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// redact_stored_payload
///
/// @description Apply the capture-time redaction rules again at read time.
/// A parseable JSON document is sanitized structurally so sensitive keys are
/// removed; any other text is redacted as a plain string. The returned text
/// still round-trips through JSON as the baseline payload string does.
fn redact_stored_payload(stored: Option<String>) -> Option<String> {

    let stored = stored?;

    let parsed = serde_json::from_str::<Value>(&stored);
    let payload = match parsed {
        Ok(value) => match serde_json::to_string(&sanitize_json_value(&value, 0)) {
            Ok(serialized) => serialized,
            Err(_) => redact_string(&stored),
        },
        Err(_) => redact_string(&stored),
    };

    Some(payload)
}

fn sanitize_json_value(value: &Value, depth: usize) -> Value {

    if depth > MAX_DEPTH {
        return Value::String(MAX_DEPTH_MARKER.to_owned());
    }

    match value {
        Value::Object(fields) => {
            let mut output = Map::new();
            for (key, item) in fields {
                let sanitized_value = if sensitive_key(key) {
                    Value::String(REDACTED.to_owned())
                } else {
                    sanitize_json_value(item, depth + 1)
                };
                output.insert(redact_string(key), sanitized_value);
            }
            Value::Object(output)
        }
        Value::Array(items) => {
            let mut output = Vec::with_capacity(items.len());
            for item in items {
                output.push(sanitize_json_value(item, depth + 1));
            }
            Value::Array(output)
        }
        Value::String(text) => Value::String(redact_string(text)),
        _ => value.clone(),
    }
}

// Exact port of the baseline SENSITIVE_KEY regex from auditPayloadService.
fn sensitive_key(key: &str) -> bool {

    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| {
        Regex::new(
            r"(?i)(^|[_-])(authorization|cookie|set[_-]?cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret)([_-]|$)",
        )
        .expect("constant sensitive key pattern")
    });
    pattern.is_match(key)
}

// Exact port of the baseline redactString helper: bearer tokens first, then
// inline `key=value`/`key: value` credentials.
fn redact_string(value: &str) -> String {

    static BEARER: OnceLock<Regex> = OnceLock::new();
    static INLINE: OnceLock<Regex> = OnceLock::new();
    let bearer = BEARER.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+").expect("constant bearer pattern")
    });
    let inline = INLINE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(password|passwd|token|secret|api[_-]?key|client[_-]?secret)\s*([:=])\s*([^\s,;&]+)",
        )
        .expect("constant inline secret pattern")
    });

    let bearer_redacted = bearer.replace_all(value, "Bearer [REDACTED]");
    inline
        .replace_all(&bearer_redacted, "$1$2[REDACTED]")
        .into_owned()
}
