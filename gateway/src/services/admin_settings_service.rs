//! Admin runtime settings business actions (owner: admin-settings).
//!
//! Settings are stored as flat `system_settings` rows exactly as the Node
//! baseline does. Multi-key saves use one `BEGIN IMMEDIATE` writer
//! transaction so a failed validation or encryption step cannot leave a
//! partially updated MCP/Telegram/Turnstile configuration behind.
//!
//! The fixture deliberately performs no outbound provider calls:
//! Turnstile verification and Telegram delivery return typed
//! "unavailable" errors instead of pretending a check or send succeeded.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use ring::hmac;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::repositories::settings_repository::{self, Setting};
use crate::services::application_key_service;
use crate::services::telegram_secret_service::{self, TelegramKeys};

const SECTION_DATABASE: &str = "database";
const SECTION_MCP: &str = "mcp";
const SECTION_TELEGRAM: &str = "telegram";
const SECTION_TURNSTILE: &str = "turnstile";
const SECTION_RUNTIME: &str = "runtime";
const SECTION_NAMES: [&str; 5] = [
    SECTION_DATABASE,
    SECTION_MCP,
    SECTION_TELEGRAM,
    SECTION_TURNSTILE,
    SECTION_RUNTIME,
];

const SETTING_MCP_ENABLED: &str = "mcp.enabled";
const SETTING_MCP_PUBLIC_BASE_URL: &str = "mcp.public_base_url";
const SETTING_MCP_ACCESS_TOKEN_TTL_SECONDS: &str = "mcp.access_token_ttl_seconds";
const SETTING_MCP_REFRESH_TOKEN_TTL_SECONDS: &str = "mcp.refresh_token_ttl_seconds";
const SETTING_MCP_AUTH_CODE_TTL_SECONDS: &str = "mcp.auth_code_ttl_seconds";
const SETTING_MCP_RATE_LIMIT_PER_MINUTE: &str = "mcp.rate_limit_per_minute";

const SETTING_TELEGRAM_ENABLED: &str = "telegram.enabled";
const SETTING_TELEGRAM_CHAT_ID: &str = "telegram.chat_id";
const SETTING_TELEGRAM_BOT_TOKEN: &str = "telegram.bot_token";

const SETTING_TURNSTILE_ENABLED: &str = "turnstile.enabled";
const SETTING_TURNSTILE_SITE_KEY: &str = "turnstile.site_key";
const SETTING_TURNSTILE_SECRET_KEY: &str = "turnstile.secret_key";
const SETTING_TURNSTILE_VERIFIED_FINGERPRINT: &str = "turnstile.verified_fingerprint";
const SETTING_TURNSTILE_PASSED: &str = "turnstile.passed";
const SETTING_TURNSTILE_FAILED: &str = "turnstile.failed";
const SETTING_TURNSTILE_LAST_CHECKED_AT: &str = "turnstile.last_checked_at";
const SETTING_TURNSTILE_LAST_RESULT: &str = "turnstile.last_result";
const SETTING_TURNSTILE_LAST_ERROR: &str = "turnstile.last_error";

const DEFAULT_MCP_PUBLIC_BASE_URL: &str = "http://localhost:3333";

// Units: seconds for token lifetimes, requests per minute for the limiter.
const ACCESS_TOKEN_TTL_MIN_SECONDS: i64 = 60;
const ACCESS_TOKEN_TTL_MAX_SECONDS: i64 = 86_400;
const ACCESS_TOKEN_TTL_DEFAULT_SECONDS: i64 = 900;
const REFRESH_TOKEN_TTL_MIN_SECONDS: i64 = 3_600;
const REFRESH_TOKEN_TTL_MAX_SECONDS: i64 = 31_536_000;
const REFRESH_TOKEN_TTL_DEFAULT_SECONDS: i64 = 2_592_000;
const AUTH_CODE_TTL_MIN_SECONDS: i64 = 60;
const AUTH_CODE_TTL_MAX_SECONDS: i64 = 3_600;
const AUTH_CODE_TTL_DEFAULT_SECONDS: i64 = 300;
const RATE_LIMIT_MIN_PER_MINUTE: i64 = 1;
const RATE_LIMIT_MAX_PER_MINUTE: i64 = 10_000;
const RATE_LIMIT_DEFAULT_PER_MINUTE: i64 = 120;

const TELEGRAM_CHAT_ID_MAX_UNITS: usize = 128;

const TURNSTILE_SITE_KEY_MIN_UNITS: usize = 12;
const TURNSTILE_SITE_KEY_MAX_UNITS: usize = 128;
const TURNSTILE_SECRET_MIN_UNITS: usize = 12;
const TURNSTILE_SECRET_MAX_UNITS: usize = 512;
const TURNSTILE_TEST_SITE_KEY_MAX_UNITS: usize = 128;
const TURNSTILE_TEST_SECRET_MAX_UNITS: usize = 512;

// Turnstile secrets keep the Node baseline envelope version and AAD so an
// existing stored value remains readable by both implementations.
const TURNSTILE_SECRET_VERSION: &str = "enc:v1";
const TURNSTILE_SECRET_ENVELOPE_PREFIX: &str = "enc:v1:";
const TURNSTILE_SECRET_AAD: &str = "mcp_worker:turnstile-secret:v1";

const APPLICATION_KEY_BYTES: usize = 32;
const RUNTIME_NODE_ENV: &str = "development";
const RUNTIME_BACKEND: &str = "rust";

#[derive(Debug)]
pub enum AdminSettingsError {
    InvalidBaseUrl,
    /// Reserved for a strict numeric mode. The baseline treats malformed or
    /// zero numeric input as "use the default" and clamps every other value,
    /// so the save paths below never return this variant.
    InvalidNumber,
    InvalidChatId,
    InvalidTurnstileKeys,
    TurnstileIncomplete,
    TurnstileNotVerified,
    TelegramNotConfigured,
    SecretUnavailable,
    VerificationUnavailable,
    DeliveryUnavailable,
    UnknownSection,
    Database(sqlx::Error),
    Rollback {
        original: Box<AdminSettingsError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for AdminSettingsError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

pub struct McpSettingsInput<'a> {
    pub enabled: bool,
    pub public_base_url: &'a str,
    pub access_token_ttl_seconds: &'a str,
    pub refresh_token_ttl_seconds: &'a str,
    pub auth_code_ttl_seconds: &'a str,
    pub rate_limit_per_minute: &'a str,
}

pub struct TurnstileSettingsInput<'a> {
    pub site_key: &'a str,
    pub secret_key: &'a str,
    pub enabled: bool,
}

pub struct TurnstileTestInput<'a> {
    pub site_key: &'a str,
    pub secret_key: &'a str,
    pub response_token: &'a str,
}

pub struct TelegramSettingsInput<'a> {
    pub enabled: bool,
    pub chat_id: &'a str,
    pub bot_token: &'a str,
}

#[derive(Serialize)]
pub struct McpSettingsView {
    pub enabled: bool,
    pub public_base_url: String,
    pub access_token_ttl_seconds: i64,
    pub refresh_token_ttl_seconds: i64,
    pub auth_code_ttl_seconds: i64,
    pub rate_limit_per_minute: i64,
}

#[derive(Serialize)]
pub struct TelegramSettingsView {
    pub enabled: bool,
    pub has_token: bool,
    pub chat_id: String,
}

#[derive(Serialize)]
pub struct TurnstileMonitoringView {
    pub enabled: bool,
    pub site_key: String,
    pub has_secret: bool,
    pub active: bool,
    pub passed: i64,
    pub failed: i64,
    pub last_checked_at: String,
    pub last_result: String,
    pub last_error: String,
}

#[derive(Serialize)]
pub struct RuntimeSettingsView {
    pub version: &'static str,
    pub git_sha: Option<String>,
    pub build_time: Option<String>,
    pub node_env: &'static str,
    pub tool_count: usize,
    pub backend: &'static str,
}

#[derive(Serialize)]
pub struct SettingsSnapshot {
    pub section: String,
    pub mcp: McpSettingsView,
    pub telegram: TelegramSettingsView,
    pub turnstile: TurnstileMonitoringView,
    pub runtime: RuntimeSettingsView,
}

/// seed_production_mcp_defaults
///
/// @description Match Node startup: seed missing settings atomically, never
/// overwrite existing owner settings. Reject an origin mismatch before writes.
pub(crate) async fn seed_production_mcp_defaults(connection:&mut SqliteConnection,defaults:&McpSettingsView,now:DateTime<Utc>) -> Result<(),AdminSettingsError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = async {
        let base = runtime_public_base(&mut transaction,&defaults.public_base_url).await?;
        if crate::production_config::validate_origin(&base).ok().map(|(origin,_)|origin).as_deref()!=Some(&defaults.public_base_url) {
            return Err(AdminSettingsError::InvalidBaseUrl);
        }
        let updated_at = format_time(now);
        let settings = [
            setting(SETTING_MCP_ENABLED,boolean_text(defaults.enabled),&updated_at),
            setting(SETTING_MCP_PUBLIC_BASE_URL,defaults.public_base_url.clone(),&updated_at),
            setting(SETTING_MCP_ACCESS_TOKEN_TTL_SECONDS,defaults.access_token_ttl_seconds.to_string(),&updated_at),
            setting(SETTING_MCP_REFRESH_TOKEN_TTL_SECONDS,defaults.refresh_token_ttl_seconds.to_string(),&updated_at),
            setting(SETTING_MCP_AUTH_CODE_TTL_SECONDS,defaults.auth_code_ttl_seconds.to_string(),&updated_at),
            setting(SETTING_MCP_RATE_LIMIT_PER_MINUTE,defaults.rate_limit_per_minute.to_string(),&updated_at),
        ];
        for entry in settings {
            if settings_repository::get(&mut transaction,&entry.key).await?.is_none() {
                settings_repository::set(&mut transaction,&entry).await?;
            }
        }
        Ok(())
    }.await;
    match result {
        Ok(()) => { transaction.commit().await?; Ok(()) }
        Err(error) => Err(rollback(transaction,error).await),
    }
}

/// save_mcp_settings
///
/// @description Validate the public base URL and persist all six MCP runtime
/// keys atomically. Numeric fields follow the baseline defaults and clamp
/// ranges; an invalid URL is rejected before any write.
pub async fn save_mcp_settings(
    connection: &mut SqliteConnection,
    input: &McpSettingsInput<'_>,
    now: DateTime<Utc>,
) -> Result<(), AdminSettingsError> {

    let public_base_url = normalize_public_base_url(input.public_base_url)?;
    let access_token_ttl_seconds = clamp_integer(
        input.access_token_ttl_seconds,
        ACCESS_TOKEN_TTL_MIN_SECONDS,
        ACCESS_TOKEN_TTL_MAX_SECONDS,
        ACCESS_TOKEN_TTL_DEFAULT_SECONDS,
    );
    let refresh_token_ttl_seconds = clamp_integer(
        input.refresh_token_ttl_seconds,
        REFRESH_TOKEN_TTL_MIN_SECONDS,
        REFRESH_TOKEN_TTL_MAX_SECONDS,
        REFRESH_TOKEN_TTL_DEFAULT_SECONDS,
    );
    let auth_code_ttl_seconds = clamp_integer(
        input.auth_code_ttl_seconds,
        AUTH_CODE_TTL_MIN_SECONDS,
        AUTH_CODE_TTL_MAX_SECONDS,
        AUTH_CODE_TTL_DEFAULT_SECONDS,
    );
    let rate_limit_per_minute = clamp_integer(
        input.rate_limit_per_minute,
        RATE_LIMIT_MIN_PER_MINUTE,
        RATE_LIMIT_MAX_PER_MINUTE,
        RATE_LIMIT_DEFAULT_PER_MINUTE,
    );
    let updated_at = format_time(now);
    let settings = vec![
        setting(SETTING_MCP_ENABLED, boolean_text(input.enabled), &updated_at),
        setting(SETTING_MCP_PUBLIC_BASE_URL, public_base_url, &updated_at),
        setting(
            SETTING_MCP_ACCESS_TOKEN_TTL_SECONDS,
            access_token_ttl_seconds.to_string(),
            &updated_at,
        ),
        setting(
            SETTING_MCP_REFRESH_TOKEN_TTL_SECONDS,
            refresh_token_ttl_seconds.to_string(),
            &updated_at,
        ),
        setting(
            SETTING_MCP_AUTH_CODE_TTL_SECONDS,
            auth_code_ttl_seconds.to_string(),
            &updated_at,
        ),
        setting(
            SETTING_MCP_RATE_LIMIT_PER_MINUTE,
            rate_limit_per_minute.to_string(),
            &updated_at,
        ),
    ];

    write_settings(connection, &settings).await
}

/// save_turnstile_settings
///
/// @description Validate and persist the Turnstile configuration in one
/// transaction. The secret is encrypted with the application key and is
/// never returned. Enabling requires a fingerprint produced only by a real
/// successful Cloudflare test; this fixture never fabricates one.
pub async fn save_turnstile_settings(
    connection: &mut SqliteConnection,
    input: &TurnstileSettingsInput<'_>,
    keys: &TelegramKeys<'_>,
    now: DateTime<Utc>,
) -> Result<(), AdminSettingsError> {

    validate_turnstile_site_key(input.site_key.trim())?;
    validate_turnstile_secret(input.secret_key)?;

    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = save_turnstile_in_transaction(&mut transaction, input, keys, &updated_at).await;

    match result {
        Ok(()) => {
            transaction.commit().await?;
            Ok(())
        }
        Err(error) => {
            let error = rollback(transaction, error).await;
            Err(error)
        }
    }
}

async fn save_turnstile_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    input: &TurnstileSettingsInput<'_>,
    keys: &TelegramKeys<'_>,
    updated_at: &str,
) -> Result<(), AdminSettingsError> {

    let site_key = input.site_key.trim();
    let provided_secret = input.secret_key;
    let stored_secret = settings_repository::get(transaction, SETTING_TURNSTILE_SECRET_KEY)
        .await?
        .unwrap_or_default();
    let has_stored_secret = stored_secret.starts_with(TURNSTILE_SECRET_ENVELOPE_PREFIX);

    let mut stored_secret_envelope = None;
    if !provided_secret.is_empty() {
        stored_secret_envelope = Some(encrypt_turnstile_secret(provided_secret, keys)?);
    }

    if input.enabled {
        if site_key.is_empty() || (provided_secret.is_empty() && !has_stored_secret) {
            return Err(AdminSettingsError::TurnstileIncomplete);
        }

        let actual_secret = if provided_secret.is_empty() {
            decrypt_turnstile_secret(&stored_secret, keys)?
        } else {
            Zeroizing::new(provided_secret.to_owned())
        };
        let stored_fingerprint = settings_repository::get(
            transaction,
            SETTING_TURNSTILE_VERIFIED_FINGERPRINT,
        )
        .await?
        .unwrap_or_default();
        let fingerprint = turnstile_fingerprint(keys, site_key, actual_secret.as_str())?;

        if stored_fingerprint != fingerprint {
            return Err(AdminSettingsError::TurnstileNotVerified);
        }
    }

    let mut settings = vec![
        setting(SETTING_TURNSTILE_ENABLED, boolean_text(input.enabled), updated_at),
        setting(SETTING_TURNSTILE_SITE_KEY, site_key.to_owned(), updated_at),
    ];
    if let Some(envelope) = stored_secret_envelope {
        settings.push(setting(SETTING_TURNSTILE_SECRET_KEY, envelope, updated_at));
    }

    write_settings_in_transaction(transaction, &settings).await
}

/// verify_turnstile
///
/// @description Report an honest verification outcome for a candidate
/// Turnstile configuration. The existing Rust verifier fixes its endpoint to
/// Cloudflare and exposes no injectable transport, so this fixture must not
/// submit the token: it validates the configuration shape and returns the
/// typed `VerificationUnavailable` outcome without writing any state.
pub async fn verify_turnstile(
    connection: &mut SqliteConnection,
    input: &TurnstileTestInput<'_>,
    keys: &TelegramKeys<'_>,
) -> Result<(), AdminSettingsError> {

    let site_key = input.site_key.trim();
    if site_key.is_empty()
        || site_key.encode_utf16().count() > TURNSTILE_TEST_SITE_KEY_MAX_UNITS
        || (!input.secret_key.is_empty()
            && input.secret_key.encode_utf16().count() > TURNSTILE_TEST_SECRET_MAX_UNITS)
    {
        return Err(AdminSettingsError::InvalidTurnstileKeys);
    }

    // Touch the same secret material a real verifier would need, so an
    // unreadable stored envelope is reported separately from a missing
    // outbound transport. The response token is intentionally not submitted.
    let _response_token = input.response_token;
    if input.secret_key.is_empty() {
        let stored_secret = settings_repository::get(connection, SETTING_TURNSTILE_SECRET_KEY)
            .await?
            .unwrap_or_default();
        if stored_secret.starts_with(TURNSTILE_SECRET_ENVELOPE_PREFIX) {
            let decrypted = decrypt_turnstile_secret(&stored_secret, keys)?;
            drop(decrypted);
        }
    } else {
        let _candidate = Zeroizing::new(input.secret_key.to_owned());
    }

    Err(AdminSettingsError::VerificationUnavailable)
}

/// Stored browser challenge settings, compared after a provider call so a
/// result for an old key can never authorize a login under a new policy.
#[derive(PartialEq,Eq)]
pub struct BrowserChallenge {
    pub site_key:String,
    envelope:String,
}

impl BrowserChallenge {

    pub fn verifier(&self,key:&str,origin:&str) -> Result<crate::auth::turnstile_service::TurnstileVerifier,AdminSettingsError> {

        let keys = TelegramKeys {application_key:Some(key),terminal_key:None,legacy_telegram_key:None,session_secret:None};
        let secret = decrypt_turnstile_secret(&self.envelope,&keys)?;
        let verifier = crate::auth::turnstile_service::TurnstileVerifier::new(&self.site_key,&secret,origin,false)
            .map_err(|_| AdminSettingsError::VerificationUnavailable)?;

        Ok(verifier)
    }
}

/// browser_challenge
///
/// @description Load the current enabled policy without fabricating an
/// inactive widget when a configured secret cannot be verified.
pub async fn browser_challenge(connection:&mut SqliteConnection) -> Result<Option<BrowserChallenge>,AdminSettingsError> {

    let enabled = settings_repository::get(connection,SETTING_TURNSTILE_ENABLED).await?;
    if enabled.as_deref().is_none_or(|value| matches!(value.trim(),""|"false"|"0")) {
        return Ok(None);
    }
    let site_key = settings_repository::get(connection,SETTING_TURNSTILE_SITE_KEY).await?.unwrap_or_default();
    let envelope = settings_repository::get(connection,SETTING_TURNSTILE_SECRET_KEY).await?.unwrap_or_default();
    if site_key.trim().is_empty() || !envelope.starts_with(TURNSTILE_SECRET_ENVELOPE_PREFIX) {
        return Err(AdminSettingsError::TurnstileIncomplete);
    }
    let challenge = BrowserChallenge {site_key,envelope};

    Ok(Some(challenge))
}

/// prepare_turnstile_test
///
/// @description Resolve the candidate keys and the exact fingerprint before
/// contacting Cloudflare. Only a successful provider result may store it.
pub async fn prepare_turnstile_test(connection:&mut SqliteConnection,input:&TurnstileTestInput<'_>,
    keys:&TelegramKeys<'_>,origin:&str) -> Result<(crate::auth::turnstile_service::TurnstileVerifier,String),AdminSettingsError> {

    let site_key = input.site_key.trim();
    let secret = if input.secret_key.is_empty() {
        let envelope = settings_repository::get(connection,SETTING_TURNSTILE_SECRET_KEY).await?.unwrap_or_default();
        decrypt_turnstile_secret(&envelope,keys)?
    } else {
        Zeroizing::new(input.secret_key.to_owned())
    };
    let verifier = crate::auth::turnstile_service::TurnstileVerifier::new(site_key,&secret,origin,false)
        .map_err(|_| AdminSettingsError::VerificationUnavailable)?;
    let fingerprint = turnstile_fingerprint(keys,site_key,&secret)?;

    Ok((verifier,fingerprint))
}

/// record_turnstile_attempt
///
/// @description Persist the baseline monitoring fields and, for a successful
/// configuration test only, its verified fingerprint. Do not store raw tokens.
pub async fn record_turnstile_attempt(connection:&mut SqliteConnection,success:bool,
    fingerprint:Option<&str>,now:DateTime<Utc>) -> Result<(),AdminSettingsError> {

    let counter_key = if success {SETTING_TURNSTILE_PASSED} else {SETTING_TURNSTILE_FAILED};
    let count = settings_repository::get(connection,counter_key).await?
        .and_then(|value| value.parse::<i64>().ok()).unwrap_or(0).max(0).saturating_add(1);
    let updated_at = format_time(now);
    let mut settings = vec![
        setting(counter_key,count.to_string(),&updated_at),
        setting(SETTING_TURNSTILE_LAST_CHECKED_AT,updated_at.clone(),&updated_at),
        setting(SETTING_TURNSTILE_LAST_RESULT,if success {"passed"} else {"failed"}.to_owned(),&updated_at),
        setting(SETTING_TURNSTILE_LAST_ERROR,if success {""} else {"verification failed"}.to_owned(),&updated_at),
    ];
    if success && let Some(fingerprint) = fingerprint {
        settings.push(setting(SETTING_TURNSTILE_VERIFIED_FINGERPRINT,fingerprint.to_owned(),&updated_at));
    }

    write_settings(connection,&settings).await
}

/// save_telegram_settings
///
/// @description Persist Telegram enabled/chat/token values atomically. The
/// bot token is encrypted through the existing Telegram secret service; a
/// stored legacy value is migrated to the current envelope in the same
/// transaction. The token is never logged or returned.
pub async fn save_telegram_settings(
    connection: &mut SqliteConnection,
    input: &TelegramSettingsInput<'_>,
    keys: &TelegramKeys<'_>,
    now: DateTime<Utc>,
) -> Result<(), AdminSettingsError> {

    let chat_id = input.chat_id.trim();
    validate_telegram_chat_id(chat_id)?;

    let provided_token = input.bot_token.trim();
    let encrypted_provided_token = if provided_token.is_empty() {
        None
    } else {
        let encrypted = telegram_secret_service::encrypt(provided_token, keys)
            .map_err(|_| AdminSettingsError::SecretUnavailable)?;
        Some(encrypted)
    };
    let updated_at = format_time(now);

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result: Result<(), AdminSettingsError> = async {
        settings_repository::set(&mut transaction, &setting(
            SETTING_TELEGRAM_ENABLED,
            boolean_text(input.enabled),
            &updated_at,
        )).await?;
        settings_repository::set(&mut transaction, &setting(
            SETTING_TELEGRAM_CHAT_ID,
            chat_id.to_owned(),
            &updated_at,
        )).await?;

        if let Some(envelope) = encrypted_provided_token {
            settings_repository::set(&mut transaction, &setting(
                SETTING_TELEGRAM_BOT_TOKEN,
                envelope,
                &updated_at,
            )).await?;
        } else {
            let stored_token = settings_repository::get(&mut transaction, SETTING_TELEGRAM_BOT_TOKEN)
                .await?
                .unwrap_or_default();
            if telegram_secret_service::needs_migration(&stored_token) {
                let plaintext = telegram_secret_service::decrypt(Some(&stored_token), keys)
                    .map_err(|_| AdminSettingsError::SecretUnavailable)?;
                let migrated = telegram_secret_service::encrypt(plaintext.as_str(), keys)
                    .map_err(|_| AdminSettingsError::SecretUnavailable)?;
                settings_repository::set(&mut transaction, &setting(
                    SETTING_TELEGRAM_BOT_TOKEN,
                    migrated,
                    &updated_at,
                )).await?;
            }
        }

        Ok(())
    }.await;

    match result {
        Ok(()) => {
            transaction.commit().await?;
            Ok(())
        }
        Err(error) => {
            let error = rollback(transaction, error).await;
            Err(error)
        }
    }
}

/// send_telegram_test
///
/// @description Confirm the stored Telegram configuration exists, then return
/// the typed `DeliveryUnavailable` outcome. The fixture has no Telegram
/// network policy or outbound transport and must not claim delivery.
pub async fn send_telegram_test(
    connection: &mut SqliteConnection,
) -> Result<(), AdminSettingsError> {

    let stored_token = settings_repository::get(connection, SETTING_TELEGRAM_BOT_TOKEN)
        .await?
        .unwrap_or_default();
    let chat_id = settings_repository::get(connection, SETTING_TELEGRAM_CHAT_ID)
        .await?
        .unwrap_or_default();

    if stored_token.trim().is_empty() || chat_id.trim().is_empty() {
        return Err(AdminSettingsError::TelegramNotConfigured);
    }

    Err(AdminSettingsError::DeliveryUnavailable)
}

/// prepare_telegram_test
///
/// @description Resolve credentials while the caller still holds the
/// authenticated mutation guard; return no plaintext to a browser.
pub async fn prepare_telegram_test(
    connection:&mut SqliteConnection,
    keys:&TelegramKeys<'_>,
) -> Result<crate::services::telegram_delivery_service::TelegramDelivery,AdminSettingsError> {

    let stored = settings_repository::get(connection,SETTING_TELEGRAM_BOT_TOKEN).await?.unwrap_or_default();
    let chat = settings_repository::get(connection,SETTING_TELEGRAM_CHAT_ID).await?.unwrap_or_default();
    if stored.trim().is_empty() || chat.trim().is_empty() {
        return Err(AdminSettingsError::TelegramNotConfigured);
    }
    let token = telegram_secret_service::decrypt(Some(&stored),keys).map_err(|_| AdminSettingsError::SecretUnavailable)?;
    let delivery = crate::services::telegram_delivery_service::TelegramDelivery::new(token,chat);

    Ok(delivery)
}

/// runtime_integer
///
/// @description Read the current persisted MCP numeric policy at its use
/// boundary. Missing or invalid legacy values retain the baseline default;
/// a failed database read never silently falls back.
pub async fn runtime_integer(connection:&mut SqliteConnection,key:&str,minimum:i64,maximum:i64,default:i64) -> Result<i64,AdminSettingsError> {

    let stored = settings_repository::get(connection,key).await?;
    let number = stored.and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| (minimum..=maximum).contains(value)).unwrap_or(default);

    Ok(number)
}

pub async fn runtime_token_lifetimes(connection:&mut SqliteConnection) -> Result<(i64,i64),AdminSettingsError> {

    let access = runtime_integer(connection,SETTING_MCP_ACCESS_TOKEN_TTL_SECONDS,
        ACCESS_TOKEN_TTL_MIN_SECONDS,ACCESS_TOKEN_TTL_MAX_SECONDS,ACCESS_TOKEN_TTL_DEFAULT_SECONDS).await?;
    let refresh = runtime_integer(connection,SETTING_MCP_REFRESH_TOKEN_TTL_SECONDS,
        REFRESH_TOKEN_TTL_MIN_SECONDS,REFRESH_TOKEN_TTL_MAX_SECONDS,REFRESH_TOKEN_TTL_DEFAULT_SECONDS).await?;

    Ok((access,refresh))
}

pub async fn runtime_code_lifetime(connection:&mut SqliteConnection) -> Result<i64,AdminSettingsError> {

    runtime_integer(connection,SETTING_MCP_AUTH_CODE_TTL_SECONDS,
        AUTH_CODE_TTL_MIN_SECONDS,AUTH_CODE_TTL_MAX_SECONDS,AUTH_CODE_TTL_DEFAULT_SECONDS).await
}

pub async fn runtime_oauth_rate(connection:&mut SqliteConnection) -> Result<u32,AdminSettingsError> {

    let rate = runtime_integer(connection,SETTING_MCP_RATE_LIMIT_PER_MINUTE,
        RATE_LIMIT_MIN_PER_MINUTE,RATE_LIMIT_MAX_PER_MINUTE,RATE_LIMIT_DEFAULT_PER_MINUTE).await?;

    Ok(rate as u32)
}

/// runtime_public_base
///
/// @description An explicitly configured dev public URL is read from the
/// existing settings table. The bound listener is only the initial default.
/// Never derive the OAuth issuer from untrusted Host/Forwarded headers.
pub async fn runtime_public_base(connection:&mut SqliteConnection,default:&str) -> Result<String,AdminSettingsError> {

    let stored = settings_repository::get(connection,SETTING_MCP_PUBLIC_BASE_URL).await?;
    let base = stored.unwrap_or_else(|| default.to_owned());
    let base = normalize_public_base_url(&base)?;
    let parsed = url::Url::parse(&base).map_err(|_| AdminSettingsError::InvalidBaseUrl)?;
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some()
        || parsed.query().is_some() || parsed.fragment().is_some()
    {
        return Err(AdminSettingsError::InvalidBaseUrl);
    }

    Ok(base)
}

/// read_settings_snapshot
///
/// @description Build the read-only settings section payload. Secret values
/// are reduced to presence flags and never serialized.
pub async fn read_settings_snapshot(
    connection: &mut SqliteConnection,
    section: &str,
) -> Result<SettingsSnapshot, AdminSettingsError> {

    if !SECTION_NAMES.contains(&section) {
        return Err(AdminSettingsError::UnknownSection);
    }

    let stored_settings = settings_repository::all(connection).await?;
    let mut values = HashMap::new();
    for stored in stored_settings {
        values.insert(stored.key, stored.value);
    }

    let site_key = values.get(SETTING_TURNSTILE_SITE_KEY).cloned().unwrap_or_default();
    let turnstile_enabled = read_boolean(&values, SETTING_TURNSTILE_ENABLED, false);
    let has_secret = values.get(SETTING_TURNSTILE_SECRET_KEY)
        .is_some_and(|value| value.starts_with(TURNSTILE_SECRET_ENVELOPE_PREFIX));
    let mcp = McpSettingsView {
        enabled: read_boolean(&values, SETTING_MCP_ENABLED, true),
        public_base_url: trim_trailing_slashes(
            values.get(SETTING_MCP_PUBLIC_BASE_URL)
                .map(String::as_str)
                .unwrap_or(DEFAULT_MCP_PUBLIC_BASE_URL),
        ),
        access_token_ttl_seconds: read_integer(
            &values,
            SETTING_MCP_ACCESS_TOKEN_TTL_SECONDS,
            ACCESS_TOKEN_TTL_MIN_SECONDS,
            ACCESS_TOKEN_TTL_MAX_SECONDS,
            ACCESS_TOKEN_TTL_DEFAULT_SECONDS,
        ),
        refresh_token_ttl_seconds: read_integer(
            &values,
            SETTING_MCP_REFRESH_TOKEN_TTL_SECONDS,
            REFRESH_TOKEN_TTL_MIN_SECONDS,
            REFRESH_TOKEN_TTL_MAX_SECONDS,
            REFRESH_TOKEN_TTL_DEFAULT_SECONDS,
        ),
        auth_code_ttl_seconds: read_integer(
            &values,
            SETTING_MCP_AUTH_CODE_TTL_SECONDS,
            AUTH_CODE_TTL_MIN_SECONDS,
            AUTH_CODE_TTL_MAX_SECONDS,
            AUTH_CODE_TTL_DEFAULT_SECONDS,
        ),
        rate_limit_per_minute: read_integer(
            &values,
            SETTING_MCP_RATE_LIMIT_PER_MINUTE,
            RATE_LIMIT_MIN_PER_MINUTE,
            RATE_LIMIT_MAX_PER_MINUTE,
            RATE_LIMIT_DEFAULT_PER_MINUTE,
        ),
    };
    let telegram = TelegramSettingsView {
        enabled: values.get(SETTING_TELEGRAM_ENABLED)
            .is_some_and(|value| value == "true"),
        has_token: values.get(SETTING_TELEGRAM_BOT_TOKEN)
            .is_some_and(|value| !value.trim().is_empty()),
        chat_id: values.get(SETTING_TELEGRAM_CHAT_ID).cloned().unwrap_or_default(),
    };
    let turnstile = TurnstileMonitoringView {
        enabled: turnstile_enabled,
        has_secret,
        active: turnstile_enabled && !site_key.is_empty() && has_secret,
        site_key,
        passed: read_integer(&values, SETTING_TURNSTILE_PASSED, 0, i64::MAX, 0),
        failed: read_integer(&values, SETTING_TURNSTILE_FAILED, 0, i64::MAX, 0),
        last_checked_at: values.get(SETTING_TURNSTILE_LAST_CHECKED_AT).cloned().unwrap_or_default(),
        last_result: values.get(SETTING_TURNSTILE_LAST_RESULT).cloned().unwrap_or_default(),
        last_error: values.get(SETTING_TURNSTILE_LAST_ERROR).cloned().unwrap_or_default(),
    };
    let runtime = RuntimeSettingsView {
        version: env!("CARGO_PKG_VERSION"),
        git_sha: None,
        build_time: None,
        node_env: RUNTIME_NODE_ENV,
        tool_count: crate::mcp_tools::IMPLEMENTED_TOOLS.len(),
        backend: RUNTIME_BACKEND,
    };
    let snapshot = SettingsSnapshot {
        section: section.to_owned(),
        mcp,
        telegram,
        turnstile,
        runtime,
    };

    Ok(snapshot)
}

async fn write_settings(
    connection: &mut SqliteConnection,
    settings: &[Setting],
) -> Result<(), AdminSettingsError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = write_settings_in_transaction(&mut transaction, settings).await;

    match result {
        Ok(()) => {
            transaction.commit().await?;
            Ok(())
        }
        Err(error) => {
            let error = rollback(transaction, error).await;
            Err(error)
        }
    }
}

async fn write_settings_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    settings: &[Setting],
) -> Result<(), AdminSettingsError> {

    for setting in settings {
        settings_repository::set(transaction, setting).await?;
    }

    Ok(())
}

async fn rollback(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: AdminSettingsError,
) -> AdminSettingsError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => AdminSettingsError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

fn setting(key: &str, value: String, updated_at: &str) -> Setting {

    Setting {
        key: key.to_owned(),
        value,
        updated_at: updated_at.to_owned(),
    }
}

fn normalize_public_base_url(raw: &str) -> Result<String, AdminSettingsError> {

    let trimmed = raw.trim();
    let base_url = trim_trailing_slashes(trimmed);
    let parsed = url::Url::parse(&base_url).map_err(|_| AdminSettingsError::InvalidBaseUrl)?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AdminSettingsError::InvalidBaseUrl);
    }

    Ok(base_url)
}

fn trim_trailing_slashes(value: &str) -> String {

    let trimmed = value.trim_end_matches('/');

    trimmed.to_owned()
}

/// Clamp a submitted numeric string using the baseline contract: unparsable
/// or zero input falls back to the documented default, every other value is
/// clamped into its inclusive range. Units are named at the call site.
fn clamp_integer(raw: &str, minimum: i64, maximum: i64, default: i64) -> i64 {

    let trimmed = raw.trim();
    let parsed = match trimmed.parse::<i64>() {
        Ok(value) => value,
        Err(_) => default,
    };

    if parsed == 0 {
        return default;
    }

    parsed.clamp(minimum, maximum)
}

fn read_integer(
    values: &HashMap<String, String>,
    key: &str,
    minimum: i64,
    maximum: i64,
    default: i64,
) -> i64 {

    let stored = match values.get(key) {
        Some(value) => value,
        None => return default,
    };
    let parsed = match stored.trim().parse::<i64>() {
        Ok(value) => value,
        Err(_) => return default,
    };

    if parsed < minimum || parsed > maximum {
        return default;
    }

    parsed
}

fn read_boolean(values: &HashMap<String, String>, key: &str, default: bool) -> bool {

    let stored = match values.get(key) {
        Some(value) => value.as_str(),
        None => return default,
    };

    if stored == "true" || stored == "1" {
        return true;
    }

    if stored == "false" || stored == "0" {
        return false;
    }

    default
}

fn boolean_text(value: bool) -> String {

    if value { "true".to_owned() } else { "false".to_owned() }
}

fn validate_telegram_chat_id(chat_id: &str) -> Result<(), AdminSettingsError> {

    if chat_id.encode_utf16().count() > TELEGRAM_CHAT_ID_MAX_UNITS {
        return Err(AdminSettingsError::InvalidChatId);
    }

    let has_control_character = chat_id
        .chars()
        .any(|character| character <= '\u{1f}' || character == '\u{7f}');
    if has_control_character {
        return Err(AdminSettingsError::InvalidChatId);
    }

    Ok(())
}

fn validate_turnstile_site_key(site_key: &str) -> Result<(), AdminSettingsError> {

    if site_key.is_empty() {
        return Ok(());
    }

    if !(TURNSTILE_SITE_KEY_MIN_UNITS..=TURNSTILE_SITE_KEY_MAX_UNITS)
        .contains(&site_key.len())
    {
        return Err(AdminSettingsError::InvalidTurnstileKeys);
    }

    let valid_characters = site_key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !valid_characters {
        return Err(AdminSettingsError::InvalidTurnstileKeys);
    }

    Ok(())
}

fn validate_turnstile_secret(secret: &str) -> Result<(), AdminSettingsError> {

    if secret.is_empty() {
        return Ok(());
    }

    let units = secret.encode_utf16().count();
    if !(TURNSTILE_SECRET_MIN_UNITS..=TURNSTILE_SECRET_MAX_UNITS).contains(&units) {
        return Err(AdminSettingsError::InvalidTurnstileKeys);
    }

    if secret.chars().any(char::is_whitespace) {
        return Err(AdminSettingsError::InvalidTurnstileKeys);
    }

    Ok(())
}

fn encrypt_turnstile_secret(
    secret: &str,
    keys: &TelegramKeys<'_>,
) -> Result<String, AdminSettingsError> {

    let key = application_key_service::read_key(keys.application_key, keys.terminal_key)
        .map_err(|_| AdminSettingsError::SecretUnavailable)?;
    let envelope = application_key_service::encrypt_string(
        &key,
        secret,
        TURNSTILE_SECRET_AAD,
        TURNSTILE_SECRET_VERSION,
    )
    .map_err(|_| AdminSettingsError::SecretUnavailable)?;

    Ok(envelope)
}

fn decrypt_turnstile_secret(
    envelope: &str,
    keys: &TelegramKeys<'_>,
) -> Result<Zeroizing<String>, AdminSettingsError> {

    let key = application_key_service::read_key(keys.application_key, keys.terminal_key)
        .map_err(|_| AdminSettingsError::SecretUnavailable)?;
    let secret = application_key_service::decrypt_string(
        &key,
        envelope,
        TURNSTILE_SECRET_AAD,
        TURNSTILE_SECRET_VERSION,
    )
    .map_err(|_| AdminSettingsError::SecretUnavailable)?;

    Ok(secret)
}

/// Reproduce the Node baseline HMAC fingerprint so an existing verified
/// configuration remains trustworthy. The decoded application key lives in a
/// zeroizing buffer and is never serialized or logged.
fn turnstile_fingerprint(
    keys: &TelegramKeys<'_>,
    site_key: &str,
    secret: &str,
) -> Result<String, AdminSettingsError> {

    let decoded_key = read_application_key_bytes(keys)?;
    let mut message = Zeroizing::new(Vec::with_capacity(site_key.len() + 1 + secret.len()));
    message.extend_from_slice(site_key.as_bytes());
    message.push(0);
    message.extend_from_slice(secret.as_bytes());

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, decoded_key.as_slice());
    let fingerprint = hex::encode(hmac::sign(&hmac_key, message.as_slice()).as_ref());

    Ok(fingerprint)
}

fn read_application_key_bytes(
    keys: &TelegramKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, AdminSettingsError> {

    let encoded = match keys.application_key {
        Some(value) if !value.is_empty() => value,
        _ => match keys.terminal_key {
            Some(value) if !value.is_empty() => value,
            _ => return Err(AdminSettingsError::SecretUnavailable),
        },
    };
    let unpadded = encoded.trim().trim_end_matches('=');
    let decoded = STANDARD_NO_PAD.decode(unpadded)
        .map_err(|_| AdminSettingsError::SecretUnavailable)?;
    let key_bytes = Zeroizing::new(decoded);

    if key_bytes.len() != APPLICATION_KEY_BYTES {
        return Err(AdminSettingsError::SecretUnavailable);
    }

    Ok(key_bytes)
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}
