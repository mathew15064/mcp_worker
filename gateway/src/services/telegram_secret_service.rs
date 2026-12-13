use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{Context, SHA256};
use zeroize::Zeroizing;

use crate::services::application_key_service;

const V1_PREFIX: &str = "enc:v1";
const V2_PREFIX: &str = "enc:v2";
const V3_PREFIX: &str = "enc:v3";
const V1_AAD: &str = "mcp_worker:telegram-token:v1";
const V2_AAD: &str = "mcp_worker:telegram-token:v2";
const V3_AAD: &str = "mcp_worker:telegram-token:v3";
const V1_KEY_DOMAIN: &[u8] = b"mcp_worker:telegram-key:v1\0";
const MAX_TOKEN_BYTES: usize = 4096;

pub struct TelegramKeys<'a> {
    pub application_key: Option<&'a str>,
    pub terminal_key: Option<&'a str>,
    pub legacy_telegram_key: Option<&'a str>,
    pub session_secret: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TelegramSecretError {
    MissingToken,
    TokenTooLarge,
    InvalidKey,
    InvalidEnvelope,
    UnsupportedVersion,
    EncryptionFailed,
    DecryptionFailed,
}

/// is_encrypted
///
/// @description Identify stored values that use the legacy encrypted format.
pub fn is_encrypted(value: &str) -> bool {

    value.starts_with("enc:")
}

/// needs_migration
///
/// @description Identify a nonempty stored value that predates version 3.
pub fn needs_migration(value: &str) -> bool {

    let stored = value.trim();
    !stored.is_empty() && !stored.starts_with("enc:v3:")
}

/// encrypt
///
/// @description Preserve the current Telegram version-3 envelope and size limit.
pub fn encrypt(value: &str, keys: &TelegramKeys<'_>) -> Result<String, TelegramSecretError> {

    let plaintext = value.trim();

    if plaintext.is_empty() {
        return Err(TelegramSecretError::MissingToken);
    }

    if plaintext.len() > MAX_TOKEN_BYTES {
        return Err(TelegramSecretError::TokenTooLarge);
    }

    let key = application_key_service::read_key(keys.application_key, keys.terminal_key)
        .map_err(|_| TelegramSecretError::InvalidKey)?;
    let encrypted = application_key_service::encrypt_string(&key, plaintext, V3_AAD, V3_PREFIX)
        .map_err(|_| TelegramSecretError::EncryptionFailed)?;

    Ok(encrypted)
}

/// decrypt
///
/// @description Read legacy plaintext, v1, v2 and v3 settings without writing
/// data. Plaintext is accepted only when it has no encrypted prefix, matching
/// the pre-encryption migration contract. An encrypted value that fails
/// authentication must never be treated as plaintext or retried with another key.
pub fn decrypt(
    value: Option<&str>,
    keys: &TelegramKeys<'_>,
) -> Result<Zeroizing<String>, TelegramSecretError> {

    let stored = value.unwrap_or("").trim();

    if !is_encrypted(stored) {
        let secret = Zeroizing::new(stored.to_owned());
        return Ok(secret);
    }

    let version = if stored.starts_with("enc:v3:") {
        V3_PREFIX
    } else if stored.starts_with("enc:v2:") {
        V2_PREFIX
    } else if stored.starts_with("enc:v1:") {
        V1_PREFIX
    } else {
        return Err(TelegramSecretError::UnsupportedVersion);
    };

    validate_size(stored, version)?;

    let (key, aad) = match version {
        V3_PREFIX => {
            let application_key = application_key_service::read_key(
                keys.application_key, keys.terminal_key,
            ).map_err(|_| TelegramSecretError::InvalidKey)?;
            (application_key, V3_AAD)
        }
        V2_PREFIX => {
            let legacy_key = application_key_service::read_key(
                keys.legacy_telegram_key, keys.terminal_key,
            ).map_err(|_| TelegramSecretError::InvalidKey)?;
            (legacy_key, V2_AAD)
        }
        _ => {
            let legacy_key = read_v1_key(keys.session_secret)?;
            (legacy_key, V1_AAD)
        }
    };

    let secret = application_key_service::decrypt_string(&key, stored, aad, version)
        .map_err(|error| match error {
            application_key_service::ApplicationKeyError::InvalidEnvelope => {
                TelegramSecretError::InvalidEnvelope
            }
            _ => TelegramSecretError::DecryptionFailed,
        })?;

    Ok(secret)
}

fn validate_size(stored: &str, version: &str) -> Result<(), TelegramSecretError> {

    let prefix = format!("{version}:");
    let payload = stored.strip_prefix(&prefix).ok_or(TelegramSecretError::InvalidEnvelope)?;
    let parts: Vec<&str> = payload.split(':').collect();

    if parts.len() != 3 {
        return Err(TelegramSecretError::InvalidEnvelope);
    }

    // Reject oversized input before allocating decoded ciphertext.
    let max_encoded_bytes = (MAX_TOKEN_BYTES * 4).div_ceil(3);

    if parts[0].len() != 16 || parts[1].len() != 22 || parts[2].len() > max_encoded_bytes {
        return Err(TelegramSecretError::InvalidEnvelope);
    }

    let ciphertext = URL_SAFE_NO_PAD.decode(parts[2])
        .map_err(|_| TelegramSecretError::InvalidEnvelope)?;

    if ciphertext.is_empty() || ciphertext.len() > MAX_TOKEN_BYTES {
        return Err(TelegramSecretError::InvalidEnvelope);
    }

    Ok(())
}

fn read_v1_key(
    session_secret: Option<&str>,
) -> Result<application_key_service::ApplicationKey, TelegramSecretError> {

    let session_secret = session_secret.filter(|value| !value.is_empty())
        .ok_or(TelegramSecretError::InvalidKey)?;

    let mut digest = Context::new(&SHA256);
    digest.update(V1_KEY_DOMAIN);
    digest.update(session_secret.as_bytes());
    let key_digest = digest.finish();
    let key = application_key_service::key_from_bytes(key_digest.as_ref())
        .map_err(|_| TelegramSecretError::InvalidKey)?;

    Ok(key)
}
