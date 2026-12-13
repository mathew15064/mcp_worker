use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use crate::auth::password_service;
use crate::repositories::mcp_oauth_repository;
use crate::repositories::user_repository::{self, PublicUser, UserProfile};

const MAX_DISPLAY_NAME_UTF16_UNITS: usize = 120;
const MAX_EMAIL_UTF16_UNITS: usize = 254;

#[derive(Debug)]
pub enum AccountProfileError {
    UserNotFound,
    InvalidDisplayName,
    InvalidEmail,
    EmailInUse,
    WeakPassword,
    Password(password_service::PasswordError),
    Database(sqlx::Error),
    Rollback {
        original: Box<AccountProfileError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for AccountProfileError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// update_profile
///
/// @description Validate and persist a display name and email for one
/// authenticated database user. The current record read (needed for the
/// baseline username fallback) and the write run in one writer transaction so
/// a concurrent change cannot produce a stale fallback. The HTTP boundary has
/// already authenticated the session and authorized the account.
pub async fn update_profile(
    connection: &mut SqliteConnection,
    user_id: &str,
    display_name: &str,
    email: &str,
    now: DateTime<Utc>,
) -> Result<PublicUser, AccountProfileError> {

    if user_id.is_empty() {
        return Err(AccountProfileError::UserNotFound);
    }

    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = update_profile_in_transaction(
        &mut transaction, user_id, display_name, email, &updated_at,
    ).await;

    let user = match result {
        Ok(user) => {
            transaction.commit().await?;
            user
        }
        Err(error) => {
            let error = rollback(transaction, error).await;
            return Err(error);
        }
    };

    Ok(user)
}

/// change_password
///
/// @description Replace the password hash and revoke every browser/OAuth
/// grant for the owner in one writer transaction. This is a deliberate
/// security action: after a password change no pre-existing session or token
/// may remain valid. Password policy validation and bcrypt hashing run before
/// the transaction so the writer lock is held only for the atomic write.
pub async fn change_password(
    connection: &mut SqliteConnection,
    user_id: &str,
    new_password: &str,
    now: DateTime<Utc>,
) -> Result<(), AccountProfileError> {

    if user_id.is_empty() {
        return Err(AccountProfileError::UserNotFound);
    }

    password_service::validate_new_password(new_password).map_err(map_password_error)?;
    let password_hash = password_service::hash_new_password(new_password)
        .await.map_err(map_password_error)?;

    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = change_password_in_transaction(&mut transaction, user_id, &password_hash, &updated_at).await;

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

async fn update_profile_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    display_name: &str,
    email: &str,
    updated_at: &str,
) -> Result<PublicUser, AccountProfileError> {

    let current = user_repository::find_by_id(transaction, user_id).await?;
    let Some(current) = current else {
        return Err(AccountProfileError::UserNotFound);
    };

    let normalized_display_name = normalize_display_name(display_name, &current.user.username)?;
    let normalized_email = normalize_email(email)?;
    let profile = UserProfile {
        display_name: normalized_display_name,
        email: normalized_email,
    };

    let updated = user_repository::update_profile_in_transaction(
        transaction, user_id, &profile, updated_at,
    ).await.map_err(map_profile_write_error)?;
    let Some(updated) = updated else {
        return Err(AccountProfileError::UserNotFound);
    };

    Ok(updated.user)
}

async fn change_password_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    password_hash: &str,
    updated_at: &str,
) -> Result<(), AccountProfileError> {

    let affected_rows = user_repository::update_password(
        &mut *transaction, user_id, password_hash, updated_at,
    ).await?;

    if affected_rows == 0 {
        return Err(AccountProfileError::UserNotFound);
    }

    // Reuse the repository's owner-scoped revocation so this service stays free
    // of SQL and the revocation predicate cannot drift from the OAuth paths.
    mcp_oauth_repository::revoke_owner_tokens_in_transaction(
        transaction, user_id, updated_at,
    ).await.map_err(AccountProfileError::Database)?;

    Ok(())
}

fn normalize_display_name(
    display_name: &str,
    username: &str,
) -> Result<String, AccountProfileError> {

    // The baseline falls back to the username only when the submitted value
    // is empty. A whitespace-only value trims to empty and is rejected.
    let candidate = if display_name.is_empty() { username } else { display_name };
    let normalized = candidate.trim();

    if normalized.is_empty() || normalized.encode_utf16().count() > MAX_DISPLAY_NAME_UTF16_UNITS {
        return Err(AccountProfileError::InvalidDisplayName);
    }

    Ok(normalized.to_owned())
}

fn normalize_email(email: &str) -> Result<Option<String>, AccountProfileError> {

    let normalized = email.trim().to_lowercase();

    if normalized.is_empty() {
        return Ok(None);
    }

    if normalized.encode_utf16().count() > MAX_EMAIL_UTF16_UNITS || !email_is_valid(&normalized) {
        return Err(AccountProfileError::InvalidEmail);
    }

    Ok(Some(normalized))
}

// Mirrors the baseline /^[^\s@]+@[^\s@]+\.[^\s@]+$/ without compiling a regex
// per request: no whitespace, exactly one '@' split, both sides non-empty, and
// the domain has a dot with at least one character before and after it.
fn email_is_valid(email: &str) -> bool {

    // JavaScript \s includes the UTF-8 BOM, which Rust does not classify as
    // whitespace. Match the baseline set explicitly.
    if email.chars().any(|character| character.is_whitespace() || character == '\u{FEFF}') {
        return false;
    }

    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };

    if local.is_empty() || domain.contains('@') {
        return false;
    }

    let bytes = domain.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'.' && index > 0 && index + 1 < bytes.len() {
            return true;
        }
    }

    false
}

fn map_profile_write_error(error: sqlx::Error) -> AccountProfileError {

    if error.as_database_error().is_some_and(|database_error| database_error.is_unique_violation()) {
        return AccountProfileError::EmailInUse;
    }

    AccountProfileError::Database(error)
}

fn map_password_error(error: password_service::PasswordError) -> AccountProfileError {

    match error {
        password_service::PasswordError::InvalidLength
        | password_service::PasswordError::BcryptInputTooLong => AccountProfileError::WeakPassword,
        other => AccountProfileError::Password(other),
    }
}

async fn rollback(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: AccountProfileError,
) -> AccountProfileError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => AccountProfileError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}
