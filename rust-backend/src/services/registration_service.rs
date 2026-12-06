//! Public registration business actions (owner: registration).
//!
//! The service owns the registration policy read, the fixture challenge
//! fail-closed decision and the pending-user write. It never parses HTTP
//! requests, never issues SQL of its own and never chooses HTTP status codes;
//! the controller maps the named business errors below.

use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use uuid::Uuid;

use crate::auth::password_service::{self, PasswordError};
use crate::repositories::settings_repository;
use crate::repositories::user_repository::{self, NewUser, PublicUser};
use crate::services::admin_user_service::CreateUserInput;

// Baseline runtime policy keys from runtimeSettingsService.
pub const REGISTRATION_POLICY_KEY: &str = "registration.enabled";
pub const TURNSTILE_POLICY_KEY: &str = "turnstile.enabled";

// Baseline stored values. These are database/status spellings, not HTTP concepts.
const USER_ROLE: &str = "user";
const PENDING_STATUS: &str = "pending";

// Baseline validation limits mirrored from admin_user_service. Its helpers are
// private, so registration repeats the exact checks and messages here instead
// of exposing or editing the admin module. Keep both in sync deliberately.
const USERNAME_MIN_BYTES: usize = 3;
const USERNAME_MAX_BYTES: usize = 64;
const DISPLAY_NAME_MAX_UTF16_UNITS: usize = 120;
const EMAIL_MAX_UTF16_UNITS: usize = 254;

#[derive(Debug)]
pub enum RegistrationError {
    InvalidUsername,
    InvalidDisplayName,
    InvalidEmail,
    WeakPassword,
    AlreadyExists,
    ChallengeUnavailable,
    PasswordHash(PasswordError),
    Database(sqlx::Error),
    Rollback {
        original: Box<RegistrationError>,
        rollback: sqlx::Error,
    },
}

impl RegistrationError {

    /// message
    ///
    /// @description Preserve the baseline registration/validation messages.
    /// The controller returns these strings verbatim in the `error` field.
    pub fn message(&self) -> &'static str {

        (match self {
            Self::InvalidUsername =>
                "Username must be 3-64 characters using letters, numbers, dot, underscore, or hyphen.",
            Self::InvalidDisplayName =>
                "Display name is required and must be at most 120 characters.",
            Self::InvalidEmail => "A valid email address is required.",
            Self::WeakPassword => "Password must be between 10 and 256 characters.",
            Self::AlreadyExists => "Username or email is already in use.",
            Self::ChallengeUnavailable => "Browser challenge integration unavailable.",
            Self::PasswordHash(_) | Self::Database(_) | Self::Rollback { .. } => "Request failed.",
        }) as _
    }

    /// is_validation_failure
    ///
    /// @description Client input errors are reported as 400 by the controller;
    /// every other variant is an infrastructure failure.
    pub fn is_validation_failure(&self) -> bool {

        let validation = matches!(
            self,
            Self::InvalidUsername
                | Self::InvalidDisplayName
                | Self::InvalidEmail
                | Self::WeakPassword
                | Self::AlreadyExists
        );

        validation
    }
}

/// registration_open
///
/// @description Read the baseline `registration.enabled` policy. Only the
/// exact stored spellings "true" and "1" open registration; an absent setting
/// defaults to open, matching runtimeSettingsService.bool(key, true). The
/// caller decides whether the database itself is operational.
pub async fn registration_open(
    connection: &mut SqliteConnection,
) -> Result<bool, RegistrationError> {

    let stored = settings_repository::get(connection, REGISTRATION_POLICY_KEY)
        .await
        .map_err(RegistrationError::Database)?;

    let open = match stored {
        None => true,
        Some(value) => matches!(value.trim(), "1" | "true"),
    };

    Ok(open)
}

/// ensure_challenge_available
///
/// @description Fail closed when a browser Turnstile challenge is configured.
/// This fixture has no live provider verifier, so a configured challenge must
/// never be treated as passed. This mirrors ui_state_service's existing guard
/// and is intentionally stricter than the Node baseline, which verifies a
/// real token before creating the user.
pub async fn ensure_challenge_available(
    connection: &mut SqliteConnection,
) -> Result<(), RegistrationError> {

    let configured = settings_repository::get(connection, TURNSTILE_POLICY_KEY)
        .await
        .map_err(RegistrationError::Database)?;

    let unavailable = configured.as_deref()
        .is_some_and(|value| !matches!(value.trim(), "" | "0" | "false"));
    if unavailable {
        return Err(RegistrationError::ChallengeUnavailable);
    }

    Ok(())
}

/// create_pending_user
///
/// @description Validate and normalize a public registration exactly like the
/// baseline createUser call, then insert it with status `pending` inside one
/// BEGIN IMMEDIATE transaction. Public self-registration never grants an
/// active account; administrator approval does that later.
///
/// Validation order follows the baseline: username, email, display name,
/// password, then unique constraint. Password hashing runs before the
/// transaction so the SQLite writer lock is short. Any insert failure rolls
/// back and preserves the original business error.
pub async fn create_pending_user(
    connection: &mut SqliteConnection,
    input: &CreateUserInput<'_>,
    now: DateTime<Utc>,
) -> Result<PublicUser, RegistrationError> {

    let username = normalize_username(input.username)?;
    let email = normalize_email(input.email)?;
    let display_name = normalize_display_name(input.display_name, &username)?;

    password_service::validate_new_password(input.password)
        .map_err(map_password_error)?;
    let password_hash = password_service::hash_new_password(input.password)
        .await
        .map_err(map_password_error)?;

    let user_id = format!("usr_{}", Uuid::new_v4());
    let principal_id = format!("principal:user:{user_id}");
    let profile_id = format!("profile:user:{user_id}");
    let created_at = format_time(now);

    let new_user = NewUser {
        id: user_id,
        username,
        email,
        display_name,
        password_hash,
        role: USER_ROLE.to_owned(),
        status: PENDING_STATUS.to_owned(),
        principal_id,
        profile_id: Some(profile_id),
        session_version: 1,
        created_at: created_at.clone(),
        updated_at: created_at,
    };

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(RegistrationError::Database)?;

    let insert_result = user_repository::create_in_transaction(&mut transaction, &new_user).await;

    let user_record = match insert_result {
        Ok(record) => record,
        Err(database_error) => {
            let error = map_insert_error(database_error);
            let error = rollback_create(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await.map_err(RegistrationError::Database)?;

    let created_user = user_record.user;

    Ok(created_user)
}

fn normalize_username(raw_username: &str) -> Result<String, RegistrationError> {

    let username = raw_username.trim();

    if !is_valid_username(username) {
        return Err(RegistrationError::InvalidUsername);
    }

    Ok(username.to_owned())
}

fn is_valid_username(username: &str) -> bool {

    let length = username.len();
    if !(USERNAME_MIN_BYTES..=USERNAME_MAX_BYTES).contains(&length) {
        return false;
    }

    username.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
    })
}

fn normalize_email(raw_email: &str) -> Result<Option<String>, RegistrationError> {

    let email = raw_email.trim().to_lowercase();
    if email.is_empty() {
        return Ok(None);
    }

    if email.encode_utf16().count() > EMAIL_MAX_UTF16_UNITS || !is_email_shape(&email) {
        return Err(RegistrationError::InvalidEmail);
    }

    let normalized = Some(email);

    Ok(normalized)
}

fn is_email_shape(email: &str) -> bool {

    let mut parts = email.split('@');
    let Some(local_part) = parts.next() else {
        return false;
    };
    let Some(domain_part) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }

    if local_part.is_empty() || domain_part.is_empty() {
        return false;
    }

    if local_part.chars().any(char::is_whitespace)
        || domain_part.chars().any(char::is_whitespace)
    {
        return false;
    }

    let Some((domain_label, domain_rest)) = domain_part.split_once('.') else {
        return false;
    };
    if domain_label.is_empty() || domain_rest.is_empty() {
        return false;
    }

    true
}

fn normalize_display_name(
    raw_display_name: &str,
    fallback_username: &str,
) -> Result<String, RegistrationError> {

    // Baseline uses value || fallback: an empty string falls back, but a
    // whitespace-only value stays whitespace-only and fails validation.
    let candidate = if raw_display_name.is_empty() {
        fallback_username
    } else {
        raw_display_name
    };
    let display_name = candidate.trim();

    if display_name.is_empty() || display_name.encode_utf16().count() > DISPLAY_NAME_MAX_UTF16_UNITS {
        return Err(RegistrationError::InvalidDisplayName);
    }

    Ok(display_name.to_owned())
}

fn map_password_error(error: PasswordError) -> RegistrationError {

    let weak = matches!(
        error,
        PasswordError::InvalidLength | PasswordError::BcryptInputTooLong
    );
    if weak {
        return RegistrationError::WeakPassword;
    }

    RegistrationError::PasswordHash(error)
}

fn map_insert_error(error: sqlx::Error) -> RegistrationError {

    let unique_violation = error.as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation());

    if unique_violation {
        return RegistrationError::AlreadyExists;
    }

    RegistrationError::Database(error)
}

async fn rollback_create(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: RegistrationError,
) -> RegistrationError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => RegistrationError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}
