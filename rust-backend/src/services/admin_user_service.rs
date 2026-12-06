//! Admin user administration business actions (owner: admin-users).
//!
//! The service owns validation, password hashing and the user/status writes.
//! It never parses HTTP requests, never issues SQL of its own and never decides
//! HTTP status codes; the controller maps the named business errors below.

use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use uuid::Uuid;

use crate::auth::password_service::{self, PasswordError};
use crate::repositories::mcp_oauth_repository;
use crate::repositories::settings_repository::{self, Setting};
use crate::repositories::user_repository::{self, NewUser, PublicUser};

// Fixed baseline limits from src/services/userService.ts. Names carry the unit.
const USERNAME_MIN_BYTES: usize = 3;
const USERNAME_MAX_BYTES: usize = 64;
const DISPLAY_NAME_MAX_UTF16_UNITS: usize = 120;
const EMAIL_MAX_UTF16_UNITS: usize = 254;

// Baseline role/status spellings. These are stored values, not HTTP concepts.
const USER_ROLE: &str = "user";
const ACTIVE_STATUS: &str = "active";
const REJECTED_STATUS: &str = "rejected";
const DISABLED_STATUS: &str = "disabled";

// Baseline runtime policy keys from runtimeSettingsService.
pub const REGISTRATION_POLICY_KEY: &str = "registration.enabled";
pub const PERSONAL_ENROLLMENT_POLICY_KEY: &str = "workers.personal_enrollment.enabled";

/// CreateUserInput
///
/// @description Raw admin form values. Empty strings mean "not supplied" just
/// like the baseline formString contract; normalization happens below.
pub struct CreateUserInput<'a> {
    pub username: &'a str,
    pub email: &'a str,
    pub display_name: &'a str,
    pub password: &'a str,
}

#[derive(Debug)]
pub enum CreateUserError {
    InvalidUsername,
    InvalidDisplayName,
    InvalidEmail,
    WeakPassword,
    AlreadyExists,
    PasswordHash(PasswordError),
    Database(sqlx::Error),
    Rollback {
        original: Box<CreateUserError>,
        rollback: sqlx::Error,
    },
}

impl CreateUserError {

    /// message
    ///
    /// @description Preserve the baseline user-facing validation messages.
    pub fn message(&self) -> &'static str {

        (match self {
            Self::InvalidUsername =>
                "Username must be 3-64 characters using letters, numbers, dot, underscore, or hyphen.",
            Self::InvalidDisplayName =>
                "Display name is required and must be at most 120 characters.",
            Self::InvalidEmail => "A valid email address is required.",
            Self::WeakPassword => "Password must be between 10 and 256 characters.",
            Self::AlreadyExists => "Username or email is already in use.",
            Self::PasswordHash(_) | Self::Database(_) | Self::Rollback { .. } => "Request failed.",
        }) as _
    }
}

/// create_user
///
/// @description Validate and normalize a new active database user, then insert
/// it inside one BEGIN IMMEDIATE transaction. Validation order follows the
/// baseline: username, email, display name, password, then unique constraint.
/// Password hashing runs before the transaction so the writer lock is short.
pub async fn create_user(
    connection: &mut SqliteConnection,
    input: &CreateUserInput<'_>,
    now: DateTime<Utc>,
) -> Result<PublicUser, CreateUserError> {

    let username = normalize_username(input.username)?;
    let email = normalize_email(input.email)?;
    let display_name = normalize_display_name(input.display_name, &username)?;

    password_service::validate_new_password(input.password)
        .map_err(map_create_password_error)?;
    let password_hash = password_service::hash_new_password(input.password)
        .await
        .map_err(map_create_password_error)?;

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
        status: ACTIVE_STATUS.to_owned(),
        principal_id,
        profile_id: Some(profile_id),
        session_version: 1,
        created_at: created_at.clone(),
        updated_at: created_at,
    };

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(CreateUserError::Database)?;

    let insert_result = user_repository::create_in_transaction(&mut transaction, &new_user).await;

    let user_record = match insert_result {
        Ok(record) => record,
        Err(database_error) => {
            let error = map_create_insert_error(database_error);
            let error = rollback_create(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await.map_err(CreateUserError::Database)?;

    let created_user = user_record.user;

    Ok(created_user)
}

/// UserAction
///
/// @description The complete baseline action vocabulary for /admin/users/:id/:action.
/// Parsing is explicit so an unknown name cannot fall through to a status write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    ResetEnrollmentRateLimit,
    ResetPassword,
    Approve,
    Enable,
    Reject,
    Disable,
}

impl UserAction {

    /// from_name
    ///
    /// @description Map the URL action segment to a typed action. No action
    /// name is ever interpreted as SQL or as a status value.
    pub fn from_name(action_name: &str) -> Option<Self> {

        let action = match action_name {
            "reset-enrollment-rate-limit" => Self::ResetEnrollmentRateLimit,
            "reset-password" => Self::ResetPassword,
            "approve" => Self::Approve,
            "enable" => Self::Enable,
            "reject" => Self::Reject,
            "disable" => Self::Disable,
            _ => return None,
        };

        Some(action)
    }

    fn target_status(self) -> Option<&'static str> {

        let status = match self {
            Self::Approve | Self::Enable => ACTIVE_STATUS,
            Self::Reject => REJECTED_STATUS,
            Self::Disable => DISABLED_STATUS,
            Self::ResetEnrollmentRateLimit | Self::ResetPassword => return None,
        };

        Some(status)
    }
}

/// ActionResult
///
/// @description Explicit business outcome. PersonalEnrollmentLimitReset means
/// the target was confirmed active and the controller must clear the account's
/// live personal enrollment budget; the service cannot own that counter because
/// it lives in the shared router state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionResult {
    Completed,
    PersonalEnrollmentLimitReset,
}

#[derive(Debug)]
pub enum UserActionError {
    UnknownAction,
    UserNotFound,
    WeakPassword,
    PasswordHash(PasswordError),
    TokenRevocation(mcp_oauth_repository::ExchangeError),
    Database(sqlx::Error),
}

impl UserActionError {

    /// message
    ///
    /// @description Preserve the baseline business messages for the controller.
    pub fn message(&self) -> &'static str {

        (match self {
            Self::UnknownAction => "Unknown user action.",
            Self::UserNotFound => "User not found.",
            Self::WeakPassword => "Password must be between 10 and 256 characters.",
            Self::PasswordHash(_) | Self::TokenRevocation(_) | Self::Database(_) => "Request failed.",
        }) as _
    }
}

/// apply_user_action
///
/// @description Execute one validated admin action against an existing user.
/// ResetPassword and non-active status transitions revoke all owner tokens.
///
/// Transaction note: the public repository API revokes tokens through
/// revoke_all_tokens_by_owner, which owns its own BEGIN IMMEDIATE transaction.
/// A nested transaction is not allowed, so revocation runs before the password
/// or status write. If the second write fails the account stays fail-closed
/// (old tokens are already revoked); the reverse order could leave live tokens
/// behind after a successful reset. The single password/status statements are
/// each atomic.
pub async fn apply_user_action(
    connection: &mut SqliteConnection,
    user_id: &str,
    action_name: &str,
    new_password: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ActionResult, UserActionError> {

    let Some(action) = UserAction::from_name(action_name) else {
        return Err(UserActionError::UnknownAction);
    };

    let user_record = user_repository::find_by_id(connection, user_id)
        .await
        .map_err(UserActionError::Database)?;
    let Some(user_record) = user_record else {
        return Err(UserActionError::UserNotFound);
    };
    let user = user_record.user;

    let outcome = match action {
        UserAction::ResetEnrollmentRateLimit => {
            // Baseline returns 404 for a missing user or a non-user role.
            if user.role != USER_ROLE {
                return Err(UserActionError::UserNotFound);
            }

            ActionResult::PersonalEnrollmentLimitReset
        }
        UserAction::ResetPassword => {
            let password = new_password.unwrap_or("");
            password_service::validate_new_password(password)
                .map_err(map_action_password_error)?;
            let password_hash = password_service::hash_new_password(password)
                .await
                .map_err(map_action_password_error)?;
            let changed_at = format_time(now);

            mcp_oauth_repository::revoke_all_tokens_by_owner(connection, &user.id, &changed_at)
                .await
                .map_err(UserActionError::TokenRevocation)?;

            let affected_rows = user_repository::update_password(
                connection, &user.id, &password_hash, &changed_at,
            ).await.map_err(UserActionError::Database)?;

            if affected_rows != 1 {
                return Err(UserActionError::UserNotFound);
            }

            ActionResult::Completed
        }
        UserAction::Approve | UserAction::Enable | UserAction::Reject | UserAction::Disable => {
            let Some(status) = action.target_status() else {
                return Err(UserActionError::UnknownAction);
            };
            let changed_at = format_time(now);

            let affected_rows = user_repository::set_status(
                connection, &user.id, status, &changed_at,
            ).await.map_err(UserActionError::Database)?;

            if affected_rows != 1 {
                return Err(UserActionError::UserNotFound);
            }

            // Access tokens resolve the owner status at verification time, so a
            // disable already fails closed. Revocation is defense in depth and
            // also clears refresh grants.
            if status != ACTIVE_STATUS {
                mcp_oauth_repository::revoke_all_tokens_by_owner(connection, &user.id, &changed_at)
                    .await
                    .map_err(UserActionError::TokenRevocation)?;
            }

            ActionResult::Completed
        }
    };

    Ok(outcome)
}

/// list_users
///
/// @description Return the baseline ordered public user projection. The
/// internal password hash is never part of this projection.
pub async fn list_users(connection: &mut SqliteConnection) -> Result<Vec<PublicUser>, sqlx::Error> {

    let users = user_repository::list(connection).await?;

    Ok(users)
}

#[derive(Debug)]
pub enum PolicyError {
    UnknownPolicyKey,
    Database(sqlx::Error),
}

impl PolicyError {

    /// message
    ///
    /// @description Keep the controller free of duplicated error strings.
    pub fn message(&self) -> &'static str {

        (match self {
            Self::UnknownPolicyKey => "Unknown policy setting.",
            Self::Database(_) => "Request failed.",
        }) as _
    }
}

/// set_boolean_policy
///
/// @description Persist one of the two supported boolean runtime policies.
/// Only the fixed keys above are accepted; the value is the baseline "true"
/// or "false" spelling. The repository upsert is a single atomic statement.
pub async fn set_boolean_policy(
    connection: &mut SqliteConnection,
    policy_key: &str,
    enabled: bool,
    now: DateTime<Utc>,
) -> Result<(), PolicyError> {

    let known_key = matches!(
        policy_key,
        REGISTRATION_POLICY_KEY | PERSONAL_ENROLLMENT_POLICY_KEY
    );
    if !known_key {
        return Err(PolicyError::UnknownPolicyKey);
    }

    let value = if enabled { "true" } else { "false" };
    let setting = Setting {
        key: policy_key.to_owned(),
        value: value.to_owned(),
        updated_at: format_time(now),
    };

    settings_repository::set(connection, &setting)
        .await
        .map_err(PolicyError::Database)?;

    Ok(())
}

fn normalize_username(raw_username: &str) -> Result<String, CreateUserError> {

    let username = raw_username.trim();

    if !is_valid_username(username) {
        return Err(CreateUserError::InvalidUsername);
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

fn normalize_email(raw_email: &str) -> Result<Option<String>, CreateUserError> {

    let email = raw_email.trim().to_lowercase();
    if email.is_empty() {
        return Ok(None);
    }

    if email.encode_utf16().count() > EMAIL_MAX_UTF16_UNITS || !is_email_shape(&email) {
        return Err(CreateUserError::InvalidEmail);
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
) -> Result<String, CreateUserError> {

    // Baseline uses value || fallback: an empty string falls back, but a
    // whitespace-only value stays whitespace-only and fails validation.
    let candidate = if raw_display_name.is_empty() {
        fallback_username
    } else {
        raw_display_name
    };
    let display_name = candidate.trim();

    if display_name.is_empty() || display_name.encode_utf16().count() > DISPLAY_NAME_MAX_UTF16_UNITS {
        return Err(CreateUserError::InvalidDisplayName);
    }

    Ok(display_name.to_owned())
}

fn map_create_password_error(error: PasswordError) -> CreateUserError {

    if is_weak_password(&error) {
        return CreateUserError::WeakPassword;
    }

    CreateUserError::PasswordHash(error)
}

fn map_action_password_error(error: PasswordError) -> UserActionError {

    if is_weak_password(&error) {
        return UserActionError::WeakPassword;
    }

    UserActionError::PasswordHash(error)
}

fn is_weak_password(error: &PasswordError) -> bool {

    matches!(
        error,
        PasswordError::InvalidLength | PasswordError::BcryptInputTooLong
    )
}

fn map_create_insert_error(error: sqlx::Error) -> CreateUserError {

    let unique_violation = error.as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation());

    if unique_violation {
        return CreateUserError::AlreadyExists;
    }

    CreateUserError::Database(error)
}

async fn rollback_create(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: CreateUserError,
) -> CreateUserError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => CreateUserError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}
