use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;

use crate::auth::password_service;
use crate::repositories::user_repository::{self, PublicUser, VerifiedLogin};

const USER_ROLE: &str = "user";
const ACTIVE_STATUS: &str = "active";

#[derive(Debug)]
pub enum LoginError {
    Database(sqlx::Error),
    Password(password_service::PasswordError),
}

impl From<sqlx::Error> for LoginError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// authenticate_user
///
/// @description Verify the active database account and its legacy bcrypt
/// hash, then conditionally record the login. This returns no session cookie;
/// the HTTP boundary must rate-limit and regenerate the session separately.
pub async fn authenticate_user(
    connection: &mut SqliteConnection,
    username: &str,
    password: &str,
    logged_in_at: &str,
) -> Result<Option<PublicUser>, LoginError> {

    if username.is_empty() || password.is_empty() {
        return Ok(None);
    }

    let user_record = user_repository::find_by_username(connection, username).await?;
    let Some(user_record) = user_record else {
        return Ok(None);
    };

    if user_record.user.role != USER_ROLE || user_record.user.status != ACTIVE_STATUS {
        return Ok(None);
    }

    let verified = password_service::verify_legacy_password(password, &user_record.password_hash)
        .await.map_err(LoginError::Password)?;

    if !verified {
        return Ok(None);
    }

    let verified_login = VerifiedLogin {
        user_id: &user_record.user.id,
        expected_password_hash: &user_record.password_hash,
        expected_session_version: user_record.user.session_version,
        logged_in_at,
    };

    let user = user_repository::record_verified_login(connection, &verified_login).await?;

    Ok(user)
}

/// current_user
///
/// @description Resolve the current identity from a previously authenticated
/// server-side session, invalidating it after account status or version changes.
/// This does not authenticate unsigned client-supplied session data.
pub async fn current_user(
    connection: &mut SqliteConnection,
    user_id: &str,
    role: &str,
    session_version: i64,
) -> Result<Option<PublicUser>, LoginError> {

    if role != USER_ROLE || user_id.is_empty() {
        return Ok(None);
    }

    let user_record = user_repository::find_by_id(connection, user_id).await?;
    let Some(user_record) = user_record else {
        return Ok(None);
    };

    let user = user_record.user;

    if user.role != USER_ROLE || user.status != ACTIVE_STATUS || user.session_version != session_version {
        return Ok(None);
    }

    Ok(Some(user))
}
