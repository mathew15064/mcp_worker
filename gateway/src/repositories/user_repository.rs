use laravel::db::sqlx;
use laravel::db::sqlx::{Row, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteRow;
use serde::Serialize;

#[derive(Serialize)]
pub struct PublicUser {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    pub principal_id: Option<String>,
    pub profile_id: Option<String>,
    pub session_version: i64,
    pub last_login_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

// Keep credential hashes out of the public serializable model.
pub struct UserRecord {
    pub user: PublicUser,
    pub password_hash: String,
}

pub struct UserProfile {
    pub display_name: String,
    pub email: Option<String>,
}

pub struct NewUser {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub principal_id: String,
    pub profile_id: Option<String>,
    pub session_version: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// find_by_username
///
/// @description Read the credential-bearing record for authentication only.
pub async fn find_by_username(
    connection: &mut SqliteConnection,
    username: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {

    if username.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT * FROM users WHERE username = ?",
    )
    .bind(username.trim())
    .fetch_optional(connection)
    .await?;

    let user_record = map_optional_record(row)?;

    Ok(user_record)
}

/// find_by_id
///
/// @description Read the internal user record by immutable user ID.
pub async fn find_by_id(
    connection: &mut SqliteConnection,
    user_id: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {

    if user_id.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query("SELECT * FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(connection)
        .await?;

    let user_record = map_optional_record(row)?;

    Ok(user_record)
}

/// list
///
/// @description Read public user records in the baseline display order.
pub async fn list(connection: &mut SqliteConnection) -> Result<Vec<PublicUser>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT id, username, email, display_name, role, status, principal_id, profile_id,
                session_version, last_login_at, created_at, updated_at
         FROM users ORDER BY LOWER(username), username",
    )
    .fetch_all(connection)
    .await?;

    let mut users = Vec::new();
    for row in rows {
        let user = map_public_user(&row)?;
        users.push(user);
    }

    Ok(users)
}

/// create_in_transaction
///
/// @description Persist an already validated user within the caller's
/// transaction. No hashing, validation or authorization is performed here.
pub async fn create_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user: &NewUser,
) -> Result<UserRecord, sqlx::Error> {

    sqlx::query(
        "INSERT INTO users
         (id, username, email, display_name, password_hash, role, status, principal_id,
          profile_id, session_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&user.id)
    .bind(&user.username)
    .bind(&user.email)
    .bind(&user.display_name)
    .bind(&user.password_hash)
    .bind(&user.role)
    .bind(&user.status)
    .bind(&user.principal_id)
    .bind(&user.profile_id)
    .bind(user.session_version)
    .bind(&user.created_at)
    .bind(&user.updated_at)
    .execute(&mut **transaction)
    .await?;

    let row = sqlx::query("SELECT * FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&mut **transaction)
        .await?;

    let created_user = map_user_record(&row)?;

    Ok(created_user)
}

/// seed_initial_admin
/// @description Persist the baseline bootstrap account in a newly initialized,
/// unpublished SQLite database. The caller owns the private staging database.
pub(crate) async fn seed_initial_admin(connection:&mut SqliteConnection,username:&str,password_hash:&str,applied_at:&str) -> Result<(),sqlx::Error> {

    sqlx::query("INSERT INTO users (id,username,password_hash,role,session_version,created_at,updated_at) VALUES (?,?,?,'admin',1,?,?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(username)
        .bind(password_hash)
        .bind(applied_at)
        .bind(applied_at)
        .execute(connection).await?;
    Ok(())
}

/// update_profile_in_transaction
///
/// @description Change the profile and reload the record atomically within
/// the caller's transaction.
pub async fn update_profile_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    profile: &UserProfile,
    updated_at: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {

    sqlx::query("UPDATE users SET display_name = ?, email = ?, updated_at = ? WHERE id = ?")
        .bind(&profile.display_name)
        .bind(&profile.email)
        .bind(updated_at)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;

    let user_record = find_by_id(transaction, user_id).await?;

    Ok(user_record)
}

/// update_password
///
/// @description Replace the password hash and invalidate existing sessions
/// in the same SQL statement.
pub async fn update_password(
    connection: &mut SqliteConnection,
    user_id: &str,
    password_hash: &str,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE users SET password_hash = ?, session_version = session_version + 1,
         updated_at = ? WHERE id = ?",
    )
    .bind(password_hash)
    .bind(updated_at)
    .bind(user_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// set_status
///
/// @description Change account status and invalidate existing sessions in
/// one statement. Caller validates the status and performs broker disconnects.
pub async fn set_status(
    connection: &mut SqliteConnection,
    user_id: &str,
    status: &str,
    updated_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE users SET status = ?, session_version = session_version + 1,
         updated_at = ? WHERE id = ?",
    )
    .bind(status)
    .bind(updated_at)
    .bind(user_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// record_login_in_transaction
///
/// @description Record the login timestamp and reload the user atomically.
pub async fn record_login_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    logged_in_at: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {

    sqlx::query("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?")
        .bind(logged_in_at)
        .bind(logged_in_at)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;

    let user_record = find_by_id(transaction, user_id).await?;

    Ok(user_record)
}

pub struct VerifiedLogin<'a> {
    pub user_id: &'a str,
    pub expected_password_hash: &'a str,
    pub expected_session_version: i64,
    pub logged_in_at: &'a str,
}

/// record_verified_login
///
/// @description Record login only if the verified password, active account
/// status and session version still match. A concurrent password reset or
/// account disable cannot establish a session using a stale verification.
pub async fn record_verified_login(
    connection: &mut SqliteConnection,
    login: &VerifiedLogin<'_>,
) -> Result<Option<PublicUser>, sqlx::Error> {

    let row = sqlx::query(
        "UPDATE users SET last_login_at = ?, updated_at = ?
         WHERE id = ? AND role = 'user' AND status = 'active'
         AND password_hash = ? AND session_version = ?
         RETURNING id, username, email, display_name, role, status, principal_id,
                   profile_id, session_version, last_login_at, created_at, updated_at",
    )
    .bind(login.logged_in_at)
    .bind(login.logged_in_at)
    .bind(login.user_id)
    .bind(login.expected_password_hash)
    .bind(login.expected_session_version)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let user = map_public_user(&row)?;

    Ok(Some(user))
}

fn map_optional_record(row: Option<SqliteRow>) -> Result<Option<UserRecord>, sqlx::Error> {

    let Some(row) = row else {
        return Ok(None);
    };

    let record = map_user_record(&row)?;

    Ok(Some(record))
}

fn map_user_record(row: &SqliteRow) -> Result<UserRecord, sqlx::Error> {

    let user = map_public_user(row)?;
    let record = UserRecord {
        user,
        password_hash: row.try_get("password_hash")?,
    };

    Ok(record)
}

fn map_public_user(row: &SqliteRow) -> Result<PublicUser, sqlx::Error> {

    let user = PublicUser {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
        role: row.try_get("role")?,
        status: row.try_get("status")?,
        principal_id: row.try_get("principal_id")?,
        profile_id: row.try_get("profile_id")?,
        session_version: row.try_get("session_version")?,
        last_login_at: row.try_get("last_login_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    };

    Ok(user)
}
