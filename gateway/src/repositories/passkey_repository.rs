use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Row, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteRow;

const MAX_OWNER_CREDENTIALS: i64 = 20;

pub struct PasskeyRecord {
    pub id: String,
    pub owner_id: String,
    pub owner_user_id: Option<String>,
    pub owner_binding: String,
    pub user_handle: String,
    pub rp_id: String,
    pub credential_id: String,
    pub public_key: Vec<u8>,
    pub counter: i64,
    pub transports: String,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

pub struct UserOwner<'a> {
    pub user_id: &'a str,
    pub session_version: i64,
}

pub struct NewPasskey<'a> {
    pub id: &'a str,
    pub user_handle: &'a str,
    pub rp_id: &'a str,
    pub credential_id: &'a str,
    pub public_key: &'a [u8],
    pub counter: i64,
    pub transports: &'a str,
    pub name: &'a str,
    pub created_at: &'a str,
}

/// list_for_owner
///
/// @description Read credentials only for the already authorized owner.
/// These internal records are not public response models.
pub async fn list_for_owner(
    connection: &mut SqliteConnection,
    owner_id: &str,
) -> Result<Vec<PasskeyRecord>, sqlx::Error> {

    let rows = sqlx::query(
        "SELECT * FROM passkeys WHERE owner_id = ? ORDER BY created_at DESC, id",
    )
    .bind(owner_id)
    .fetch_all(connection)
    .await?;

    let mut credentials = Vec::new();

    for row in rows {
        let credential = map_passkey(&row)?;
        credentials.push(credential);
    }

    Ok(credentials)
}

/// find_by_credential_id
///
/// @description Retrieve the public key and metadata for cryptographic
/// verification; finding a record never establishes an authenticated session.
pub async fn find_by_credential_id(
    connection: &mut SqliteConnection,
    credential_id: &str,
) -> Result<Option<PasskeyRecord>, sqlx::Error> {

    let row = sqlx::query("SELECT * FROM passkeys WHERE credential_id = ?")
        .bind(credential_id)
        .fetch_optional(connection)
        .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let credential = map_passkey(&row)?;

    Ok(Some(credential))
}

/// insert_user_credential
///
/// @description Persist a caller-verified registration only for a currently
/// active user with the original session version. Enforce capacity and owner
/// validity inside the same SQL statement. This is not a WebAuthn verifier.
pub async fn insert_user_credential(
    connection: &mut SqliteConnection,
    owner: &UserOwner<'_>,
    credential: &NewPasskey<'_>,
) -> Result<u64, sqlx::Error> {

    let owner_binding = format!("user-version:{}", owner.session_version);
    let write_result = sqlx::query(
        "INSERT INTO passkeys
         (id,owner_id,owner_user_id,owner_binding,user_handle,rp_id,credential_id,
          public_key,counter,transports,name,created_at)
         SELECT ?,u.id,u.id,?,?,?,?,?,?,?,?,?
         FROM users u
         WHERE u.id = ? AND u.role = 'user' AND u.status = 'active'
           AND u.session_version = ?
           AND (SELECT COUNT(*) FROM passkeys WHERE owner_id = u.id) < ?",
    )
    .bind(credential.id)
    .bind(owner_binding)
    .bind(credential.user_handle)
    .bind(credential.rp_id)
    .bind(credential.credential_id)
    .bind(credential.public_key)
    .bind(credential.counter)
    .bind(credential.transports)
    .bind(credential.name)
    .bind(credential.created_at)
    .bind(owner.user_id)
    .bind(owner.session_version)
    .bind(MAX_OWNER_CREDENTIALS)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// remove_user_credential
///
/// @description Delete only a credential of the currently authorized user.
/// A password reset does not prevent removal of older credentials after
/// reauthentication, matching the baseline owner-scoped delete.
pub async fn remove_user_credential(
    connection: &mut SqliteConnection,
    owner: &UserOwner<'_>,
    passkey_id: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "DELETE FROM passkeys WHERE id = ? AND owner_id = ? AND owner_user_id = ?
         AND EXISTS (
             SELECT 1 FROM users WHERE id = ? AND role = 'user'
             AND status = 'active' AND session_version = ?
         )",
    )
    .bind(passkey_id)
    .bind(owner.user_id)
    .bind(owner.user_id)
    .bind(owner.user_id)
    .bind(owner.session_version)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// user_credential_is_current
///
/// @description Check a credential referenced by an already authenticated
/// session against its current owner, account version and relying party.
/// This does not verify the original assertion or establish a session.
pub async fn user_credential_is_current(
    connection: &mut SqliteConnection,
    owner: &UserOwner<'_>,
    passkey_id: &str,
    rp_id: &str,
) -> Result<bool, sqlx::Error> {

    let owner_binding = format!("user-version:{}", owner.session_version);
    let exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM passkeys p JOIN users u ON u.id = p.owner_user_id
             WHERE p.id = ? AND p.owner_id = ? AND p.owner_binding = ? AND p.rp_id = ?
               AND u.role = 'user' AND u.status = 'active' AND u.session_version = ?
         )",
    )
    .bind(passkey_id)
    .bind(owner.user_id)
    .bind(owner_binding)
    .bind(rp_id)
    .bind(owner.session_version)
    .fetch_one(connection)
    .await?;

    let current = exists == 1;

    Ok(current)
}

pub struct VerifiedCounterUpdate<'a> {
    pub passkey_id: &'a str,
    pub rp_id: &'a str,
    pub expected_public_key: &'a [u8],
    pub expected_counter: i64,
    pub new_counter: i64,
    pub used_at: &'a str,
}

#[derive(Debug)]
pub enum CounterUpdateError {
    Database(sqlx::Error),
    Rollback { original: Box<CounterUpdateError>, rollback: sqlx::Error },
}

impl From<sqlx::Error> for CounterUpdateError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// record_verified_user_counter
///
/// @description Persist a counter only after external WebAuthn verification.
/// Compare the original public key, owner binding and counter again, then
/// update last login in the same transaction. Never establish a session here.
pub async fn record_verified_user_counter(
    connection: &mut SqliteConnection,
    owner: &UserOwner<'_>,
    update: &VerifiedCounterUpdate<'_>,
) -> Result<bool, CounterUpdateError> {

    let counterless = update.expected_counter == 0 && update.new_counter == 0;

    if update.expected_counter < 0 || (!counterless && update.new_counter <= update.expected_counter) {
        return Ok(false);
    }

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    match record_counter_in_transaction(&mut transaction, owner, update).await {
        Ok(true) => {
            transaction.commit().await?;
            Ok(true)
        }
        Ok(false) => {
            transaction.rollback().await?;
            Ok(false)
        }
        Err(error) => {
            if let Err(rollback) = transaction.rollback().await {
                let failure = CounterUpdateError::Rollback { original: Box::new(error), rollback };
                return Err(failure);
            }

            Err(error)
        }
    }
}

async fn record_counter_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    owner: &UserOwner<'_>,
    update: &VerifiedCounterUpdate<'_>,
) -> Result<bool, CounterUpdateError> {

    let binding = format!("user-version:{}", owner.session_version);
    let credential_write = sqlx::query(
        "UPDATE passkeys SET counter = ?, last_used_at = ?
         WHERE id = ? AND owner_id = ? AND owner_user_id = ? AND owner_binding = ?
           AND rp_id = ? AND public_key = ? AND counter = ?
           AND EXISTS (
               SELECT 1 FROM users WHERE id = ? AND role = 'user'
               AND status = 'active' AND session_version = ?
           )",
    )
    .bind(update.new_counter)
    .bind(update.used_at)
    .bind(update.passkey_id)
    .bind(owner.user_id)
    .bind(owner.user_id)
    .bind(binding)
    .bind(update.rp_id)
    .bind(update.expected_public_key)
    .bind(update.expected_counter)
    .bind(owner.user_id)
    .bind(owner.session_version)
    .execute(&mut **transaction)
    .await?;

    if credential_write.rows_affected() != 1 {
        return Ok(false);
    }

    let user_write = sqlx::query(
        "UPDATE users SET last_login_at = ?
         WHERE id = ? AND role = 'user' AND status = 'active' AND session_version = ?",
    )
    .bind(update.used_at)
    .bind(owner.user_id)
    .bind(owner.session_version)
    .execute(&mut **transaction)
    .await?;

    let updated = user_write.rows_affected() == 1;

    Ok(updated)
}

/// insert_admin_credential
///
/// @description Preserve the env-admin binding and exact legacy COSE record.
pub(crate) async fn insert_admin_credential(connection:&mut SqliteConnection,binding:&str,credential:&NewPasskey<'_>) -> Result<u64,sqlx::Error> {

    let result = sqlx::query(
        "INSERT INTO passkeys (id,owner_id,owner_user_id,owner_binding,user_handle,rp_id,credential_id,
         public_key,counter,transports,name,created_at)
         SELECT ?,'env-admin',NULL,?,?,?,?,?,?,?,?,?
         WHERE (SELECT COUNT(*) FROM passkeys WHERE owner_id='env-admin') < ?")
        .bind(credential.id).bind(binding).bind(credential.user_handle).bind(credential.rp_id)
        .bind(credential.credential_id).bind(credential.public_key).bind(credential.counter)
        .bind(credential.transports).bind(credential.name).bind(credential.created_at)
        .bind(MAX_OWNER_CREDENTIALS).execute(connection).await?;

    Ok(result.rows_affected())
}

/// rename_for_owner
///
/// @description Rename one already authorized owner's credential.
pub(crate) async fn rename_for_owner(connection:&mut SqliteConnection,owner_id:&str,id:&str,name:&str) -> Result<u64,sqlx::Error> {

    let result = sqlx::query("UPDATE passkeys SET name=? WHERE id=? AND owner_id=?")
        .bind(name).bind(id).bind(owner_id).execute(connection).await?;

    Ok(result.rows_affected())
}

pub(crate) async fn remove_admin_credential(connection:&mut SqliteConnection,id:&str) -> Result<u64,sqlx::Error> {

    let result = sqlx::query("DELETE FROM passkeys WHERE id=? AND owner_id='env-admin' AND owner_user_id IS NULL")
        .bind(id).execute(connection).await?;

    Ok(result.rows_affected())
}

pub(crate) async fn admin_credential_is_current(connection:&mut SqliteConnection,id:&str,binding:&str,rp_id:&str) -> Result<bool,sqlx::Error> {

    let exists:i64 = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM passkeys WHERE id=? AND owner_id='env-admin'
        AND owner_user_id IS NULL AND owner_binding=? AND rp_id=?)")
        .bind(id).bind(binding).bind(rp_id).fetch_one(connection).await?;

    Ok(exists==1)
}

pub(crate) async fn record_verified_admin_counter(connection:&mut SqliteConnection,binding:&str,update:&VerifiedCounterUpdate<'_>) -> Result<bool,sqlx::Error> {

    if update.expected_counter<0 || ((update.expected_counter!=0 || update.new_counter!=0)
        && update.new_counter<=update.expected_counter) {
        return Ok(false);
    }
    let result = sqlx::query("UPDATE passkeys SET counter=?,last_used_at=? WHERE id=? AND owner_id='env-admin'
        AND owner_user_id IS NULL AND owner_binding=? AND rp_id=? AND public_key=? AND counter=?")
        .bind(update.new_counter).bind(update.used_at).bind(update.passkey_id).bind(binding)
        .bind(update.rp_id).bind(update.expected_public_key).bind(update.expected_counter)
        .execute(connection).await?;

    Ok(result.rows_affected()==1)
}

fn map_passkey(row: &SqliteRow) -> Result<PasskeyRecord, sqlx::Error> {

    let credential = PasskeyRecord {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
        owner_user_id: row.try_get("owner_user_id")?,
        owner_binding: row.try_get("owner_binding")?,
        user_handle: row.try_get("user_handle")?,
        rp_id: row.try_get("rp_id")?,
        credential_id: row.try_get("credential_id")?,
        public_key: row.try_get("public_key")?,
        counter: row.try_get("counter")?,
        transports: row.try_get("transports")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    };

    Ok(credential)
}
