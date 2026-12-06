use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::repositories::{
    user_repository, worker_enrollment_repository as enrollment, worker_repository,
};
use crate::repositories::worker_repository::{NewWorkerProfile, WorkerScope};
use crate::services::{worker_auth_service, worker_protocol};

const MAX_PERSONAL_TOKENS: i64 = 3;
const MAX_PERSONAL_WORKERS: i64 = 10;
const TOKEN_PREFIX: &str = "br_enroll_";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentType {
    Legacy,
    Personal,
}

impl EnrollmentType {

    fn as_str(self) -> &'static str {

        (match self {
            Self::Legacy => "legacy",
            Self::Personal => "personal",
        }) as _
    }
}

pub struct EnrollmentGrant<'a> {
    // Caller must establish authority to issue a token for this owner.
    pub owner_user_id: Option<&'a str>,
    pub enrollment_type: EnrollmentType,
    pub ttl_seconds: i64,
}

pub struct IssuedEnrollment {
    pub id: String,
    pub token: Zeroizing<String>,
    pub owner_user_id: Option<String>,
    pub expires_at: String,
}

pub struct EnrollmentRequest<'a> {
    pub token: &'a str,
    pub name: &'a str,
    pub public_key: &'a str,
    pub capabilities: &'a [Value],
}

#[derive(Serialize)]
pub struct EnrolledWorker {
    pub id: String,
    pub name: String,
    pub owner_user_id: Option<String>,
    pub execution_mode: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug)]
pub enum EnrollmentError {
    InvalidToken,
    ExpiredToken,
    InvalidName,
    InvalidPublicKey,
    OwnerRequired,
    OwnerDisabled,
    TokenLimit,
    WorkerLimit,
    InvalidMode,
    NameConflict,
    Randomness,
    InvalidTime,
    Serialization(serde_json::Error),
    Database(sqlx::Error),
    Rollback { original: Box<EnrollmentError>, rollback: sqlx::Error },
}

impl From<sqlx::Error> for EnrollmentError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// issue_token
///
/// @description Store a single-use token hash with current owner and quota
/// validation in a writer transaction. The caller authorizes token issuance.
pub async fn issue_token(
    connection: &mut SqliteConnection,
    grant: &EnrollmentGrant<'_>,
    now: DateTime<Utc>,
) -> Result<IssuedEnrollment, EnrollmentError> {

    let ttl_seconds = if grant.ttl_seconds == 0 { 600 } else { grant.ttl_seconds.clamp(60,3600) };
    let expires = now.checked_add_signed(TimeDelta::seconds(ttl_seconds)).ok_or(EnrollmentError::InvalidTime)?;
    let expires_at = format_time(expires);
    let created_at = format_time(now);
    let mut bytes = Zeroizing::new([0_u8;32]);
    SystemRandom::new().fill(bytes.as_mut()).map_err(|_| EnrollmentError::Randomness)?;
    let token = Zeroizing::new(format!("{TOKEN_PREFIX}{}",URL_SAFE_NO_PAD.encode(bytes.as_ref())));
    let token_hash = hash_token(&token);
    let id = Uuid::new_v4().to_string();

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = issue_in_transaction(&mut transaction, grant, &enrollment::NewEnrollmentToken {
        id: &id, token_hash: &token_hash, owner_user_id: grant.owner_user_id,
        enrollment_type: grant.enrollment_type.as_str(), expires_at: &expires_at, created_at: &created_at,
    }).await;

    if let Err(error) = result {
        let error = rollback(transaction,error).await;
        return Err(error);
    }

    transaction.commit().await?;

    let issued = IssuedEnrollment { id,token,owner_user_id: grant.owner_user_id.map(str::to_owned),expires_at };

    Ok(issued)
}

/// authorize_personal_download
///
/// @description Read-only validation of an existing, unconsumed enrollment grant.
/// Hosted and ambiguous legacy ownership never authorize personal downloads.
/// Enrollment itself remains the only operation that consumes the grant.
pub(crate) async fn authorize_personal_download(connection:&mut SqliteConnection,token:&str,now:DateTime<Utc>) -> Result<(),EnrollmentError> {

    let encoded = token.strip_prefix(TOKEN_PREFIX).ok_or(EnrollmentError::InvalidToken)?;
    if encoded.len()!=43 || URL_SAFE_NO_PAD.decode(encoded).map_or(true,|bytes| bytes.len()!=32) {
        return Err(EnrollmentError::InvalidToken);
    }
    let grant = enrollment::find_token(connection,&hash_token(token)).await?.ok_or(EnrollmentError::InvalidToken)?;
    if grant.used_at.is_some() { return Err(EnrollmentError::InvalidToken); }
    let expires = DateTime::parse_from_rfc3339(&grant.expires_at).map_err(|_| EnrollmentError::InvalidTime)?;
    if expires<=now { return Err(EnrollmentError::ExpiredToken); }
    match (grant.enrollment_type.as_str(),grant.owner_user_id.as_deref()) {
        ("legacy",None) => Ok(()),
        ("personal",Some(owner)) => {
            verify_owner(connection,Some(owner),EnrollmentType::Personal).await?;
            if enrollment::count_personal_workers(connection,owner).await?>=MAX_PERSONAL_WORKERS {
                return Err(EnrollmentError::WorkerLimit);
            }
            Ok(())
        }
        _ => Err(EnrollmentError::InvalidMode),
    }
}

/// enroll
///
/// @description Validate metadata first, then consume a token and create
/// its owner-bound Worker in the same writer transaction.
pub async fn enroll(
    connection: &mut SqliteConnection,
    request: &EnrollmentRequest<'_>,
    now: DateTime<Utc>,
) -> Result<EnrolledWorker, EnrollmentError> {

    let name = request.name.trim();
    if name.is_empty() || name.len()>100 || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_. -".contains(&byte))
    {
        return Err(EnrollmentError::InvalidName);
    }

    let public_key = worker_auth_service::decode_public_key(request.public_key)
        .map_err(|_| EnrollmentError::InvalidPublicKey)?;
    let pem = worker_auth_service::encode_public_key(&public_key);

    let Some(encoded) = request.token.strip_prefix(TOKEN_PREFIX) else {
        return Err(EnrollmentError::InvalidToken);
    };
    if encoded.len()!=43 || URL_SAFE_NO_PAD.decode(encoded).map_or(true,|bytes| bytes.len()!=32) {
        return Err(EnrollmentError::InvalidToken);
    }

    let capabilities = worker_protocol::normalize_capabilities(request.capabilities);
    let capabilities_json = serde_json::to_string(&capabilities).map_err(EnrollmentError::Serialization)?;
    let token_hash = hash_token(request.token);
    let id = Uuid::new_v4().to_string();
    let created_at = format_time(now);

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = async {
        let token = enrollment::find_token(&mut transaction,&token_hash).await?
            .ok_or(EnrollmentError::InvalidToken)?;
        if token.used_at.is_some() {
            return Err(EnrollmentError::InvalidToken);
        }

        let expires = DateTime::parse_from_rfc3339(&token.expires_at).map_err(|_| EnrollmentError::InvalidTime)?;
        if expires <= now {
            return Err(EnrollmentError::ExpiredToken);
        }

        let mode = match token.enrollment_type.as_str() {
            "legacy" => EnrollmentType::Legacy,
            "personal" => EnrollmentType::Personal,
            _ => return Err(EnrollmentError::InvalidMode),
        };

        verify_owner(&mut transaction,token.owner_user_id.as_deref(),mode).await?;

        if mode == EnrollmentType::Personal {
            let owner = token.owner_user_id.as_deref().ok_or(EnrollmentError::OwnerRequired)?;
            if enrollment::count_personal_workers(&mut transaction,owner).await? >= MAX_PERSONAL_WORKERS {
                return Err(EnrollmentError::WorkerLimit);
            }
        }

        let consumed = enrollment::consume_token(&mut transaction,&token.id,&created_at).await?;
        if !consumed {
            return Err(EnrollmentError::InvalidToken);
        }

        enrollment::insert_worker(&mut transaction,&enrollment::NewWorker {
            id: &id,name,public_key: &pem,capabilities_json: &capabilities_json,
            owner_user_id: token.owner_user_id.as_deref(),execution_mode: mode.as_str(),created_at: &created_at,
        }).await.map_err(|error| {
            if error.as_database_error().is_some_and(|database_error| database_error.is_unique_violation()) {
                return EnrollmentError::NameConflict;
            }

            EnrollmentError::Database(error)
        })?;

        let worker = EnrolledWorker { id,name:name.to_owned(),owner_user_id:token.owner_user_id,
            execution_mode:mode.as_str().to_owned(),capabilities };

        Ok(worker)
    }.await;

    match result {
        Ok(worker) => {
            transaction.commit().await?;
            Ok(worker)
        }
        Err(error) => {
            let error = rollback(transaction,error).await;
            Err(error)
        }
    }
}

#[derive(Debug)]
pub enum WorkerLifecycleError {
    WorkerNotFound,
    ProfileNotFound,
    InvalidWorkerName,
    WorkerNameConflict,
    InvalidProfileName,
    InvalidProfileDescription,
    InvalidProfileWorkerId,
    WorkerNotEnabled,
    ProfileNameConflict,
    Database(sqlx::Error),
    Rollback {
        original: Box<WorkerLifecycleError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for WorkerLifecycleError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

pub struct WorkerAction {
    pub worker: worker_repository::WorkerRecord,
    pub disconnect_broker: bool,
}

pub struct RemovedWorker {
    pub worker_id: String,
    pub name: String,
    pub disconnect_broker: bool,
}

pub struct ProfileRequest<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub worker_id: &'a str,
    pub enabled: bool,
}

pub struct RemoveWorkerRequest<'a> {
    pub worker_id: &'a str,
    // The caller may set this only after the live Worker acknowledged
    // worker.self_uninstall with UNINSTALLED. This layer cannot verify a
    // socket acknowledgement and does not pretend to.
    pub remote_uninstall_completed: bool,
}

pub enum RemoveWorkerOutcome {
    RemoteUninstallRequired(worker_repository::WorkerRecord),
    Removed(RemovedWorker),
}

/// enable_worker
///
/// @description Enable one owner-scoped Worker in a writer transaction and
/// return the reloaded record. The caller checks connectivity; no broker call
/// happens here.
pub async fn enable_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    now: DateTime<Utc>,
) -> Result<WorkerAction, WorkerLifecycleError> {

    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = enable_worker_in_transaction(&mut transaction, scope, worker_id, &updated_at).await;

    let worker = match result {
        Ok(worker) => {
            transaction.commit().await?;
            worker
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    };

    let action = WorkerAction { worker, disconnect_broker: false };

    Ok(action)
}

async fn enable_worker_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    updated_at: &str,
) -> Result<worker_repository::WorkerRecord, WorkerLifecycleError> {

    let affected_rows = worker_repository::set_worker_enabled(
        transaction, scope, worker_id, true, updated_at,
    )
    .await?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::WorkerNotFound);
    }

    let worker = worker_repository::find_worker_by_id(transaction, scope, worker_id)
        .await?
        .ok_or(WorkerLifecycleError::WorkerNotFound)?;

    Ok(worker)
}

/// disable_worker
///
/// @description Disable one owner-scoped Worker. The repository also marks it
/// offline atomically. The caller must disconnect the authenticated broker
/// socket when disconnect_broker is true.
pub async fn disable_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    now: DateTime<Utc>,
) -> Result<WorkerAction, WorkerLifecycleError> {

    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = disable_worker_in_transaction(&mut transaction, scope, worker_id, &updated_at).await;

    let worker = match result {
        Ok(worker) => {
            transaction.commit().await?;
            worker
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    };

    let action = WorkerAction { worker, disconnect_broker: true };

    Ok(action)
}

async fn disable_worker_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    updated_at: &str,
) -> Result<worker_repository::WorkerRecord, WorkerLifecycleError> {

    let affected_rows = worker_repository::set_worker_enabled(
        transaction, scope, worker_id, false, updated_at,
    )
    .await?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::WorkerNotFound);
    }

    let worker = worker_repository::find_worker_by_id(transaction, scope, worker_id)
        .await?
        .ok_or(WorkerLifecycleError::WorkerNotFound)?;

    Ok(worker)
}

/// rename_worker
///
/// @description Validate a Worker display name exactly like the baseline
/// updateWorkerName rules, then rename only the owner-scoped record. A
/// case-insensitive owner-scoped unique violation maps to a name conflict.
pub async fn rename_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    name: &str,
    now: DateTime<Utc>,
) -> Result<worker_repository::WorkerRecord, WorkerLifecycleError> {

    let normalized_name = normalize_worker_name(name)?;
    let updated_at = format_time(now);
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = rename_worker_in_transaction(
        &mut transaction, scope, worker_id, &normalized_name, &updated_at,
    ).await;

    let worker = match result {
        Ok(worker) => {
            transaction.commit().await?;
            worker
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    };

    Ok(worker)
}

async fn rename_worker_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    worker_id: &str,
    name: &str,
    updated_at: &str,
) -> Result<worker_repository::WorkerRecord, WorkerLifecycleError> {

    let affected_rows = worker_repository::update_worker_name(
        transaction, scope, worker_id, name, updated_at,
    )
    .await
    .map_err(map_worker_name_error)?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::WorkerNotFound);
    }

    let worker = worker_repository::find_worker_by_id(transaction, scope, worker_id)
        .await?
        .ok_or(WorkerLifecycleError::WorkerNotFound)?;

    Ok(worker)
}

/// remove_worker
///
/// @description Decommission boundary for one owner-scoped Worker. Remote
/// uninstall needs a live authenticated socket, which this layer does not own.
/// Without a reported acknowledgement it returns RemoteUninstallRequired and
/// writes nothing. After the caller receives UNINSTALLED it calls again with
/// remote_uninstall_completed and only the record deletion runs, in the same
/// manner as the baseline finalize step.
pub async fn remove_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    request: &RemoveWorkerRequest<'_>,
) -> Result<RemoveWorkerOutcome, WorkerLifecycleError> {

    if !request.remote_uninstall_completed {
        let worker = worker_repository::find_worker_by_id(connection, scope, request.worker_id)
            .await?
            .ok_or(WorkerLifecycleError::WorkerNotFound)?;
        let outcome = RemoveWorkerOutcome::RemoteUninstallRequired(worker);

        return Ok(outcome);
    }

    let removed = delete_worker_record(connection, scope, request.worker_id).await?;
    let outcome = RemoveWorkerOutcome::Removed(removed);

    Ok(outcome)
}

/// force_remove_worker
///
/// @description Delete only the owner-scoped server record; local Worker files
/// may remain on the target machine. The caller must disconnect the live
/// socket when disconnect_broker is true.
pub async fn force_remove_worker(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<RemovedWorker, WorkerLifecycleError> {

    let removed = delete_worker_record(connection, scope, worker_id).await?;

    Ok(removed)
}

async fn delete_worker_record(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<RemovedWorker, WorkerLifecycleError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = delete_worker_record_in_transaction(&mut transaction, scope, worker_id).await;

    let removed = match result {
        Ok(removed) => {
            transaction.commit().await?;
            removed
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    };

    Ok(removed)
}

async fn delete_worker_record_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    worker_id: &str,
) -> Result<RemovedWorker, WorkerLifecycleError> {

    let worker = worker_repository::find_worker_by_id(transaction, scope, worker_id)
        .await?
        .ok_or(WorkerLifecycleError::WorkerNotFound)?;
    let affected_rows = worker_repository::delete_worker(transaction, scope, worker_id).await?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::WorkerNotFound);
    }

    let removed = RemovedWorker {
        worker_id: worker.id,
        name: worker.name,
        disconnect_broker: true,
    };

    Ok(removed)
}

/// create_profile
///
/// @description Validate profile fields, then create the profile only under an
/// owner-scoped, enabled Worker. The baseline additionally requires a live
/// online Worker; that socket check stays with the calling controller because
/// this layer has no broker. The caller resolves the unique-name conflict.
pub async fn create_profile(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    request: &ProfileRequest<'_>,
    now: DateTime<Utc>,
) -> Result<worker_repository::WorkerProfile, WorkerLifecycleError> {

    let normalized_name = normalize_profile_name(request.name)?;
    let normalized_description = normalize_profile_description(request.description)?;
    validate_profile_worker_id(request.worker_id)?;
    let created_at = format_time(now);
    let profile_id = Uuid::new_v4().to_string();

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = create_profile_in_transaction(
        &mut transaction,
        scope,
        request,
        &profile_id,
        &normalized_name,
        &normalized_description,
        &created_at,
    )
    .await;

    let profile = match result {
        Ok(profile) => {
            transaction.commit().await?;
            profile
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    };

    Ok(profile)
}

async fn create_profile_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    request: &ProfileRequest<'_>,
    profile_id: &str,
    name: &str,
    description: &str,
    created_at: &str,
) -> Result<worker_repository::WorkerProfile, WorkerLifecycleError> {

    let worker = worker_repository::find_worker_by_id(transaction, scope, request.worker_id)
        .await?
        .ok_or(WorkerLifecycleError::WorkerNotFound)?;
    if !worker.enabled {
        return Err(WorkerLifecycleError::WorkerNotEnabled);
    }

    let optional_description = if description.is_empty() { None } else { Some(description) };
    let new_profile = NewWorkerProfile {
        id: profile_id,
        name,
        description: optional_description,
        worker_id: request.worker_id,
        enabled: request.enabled,
        created_at,
    };

    let affected_rows = worker_repository::insert_profile(transaction, scope, &new_profile)
        .await
        .map_err(map_profile_insert_error)?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::WorkerNotEnabled);
    }

    let profile = worker_repository::find_profile_by_id(transaction, scope, profile_id)
        .await?
        .ok_or(WorkerLifecycleError::ProfileNotFound)?;

    Ok(profile)
}

/// delete_profile
///
/// @description Delete one profile whose owning Worker belongs to the
/// authorized fleet scope. Zero affected rows is a named not-found result.
pub async fn delete_profile(
    connection: &mut SqliteConnection,
    scope: &WorkerScope<'_>,
    profile_id: &str,
) -> Result<(), WorkerLifecycleError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let result = delete_profile_in_transaction(&mut transaction, scope, profile_id).await;

    match result {
        Ok(()) => {
            transaction.commit().await?;
        }
        Err(error) => {
            let error = rollback_worker_action(transaction, error).await;
            return Err(error);
        }
    }

    Ok(())
}

async fn delete_profile_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &WorkerScope<'_>,
    profile_id: &str,
) -> Result<(), WorkerLifecycleError> {

    let affected_rows = worker_repository::delete_profile(transaction, scope, profile_id).await?;
    if affected_rows == 0 {
        return Err(WorkerLifecycleError::ProfileNotFound);
    }

    Ok(())
}

fn normalize_worker_name(name: &str) -> Result<String, WorkerLifecycleError> {

    let normalized = name.trim();
    let bytes = normalized.as_bytes();
    let mut valid = !bytes.is_empty() && bytes.len() <= 100;
    if valid {
        valid = bytes[0].is_ascii_alphanumeric();
    }
    if valid {
        for byte in bytes {
            let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b' ' | b'-');
            if !allowed {
                valid = false;
                break;
            }
        }
    }
    if !valid {
        return Err(WorkerLifecycleError::InvalidWorkerName);
    }

    let name = normalized.to_owned();

    Ok(name)
}

fn normalize_profile_name(name: &str) -> Result<String, WorkerLifecycleError> {

    let normalized = name.trim();
    let utf16_length = normalized.encode_utf16().count();
    let has_control_character = normalized
        .chars()
        .any(|character| character <= '\u{1f}' || character == '\u{7f}');
    if utf16_length == 0 || utf16_length > 100 || has_control_character {
        return Err(WorkerLifecycleError::InvalidProfileName);
    }

    let name = normalized.to_owned();

    Ok(name)
}

fn normalize_profile_description(description: &str) -> Result<String, WorkerLifecycleError> {

    let normalized = description.trim();
    let utf16_length = normalized.encode_utf16().count();
    if utf16_length > 500 {
        return Err(WorkerLifecycleError::InvalidProfileDescription);
    }

    let description = normalized.to_owned();

    Ok(description)
}

fn validate_profile_worker_id(worker_id: &str) -> Result<(), WorkerLifecycleError> {

    let bytes = worker_id.as_bytes();
    let mut valid = bytes.len() == 36;
    if valid {
        for (index, byte) in bytes.iter().enumerate() {
            let expected_hyphen = matches!(index, 8 | 13 | 18 | 23);
            if expected_hyphen {
                if *byte != b'-' {
                    valid = false;
                    break;
                }
                continue;
            }
            if !byte.is_ascii_hexdigit() {
                valid = false;
                break;
            }
        }
    }
    if valid {
        valid = matches!(bytes[14], b'1'..=b'5');
    }
    if valid {
        let variant = bytes[19].to_ascii_lowercase();
        valid = matches!(variant, b'8' | b'9' | b'a' | b'b');
    }
    if !valid {
        return Err(WorkerLifecycleError::InvalidProfileWorkerId);
    }

    Ok(())
}

fn map_worker_name_error(error: sqlx::Error) -> WorkerLifecycleError {

    if error.as_database_error().is_some_and(|database_error| database_error.is_unique_violation()) {
        return WorkerLifecycleError::WorkerNameConflict;
    }

    WorkerLifecycleError::Database(error)
}

fn map_profile_insert_error(error: sqlx::Error) -> WorkerLifecycleError {

    if error.as_database_error().is_some_and(|database_error| database_error.is_unique_violation()) {
        return WorkerLifecycleError::ProfileNameConflict;
    }

    WorkerLifecycleError::Database(error)
}

async fn rollback_worker_action(
    transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    original: WorkerLifecycleError,
) -> WorkerLifecycleError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => WorkerLifecycleError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

async fn issue_in_transaction(
    transaction: &mut sqlx::Transaction<'_,sqlx::Sqlite>,
    grant: &EnrollmentGrant<'_>,
    token: &enrollment::NewEnrollmentToken<'_>,
) -> Result<(),EnrollmentError> {

    verify_owner(transaction,grant.owner_user_id,grant.enrollment_type).await?;

    if grant.enrollment_type == EnrollmentType::Personal {
        let owner = grant.owner_user_id.ok_or(EnrollmentError::OwnerRequired)?;
        if enrollment::count_active_personal_tokens(transaction,owner,token.created_at).await? >= MAX_PERSONAL_TOKENS {
            return Err(EnrollmentError::TokenLimit);
        }

        if enrollment::count_personal_workers(transaction,owner).await? >= MAX_PERSONAL_WORKERS {
            return Err(EnrollmentError::WorkerLimit);
        }
    }

    enrollment::insert_token(transaction,token).await?;

    Ok(())
}

async fn verify_owner(connection: &mut SqliteConnection,owner: Option<&str>,mode: EnrollmentType) -> Result<(),EnrollmentError> {

    let Some(owner) = owner else {
        if mode != EnrollmentType::Legacy {
            return Err(EnrollmentError::OwnerRequired);
        }

        return Ok(());
    };

    let user = user_repository::find_by_id(connection,owner).await?.ok_or(EnrollmentError::OwnerDisabled)?;
    if user.user.status != "active" || user.user.role != "user" {
        return Err(EnrollmentError::OwnerDisabled);
    }

    Ok(())
}

async fn rollback(transaction: sqlx::Transaction<'_,sqlx::Sqlite>,original: EnrollmentError) -> EnrollmentError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => EnrollmentError::Rollback { original:Box::new(original),rollback },
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis,true)
}

fn hash_token(token: &str) -> String {

    hex::encode(digest::digest(&digest::SHA256,token.as_bytes()))
}
