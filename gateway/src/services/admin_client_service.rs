//! Admin OAuth client business actions (owner: admin-clients).
//!
//! Validates admin client metadata, generates confidential credentials, and
//! applies lifecycle actions. SQL lives in
//! `repositories::mcp_client_admin_repository`; raw secrets are returned only
//! in the immediate result and are never logged or persisted.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Sqlite, SqliteConnection, Transaction};
use ring::rand::{SecureRandom, SystemRandom};
use url::Url;
use uuid::Uuid;

use crate::auth::oauth_resource_service;
use crate::repositories::mcp_client_admin_repository::{self, ClientStatus, ClientTokenError};
use crate::repositories::mcp_oauth_repository::{self, NewClient, PublicClient};

// Supported scopes mirror the Node SUPPORTED_SCOPES set. An empty submission
// defaults to read only, matching Node registerClient.
const SUPPORTED_SCOPES: [&str; 3] = ["mcp_worker.read", "mcp_worker.terminal", "offline_access"];
const DEFAULT_SCOPE: &str = SUPPORTED_SCOPES[0];
const CLIENT_ID_PREFIX: &str = "br_client_";
const CLIENT_SECRET_PREFIX: &str = "br_sec_";
const PROFILE_ID_PREFIX: &str = "prof_";
const MAX_REDIRECT_UNITS: usize = 2048;
const CLIENT_ID_BYTES: usize = 16;
const CLIENT_SECRET_BYTES: usize = 32;
const PROFILE_ID_BYTES: usize = 12;
const RESERVED_PRINCIPALS: [&str; 4] = ["principal:owner", "OWNER", "principal:system", "SYSTEM"];
const USER_PRINCIPAL_PREFIX: &str = "principal:user:";

/// NewConfidentialClient
///
/// @description Create request from the admin boundary. The admin route never
/// assigns an owner, so no user principal may be supplied here.
pub(crate) struct NewConfidentialClient<'a> {
    pub display_name: &'a str,
    pub principal_id: Option<&'a str>,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    /// When true the client is created as an OAuth public client
    /// (`token_endpoint_auth_method: none`, PKCE S256 required) and no client
    /// secret is generated or returned. Defaults to confidential.
    pub is_public: bool,
}

/// CreatedClient
///
/// @description Successful create result. `public` is the browser-visible
/// projection; `raw_secret` is shown once and never stored.
pub(crate) struct CreatedClient {
    pub public: PublicClient,
    /// Present only for confidential clients; public clients get no secret.
    pub raw_secret: Option<String>,
}

/// NewOwnedConfidentialClient
///
/// @description Create request from the signed-in account boundary. Unlike the
/// admin request, the owner and user principal are mandatory: the caller
/// obtains them from a re-validated database user, never from a form field. An
/// empty profile ID falls back to a generated profile, matching Node.
pub(crate) struct NewOwnedConfidentialClient<'a> {
    pub display_name: &'a str,
    pub owner_user_id: &'a str,
    pub principal_id: &'a str,
    pub profile_id: &'a str,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    /// When true create an OAuth public client owned by the user, with no
    /// client secret. Defaults to confidential.
    pub is_public: bool,
}

/// ClientAction
///
/// @description Typed admin lifecycle actions. Unknown segments are rejected
/// before any database work.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAction {
    Rotate,
    Enable,
    Disable,
    Revoke,
    Delete,
}

impl ClientAction {

    /// parse
    ///
    /// @description Map a URL path segment to its typed action, if known.
    pub(crate) fn parse(segment: &str) -> Option<Self> {

        let action = match segment {
            "rotate" => Self::Rotate,
            "enable" => Self::Enable,
            "disable" => Self::Disable,
            "revoke" => Self::Revoke,
            "delete" => Self::Delete,
            _ => return None,
        };

        Some(action)
    }
}

/// ClientActionOutcome
///
/// @description Typed success result. Only rotation carries a one-time raw
/// secret; delete reports revoked token counts from its transaction.
pub(crate) enum ClientActionOutcome {
    Rotated { public: PublicClient, raw_secret: String },
    Enabled { public: PublicClient },
    Disabled { public: PublicClient },
    Revoked { public: PublicClient, access_revoked: u64, refresh_revoked: u64 },
    Deleted { client_id: String, access_revoked: u64, refresh_revoked: u64 },
}

/// OwnedClientActionOutcome
///
/// @description Typed owner-scoped success result. Rotation carries the
/// one-time raw secret and reloaded projection; every other action only needs
/// a completed marker because the account route redirects with a flash.
pub(crate) enum OwnedClientActionOutcome {
    Rotated { public: Box<PublicClient>, raw_secret: String },
    Completed,
}

/// AdminClientError
///
/// @description Named business failures. Database and serialization details
/// stay internal and are never serialized to the browser.
#[derive(Debug)]
pub(crate) enum AdminClientError {
    InvalidDisplayName,
    InvalidRedirect,
    ReservedPrincipal,
    InvalidPrincipal,
    ClientNotFound,
    Conflict,
    /// Rotate is meaningless for a public client, which has no secret.
    UnsupportedClientAction,
    Randomness,
    Serialization(serde_json::Error),
    Database(sqlx::Error),
    Token(ClientTokenError),
    Rollback {
        original: Box<AdminClientError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for AdminClientError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

impl From<ClientTokenError> for AdminClientError {

    fn from(error: ClientTokenError) -> Self {

        Self::Token(error)
    }
}

/// create_confidential_client
///
/// @description Validate admin metadata, generate a confidential client ID and
/// one-time secret, and persist only the SHA-256 secret hash. Redirect policy
/// matches public registration; scopes are filtered to the supported set and
/// default to read. One writer transaction owns the insert and the re-read.
pub(crate) async fn create_confidential_client(
    connection: &mut SqliteConnection,
    input: &NewConfidentialClient<'_>,
    now: DateTime<Utc>,
) -> Result<CreatedClient, AdminClientError> {

    let display_name = input.display_name.trim();
    if display_name.is_empty() {
        return Err(AdminClientError::InvalidDisplayName);
    }

    // The admin route never passes an owner, so a user principal cannot be
    // assigned here. Reserve owner/system identities for human web sessions.
    let explicit_principal = input.principal_id.map(str::trim).filter(|value| !value.is_empty());
    if let Some(principal) = explicit_principal {
        if RESERVED_PRINCIPALS.iter().any(|reserved| reserved == &principal) {
            return Err(AdminClientError::ReservedPrincipal);
        }
        if principal.starts_with(USER_PRINCIPAL_PREFIX) {
            return Err(AdminClientError::InvalidPrincipal);
        }
    }

    let redirect_uris = validate_redirect_uris(&input.redirect_uris)?;
    let allowed_scopes = resolve_allowed_scopes(&input.allowed_scopes);
    // Public clients have no secret: store an unreturned random placeholder
    // hash so the NOT NULL column stays valid and no secret can be derived.
    let raw_secret = if input.is_public { None } else { Some(generate_raw_secret()?) };
    let secret_hash = match &raw_secret {
        Some(secret) => oauth_resource_service::hash_token(secret),
        None => oauth_resource_service::hash_token(&generate_placeholder_secret()?),
    };
    let client_secret_hash = secret_hash.as_str();
    let client_id = if input.is_public { generate_public_client_id()? } else { generate_client_id()? };
    let record_id = format!("client_{}", Uuid::new_v4());
    let profile_id = generate_profile_id()?;
    let principal_id = match explicit_principal {
        Some(principal) => principal.to_owned(),
        None if input.is_public => format!("principal:public:{client_id}"),
        None => format!("principal:client:{client_id}"),
    };
    let created_at = format_time(now);
    let redirect_uris_json = serde_json::to_string(&redirect_uris)
        .map_err(AdminClientError::Serialization)?;
    let allowed_scopes_json = serde_json::to_string(&allowed_scopes)
        .map_err(AdminClientError::Serialization)?;

    let new_client = NewClient {
        id: &record_id,
        client_id: &client_id,
        client_secret_hash,
        is_public: input.is_public,
        display_name,
        principal_id: &principal_id,
        profile_id: &profile_id,
        owner_user_id: None,
        redirect_uris_json: &redirect_uris_json,
        allowed_scopes_json: &allowed_scopes_json,
        created_at: &created_at,
    };

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let outcome = insert_client_in_transaction(&mut transaction, &new_client, &record_id).await;

    let public = match outcome {
        Ok(public) => public,
        Err(error) => {
            let error = rollback_create(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await?;

    let created = CreatedClient { public, raw_secret };

    Ok(created)
}

/// create_owned_confidential_client
///
/// @description Create a confidential client owned by one signed-in database
/// user. The owner and user principal are mandatory and must come from the
/// re-validated current user. Node registerClient requires a user-owned client
/// to carry a `principal:user:` identity and never a reserved owner/system
/// principal; redirect and scope validation is shared with the admin path.
/// One writer transaction owns the insert and the re-read.
pub(crate) async fn create_owned_confidential_client(
    connection: &mut SqliteConnection,
    input: &NewOwnedConfidentialClient<'_>,
    now: DateTime<Utc>,
) -> Result<CreatedClient, AdminClientError> {

    let display_name = input.display_name.trim();
    if display_name.is_empty() {
        return Err(AdminClientError::InvalidDisplayName);
    }

    let owner_user_id = input.owner_user_id.trim();
    let principal_id = input.principal_id.trim();
    let submitted_profile_id = input.profile_id.trim();
    if owner_user_id.is_empty() || principal_id.is_empty() {
        return Err(AdminClientError::InvalidPrincipal);
    }

    if RESERVED_PRINCIPALS.iter().any(|reserved| reserved == &principal_id) {
        return Err(AdminClientError::ReservedPrincipal);
    }

    // The account route derives the principal from the re-validated user, so a
    // `principal:user:` value must name exactly this owner. A different user's
    // principal would bind the client to an identity the caller cannot control.
    let expected_principal = format!("{USER_PRINCIPAL_PREFIX}{owner_user_id}");
    if principal_id != expected_principal {
        return Err(AdminClientError::InvalidPrincipal);
    }

    // Baseline registerClient uses `profileId || prof_<random>`; preserve that
    // fallback when the account has no profile yet.
    let profile_id = match submitted_profile_id {
        "" => generate_profile_id()?,
        value => value.to_owned(),
    };

    let redirect_uris = validate_redirect_uris(&input.redirect_uris)?;
    let allowed_scopes = resolve_allowed_scopes(&input.allowed_scopes);
    let raw_secret = if input.is_public { None } else { Some(generate_raw_secret()?) };
    let secret_hash = match &raw_secret {
        Some(secret) => oauth_resource_service::hash_token(secret),
        None => oauth_resource_service::hash_token(&generate_placeholder_secret()?),
    };
    let client_secret_hash = secret_hash.as_str();
    let client_id = if input.is_public { generate_public_client_id()? } else { generate_client_id()? };
    let record_id = format!("client_{}", Uuid::new_v4());
    let created_at = format_time(now);
    let redirect_uris_json = serde_json::to_string(&redirect_uris)
        .map_err(AdminClientError::Serialization)?;
    let allowed_scopes_json = serde_json::to_string(&allowed_scopes)
        .map_err(AdminClientError::Serialization)?;

    let new_client = NewClient {
        id: &record_id,
        client_id: &client_id,
        client_secret_hash,
        is_public: input.is_public,
        display_name,
        principal_id,
        profile_id: &profile_id,
        owner_user_id: Some(owner_user_id),
        redirect_uris_json: &redirect_uris_json,
        allowed_scopes_json: &allowed_scopes_json,
        created_at: &created_at,
    };

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
    let outcome = insert_client_in_transaction(&mut transaction, &new_client, &record_id).await;

    let public = match outcome {
        Ok(public) => public,
        Err(error) => {
            let error = rollback_create(transaction, error).await;
            return Err(error);
        }
    };

    transaction.commit().await?;

    let created = CreatedClient { public, raw_secret };

    Ok(created)
}

/// apply_client_action
///
/// @description Apply one admin lifecycle action to an existing client record.
/// Rotate replaces only the secret hash and leaves issued tokens valid, which
/// matches the baseline. Revoke and delete invalidate the client's tokens;
/// delete removes tokens and row atomically. A missing client is a typed
/// not-found so the controller can answer 404 without leaking existence.
pub(crate) async fn apply_client_action(
    connection: &mut SqliteConnection,
    record_id: &str,
    action: ClientAction,
    now: DateTime<Utc>,
) -> Result<ClientActionOutcome, AdminClientError> {

    let existing = mcp_client_admin_repository::find_client_by_record_id(connection, record_id)
        .await?
        .ok_or(AdminClientError::ClientNotFound)?;
    let client_id = existing.client_id;
    let updated_at = format_time(now);

    let outcome = match action {
        ClientAction::Rotate => {
            // Public clients have no secret to rotate.
            if existing.is_public {
                return Err(AdminClientError::UnsupportedClientAction);
            }
            let raw_secret = generate_raw_secret()?;
            let secret_hash = oauth_resource_service::hash_token(&raw_secret);

            // The old secret must not die unless the caller receives the new
            // one. Hash replacement and the public re-read share one writer
            // transaction; any failure rolls back so the previous secret stays
            // valid and the caller gets the original typed error.
            let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
            let rotated = rotate_secret_in_transaction(
                &mut transaction, record_id, &secret_hash, &updated_at,
            ).await;

            let public = match rotated {
                Ok(public) => public,
                Err(error) => {
                    let error = rollback_create(transaction, error).await;
                    return Err(error);
                }
            };

            transaction.commit().await?;

            ClientActionOutcome::Rotated { public, raw_secret }
        }
        ClientAction::Enable => {
            let public = set_status(connection, record_id, ClientStatus::Active, &updated_at).await?;
            ClientActionOutcome::Enabled { public }
        }
        ClientAction::Disable => {
            let public = set_status(connection, record_id, ClientStatus::Disabled, &updated_at).await?;
            ClientActionOutcome::Disabled { public }
        }
        ClientAction::Revoke => {
            let counts = mcp_client_admin_repository::revoke_all_tokens_for_client(
                connection, &client_id, &updated_at,
            ).await?;
            let public = set_status(connection, record_id, ClientStatus::Revoked, &updated_at).await?;
            ClientActionOutcome::Revoked {
                public,
                access_revoked: counts.access_revoked,
                refresh_revoked: counts.refresh_revoked,
            }
        }
        ClientAction::Delete => {
            let counts = mcp_client_admin_repository::delete_client_with_tokens(
                connection, record_id, &client_id, &updated_at,
            ).await.map_err(map_delete_error)?;
            ClientActionOutcome::Deleted {
                client_id,
                access_revoked: counts.access_revoked,
                refresh_revoked: counts.refresh_revoked,
            }
        }
    };

    Ok(outcome)
}

/// find_owned_client
///
/// @description Resolve one client only when it belongs to the given owner.
/// A foreign client and a missing client both return the typed not-found, so
/// the HTTP layer can answer 404 without confirming another owner's record.
pub(crate) async fn find_owned_client(
    connection: &mut SqliteConnection,
    record_id: &str,
    owner_user_id: &str,
) -> Result<PublicClient, AdminClientError> {

    let client = mcp_client_admin_repository::find_client_by_record_id_for_owner(
        connection, record_id, owner_user_id,
    ).await?
    .ok_or(AdminClientError::ClientNotFound)?;

    Ok(client)
}

/// apply_owned_client_action
///
/// @description Apply one lifecycle action only to a client owned by the given
/// user. Ownership is resolved first under the caller's database lock; it then
/// delegates to the shared admin action so rotate, status and token semantics
/// stay identical. A foreign client is a typed not-found and no write happens.
pub(crate) async fn apply_owned_client_action(
    connection: &mut SqliteConnection,
    record_id: &str,
    owner_user_id: &str,
    action: ClientAction,
    now: DateTime<Utc>,
) -> Result<OwnedClientActionOutcome, AdminClientError> {

    find_owned_client(connection, record_id, owner_user_id).await?;
    let outcome = apply_client_action(connection, record_id, action, now).await?;
    let owned = match outcome {
        ClientActionOutcome::Rotated { public, raw_secret } => {
            OwnedClientActionOutcome::Rotated { public:Box::new(public), raw_secret }
        }
        ClientActionOutcome::Enabled { .. }
        | ClientActionOutcome::Disabled { .. }
        | ClientActionOutcome::Revoked { .. }
        | ClientActionOutcome::Deleted { .. } => OwnedClientActionOutcome::Completed,
    };

    Ok(owned)
}

async fn insert_client_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    client: &NewClient<'_>,
    record_id: &str,
) -> Result<PublicClient, AdminClientError> {

    let insert = mcp_oauth_repository::create_client(transaction, client)
        .await
        .map_err(map_create_error)?;
    if insert != 1 {
        return Err(AdminClientError::Database(sqlx::Error::RowNotFound));
    }

    let public = mcp_client_admin_repository::find_client_by_record_id(transaction, record_id)
        .await?
        .ok_or(AdminClientError::Database(sqlx::Error::RowNotFound))?;

    Ok(public)
}

async fn rotate_secret_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    record_id: &str,
    secret_hash: &str,
    updated_at: &str,
) -> Result<PublicClient, AdminClientError> {

    let affected = mcp_client_admin_repository::update_client_secret_hash(
        transaction, record_id, secret_hash, updated_at,
    ).await?;
    if affected != 1 {
        return Err(AdminClientError::ClientNotFound);
    }

    let public = mcp_client_admin_repository::find_client_by_record_id(transaction, record_id)
        .await?
        .ok_or(AdminClientError::ClientNotFound)?;

    Ok(public)
}

async fn set_status(
    connection: &mut SqliteConnection,
    record_id: &str,
    status: ClientStatus,
    updated_at: &str,
) -> Result<PublicClient, AdminClientError> {

    let affected = mcp_client_admin_repository::update_client_status(
        connection, record_id, status, updated_at,
    ).await?;
    if affected != 1 {
        return Err(AdminClientError::ClientNotFound);
    }

    let public = reload_public_client(connection, record_id).await?;

    Ok(public)
}

async fn reload_public_client(
    connection: &mut SqliteConnection,
    record_id: &str,
) -> Result<PublicClient, AdminClientError> {

    let public = mcp_client_admin_repository::find_client_by_record_id(connection, record_id)
        .await?
        .ok_or(AdminClientError::ClientNotFound)?;

    Ok(public)
}

fn validate_redirect_uris(submitted: &[String]) -> Result<Vec<String>, AdminClientError> {

    let mut redirect_uris = Vec::new();
    for uri in submitted {
        let cleaned = uri.trim();
        if cleaned.is_empty() {
            continue;
        }
        if !is_safe_redirect_uri(cleaned) || redirect_uris.iter().any(|existing| existing == cleaned) {
            return Err(AdminClientError::InvalidRedirect);
        }
        redirect_uris.push(cleaned.to_owned());
    }

    if redirect_uris.is_empty() {
        return Err(AdminClientError::InvalidRedirect);
    }

    Ok(redirect_uris)
}

fn resolve_allowed_scopes(submitted: &[String]) -> Vec<String> {

    // Keep the first occurrence only. A repeated form field or a whitespace
    // separated value would otherwise persist the same scope twice in JSON.
    let mut allowed_scopes: Vec<String> = Vec::new();
    for scope in submitted {
        let scope = scope.trim();
        if !SUPPORTED_SCOPES.iter().any(|supported| supported == &scope) {
            continue;
        }
        if allowed_scopes.iter().any(|existing| existing.as_str() == scope) {
            continue;
        }
        allowed_scopes.push(scope.to_owned());
    }

    if allowed_scopes.is_empty() {
        allowed_scopes.push(DEFAULT_SCOPE.to_owned());
    }

    allowed_scopes
}

/// is_safe_redirect_uri
///
/// @description Reimplementation of the private consent-service helper with
/// identical rules: HTTPS anywhere, HTTP only for explicit loopback
/// names/addresses, and no fragment, userinfo, backslash, whitespace or
/// control characters. Kept in sync with `oauth_consent_service` so the admin
/// form cannot register a redirect that public registration would reject.
fn is_safe_redirect_uri(uri: &str) -> bool {

    if uri.encode_utf16().count() > MAX_REDIRECT_UNITS
        || uri.contains('#') || uri.contains('\\')
        || uri.chars().any(|character| character.is_control() || character.is_whitespace())
    {
        return false;
    }

    let Some((scheme, remainder)) = uri.split_once("://") else {
        return false;
    };

    let authority = remainder.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };

    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }

    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }

    let explicit_loopback = authority.eq_ignore_ascii_case("localhost")
        || authority.to_ascii_lowercase().starts_with("localhost:")
        || authority == "127.0.0.1" || authority.starts_with("127.0.0.1:")
        || authority == "[::1]" || authority.starts_with("[::1]:");
    scheme.eq_ignore_ascii_case("http") && explicit_loopback
        && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

fn generate_client_id() -> Result<String, AdminClientError> {

    let mut bytes = [0_u8; CLIENT_ID_BYTES];
    SystemRandom::new().fill(&mut bytes).map_err(|_| AdminClientError::Randomness)?;
    let client_id = format!("{CLIENT_ID_PREFIX}{}", hex::encode(bytes));

    Ok(client_id)
}

/// generate_public_client_id
///
/// @description Public clients use the same `br_public_` prefix as dynamic
/// registration so their class is visible in the client ID alone.
fn generate_public_client_id() -> Result<String, AdminClientError> {

    let mut bytes = [0_u8; CLIENT_ID_BYTES];
    SystemRandom::new().fill(&mut bytes).map_err(|_| AdminClientError::Randomness)?;
    let client_id = format!("br_public_{}", hex::encode(bytes));

    Ok(client_id)
}

/// generate_placeholder_secret
///
/// @description Random unreturned value hashed into client_secret_hash for a
/// public client, which never authenticates with a secret. Mirrors dynamic
/// public registration.
fn generate_placeholder_secret() -> Result<String, AdminClientError> {

    let mut bytes = [0_u8; CLIENT_SECRET_BYTES];
    SystemRandom::new().fill(&mut bytes).map_err(|_| AdminClientError::Randomness)?;

    Ok(format!("{CLIENT_SECRET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn generate_raw_secret() -> Result<String, AdminClientError> {

    let mut bytes = [0_u8; CLIENT_SECRET_BYTES];
    SystemRandom::new().fill(&mut bytes).map_err(|_| AdminClientError::Randomness)?;
    let raw_secret = format!("{CLIENT_SECRET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));

    Ok(raw_secret)
}

fn generate_profile_id() -> Result<String, AdminClientError> {

    let mut bytes = [0_u8; PROFILE_ID_BYTES];
    SystemRandom::new().fill(&mut bytes).map_err(|_| AdminClientError::Randomness)?;
    let profile_id = format!("{PROFILE_ID_PREFIX}{}", hex::encode(bytes));

    Ok(profile_id)
}

fn map_create_error(error: sqlx::Error) -> AdminClientError {

    if error.as_database_error().is_some_and(|database_error| database_error.is_unique_violation()) {
        return AdminClientError::Conflict;
    }

    AdminClientError::Database(error)
}

fn map_delete_error(error: ClientTokenError) -> AdminClientError {

    match error {
        ClientTokenError::ClientNotFound => AdminClientError::ClientNotFound,
        other => AdminClientError::Token(other),
    }
}

fn format_time(now: DateTime<Utc>) -> String {

    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn rollback_create(
    transaction: Transaction<'_, Sqlite>,
    original: AdminClientError,
) -> AdminClientError {

    match transaction.rollback().await {
        Ok(()) => original,
        Err(rollback) => AdminClientError::Rollback {
            original: Box::new(original),
            rollback,
        },
    }
}

#[cfg(test)]
mod tests {

    use chrono::{DateTime, Utc};
    use laravel::db::sqlx;
    use laravel::db::sqlx::{Connection, SqliteConnection};

    use crate::database::migrations;

    use super::{create_confidential_client, create_owned_confidential_client, resolve_allowed_scopes,
        AdminClientError, NewConfidentialClient, NewOwnedConfidentialClient};

    const CREATED_AT: &str = "2026-12-04T12:00:00.000Z";

    async fn fixture_connection() -> SqliteConnection {

        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await.expect("open disposable database");
        migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

        connection
    }

    fn now() -> DateTime<Utc> {

        DateTime::parse_from_rfc3339(CREATED_AT)
            .expect("fixture time").to_utc()
    }

    fn input(principal_id: Option<&'static str>) -> NewConfidentialClient<'static> {

        NewConfidentialClient {
            display_name: "Reserved principal",
            principal_id,
            redirect_uris: vec!["https://client.example.invalid/callback".into()],
            allowed_scopes: vec!["mcp_worker.read".into()],
            is_public: false,
        }
    }

    #[tokio::test]
    async fn reserved_principals_are_rejected_without_rows() {

        let mut connection = fixture_connection().await;
        for principal in ["principal:owner", "OWNER", "principal:system", "SYSTEM"] {
            let rejected = create_confidential_client(&mut connection, &input(Some(principal)), now()).await;
            assert!(matches!(rejected, Err(AdminClientError::ReservedPrincipal)), "{principal}");
        }

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
            .fetch_one(&mut connection).await.expect("count clients");
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn unowned_user_principal_is_rejected_without_rows() {

        let mut connection = fixture_connection().await;
        let rejected = create_confidential_client(&mut connection, &input(Some("principal:user:owner-a")), now()).await;
        assert!(matches!(rejected, Err(AdminClientError::InvalidPrincipal)));

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
            .fetch_one(&mut connection).await.expect("count clients");
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn default_principal_and_scope_are_applied() {

        let mut connection = fixture_connection().await;
        let created = create_confidential_client(&mut connection, &input(None), now())
            .await.expect("create client");
        assert_eq!(created.public.principal_id, format!("principal:client:{}", created.public.client_id));
        assert_eq!(created.public.allowed_scopes, vec!["mcp_worker.read"]);
        assert!(!created.public.is_public);
        assert!(created.raw_secret.expect("secret").starts_with("br_sec_"));
    }

    #[test]
    fn repeated_supported_scope_is_kept_once() {

        let submitted = vec!["mcp_worker.terminal".into(), "mcp_worker.terminal".into()];
        let allowed = resolve_allowed_scopes(&submitted);

        assert_eq!(allowed, vec!["mcp_worker.terminal"]);
    }

    // Mirrors the account controller shape: read is prepended, then the form
    // contributes terminal and offline_access. The repeated terminal must not
    // survive, and the caller's read/terminal/offline_access order is kept.
    #[test]
    fn mixed_submission_preserves_caller_order_without_duplicates() {

        let submitted = vec![
            "mcp_worker.read".into(),
            "mcp_worker.terminal".into(),
            "offline_access".into(),
            "mcp_worker.terminal".into(),
        ];
        let allowed = resolve_allowed_scopes(&submitted);

        assert_eq!(allowed, vec!["mcp_worker.read", "mcp_worker.terminal", "offline_access"]);
    }

    // The resolver does not sort: the admin controller forwards form order, so
    // a non-canonical submission keeps its first-occurrence order. The
    // repeated offline_access must also collapse, or this vector would keep
    // three entries.
    #[test]
    fn unsupported_scopes_are_dropped_and_surviving_order_is_kept() {

        let submitted = vec![
            "mcp_worker.admin".into(),
            "offline_access".into(),
            "offline_access".into(),
            "mcp_worker.read".into(),
        ];
        let allowed = resolve_allowed_scopes(&submitted);

        assert_eq!(allowed, vec!["offline_access", "mcp_worker.read"]);
    }

    #[test]
    fn whitespace_variants_of_one_scope_are_kept_once() {

        let submitted = vec![" mcp_worker.terminal ".into(), "mcp_worker.terminal".into()];
        let allowed = resolve_allowed_scopes(&submitted);

        assert_eq!(allowed, vec!["mcp_worker.terminal"]);
    }

    #[test]
    fn empty_submission_defaults_to_read_once() {

        let allowed = resolve_allowed_scopes(&[]);

        assert_eq!(allowed, vec!["mcp_worker.read"]);
    }

    fn owned_input<'a>(owner: &'a str, principal: &'a str) -> NewOwnedConfidentialClient<'a> {

        NewOwnedConfidentialClient {
            display_name: "Owned fixture client",
            owner_user_id: owner,
            principal_id: principal,
            profile_id: "profile:user:owner-a",
            redirect_uris: vec!["https://client.example.invalid/callback".into()],
            allowed_scopes: vec!["mcp_worker.read".into()],
            is_public: false,
        }
    }

    async fn seed_user(connection: &mut SqliteConnection, user_id: &str) {

        sqlx::query(
            "INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at)
             VALUES (?,?,'synthetic','user','active','2026-12-04','2026-12-04')",
        ).bind(user_id).bind(user_id)
        .execute(&mut *connection).await.expect("seed fixture user");
    }

    async fn client_count(connection: &mut SqliteConnection) -> i64 {

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
            .fetch_one(&mut *connection).await.expect("count clients");

        count
    }

    #[tokio::test]
    async fn owned_client_with_exact_user_principal_is_created() {

        let mut connection = fixture_connection().await;
        seed_user(&mut connection, "owner-a").await;
        let input = owned_input("owner-a", "principal:user:owner-a");

        let created = create_owned_confidential_client(&mut connection, &input, now())
            .await.expect("owned client creation");

        assert_eq!(created.public.owner_user_id.as_deref(), Some("owner-a"));
        assert_eq!(created.public.principal_id, "principal:user:owner-a");
        assert!(!created.public.is_public);
        assert!(created.raw_secret.expect("secret").starts_with("br_sec_"));
        assert_eq!(client_count(&mut connection).await, 1);
    }

    #[tokio::test]
    async fn owned_client_with_another_users_principal_is_rejected() {

        // The owner exists, so a removed equality check would let the insert
        // succeed and this test would fail on both assertions.
        let mut connection = fixture_connection().await;
        seed_user(&mut connection, "owner-a").await;
        seed_user(&mut connection, "owner-b").await;
        let input = owned_input("owner-a", "principal:user:owner-b");

        let rejected = create_owned_confidential_client(&mut connection, &input, now()).await;

        assert!(matches!(rejected, Err(AdminClientError::InvalidPrincipal)));
        assert_eq!(client_count(&mut connection).await, 0);
    }

    #[tokio::test]
    async fn owned_client_with_a_non_user_principal_is_rejected() {

        let mut connection = fixture_connection().await;
        seed_user(&mut connection, "owner-a").await;
        let input = owned_input("owner-a", "principal:client:abc");

        let rejected = create_owned_confidential_client(&mut connection, &input, now()).await;

        assert!(matches!(rejected, Err(AdminClientError::InvalidPrincipal)));
        assert_eq!(client_count(&mut connection).await, 0);
    }

    #[tokio::test]
    async fn owned_client_with_reserved_principal_is_rejected() {

        let mut connection = fixture_connection().await;
        seed_user(&mut connection, "owner-a").await;
        let input = owned_input("owner-a", "principal:owner");

        let rejected = create_owned_confidential_client(&mut connection, &input, now()).await;

        assert!(matches!(rejected, Err(AdminClientError::ReservedPrincipal)));
        assert_eq!(client_count(&mut connection).await, 0);
    }
}
