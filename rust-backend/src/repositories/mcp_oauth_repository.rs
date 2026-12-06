use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Row, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteRow;

/// TokenRevocation
///
/// @description Keep the authenticated client scope attached to the token hash.
pub struct TokenRevocation<'a> {
    pub token_hash: &'a str,
    pub authenticated_client_id: &'a str,
    pub revoked_at: &'a str,
}

/// revoke_access_token_for_client
///
/// @description Revoke only a token belonging to the authenticated OAuth client.
/// The SQL predicate enforces ownership and idempotency atomically.
pub async fn revoke_access_token_for_client(
    connection: &mut SqliteConnection,
    revocation: &TokenRevocation<'_>,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET revoked_at = ?
         WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL",
    )
    .bind(revocation.revoked_at)
    .bind(revocation.token_hash)
    .bind(revocation.authenticated_client_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// revoke_refresh_token_for_client
///
/// @description Apply the same authenticated-client scope to refresh tokens.
pub async fn revoke_refresh_token_for_client(
    connection: &mut SqliteConnection,
    revocation: &TokenRevocation<'_>,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET revoked_at = ?
         WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL",
    )
    .bind(revocation.revoked_at)
    .bind(revocation.token_hash)
    .bind(revocation.authenticated_client_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

pub struct TokenGrant<'a> {
    pub client_id: &'a str,
    pub principal_id: &'a str,
    pub owner_user_id: Option<&'a str>,
    pub resource: &'a str,
    pub scopes_json: &'a str,
}

pub struct NewToken<'a> {
    pub id: &'a str,
    pub token_hash: &'a str,
    pub expires_at: &'a str,
}

pub struct NewRefreshToken<'a> {
    pub token: NewToken<'a>,
    pub token_family_id: &'a str,
}

pub struct CodeExchange<'a> {
    pub code_id: &'a str,
    pub grant: TokenGrant<'a>,
    pub access_token: NewToken<'a>,
    pub refresh_token: Option<NewRefreshToken<'a>>,
    pub issued_at: &'a str,
}

pub struct RefreshRotation<'a> {
    pub current_token_hash: &'a str,
    pub grant: TokenGrant<'a>,
    pub access_token: NewToken<'a>,
    pub replacement: NewRefreshToken<'a>,
    pub issued_at: &'a str,
}

#[derive(Debug)]
pub enum ExchangeError {
    Database(sqlx::Error),
    ConcurrentConsumption,
    ConcurrentRefreshRotation,
    Rollback {
        original: Box<ExchangeError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for ExchangeError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// consume_auth_code_and_issue_tokens
///
/// @description Atomically consume a prevalidated grant and persist its hashed
/// tokens. The caller must authenticate the client and validate PKCE, expiry,
/// redirect, resource, scopes and owner before invoking this repository.
pub async fn consume_auth_code_and_issue_tokens(
    connection: &mut SqliteConnection,
    exchange: &CodeExchange<'_>,
) -> Result<(), ExchangeError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    if let Err(error) = consume_code_in_transaction(&mut transaction, exchange).await {
        if let Err(rollback) = transaction.rollback().await {
            let rollback_error = ExchangeError::Rollback {
                original: Box::new(error),
                rollback,
            };

            return Err(rollback_error);
        }

        return Err(error);
    }

    transaction.commit().await?;

    Ok(())
}

/// rotate_refresh_token_and_issue_access
///
/// @description Atomically retire a prevalidated refresh token and insert its
/// replacement plus an access token. The old token remains usable if any
/// insert fails. Replay handling and owner authorization belong to the service.
pub async fn rotate_refresh_token_and_issue_access(
    connection: &mut SqliteConnection,
    rotation: &RefreshRotation<'_>,
) -> Result<(), ExchangeError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    if let Err(error) = rotate_refresh_in_transaction(&mut transaction, rotation).await {
        if let Err(rollback) = transaction.rollback().await {
            let rollback_error = ExchangeError::Rollback {
                original: Box::new(error),
                rollback,
            };

            return Err(rollback_error);
        }

        return Err(error);
    }

    transaction.commit().await?;

    Ok(())
}

/// revoke_token_family
///
/// @description Revoke refresh tokens in the already authenticated client and
/// family. Preserve the baseline distinction between access and refresh tokens.
pub async fn revoke_token_family(
    connection: &mut SqliteConnection,
    client_id: &str,
    token_family_id: &str,
    revoked_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET revoked_at = ?
         WHERE client_id = ? AND token_family_id = ? AND revoked_at IS NULL",
    )
    .bind(revoked_at)
    .bind(client_id)
    .bind(token_family_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

pub struct RevokedTokenCounts {
    pub access_revoked: u64,
    pub refresh_revoked: u64,
}

/// revoke_all_tokens_by_owner
///
/// @description Revoke only the selected owner's grants, including legacy
/// confidential-client grants without an explicit token owner. A shared public
/// client is not itself an ownership boundary.
pub async fn revoke_all_tokens_by_owner(
    connection: &mut SqliteConnection,
    owner_user_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, ExchangeError> {

    if owner_user_id.is_empty() {
        let counts = RevokedTokenCounts { access_revoked: 0, refresh_revoked: 0 };
        return Ok(counts);
    }

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    let counts = match revoke_owner_in_transaction(
        &mut transaction, owner_user_id, revoked_at,
    ).await {
        Ok(counts) => counts,
        Err(database_error) => {
            let error = ExchangeError::Database(database_error);
            if let Err(rollback) = transaction.rollback().await {
                let rollback_error = ExchangeError::Rollback {
                    original: Box::new(error),
                    rollback,
                };
                return Err(rollback_error);
            }

            return Err(error);
        }
    };

    transaction.commit().await?;

    Ok(counts)
}

pub struct OAuthClient {
    pub id: String,
    pub client_id: String,
    pub client_secret_hash: String,
    pub is_public: bool,
    pub display_name: String,
    pub principal_id: String,
    pub profile_id: String,
    pub owner_user_id: Option<String>,
    pub owner_user_status: Option<String>,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub status: String,
}

pub struct AuthorizationCode {
    pub id: String,
    pub client_id: String,
    pub user_id: String,
    pub principal_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub expires_at: String,
    pub used_at: Option<String>,
}

pub struct AccessGrant {
    pub id: String,
    pub client_id: String,
    pub principal_id: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub client_status: String,
    pub profile_id: String,
    pub client_name: String,
    pub client_is_public: bool,
    pub owner_user_id: Option<String>,
    pub owner_user_status: Option<String>,
    pub owner_principal_id: Option<String>,
    pub owner_role: Option<String>,
    // Raw grant owner (may be NULL on legacy grants) versus the effective
    // owner above. Kept separate so the service can bind current scope and
    // principal without rewriting historical authority silently.
    pub stored_owner_user_id: Option<String>,
    pub client_owner_user_id: Option<String>,
    pub client_principal_id: String,
    // Parsed only when the stored allowlist is a JSON array whose every element
    // is a string. A malformed, non-array or mixed element type yields None so
    // the service fails closed instead of reading corrupt data as "no scopes".
    pub client_allowed_scopes: Option<Vec<String>>,
}

pub struct RefreshGrant {
    pub stored_owner_user_id: Option<String>,
    pub id: String,
    pub client_id: String,
    pub principal_id: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub token_family_id: String,
    pub replaced_by_hash: Option<String>,
    pub client_status: String,
    pub profile_id: String,
    pub owner_user_id: Option<String>,
    pub owner_user_status: Option<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct PublicClient {
    pub id: String,
    pub client_id: String,
    pub display_name: String,
    pub principal_id: String,
    pub profile_id: String,
    pub owner_user_id: Option<String>,
    pub status: String,
    pub allowed_scopes: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub last_authorized_at: Option<String>,
    pub is_public: bool,
}

pub(crate) enum ClientListScope<'a> {
    Admin,
    Owner(&'a str),
}

/// list_public_clients
///
/// @description Read only browser-visible fields. The caller must derive an
/// explicit scope from the verified browser identity.
pub(crate) async fn list_public_clients(connection:&mut SqliteConnection,scope:ClientListScope<'_>) -> Result<Vec<PublicClient>,sqlx::Error> {

    let owner = match scope {
        ClientListScope::Admin => None,
        ClientListScope::Owner(id) => Some(id),
    };
    let rows = sqlx::query("SELECT id,client_id,display_name,principal_id,profile_id,owner_user_id,status,
        allowed_scopes_json,redirect_uris_json,last_authorized_at,is_public FROM mcp_oauth_clients
        WHERE (? IS NULL OR owner_user_id=?) ORDER BY created_at DESC,id")
        .bind(owner).bind(owner).fetch_all(connection).await?;
    let mut clients = Vec::new();
    for row in rows {
        let scopes:String = row.try_get("allowed_scopes_json")?;
        let redirects:String = row.try_get("redirect_uris_json")?;
        let is_public:i64 = row.try_get("is_public")?;
        clients.push(PublicClient {
            id:row.try_get("id")?,client_id:row.try_get("client_id")?,display_name:row.try_get("display_name")?,
            principal_id:row.try_get("principal_id")?,profile_id:row.try_get("profile_id")?,
            owner_user_id:row.try_get("owner_user_id")?,status:row.try_get("status")?,
            allowed_scopes:parse_string_array(&scopes),redirect_uris:parse_string_array(&redirects),
            last_authorized_at:row.try_get("last_authorized_at")?,is_public:is_public==1,
        });
    }

    Ok(clients)
}

/// find_client_by_client_id
///
/// @description Look up the public OAuth client identifier, not its database
/// record ID, including the current owner status for service authorization.
pub async fn find_client_by_client_id(
    connection: &mut SqliteConnection,
    client_id: &str,
) -> Result<Option<OAuthClient>, sqlx::Error> {

    if client_id.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT c.*, u.status AS owner_user_status
         FROM mcp_oauth_clients c LEFT JOIN users u ON u.id = c.owner_user_id
         WHERE c.client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let client = map_client(&row)?;

    Ok(Some(client))
}

/// find_auth_code_by_hash
///
/// @description Read a code record by its stored hash. Validation and
/// consumption are separate service and transaction responsibilities.
pub async fn find_auth_code_by_hash(
    connection: &mut SqliteConnection,
    code_hash: &str,
) -> Result<Option<AuthorizationCode>, sqlx::Error> {

    if code_hash.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT * FROM mcp_oauth_authorization_codes WHERE code_hash = ?",
    )
    .bind(code_hash)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let scopes_json: String = row.try_get("scopes_json")?;
    let authorization_code = AuthorizationCode {
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        user_id: row.try_get("user_id")?,
        principal_id: row.try_get("principal_id")?,
        redirect_uri: row.try_get("redirect_uri")?,
        resource: row.try_get("resource")?,
        scopes: parse_string_array(&scopes_json),
        code_challenge: row.try_get("code_challenge")?,
        code_challenge_method: row.try_get("code_challenge_method")?,
        expires_at: row.try_get("expires_at")?,
        used_at: row.try_get("used_at")?,
    };

    Ok(Some(authorization_code))
}

/// find_access_token_by_hash
///
/// @description Read the current client and effective owner status. Explicit
/// token ownership takes precedence over legacy confidential-client ownership.
/// Do not return grants whose client no longer exists.
pub async fn find_access_token_by_hash(
    connection: &mut SqliteConnection,
    token_hash: &str,
) -> Result<Option<AccessGrant>, sqlx::Error> {

    if token_hash.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT t.id, t.client_id, t.principal_id, t.resource, t.scopes_json,
                t.expires_at, t.revoked_at, t.owner_user_id AS stored_owner_user_id,
                c.status AS client_status, c.principal_id AS client_principal_id,
                c.owner_user_id AS client_owner_user_id,
                c.allowed_scopes_json AS client_allowed_scopes_json,
                c.profile_id, c.display_name AS client_name, c.is_public AS client_is_public,
                COALESCE(t.owner_user_id, c.owner_user_id) AS effective_owner_user_id,
                u.status AS owner_user_status, u.principal_id AS owner_principal_id,
                u.role AS owner_role
         FROM mcp_oauth_access_tokens t
         JOIN mcp_oauth_clients c ON t.client_id = c.client_id
         LEFT JOIN users u ON u.id = COALESCE(t.owner_user_id, c.owner_user_id)
         WHERE t.token_hash = ?",
    )
    .bind(token_hash)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let scopes_json: String = row.try_get("scopes_json")?;
    let client_scopes_json: String = row.try_get("client_allowed_scopes_json")?;
    let grant = AccessGrant {
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        principal_id: row.try_get("principal_id")?,
        resource: row.try_get("resource")?,
        scopes: parse_string_array(&scopes_json),
        expires_at: row.try_get("expires_at")?,
        revoked_at: row.try_get("revoked_at")?,
        client_status: row.try_get("client_status")?,
        profile_id: row.try_get("profile_id")?,
        client_name: row.try_get("client_name")?,
        client_is_public: row.try_get::<i64, _>("client_is_public")? == 1,
        owner_user_id: row.try_get("effective_owner_user_id")?,
        owner_user_status: row.try_get("owner_user_status")?,
        owner_principal_id: row.try_get("owner_principal_id")?,
        owner_role: row.try_get("owner_role")?,
        stored_owner_user_id: row.try_get("stored_owner_user_id")?,
        client_owner_user_id: row.try_get("client_owner_user_id")?,
        client_principal_id: row.try_get("client_principal_id")?,
        client_allowed_scopes: parse_strict_string_array(&client_scopes_json),
    };

    Ok(Some(grant))
}

/// find_refresh_token_by_hash
///
/// @description Read a refresh grant with current client/owner state and
/// rotation metadata. The service decides whether the token is usable.
pub async fn find_refresh_token_by_hash(
    connection: &mut SqliteConnection,
    token_hash: &str,
) -> Result<Option<RefreshGrant>, sqlx::Error> {

    if token_hash.is_empty() {
        return Ok(None);
    }

    let row = sqlx::query(
        "SELECT r.id, r.client_id, r.principal_id, r.resource, r.scopes_json,
                r.expires_at, r.revoked_at, r.token_family_id, r.replaced_by_hash,
                c.status AS client_status, c.profile_id,r.owner_user_id AS stored_owner_user_id,
                COALESCE(r.owner_user_id, c.owner_user_id) AS effective_owner_user_id,
                u.status AS owner_user_status
         FROM mcp_oauth_refresh_tokens r
         JOIN mcp_oauth_clients c ON r.client_id = c.client_id
         LEFT JOIN users u ON u.id = COALESCE(r.owner_user_id, c.owner_user_id)
         WHERE r.token_hash = ?",
    )
    .bind(token_hash)
    .fetch_optional(connection)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let scopes_json: String = row.try_get("scopes_json")?;
    let grant = RefreshGrant {
        stored_owner_user_id: row.try_get("stored_owner_user_id")?,
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        principal_id: row.try_get("principal_id")?,
        resource: row.try_get("resource")?,
        scopes: parse_string_array(&scopes_json),
        expires_at: row.try_get("expires_at")?,
        revoked_at: row.try_get("revoked_at")?,
        token_family_id: row.try_get("token_family_id")?,
        replaced_by_hash: row.try_get("replaced_by_hash")?,
        client_status: row.try_get("client_status")?,
        profile_id: row.try_get("profile_id")?,
        owner_user_id: row.try_get("effective_owner_user_id")?,
        owner_user_status: row.try_get("owner_user_status")?,
    };

    Ok(Some(grant))
}

/// record_access_token_usage
///
/// @description Record last-use telemetry for a previously verified token.
/// The `revoked_at IS NULL` predicate closes the window where a concurrent
/// revoke lands between the verification SELECT and this write: a zero-row
/// result means the grant was revoked in between, and the caller must treat
/// the request as unauthorized rather than trusting its earlier read.
pub async fn record_access_token_usage(
    connection: &mut SqliteConnection,
    token_id: &str,
    used_at: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET last_used_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(used_at)
    .bind(token_id)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

pub struct NewClient<'a> {
    pub id: &'a str,
    pub client_id: &'a str,
    pub client_secret_hash: &'a str,
    pub is_public: bool,
    pub display_name: &'a str,
    pub principal_id: &'a str,
    pub profile_id: &'a str,
    pub owner_user_id: Option<&'a str>,
    pub redirect_uris_json: &'a str,
    pub allowed_scopes_json: &'a str,
    pub created_at: &'a str,
}

pub struct NewAuthorizationCode<'a> {
    pub id: &'a str,
    pub code_hash: &'a str,
    pub client_id: &'a str,
    pub user_id: &'a str,
    pub principal_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub scopes_json: &'a str,
    pub code_challenge: &'a str,
    pub expires_at: &'a str,
    pub created_at: &'a str,
}

/// create_client
///
/// @description Persist a service-validated client with a hashed secret.
/// Registration policy, identity mapping and redirect validation are not
/// performed by the repository.
pub async fn create_client(
    connection: &mut SqliteConnection,
    client: &NewClient<'_>,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,
          profile_id,owner_user_id,redirect_uris_json,allowed_scopes_json,status,created_at,updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,'active',?,?)",
    )
    .bind(client.id)
    .bind(client.client_id)
    .bind(client.client_secret_hash)
    .bind(i64::from(client.is_public))
    .bind(client.display_name)
    .bind(client.principal_id)
    .bind(client.profile_id)
    .bind(client.owner_user_id)
    .bind(client.redirect_uris_json)
    .bind(client.allowed_scopes_json)
    .bind(client.created_at)
    .bind(client.created_at)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// create_authorization_code
///
/// @description Persist an already authorized S256 grant and update the
/// client's authorization timestamp together. Raw authorization codes are
/// never stored. A missing or inactive client cannot receive a new grant.
pub async fn create_authorization_code(
    connection: &mut SqliteConnection,
    code: &NewAuthorizationCode<'_>,
) -> Result<bool, ExchangeError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    match create_authorization_code_in_transaction(&mut transaction, code).await {
        Ok(created) => {
            transaction.commit().await?;
            Ok(created)
        }
        Err(error) => {
            if let Err(rollback) = transaction.rollback().await {
                let rollback_error = ExchangeError::Rollback {
                    original: Box::new(error),
                    rollback,
                };
                return Err(rollback_error);
            }

            Err(error)
        }
    }
}

pub(crate) async fn create_authorization_code_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    code: &NewAuthorizationCode<'_>,
) -> Result<bool, ExchangeError> {

    let client_update = sqlx::query(
        "UPDATE mcp_oauth_clients SET last_authorized_at = ?, updated_at = ?
         WHERE client_id = ? AND status = 'active'",
    )
    .bind(code.created_at)
    .bind(code.created_at)
    .bind(code.client_id)
    .execute(&mut **transaction)
    .await?;

    if client_update.rows_affected() != 1 {
        return Ok(false);
    }

    sqlx::query(
        "INSERT INTO mcp_oauth_authorization_codes
         (id,code_hash,client_id,user_id,principal_id,redirect_uri,resource,
          scopes_json,code_challenge,code_challenge_method,expires_at,created_at)
         VALUES (?,?,?,?,?,?,?,?,?,'S256',?,?)",
    )
    .bind(code.id)
    .bind(code.code_hash)
    .bind(code.client_id)
    .bind(code.user_id)
    .bind(code.principal_id)
    .bind(code.redirect_uri)
    .bind(code.resource)
    .bind(code.scopes_json)
    .bind(code.code_challenge)
    .bind(code.expires_at)
    .bind(code.created_at)
    .execute(&mut **transaction)
    .await?;

    Ok(true)
}

pub(crate) async fn consume_code_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    exchange: &CodeExchange<'_>,
) -> Result<(), ExchangeError> {

    let code_update = sqlx::query(
        "UPDATE mcp_oauth_authorization_codes SET used_at = ?
         WHERE id = ? AND client_id = ? AND used_at IS NULL",
    )
    .bind(exchange.issued_at)
    .bind(exchange.code_id)
    .bind(exchange.grant.client_id)
    .execute(&mut **transaction)
    .await?;

    if code_update.rows_affected() != 1 {
        return Err(ExchangeError::ConcurrentConsumption);
    }

    insert_access_in_transaction(
        transaction, &exchange.grant, &exchange.access_token, exchange.issued_at,
    ).await?;

    if let Some(refresh_token) = &exchange.refresh_token {
        insert_refresh_in_transaction(
            transaction, &exchange.grant, refresh_token, exchange.issued_at,
        ).await?;
    }

    Ok(())
}

pub(crate) async fn rotate_refresh_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    rotation: &RefreshRotation<'_>,
) -> Result<(), ExchangeError> {

    let rotated = sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET revoked_at = ?, replaced_by_hash = ?
         WHERE token_hash = ? AND client_id = ? AND token_family_id = ?
         AND revoked_at IS NULL AND replaced_by_hash IS NULL",
    )
    .bind(rotation.issued_at)
    .bind(rotation.replacement.token.token_hash)
    .bind(rotation.current_token_hash)
    .bind(rotation.grant.client_id)
    .bind(rotation.replacement.token_family_id)
    .execute(&mut **transaction)
    .await?;

    if rotated.rows_affected() != 1 {
        return Err(ExchangeError::ConcurrentRefreshRotation);
    }

    insert_refresh_in_transaction(
        transaction, &rotation.grant, &rotation.replacement, rotation.issued_at,
    ).await?;
    insert_access_in_transaction(
        transaction, &rotation.grant, &rotation.access_token, rotation.issued_at,
    ).await?;

    Ok(())
}

async fn insert_access_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    grant: &TokenGrant<'_>,
    token: &NewToken<'_>,
    issued_at: &str,
) -> Result<(), sqlx::Error> {

    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id, token_hash, client_id, principal_id, owner_user_id, resource,
          scopes_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(token.id)
    .bind(token.token_hash)
    .bind(grant.client_id)
    .bind(grant.principal_id)
    .bind(grant.owner_user_id)
    .bind(grant.resource)
    .bind(grant.scopes_json)
    .bind(token.expires_at)
    .bind(issued_at)
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

async fn insert_refresh_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    grant: &TokenGrant<'_>,
    refresh_token: &NewRefreshToken<'_>,
    issued_at: &str,
) -> Result<(), sqlx::Error> {

    let token = &refresh_token.token;

    sqlx::query(
        "INSERT INTO mcp_oauth_refresh_tokens
         (id, token_hash, token_family_id, client_id, principal_id, owner_user_id,
          resource, scopes_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(token.id)
    .bind(token.token_hash)
    .bind(refresh_token.token_family_id)
    .bind(grant.client_id)
    .bind(grant.principal_id)
    .bind(grant.owner_user_id)
    .bind(grant.resource)
    .bind(grant.scopes_json)
    .bind(token.expires_at)
    .bind(issued_at)
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

/// revoke_owner_tokens_in_transaction
///
/// @description Revoke an owner's grants inside a caller-owned transaction.
/// Thin adapter around the private revocation helper so services can keep the
/// write atomic without opening a second transaction.
pub(crate) async fn revoke_owner_tokens_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    owner_user_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, sqlx::Error> {

    let counts = revoke_owner_in_transaction(transaction, owner_user_id, revoked_at).await?;

    Ok(counts)
}

async fn revoke_owner_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    owner_user_id: &str,
    revoked_at: &str,
) -> Result<RevokedTokenCounts, sqlx::Error> {

    let access = sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET revoked_at = ?
         WHERE revoked_at IS NULL AND (
            owner_user_id = ? OR (owner_user_id IS NULL AND client_id IN
                (SELECT client_id FROM mcp_oauth_clients WHERE owner_user_id = ?)))",
    )
    .bind(revoked_at)
    .bind(owner_user_id)
    .bind(owner_user_id)
    .execute(&mut **transaction)
    .await?;

    let refresh = sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens SET revoked_at = ?
         WHERE revoked_at IS NULL AND (
            owner_user_id = ? OR (owner_user_id IS NULL AND client_id IN
                (SELECT client_id FROM mcp_oauth_clients WHERE owner_user_id = ?)))",
    )
    .bind(revoked_at)
    .bind(owner_user_id)
    .bind(owner_user_id)
    .execute(&mut **transaction)
    .await?;

    let counts = RevokedTokenCounts {
        access_revoked: access.rows_affected(),
        refresh_revoked: refresh.rows_affected(),
    };

    Ok(counts)
}

fn map_client(row: &SqliteRow) -> Result<OAuthClient, sqlx::Error> {

    let redirect_uris_json: String = row.try_get("redirect_uris_json")?;
    let allowed_scopes_json: String = row.try_get("allowed_scopes_json")?;
    let is_public: i64 = row.try_get("is_public")?;

    let client = OAuthClient {
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        client_secret_hash: row.try_get("client_secret_hash")?,
        is_public: is_public == 1,
        display_name: row.try_get("display_name")?,
        principal_id: row.try_get("principal_id")?,
        profile_id: row.try_get("profile_id")?,
        owner_user_id: row.try_get("owner_user_id")?,
        owner_user_status: row.try_get("owner_user_status")?,
        redirect_uris: parse_string_array(&redirect_uris_json),
        allowed_scopes: parse_string_array(&allowed_scopes_json),
        status: row.try_get("status")?,
    };

    Ok(client)
}

/// parse_strict_string_array
///
/// @description Authorization metadata helper. Parse a stored allowlist only
/// when it is a JSON array whose every element is a string. Any malformed JSON,
/// non-array JSON or mixed/non-string element fails the whole value so callers
/// cannot mistake corrupt data for an empty allowlist. Unlike parse_string_array,
/// this never drops elements silently.
fn parse_strict_string_array(json: &str) -> Option<Vec<String>> {

    let parsed = serde_json::from_str::<serde_json::Value>(json);
    let Ok(serde_json::Value::Array(items)) = parsed else {
        return None;
    };

    let mut strings = Vec::new();
    for item in items {
        if let serde_json::Value::String(value) = item {
            strings.push(value);
            continue;
        }

        return None;
    }

    Some(strings)
}

fn parse_string_array(json: &str) -> Vec<String> {

    // Baseline hydrate helpers treat malformed or non-array JSON as no scopes
    // or redirect URIs; they never invent permissions from corrupt data.
    let parsed = serde_json::from_str::<serde_json::Value>(json);
    let Ok(serde_json::Value::Array(items)) = parsed else {
        return Vec::new();
    };

    let mut strings = Vec::new();
    for item in items {
        if let serde_json::Value::String(value) = item {
            strings.push(value);
        }
    }

    strings
}
