use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Sqlite, SqliteConnection, Transaction};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::{oauth_resource_service, pkce};
use crate::repositories::{mcp_oauth_repository, user_repository};
use crate::repositories::mcp_oauth_repository::{
    CodeExchange, NewRefreshToken, NewToken, OAuthClient, RefreshRotation, TokenGrant,
};

const ACTIVE_STATUS: &str = "active";
const OFFLINE_SCOPE: &str = "offline_access";
const TOKEN_BYTES: usize = 32;

pub struct TokenPolicy<'a> {
    pub resource: &'a str,
    pub access_ttl_seconds: i64,
    pub refresh_ttl_seconds: i64,
}

pub struct CodeRequest<'a> {
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub resource: Option<&'a str>,
    pub verifier: &'a str,
}

pub struct RefreshRequest<'a> {
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub refresh_token: &'a str,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
}

#[derive(Debug)]
pub enum TokenError {
    Authentication(oauth_resource_service::AuthenticationError),
    MissingCode,
    MissingVerifier,
    MissingRefreshToken,
    MissingToken,
    InvalidGrant,
    ExpiredGrant,
    InvalidTarget,
    InvalidScope,
    InvalidOwner,
    Pkce(pkce::PkceError),
    RefreshReplay,
    InvalidPolicy,
    Randomness,
    Serialization(serde_json::Error),
    Database(sqlx::Error),
    Exchange(mcp_oauth_repository::ExchangeError),
    Rollback { original: Box<TokenError>, rollback: sqlx::Error },
}

impl From<sqlx::Error> for TokenError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

struct GeneratedToken {
    raw: String,
    id: String,
    hash: String,
    expires_at: String,
}

impl GeneratedToken {

    fn record(&self) -> NewToken<'_> {

        NewToken {
            id: &self.id,
            token_hash: &self.hash,
            expires_at: &self.expires_at,
        }
    }
}

/// exchange_code
///
/// @description Authenticate and consume the grant under one SQLite writer
/// transaction. No unvalidated or stale grant can reach the insert helpers.
pub async fn exchange_code(
    connection: &mut SqliteConnection,
    request: &CodeRequest<'_>,
    policy: &TokenPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<TokenResponse, TokenError> {

    validate_policy(policy)?;
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    match exchange_code_in_transaction(&mut transaction, request, policy, now).await {
        Ok(response) => {
            transaction.commit().await?;
            Ok(response)
        }
        Err(error) => {
            let error = rollback_with_error(transaction, error).await;
            Err(error)
        }
    }
}

/// exchange_refresh
///
/// @description Rotate a validated refresh grant atomically. Replay revocation
/// commits before returning the denial; unrelated client families are untouched.
pub async fn exchange_refresh(
    connection: &mut SqliteConnection,
    request: &RefreshRequest<'_>,
    policy: &TokenPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<TokenResponse, TokenError> {

    validate_policy(policy)?;
    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    match exchange_refresh_in_transaction(&mut transaction, request, policy, now).await {
        Ok(response) => {
            transaction.commit().await?;
            Ok(response)
        }
        Err(TokenError::RefreshReplay) => {
            transaction.commit().await?;
            Err(TokenError::RefreshReplay)
        }
        Err(error) => {
            let error = rollback_with_error(transaction, error).await;
            Err(error)
        }
    }
}

pub struct RevokeRequest<'a> {
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub token: &'a str,
    pub token_type_hint: Option<&'a str>,
}

/// revoke
///
/// @description Authenticate before revocation and scope every update to the
/// authenticated client. Unknown tokens are deliberately indistinguishable
/// from previously revoked tokens. An absent/unknown hint checks both tables.
pub async fn revoke(
    connection: &mut SqliteConnection,
    request: &RevokeRequest<'_>,
    now: DateTime<Utc>,
) -> Result<(), TokenError> {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    match revoke_in_transaction(&mut transaction, request, now).await {
        Ok(()) => {
            transaction.commit().await?;
            Ok(())
        }
        Err(error) => {
            let error = rollback_with_error(transaction, error).await;
            Err(error)
        }
    }
}

async fn exchange_code_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    request: &CodeRequest<'_>,
    policy: &TokenPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<TokenResponse, TokenError> {

    let client = oauth_resource_service::authenticate_client(
        transaction, request.client_id, request.client_secret,
    ).await.map_err(TokenError::Authentication)?;

    if request.code.is_empty() {
        return Err(TokenError::MissingCode);
    }

    if request.verifier.is_empty() {
        return Err(TokenError::MissingVerifier);
    }

    let code_hash = oauth_resource_service::hash_token(request.code);
    let code = mcp_oauth_repository::find_auth_code_by_hash(transaction, &code_hash)
        .await?.ok_or(TokenError::InvalidGrant)?;

    if code.used_at.is_some() {
        return Err(TokenError::InvalidGrant);
    }

    check_expiry(&code.expires_at, now)?;

    if code.client_id != client.client_id || code.redirect_uri != request.redirect_uri {
        return Err(TokenError::InvalidGrant);
    }

    if !client.redirect_uris.contains(&code.redirect_uri) {
        return Err(TokenError::InvalidGrant);
    }

    validate_resource(&code.resource, request.resource, policy.resource)?;
    pkce::verify(&code.code_challenge, &code.code_challenge_method, request.verifier)
        .map_err(TokenError::Pkce)?;

    validate_scopes(&client, &code.scopes)?;

    let (principal_id, owner_id) = if client.is_public {
        let operator_public = is_operator_public(&client);
        if operator_public
            && code.user_id == crate::auth::admin_identity_service::ADMIN_ID
            && code.principal_id == client.principal_id
        {
            // An admin-consented operator public client behaves like an
            // unowned admin confidential client: no owner row exists for
            // env-admin, and none may be inferred.
            (client.principal_id.as_str(), None)
        } else {
            validate_public_owner(transaction, &code.user_id, &code.principal_id).await?;
            validate_owned_public_client(&client,&code.user_id,&code.principal_id)?;
            (code.principal_id.as_str(), Some(code.user_id.as_str()))
        }
    } else {
        // An authorization code is not consent for a different principal or
        // owner after a client metadata change.
        let expected_user = client.owner_user_id.as_deref().unwrap_or(crate::auth::admin_identity_service::ADMIN_ID);
        if code.principal_id!=client.principal_id || code.user_id!=expected_user {
            return Err(TokenError::InvalidGrant);
        }
        if let Some(owner_id) = &client.owner_user_id {
            validate_public_owner(transaction,owner_id,&code.principal_id).await?;
        }
        (code.principal_id.as_str(),client.owner_user_id.as_deref())
    };

    let scopes_json = serde_json::to_string(&code.scopes).map_err(TokenError::Serialization)?;
    let grant = TokenGrant {
        client_id: &client.client_id,
        principal_id,
        owner_user_id: owner_id,
        resource: &code.resource,
        scopes_json: &scopes_json,
    };

    let access = generate_token("br_at_", "at_", now, policy.access_ttl_seconds)?;
    let refresh = if code.scopes.iter().any(|scope| scope == OFFLINE_SCOPE) {
        let token = generate_token("br_rt_", "rt_", now, policy.refresh_ttl_seconds)?;
        Some(token)
    } else {
        None
    };

    let family_id = format!("fam_{}", Uuid::new_v4());
    let refresh_record = refresh.as_ref().map(|token| NewRefreshToken {
        token: token.record(),
        token_family_id: &family_id,
    });
    let issued_at = format_time(now);
    let exchange = CodeExchange {
        code_id: &code.id,
        grant,
        access_token: access.record(),
        refresh_token: refresh_record,
        issued_at: &issued_at,
    };

    mcp_oauth_repository::consume_code_in_transaction(transaction, &exchange)
        .await.map_err(TokenError::Exchange)?;

    let response = TokenResponse {
        access_token: access.raw,
        token_type: "Bearer",
        expires_in: policy.access_ttl_seconds,
        refresh_token: refresh.map(|token| token.raw),
        scope: code.scopes.join(" "),
    };

    Ok(response)
}

async fn exchange_refresh_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    request: &RefreshRequest<'_>,
    policy: &TokenPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<TokenResponse, TokenError> {

    let client = oauth_resource_service::authenticate_client(
        transaction, request.client_id, request.client_secret,
    ).await.map_err(TokenError::Authentication)?;

    if request.refresh_token.is_empty() {
        return Err(TokenError::MissingRefreshToken);
    }

    let token_hash = oauth_resource_service::hash_token(request.refresh_token);
    let refresh = mcp_oauth_repository::find_refresh_token_by_hash(transaction, &token_hash)
        .await?.ok_or(TokenError::InvalidGrant)?;

    if refresh.client_id != client.client_id {
        return Err(TokenError::InvalidGrant);
    }

    let (principal_id, owner_id) = if client.is_public {
        if is_operator_public(&client)
            && refresh.stored_owner_user_id.is_none()
            && refresh.principal_id == client.principal_id
        {
            // Unowned admin grant for an operator public client stays
            // unowned; an owned grant cannot be rebound here.
            (refresh.principal_id.as_str(), None)
        } else {
            let owner_id = refresh.stored_owner_user_id.as_deref().ok_or(TokenError::InvalidOwner)?;
            validate_public_owner(transaction, owner_id, &refresh.principal_id).await?;
            validate_owned_public_client(&client,owner_id,&refresh.principal_id)?;
            (refresh.principal_id.as_str(), Some(owner_id))
        }
    } else {
        if refresh.principal_id!=client.principal_id || refresh.stored_owner_user_id!=client.owner_user_id {
            return Err(TokenError::InvalidGrant);
        }
        if let Some(owner_id) = &client.owner_user_id {
            validate_public_owner(transaction,owner_id,&refresh.principal_id).await?;
        }
        (refresh.principal_id.as_str(),refresh.stored_owner_user_id.as_deref())
    };

    let issued_at = format_time(now);

    if refresh.replaced_by_hash.is_some() || refresh.revoked_at.is_some() {
        mcp_oauth_repository::revoke_token_family(
            transaction, &client.client_id, &refresh.token_family_id, &issued_at,
        ).await?;
        return Err(TokenError::RefreshReplay);
    }

    check_expiry(&refresh.expires_at, now)?;
    validate_resource(&refresh.resource, request.resource, policy.resource)?;

    let scopes = if let Some(requested) = request.scope.filter(|scope| !scope.is_empty()) {
        let mut scopes = Vec::new();

        for scope in requested.split_whitespace() {
            if !refresh.scopes.iter().any(|granted| granted == scope) {
                return Err(TokenError::InvalidScope);
            }

            scopes.push(scope.to_owned());
        }

        scopes
    } else {
        refresh.scopes
    };

    validate_scopes(&client, &scopes)?;
    let scopes_json = serde_json::to_string(&scopes).map_err(TokenError::Serialization)?;
    let grant = TokenGrant {
        client_id: &client.client_id,
        principal_id,
        owner_user_id: owner_id,
        resource: &refresh.resource,
        scopes_json: &scopes_json,
    };

    let replacement = generate_token("br_rt_", "rt_", now, policy.refresh_ttl_seconds)?;
    let access = generate_token("br_at_", "at_", now, policy.access_ttl_seconds)?;

    let rotation = RefreshRotation {
        current_token_hash: &token_hash,
        grant,
        access_token: access.record(),
        replacement: NewRefreshToken {
            token: replacement.record(),
            token_family_id: &refresh.token_family_id,
        },
        issued_at: &issued_at,
    };

    mcp_oauth_repository::rotate_refresh_in_transaction(transaction, &rotation)
        .await.map_err(TokenError::Exchange)?;

    let response = TokenResponse {
        access_token: access.raw,
        token_type: "Bearer",
        expires_in: policy.access_ttl_seconds,
        refresh_token: Some(replacement.raw),
        scope: scopes.join(" "),
    };

    Ok(response)
}

async fn validate_public_owner(
    connection: &mut SqliteConnection,
    owner_id: &str,
    principal_id: &str,
) -> Result<(), TokenError> {

    let owner = user_repository::find_by_id(connection, owner_id)
        .await?.ok_or(TokenError::InvalidOwner)?;

    if owner.user.status != ACTIVE_STATUS
        || owner.user.role != "user"
        || owner.user.principal_id.as_deref() != Some(principal_id)
    {
        return Err(TokenError::InvalidOwner);
    }

    Ok(())
}

fn is_operator_public(client:&OAuthClient) -> bool {

    oauth_resource_service::is_operator_public_client(
        &client.client_id,client.is_public,client.owner_user_id.as_deref(),
        &client.principal_id,&client.profile_id,
    )
}

fn validate_owned_public_client(client:&OAuthClient,owner_id:&str,principal_id:&str) -> Result<(),TokenError> {

    if let Some(client_owner) = &client.owner_user_id
        && (client_owner!=owner_id || client.principal_id!=principal_id)
    {
        return Err(TokenError::InvalidOwner);
    }

    Ok(())
}

fn validate_scopes(client: &OAuthClient, scopes: &[String]) -> Result<(), TokenError> {

    // Public and confidential clients share one scope policy: every scope must
    // be in the client's persisted allowlist. Public registration only allows
    // mcp_worker.read and offline_access; admin/account-created public clients
    // may carry any scope the operator explicitly chose for them.
    for scope in scopes {
        if !client.allowed_scopes.contains(scope) {
            return Err(TokenError::InvalidScope);
        }
    }

    Ok(())
}

fn validate_resource(
    grant_resource: &str,
    requested: Option<&str>,
    canonical: &str,
) -> Result<(), TokenError> {

    if grant_resource != canonical {
        return Err(TokenError::InvalidTarget);
    }

    if requested.is_some_and(|resource| !resource.is_empty() && resource != grant_resource) {
        return Err(TokenError::InvalidTarget);
    }

    Ok(())
}

fn validate_policy(policy: &TokenPolicy<'_>) -> Result<(), TokenError> {

    if policy.resource.is_empty()
        || !(60..=86_400).contains(&policy.access_ttl_seconds)
        || !(3600..=31_536_000).contains(&policy.refresh_ttl_seconds)
    {
        return Err(TokenError::InvalidPolicy);
    }

    Ok(())
}

fn check_expiry(expires_at: &str, now: DateTime<Utc>) -> Result<(), TokenError> {

    let expiry = DateTime::parse_from_rfc3339(expires_at).map_err(|_| TokenError::InvalidGrant)?;

    if expiry <= now {
        return Err(TokenError::ExpiredGrant);
    }

    Ok(())
}

fn generate_token(
    prefix: &str,
    id_prefix: &str,
    now: DateTime<Utc>,
    ttl_seconds: i64,
) -> Result<GeneratedToken, TokenError> {

    let mut random_bytes = [0_u8; TOKEN_BYTES];
    SystemRandom::new().fill(&mut random_bytes).map_err(|_| TokenError::Randomness)?;
    let encoded = URL_SAFE_NO_PAD.encode(random_bytes);
    let raw = format!("{prefix}{encoded}");
    let duration = TimeDelta::try_seconds(ttl_seconds).ok_or(TokenError::InvalidPolicy)?;
    let expiry = now.checked_add_signed(duration).ok_or(TokenError::InvalidPolicy)?;

    let token = GeneratedToken {
        id: format!("{id_prefix}{}", Uuid::new_v4()),
        hash: oauth_resource_service::hash_token(&raw),
        expires_at: format_time(expiry),
        raw,
    };

    Ok(token)
}

fn format_time(time: DateTime<Utc>) -> String {

    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn rollback_with_error(transaction: Transaction<'_, Sqlite>, error: TokenError) -> TokenError {

    match transaction.rollback().await {
        Ok(()) => error,
        Err(rollback) => TokenError::Rollback { original: Box::new(error), rollback },
    }
}

async fn revoke_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    request: &RevokeRequest<'_>,
    now: DateTime<Utc>,
) -> Result<(), TokenError> {

    let client = oauth_resource_service::authenticate_client(
        transaction, request.client_id, request.client_secret,
    ).await.map_err(TokenError::Authentication)?;

    if request.token.is_empty() {
        return Err(TokenError::MissingToken);
    }

    let token_hash = oauth_resource_service::hash_token(request.token);
    let revoked_at = format_time(now);

    let revocation = mcp_oauth_repository::TokenRevocation {
        token_hash: &token_hash,
        authenticated_client_id: &client.client_id,
        revoked_at: &revoked_at,
    };

    if request.token_type_hint != Some("refresh_token") {
        mcp_oauth_repository::revoke_access_token_for_client(transaction, &revocation).await?;
    }

    if request.token_type_hint != Some("access_token") {
        mcp_oauth_repository::revoke_refresh_token_for_client(transaction, &revocation).await?;
    }

    Ok(())
}
