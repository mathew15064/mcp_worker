use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;
use ring::digest::{digest, SHA256};
use subtle::ConstantTimeEq;

use crate::repositories::mcp_oauth_repository::{self, OAuthClient};

const ACTIVE_STATUS: &str = "active";
pub const READ_SCOPE: &str = "mcp_worker.read";
pub const TERMINAL_SCOPE: &str = "mcp_worker.terminal";

#[derive(Debug)]
pub enum AuthenticationError {
    MissingAuthorizationHeader,
    InvalidTokenFormat,
    InvalidToken,
    RevokedToken,
    TokenExpired,
    InvalidExpiry,
    ClientDisabled,
    UserDisabled,
    InvalidResource,
    InvalidPrincipal,
    InvalidClient,
    InsufficientScope,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for AuthenticationError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

#[derive(Clone,serde::Serialize,serde::Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedPrincipal {
    pub principal_id: String,
    pub actor_id: String,
    pub scopes: Vec<String>,
    pub client_id: String,
    pub profile_id: String,
    pub owner_user_id: Option<String>,
    pub client_name: String,
}

impl AuthenticatedPrincipal {

    /// require_scope
    ///
    /// @description Check an exact granted scope. A read grant does not imply
    /// terminal access or any other permission.
    pub fn require_scope(&self, required_scope: &str) -> Result<(), AuthenticationError> {

        if !self.scopes.iter().any(|scope| scope == required_scope) {
            return Err(AuthenticationError::InsufficientScope);
        }

        Ok(())
    }
}

/// extract_bearer_token
///
/// @description Validate the authorization header before hashing or lookup.
pub fn extract_bearer_token(header: Option<&str>) -> Result<&str, AuthenticationError> {

    let header = header.filter(|value| !value.is_empty())
        .ok_or(AuthenticationError::MissingAuthorizationHeader)?;
    let mut parts = header.split_whitespace();

    let scheme = parts.next().ok_or(AuthenticationError::InvalidTokenFormat)?;
    let token = parts.next().ok_or(AuthenticationError::InvalidTokenFormat)?;

    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() {
        return Err(AuthenticationError::InvalidTokenFormat);
    }

    Ok(token)
}

/// authenticate_client
///
/// @description Enforce the baseline client and owner status, then public or
/// confidential client rules. No static test-token bypass exists.
pub async fn authenticate_client(
    connection: &mut SqliteConnection,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<OAuthClient, AuthenticationError> {

    let client = mcp_oauth_repository::find_client_by_client_id(connection, client_id)
        .await?
        .ok_or(AuthenticationError::InvalidClient)?;

    if client.status != ACTIVE_STATUS {
        return Err(AuthenticationError::ClientDisabled);
    }

    if client.owner_user_id.is_some() && client.owner_user_status.as_deref() != Some(ACTIVE_STATUS) {
        return Err(AuthenticationError::UserDisabled);
    }

    if client.is_public {
        if client_secret.is_some_and(|secret| !secret.is_empty()) {
            return Err(AuthenticationError::InvalidClient);
        }

        return Ok(client);
    }

    let secret = client_secret.filter(|value| !value.is_empty())
        .ok_or(AuthenticationError::InvalidClient)?;
    let candidate_hash = hash_token(secret);

    if !bool::from(candidate_hash.as_bytes().ct_eq(client.client_secret_hash.as_bytes())) {
        return Err(AuthenticationError::InvalidClient);
    }

    Ok(client)
}

/// verify_access_token
///
/// @description Resolve a hashed bearer grant and validate the current client,
/// owner, expiry and canonical resource before constructing a principal.
/// Callers must hold the database runtime lock across authorization and any
/// immediately dependent database operation. This is not an HTTP middleware.
pub async fn verify_access_token(
    connection: &mut SqliteConnection,
    token: &str,
    canonical_resource: &str,
    now: DateTime<Utc>,
) -> Result<AuthenticatedPrincipal, AuthenticationError> {

    if token.is_empty() {
        return Err(AuthenticationError::InvalidToken);
    }

    let token_hash = hash_token(token);
    let grant = mcp_oauth_repository::find_access_token_by_hash(connection, &token_hash)
        .await?
        .ok_or(AuthenticationError::InvalidToken)?;

    if grant.revoked_at.is_some() {
        return Err(AuthenticationError::RevokedToken);
    }

    let expires_at = DateTime::parse_from_rfc3339(&grant.expires_at)
        .map_err(|_| AuthenticationError::InvalidExpiry)?;

    if expires_at <= now {
        return Err(AuthenticationError::TokenExpired);
    }

    if grant.client_status != ACTIVE_STATUS {
        return Err(AuthenticationError::ClientDisabled);
    }

    if grant.owner_user_id.is_some() && grant.owner_user_status.as_deref() != Some(ACTIVE_STATUS) {
        return Err(AuthenticationError::UserDisabled);
    }

    if grant.resource != canonical_resource {
        return Err(AuthenticationError::InvalidResource);
    }

    if grant.principal_id.is_empty() {
        return Err(AuthenticationError::InvalidPrincipal);
    }

    // Public grants represent a specific human user, not the shared client.
    // Reject historical public grants that lost that identity or carry scopes
    // outside the public registration policy. Do not silently widen scopes.
    if grant.client_is_public {
        // The public identity is the human, not the client. Require the grant's
        // own RAW stored owner (not the COALESCE effective owner) to be present
        // and to resolve to the same active role="user" identity whose current
        // principal is the grant principal. A legacy grant that lost its raw
        // owner must never later inherit a client owner that appeared after
        // issuance. This raw-owner requirement is defence in depth: the
        // owned-client equality check below also denies a NULL raw owner whose
        // client gained an owner, so the wire outcome is unchanged.
        // Admin-consented operator public clients issue unowned grants with the
        // client's synthetic principal (mirroring unowned admin confidential
        // clients). Accept exactly that shape: current client still an
        // unowned operator public client, grant unowned, principal identical to
        // the client principal. A legacy null-owner human grant (user-shaped
        // principal) or a client that gained an owner never matches.
        let admin_public_grant = grant.stored_owner_user_id.is_none()
            && grant.client_owner_user_id.is_none()
            && grant.principal_id == grant.client_principal_id
            && grant.profile_id.starts_with("prof_")
            && is_operator_public_client(
                &grant.client_id,true,None,&grant.client_principal_id,&grant.profile_id,
            );        if !admin_public_grant
            && (grant.stored_owner_user_id.is_none()
                || grant.owner_role.as_deref() != Some("user")
                || grant.owner_principal_id.as_deref() != Some(grant.principal_id.as_str()))
        {
            return Err(AuthenticationError::InvalidPrincipal);
        }

        // Mirror validate_owned_public_client in oauth_token_service: a public
        // client that carries its own owner must still belong to BOTH the same
        // raw grant owner AND the same principal as the grant. Comparing the
        // RAW stored owner (not the COALESCE effective owner) prevents an
        // inherited client owner from silently rebinding the grant. The
        // principal equality is the check this branch previously missed: owner
        // equality alone let a client re-centred on another principal keep the
        // original human's authority. Unowned public clients skip this block
        // because their client principal is the synthetic
        // "principal:public:<id>" identity, not the human grant principal.
        // Public grants never consult the confidential allowlist branch.
        if let Some(client_owner_user_id) = &grant.client_owner_user_id {
            let owner_mismatch = grant.stored_owner_user_id.as_deref() != Some(client_owner_user_id.as_str());
            let principal_mismatch = grant.client_principal_id != grant.principal_id;
            if owner_mismatch || principal_mismatch {
                return Err(AuthenticationError::InvalidPrincipal);
            }
        }

        // Scope policy is the persisted client allowlist below; a public
        // client created by an operator may hold any scope in its allowlist,
        // while dynamic registration only ever writes read and offline_access.

        // Honor a narrowed public-client allowlist too. Public clients are
        // registered with an explicit scope list, so a later restriction must
        // apply exactly like the confidential branch. Corrupt metadata fails
        // closed; the policy ceiling above is still enforced.
        let Some(allowed_scopes) = &grant.client_allowed_scopes else {
            return Err(AuthenticationError::InsufficientScope);
        };
        if allowed_scopes.is_empty() {
            return Err(AuthenticationError::InsufficientScope);
        }
        for scope in &grant.scopes {
            if !allowed_scopes.iter().any(|allowed| allowed == scope) {
                return Err(AuthenticationError::InsufficientScope);
            }
        }
    } else {
        // Confidential grants must remain bound to the identical client
        // identity that was authorized. If the client was reassigned to a
        // different owner or principal after issuance, the stored grant would
        // otherwise keep acting under stale authority. Fail closed and require
        // reauthorization instead of silently rebinding.
        if grant.principal_id != grant.client_principal_id {
            return Err(AuthenticationError::InvalidPrincipal);
        }

        // Bind the raw stored owner to the client's current owner. A grant that
        // carries an owner must match it; a legacy grant with no stored owner
        // must not silently inherit an owner that the client gained later,
        // because that would rebind authority to a different user without
        // reauthorization. Genuine unowned env-admin grants stay valid
        // (None == None). An owner-assignment path that needs to keep old
        // unowned grants must reauthorize them instead.
        let owner_bound = match (&grant.stored_owner_user_id, &grant.client_owner_user_id) {
            (None, None) => true,
            (Some(stored_owner), Some(client_owner)) => stored_owner == client_owner,
            _ => false,
        };
        if !owner_bound {
            return Err(AuthenticationError::InvalidPrincipal);
        }

        // Mirror refresh validate_public_owner for an owned confidential grant:
        // after the raw-owner binding above, an effective owner is present only
        // when the raw stored owner matched the client owner, so require that
        // user to still be a role="user" identity. The status check earlier
        // already rejected a disabled owner; this closes the role gap. Unowned
        // env-admin grants have no user row and remain exempt.
        //
        // The owner user's CURRENT principal must also equal the grant principal
        // whenever it is present. At issuance the four identities coincide:
        // owner.principal_id == code.principal_id == client.principal_id ==
        // grant.principal_id (oauth_token_service exchange + validate_public_owner).
        // So a present-but-different owner principal after issuance is provably a
        // post-issuance rebind or corrupt row, never a legitimate grant. Public
        // grants already enforce this equality, and refresh enforces it through
        // validate_public_owner; this makes all three paths consistent and is
        // strictly fail-closed.
        //
        // Owner approved fail-closed for legacy owned NULL principals.
        // Never infer or silently backfill an identity from a client grant.
        // Genuine unowned env-admin grants remain exempt.
        let owner_role_is_user = grant.stored_owner_user_id.is_none()
            || grant.owner_role.as_deref() == Some("user");
        if !owner_role_is_user {
            return Err(AuthenticationError::InvalidPrincipal);
        }

        let owner_principal_rebound = grant.stored_owner_user_id.is_some()
            && grant.owner_principal_id.as_deref()!=Some(grant.principal_id.as_str());
        if owner_principal_rebound {
            return Err(AuthenticationError::InvalidPrincipal);
        }

        // A malformed, non-array or mixed/non-string allowlist must fail closed,
        // never be read as "no scopes". The repository yields None for all of
        // these so corrupt metadata cannot weaken authorization.
        let Some(allowed_scopes) = &grant.client_allowed_scopes else {
            return Err(AuthenticationError::InsufficientScope);
        };

        // An allowlist that parses but is empty must also fail closed for a
        // confidential grant. No baseline creation path produces this state:
        // Node registerClient defaults to ['mcp_worker.read'] and public
        // registration always writes read+offline, while Node validate_scopes
        // already rejects every scope against an empty list. A confidential
        // grant that resolves against an empty allowlist is therefore corrupt
        // or legacy-inconsistent metadata, not an authorized grant.
        //
        // This is an explicit business/security divergence from Node: the Node
        // resource-server check does not consult the client allowlist at all,
        // so it would accept such a grant. We choose to deny (stricter than
        // Node) because the only reachable states are corrupt. Do not
        // "grandfather" an empty allowlist: their stored grant scopes would
        // otherwise stay authoritative without any current client policy.
        if allowed_scopes.is_empty() {
            return Err(AuthenticationError::InsufficientScope);
        }

        // A confidential grant narrowed to zero scopes cannot satisfy any
        // request and is never produced by issuance (Node defaults an empty
        // request to mcp_worker.read and rejects an all-disallowed scope set).
        // Fail closed instead of emitting a principal with no authority.
        if grant.scopes.is_empty() {
            return Err(AuthenticationError::InsufficientScope);
        }

        // Reject a grant carrying scopes the client is no longer allowed to
        // hold. Narrowing is allowed; widening is not.
        for scope in &grant.scopes {
            if !allowed_scopes.iter().any(|allowed| allowed == scope) {
                return Err(AuthenticationError::InsufficientScope);
            }
        }
    }

    let used_at = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // Unlike the Node best-effort telemetry path, a failed storage write is
    // returned as a database error. Review this availability tradeoff before
    // wiring the public resource-server middleware.
    let usage_rows = mcp_oauth_repository::record_access_token_usage(
        connection, &grant.id, &used_at,
    ).await?;
    if usage_rows == 0 {
        // The grant was revoked between the read above and this write. The
        // earlier verification read is now stale, so fail closed instead of
        // issuing a principal for a revoked grant.
        return Err(AuthenticationError::RevokedToken);
    }

    let principal = AuthenticatedPrincipal {
        actor_id: grant.principal_id.clone(),
        principal_id: grant.principal_id,
        scopes: grant.scopes,
        client_id: grant.client_id,
        profile_id: grant.profile_id,
        owner_user_id: grant.owner_user_id,
        client_name: grant.client_name,
    };

    Ok(principal)
}

/// is_operator_public_client
///
/// @description Identify an admin-created (operator) public client that is not
/// owned by any database user: `is_public`, unowned, carrying its own synthetic
/// `principal:public:<client_id>` identity, and an admin-generated `prof_`
/// profile id. Dynamic registration writes `profile:public:<id>` and
/// owner-bound account clients carry an owner, so neither matches. This is the
/// only public client shape an admin identity may consent to; every other
/// public client still requires its own human owner.
pub(crate) fn is_operator_public_client(
    client_id:&str,is_public:bool,owner_user_id:Option<&str>,principal_id:&str,profile_id:&str,
) -> bool {

    is_public && owner_user_id.is_none() && !client_id.is_empty()
        && principal_id == format!("principal:public:{client_id}")
        && profile_id.starts_with("prof_")
}

/// hash_token
///
/// @description Preserve Node SHA-256 lowercase hexadecimal token hashes.
pub fn hash_token(token: &str) -> String {

    let token_digest = digest(&SHA256, token.as_bytes());
    hex::encode(token_digest.as_ref())
}
