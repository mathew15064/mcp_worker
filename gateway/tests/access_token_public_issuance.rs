//! Public access-token verification over grants produced by the real issuance
//! path: public registration -> user consent -> authorization-code exchange ->
//! `verify_access_token`.
//!
//! The sibling `access_token_binding.rs` suite seeds raw token rows; this suite
//! deliberately never inserts an access token. Every bearer here comes out of
//! `oauth_token_service::exchange_code` for a code that
//! `oauth_consent_service::authorize_user` issued to a registered public client.
//! Mutations between issuance and verification are deterministic single-row
//! updates, so each denial also proves it happened before any usage write.

use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use url::Url;

use app::auth::oauth_consent_service::{
    self, AuthorizationRequest, ConsentDecision, ConsentPolicy, PublicRegistration, UserSession,
};
use app::auth::oauth_resource_service::{self, AuthenticationError};
use app::auth::oauth_token_service::{self, CodeRequest, TokenPolicy};
use app::database::migrations;
use app::repositories::mcp_oauth_repository::{self, NewClient};

const RESOURCE: &str = "https://example.invalid/mcp";
const ISSUER: &str = "https://example.invalid";
const REDIRECT: &str = "https://client.example.invalid/callback";
const REQUESTED_SCOPE: &str = "mcp_worker.read offline_access";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CREATED_AT: &str = "2026-12-04T12:00:00Z";
const EXPECTED_USED_AT: &str = "2026-12-04T12:00:00.000Z";
const PUBLIC_CLIENT_NAME: &str = "Public issuance fixture";
const CONFIDENTIAL_CLIENT_ID: &str = "confidential-client";
const CONFIDENTIAL_CLIENT_SECRET: &str = "synthetic-confidential-secret";
const CODE_TTL_SECONDS: i64 = 300;
const ACCESS_TTL_SECONDS: i64 = 900;
const REFRESH_TTL_SECONDS: i64 = 2_592_000;

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339(CREATED_AT)
        .expect("fixture time").to_utc()
}

fn consent_policy() -> ConsentPolicy<'static> {

    ConsentPolicy {
        resource: RESOURCE,
        issuer: ISSUER,
        code_ttl_seconds: CODE_TTL_SECONDS,
    }
}

fn token_policy() -> TokenPolicy<'static> {

    TokenPolicy {
        resource: RESOURCE,
        access_ttl_seconds: ACCESS_TTL_SECONDS,
        refresh_ttl_seconds: REFRESH_TTL_SECONDS,
    }
}

/// fixture_connection
///
/// @description Open one disposable in-memory database and seed only the human
/// identities. No OAuth client, code or token row is seeded here.
async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES
         ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a',1,'2026-12-04','2026-12-04'),
         ('owner-b','fixture-b','synthetic','user','active','principal:user:owner-b','profile-b',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed fixture users");

    connection
}

/// register_public_client
///
/// @description Exercise the real public registration service and return the
/// generated `client_id`. The client starts unowned, exactly as production
/// public registration writes it.
async fn register_public_client(connection: &mut SqliteConnection) -> String {

    let input = PublicRegistration {
        client_name: PUBLIC_CLIENT_NAME.into(),
        redirect_uris: vec![REDIRECT.into()],
        scope: Some(REQUESTED_SCOPE.into()),
        token_endpoint_auth_method: Some("none".into()),
        response_types: Some(vec!["code".into()]),
        grant_types: Some(vec!["authorization_code".into(), "refresh_token".into()]),
    };
    let registered = oauth_consent_service::register_public_client(connection, &input, now())
        .await.expect("register public client");
    registered.client_id
}

/// authorize_code
///
/// @description Run a real user consent for `owner-a` and return the raw code
/// carried on the redirect. The code is hashed by the service; this helper only
/// extracts the value the client would receive.
async fn authorize_code(connection: &mut SqliteConnection, client_id: &str) -> String {

    let user_session = UserSession {
        user_id: "owner-a",
        role: "user",
        session_version: 1,
    };
    let request = AuthorizationRequest {
        client_id,
        redirect_uri: REDIRECT,
        response_type: "code",
        scope: Some(REQUESTED_SCOPE),
        state: None,
        challenge: CHALLENGE,
        challenge_method: "S256",
        resource: RESOURCE,
    };
    let location = oauth_consent_service::authorize_user(
        connection, &user_session, &request, &consent_policy(), ConsentDecision::Allow, now(),
    ).await.expect("user consent issues an authorization code");
    authorization_code_from_location(&location)
}

/// authorization_code_from_location
///
/// @description Extract the `code` query parameter from the consent redirect.
fn authorization_code_from_location(location: &str) -> String {

    let target = Url::parse(location).expect("parse consent redirect");
    target.query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("consent redirect carries a code")
}

/// issue_token
///
/// @description Exchange a freshly consented code through the real token
/// service and return the raw access token. This is the only place a bearer is
/// created in this file.
async fn issue_token(
    connection: &mut SqliteConnection,
    client_id: &str,
    client_secret: Option<&str>,
) -> String {

    let raw_code = authorize_code(connection, client_id).await;
    let request = CodeRequest {
        client_id,
        client_secret,
        code: &raw_code,
        redirect_uri: REDIRECT,
        resource: Some(RESOURCE),
        verifier: VERIFIER,
    };
    let issued = oauth_token_service::exchange_code(connection, &request, &token_policy(), now())
        .await.expect("exchange a real consent code");
    issued.access_token
}

/// public_grant_fixture
///
/// @description Build the public client through registration and produce its
/// first real access token.
async fn public_grant_fixture() -> (SqliteConnection, String, String) {

    let mut connection = fixture_connection().await;
    let client_id = register_public_client(&mut connection).await;
    let access_token = issue_token(&mut connection, &client_id, None).await;

    (connection, client_id, access_token)
}

/// confidential_grant_fixture
///
/// @description Create an owner-bound confidential client through the real
/// repository insert, then let `owner-a` consent to it. The Rust admin create
/// route deliberately never assigns an owner, so the owner binding is written
/// directly here to model the baseline `registerClient({ownerUserId})` shape.
/// The authorization code and access token still come from the real services,
/// never from a seeded token row.
async fn confidential_grant_fixture() -> SqliteConnection {

    let mut connection = fixture_connection().await;
    let client_secret_hash = oauth_resource_service::hash_token(CONFIDENTIAL_CLIENT_SECRET);
    let redirect_uris_json = serde_json::to_string(&[REDIRECT]).expect("serialize redirects");
    let allowed_scopes_json = serde_json::to_string(&["mcp_worker.read", "offline_access"])
        .expect("serialize scopes");
    let client = NewClient {
        id: "confidential-row",
        client_id: CONFIDENTIAL_CLIENT_ID,
        client_secret_hash: &client_secret_hash,
        is_public: false,
        display_name: "Confidential issuance fixture",
        principal_id: "principal:user:owner-a",
        profile_id: "profile-confidential",
        owner_user_id: Some("owner-a"),
        redirect_uris_json: &redirect_uris_json,
        allowed_scopes_json: &allowed_scopes_json,
        created_at: CREATED_AT,
    };
    let affected = mcp_oauth_repository::create_client(&mut connection, &client)
        .await.expect("insert confidential client");
    assert_eq!(affected, 1);

    connection
}

/// last_used_at
///
/// @description Read the usage telemetry for the token row with this hash.
async fn last_used_at(connection: &mut SqliteConnection, token_hash: &str) -> Option<String> {

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE token_hash=?",
    )
    .bind(token_hash)
    .fetch_one(connection).await.expect("read usage timestamp");

    used_at
}

/// assert_invalid_principal
///
/// @description Assert a denial is specifically an InvalidPrincipal, so a
/// differently-named rejection cannot satisfy the negative case by accident.
fn assert_invalid_principal(denied: Result<oauth_resource_service::AuthenticatedPrincipal, AuthenticationError>) {

    let error = denied.err().expect("public grant must be rejected");
    assert!(
        matches!(&error, AuthenticationError::InvalidPrincipal),
        "expected InvalidPrincipal, got {error:?}",
    );
}

#[tokio::test]
async fn issued_public_grant_verifies_as_its_owning_user() {

    let (mut connection, client_id, access_token) = public_grant_fixture().await;
    assert!(access_token.starts_with("br_at_"), "real token issuance prefix");
    let token_hash = oauth_resource_service::hash_token(&access_token);

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("issued public grant verifies");

    assert_eq!(principal.principal_id, "principal:user:owner-a");
    assert_eq!(principal.actor_id, "principal:user:owner-a");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(principal.scopes, vec!["mcp_worker.read".to_string(), "offline_access".to_string()]);
    assert_eq!(principal.client_id, client_id);
    assert_eq!(principal.client_name, PUBLIC_CLIENT_NAME);
    assert_eq!(principal.profile_id, format!("profile:public:{client_id}"));
    assert_eq!(
        last_used_at(&mut connection, &token_hash).await.as_deref(),
        Some(EXPECTED_USED_AT),
    );
}

#[tokio::test]
async fn issued_public_grant_rejected_when_client_owner_reassigned() {

    let (mut connection, client_id, access_token) = public_grant_fixture().await;
    let token_hash = oauth_resource_service::hash_token(&access_token);

    // The grant's raw stored owner stays `owner-a`; only the client row moves.
    sqlx::query("UPDATE mcp_oauth_clients SET owner_user_id='owner-b' WHERE client_id=?")
        .bind(&client_id).execute(&mut connection).await.expect("reassign client owner");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;

    assert_invalid_principal(denied);
    assert_eq!(last_used_at(&mut connection, &token_hash).await, None);
}

#[tokio::test]
async fn issued_public_grant_verifies_when_client_owner_matches_grant_owner() {

    // Positive counterpart to the reassignment case: an owned public client is
    // acceptable only when its owner is the same raw owner recorded on the
    // grant. Without this, the reassignment test could pass merely because the
    // client gained any owner at all.
    let (mut connection, client_id, access_token) = public_grant_fixture().await;

    // An owner-bound public client is only coherent when its principal is the
    // owning human's principal, matching validate_owned_public_client.
    sqlx::query("UPDATE mcp_oauth_clients SET owner_user_id='owner-a', principal_id='principal:user:owner-a' WHERE client_id=?")
        .bind(&client_id).execute(&mut connection).await.expect("bind matching client owner");

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("matching raw owner remains valid");

    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(principal.principal_id, "principal:user:owner-a");
}

#[tokio::test]
async fn issued_public_grant_rejected_when_owner_disabled() {

    let (mut connection, _, access_token) = public_grant_fixture().await;
    let token_hash = oauth_resource_service::hash_token(&access_token);

    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable owning user");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;

    let error = denied.err().expect("disabled owner must reject the grant");
    assert!(matches!(&error, AuthenticationError::UserDisabled), "expected UserDisabled, got {error:?}");
    assert_eq!(last_used_at(&mut connection, &token_hash).await, None);
}

#[tokio::test]
async fn issued_public_grant_rejected_after_revocation() {

    let (mut connection, _, access_token) = public_grant_fixture().await;
    let token_hash = oauth_resource_service::hash_token(&access_token);

    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04T11:00:00.000Z' WHERE token_hash=?")
        .bind(&token_hash).execute(&mut connection).await.expect("revoke issued grant");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;

    let error = denied.err().expect("revoked grant must be rejected");
    assert!(matches!(&error, AuthenticationError::RevokedToken), "expected RevokedToken, got {error:?}");
    assert_eq!(last_used_at(&mut connection, &token_hash).await, None);
}

#[tokio::test]
async fn issued_public_grant_enforces_narrowed_allowlist_and_verifies_when_restored() {

    let (mut connection, client_id, access_token) = public_grant_fixture().await;
    let token_hash = oauth_resource_service::hash_token(&access_token);

    // The real grant carries mcp_worker.read; a later allowlist of only
    // offline_access is not allowed to silently drop the granted read scope.
    sqlx::query("UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"offline_access\"]' WHERE client_id=?")
        .bind(&client_id).execute(&mut connection).await.expect("narrow public allowlist");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;

    let error = denied.err().expect("grant scope outside allowlist must be rejected");
    assert!(matches!(&error, AuthenticationError::InsufficientScope), "expected InsufficientScope, got {error:?}");
    assert_eq!(last_used_at(&mut connection, &token_hash).await, None);

    // Restoring the unchanged list must verify: the denial was the scope
    // membership check, not a corrupt or missing allowlist.
    sqlx::query("UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"mcp_worker.read\",\"offline_access\"]' WHERE client_id=?")
        .bind(&client_id).execute(&mut connection).await.expect("restore public allowlist");

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("restored allowlist accepts the issued grant");
    assert_eq!(principal.scopes, vec!["mcp_worker.read".to_string(), "offline_access".to_string()]);
    assert_eq!(
        last_used_at(&mut connection, &token_hash).await.as_deref(),
        Some(EXPECTED_USED_AT),
    );
}

#[tokio::test]
async fn confidential_issued_grant_rejected_when_client_principal_changed() {

    let mut connection = confidential_grant_fixture().await;

    // Prove the confidential issuance path itself is valid before mutating.
    let valid_token = issue_token(&mut connection, CONFIDENTIAL_CLIENT_ID, Some(CONFIDENTIAL_CLIENT_SECRET)).await;
    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &valid_token, RESOURCE, now(),
    ).await.expect("confidential issued grant verifies");
    assert_eq!(principal.principal_id, "principal:user:owner-a");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));

    // A separate unused grant exposes a clean last-used row for the denial.
    let later_token = issue_token(&mut connection, CONFIDENTIAL_CLIENT_ID, Some(CONFIDENTIAL_CLIENT_SECRET)).await;
    let token_hash = oauth_resource_service::hash_token(&later_token);

    sqlx::query("UPDATE mcp_oauth_clients SET principal_id='principal:reassigned' WHERE client_id=?")
        .bind(CONFIDENTIAL_CLIENT_ID).execute(&mut connection).await.expect("recenter client principal");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &later_token, RESOURCE, now(),
    ).await;

    assert_invalid_principal(denied);
    assert_eq!(last_used_at(&mut connection, &token_hash).await, None);
}
