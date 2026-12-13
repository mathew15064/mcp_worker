use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::auth::oauth_resource_service::{self, AuthenticationError, READ_SCOPE, TERMINAL_SCOPE};

const TOKEN: &str = "synthetic-bearer-for-tests-only";
const SECRET: &str = "synthetic-client-secret";
const RESOURCE: &str = "https://example.invalid/mcp";

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
        .expect("fixture timestamp").to_utc()
}

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,status,principal_id,created_at,updated_at)
         VALUES ('owner-a','fixture-user','synthetic','active','principal-a','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-row','fixture-client','placeholder','Fixture','principal-a','profile-a',
                 'owner-a','[]','[\"mcp_worker.read\"]','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('public-row','public-client','placeholder',1,'Public','principal-public',
                 'profile-public','[]','[]','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed synthetic clients");

    sqlx::query("UPDATE mcp_oauth_clients SET client_secret_hash = ? WHERE client_id = 'fixture-client'")
        .bind(oauth_resource_service::hash_token(SECRET))
        .execute(&mut connection).await.expect("seed synthetic secret hash");

    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
         VALUES ('access-row',?,'fixture-client','principal-a','owner-a',?,'[\"mcp_worker.read\"]',
                 '2026-12-05T12:00:00Z','2026-12-04T12:00:00Z')",
    )
    .bind(oauth_resource_service::hash_token(TOKEN))
    .bind(RESOURCE)
    .execute(&mut connection).await.expect("seed hashed token");

    connection
}

#[test]
fn bearer_header_contract() {

    assert_eq!(oauth_resource_service::extract_bearer_token(Some(" bEaReR   fixture ")).expect("parse"), "fixture");
    assert!(matches!(oauth_resource_service::extract_bearer_token(None),
        Err(AuthenticationError::MissingAuthorizationHeader)));

    for header in [" ", "Bearer", "Basic fixture", "Bearer fixture extra"] {
        assert!(matches!(oauth_resource_service::extract_bearer_token(Some(header)),
            Err(AuthenticationError::InvalidTokenFormat)));
    }
}

#[test]
fn sha256_matches_standard_lowercase_hex() {

    let token_hash = oauth_resource_service::hash_token("abc");
    assert_eq!(token_hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[tokio::test]
async fn valid_grant_resolves_current_owner_and_exact_scope() {

    let mut connection = fixture_connection().await;
    let principal = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await.expect("verify fixture token");

    assert_eq!(principal.principal_id, "principal-a");
    assert_eq!(principal.actor_id, "principal-a");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    principal.require_scope(READ_SCOPE).expect("read grant");
    assert!(matches!(principal.require_scope(TERMINAL_SCOPE),
        Err(AuthenticationError::InsufficientScope)));

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE id='access-row'",
    ).fetch_one(&mut connection).await.expect("read usage timestamp");
    assert_eq!(used_at.as_deref(), Some("2026-12-04T12:00:00.000Z"));
}

#[tokio::test]
async fn invalid_revoked_expired_and_wrong_resource_fail_closed() {

    let mut connection = fixture_connection().await;

    let unknown = oauth_resource_service::verify_access_token(
        &mut connection, "unknown-token", RESOURCE, now(),
    ).await;
    assert!(matches!(unknown, Err(AuthenticationError::InvalidToken)));

    let wrong_resource = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, "https://other.invalid/mcp", now(),
    ).await;
    assert!(matches!(wrong_resource, Err(AuthenticationError::InvalidResource)));

    sqlx::query("UPDATE mcp_oauth_access_tokens SET expires_at='2026-12-04T12:00:00Z'")
        .execute(&mut connection).await.expect("expire fixture");
    let expired = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(expired, Err(AuthenticationError::TokenExpired)));

    sqlx::query("UPDATE mcp_oauth_access_tokens SET expires_at='invalid'")
        .execute(&mut connection).await.expect("corrupt fixture expiry");
    let malformed = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(malformed, Err(AuthenticationError::InvalidExpiry)));

    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04T12:00:00Z'")
        .execute(&mut connection).await.expect("revoke fixture");
    let revoked = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(revoked, Err(AuthenticationError::RevokedToken)));
}

#[tokio::test]
async fn disabled_client_and_owner_deny_bearer_and_client_authentication() {

    let mut connection = fixture_connection().await;
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable fixture owner");

    let owner_denied = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(owner_denied, Err(AuthenticationError::UserDisabled)));

    let owner_client = oauth_resource_service::authenticate_client(
        &mut connection, "fixture-client", Some(SECRET),
    ).await;
    assert!(matches!(owner_client, Err(AuthenticationError::UserDisabled)));

    sqlx::query("UPDATE mcp_oauth_clients SET status='disabled' WHERE client_id='fixture-client'")
        .execute(&mut connection).await.expect("disable fixture client");

    let client_denied = oauth_resource_service::verify_access_token(
        &mut connection, TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(client_denied, Err(AuthenticationError::ClientDisabled)));
}

#[tokio::test]
async fn public_and_confidential_clients_use_distinct_authentication_rules() {

    let mut connection = fixture_connection().await;
    let valid = oauth_resource_service::authenticate_client(
        &mut connection, "fixture-client", Some(SECRET),
    ).await.expect("authenticate confidential fixture");
    assert!(!valid.is_public);

    for secret in [None, Some(""), Some("wrong")] {
        let denied = oauth_resource_service::authenticate_client(
            &mut connection, "fixture-client", secret,
        ).await;
        assert!(matches!(denied, Err(AuthenticationError::InvalidClient)));
    }

    let public = oauth_resource_service::authenticate_client(
        &mut connection, "public-client", None,
    ).await.expect("authenticate public fixture");
    assert!(public.is_public);

    let invalid = oauth_resource_service::authenticate_client(
        &mut connection, "public-client", Some(SECRET),
    ).await;
    assert!(matches!(invalid, Err(AuthenticationError::InvalidClient)));
}
