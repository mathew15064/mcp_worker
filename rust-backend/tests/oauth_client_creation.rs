use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::mcp_oauth_repository::{self, NewClient, NewAuthorizationCode, ExchangeError};

const CREATED_AT: &str = "2026-12-04T12:00:00.000Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let client = NewClient {
        id: "client-record",
        client_id: "fixture-client",
        client_secret_hash: "synthetic-hash",
        is_public: false,
        display_name: "Fixture client",
        principal_id: "principal:client:fixture",
        profile_id: "fixture-profile",
        owner_user_id: None,
        redirect_uris_json: "[\"https://example.invalid/callback\"]",
        allowed_scopes_json: "[\"mcp_worker.read\"]",
        created_at: CREATED_AT,
    };

    mcp_oauth_repository::create_client(&mut connection, &client)
        .await.expect("insert synthetic client");

    connection
}

fn code_fixture(created_at: &str) -> NewAuthorizationCode<'_> {

    NewAuthorizationCode {
        id: "code-record",
        code_hash: "synthetic-code-hash",
        client_id: "fixture-client",
        user_id: "fixture-user",
        principal_id: "principal:client:fixture",
        redirect_uri: "https://example.invalid/callback",
        resource: "https://example.invalid/mcp",
        scopes_json: "[\"mcp_worker.read\"]",
        code_challenge: "synthetic-challenge",
        expires_at: "2026-12-05T12:00:00.000Z",
        created_at,
    }
}

#[tokio::test]
async fn client_creation_preserves_identity_and_hashed_secret() {

    let mut connection = fixture_connection().await;
    let client = mcp_oauth_repository::find_client_by_client_id(
        &mut connection, "fixture-client",
    ).await.expect("read client").expect("client exists");

    assert_eq!(client.id, "client-record");
    assert_eq!(client.client_secret_hash, "synthetic-hash");
    assert_eq!(client.status, "active");
    assert_eq!(client.allowed_scopes, vec!["mcp_worker.read"]);
}

#[tokio::test]
async fn authorization_code_and_client_timestamp_commit_together() {

    let mut connection = fixture_connection().await;
    let code = code_fixture(CREATED_AT);

    let created = mcp_oauth_repository::create_authorization_code(&mut connection, &code)
        .await.expect("create authorized fixture");
    assert!(created);

    let stored = mcp_oauth_repository::find_auth_code_by_hash(
        &mut connection, code.code_hash,
    ).await.expect("read code").expect("code exists");
    assert_eq!(stored.code_challenge_method, "S256");
    assert!(stored.used_at.is_none());

    let authorized_at: Option<String> = sqlx::query_scalar(
        "SELECT last_authorized_at FROM mcp_oauth_clients WHERE client_id = 'fixture-client'",
    ).fetch_one(&mut connection).await.expect("read authorization timestamp");
    assert_eq!(authorized_at.as_deref(), Some(CREATED_AT));
}

#[tokio::test]
async fn duplicate_code_restores_prior_client_timestamp() {

    let mut connection = fixture_connection().await;
    let first = code_fixture(CREATED_AT);
    mcp_oauth_repository::create_authorization_code(&mut connection, &first)
        .await.expect("create original code");

    let duplicate = code_fixture("2026-12-04T13:00:00.000Z");
    let rejected = mcp_oauth_repository::create_authorization_code(&mut connection, &duplicate)
        .await;
    assert!(matches!(rejected, Err(ExchangeError::Database(_))));

    let authorized_at: Option<String> = sqlx::query_scalar(
        "SELECT last_authorized_at FROM mcp_oauth_clients WHERE client_id = 'fixture-client'",
    ).fetch_one(&mut connection).await.expect("read restored timestamp");
    assert_eq!(authorized_at.as_deref(), Some(CREATED_AT));
}

#[tokio::test]
async fn inactive_or_missing_client_cannot_receive_new_authorization_code() {

    let mut connection = fixture_connection().await;
    sqlx::query("UPDATE mcp_oauth_clients SET status = 'disabled' WHERE client_id = 'fixture-client'")
        .execute(&mut connection).await.expect("disable fixture client");

    let mut code = code_fixture(CREATED_AT);
    let disabled = mcp_oauth_repository::create_authorization_code(&mut connection, &code)
        .await.expect("reject disabled client");
    assert!(!disabled);

    code.client_id = "unknown-client";
    let absent = mcp_oauth_repository::create_authorization_code(&mut connection, &code)
        .await.expect("reject missing client");
    assert!(!absent);

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut connection).await.expect("count codes");
    assert_eq!(count, 0);
}
