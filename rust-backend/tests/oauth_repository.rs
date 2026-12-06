use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::mcp_oauth_repository::{self, TokenRevocation};

const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO mcp_oauth_access_tokens
         (id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('access-id','synthetic-access-hash','client-b','principal-b',
                 'https://example.invalid/mcp','[]','2026-12-05','2026-12-04');
         INSERT INTO mcp_oauth_refresh_tokens
         (id,token_hash,token_family_id,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('refresh-id','synthetic-refresh-hash','family-b','client-b','principal-b',
                 'https://example.invalid/mcp','[]','2026-12-05','2026-12-04');",
    ).execute(&mut connection).await.expect("create synthetic tokens");

    connection
}

#[tokio::test]
async fn access_token_revocation_is_client_scoped_and_idempotent() {

    let mut connection = fixture_connection().await;

    let wrong_client = TokenRevocation {
        token_hash: "synthetic-access-hash",
        authenticated_client_id: "client-a",
        revoked_at: FIXTURE_TIME,
    };

    let denied = mcp_oauth_repository::revoke_access_token_for_client(&mut connection, &wrong_client)
        .await.expect("execute scoped revocation");
    assert_eq!(denied, 0);

    let before: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id = 'access-id'",
    ).fetch_one(&mut connection).await.expect("read token");
    assert_eq!(before, None);

    let owner = TokenRevocation {
        token_hash: "synthetic-access-hash",
        authenticated_client_id: "client-b",
        revoked_at: FIXTURE_TIME,
    };

    let revoked = mcp_oauth_repository::revoke_access_token_for_client(&mut connection, &owner)
        .await.expect("revoke owned token");
    assert_eq!(revoked, 1);

    let repeated = TokenRevocation {
        revoked_at: "2026-12-05T00:00:00.000Z",
        ..owner
    };
    let already_revoked = mcp_oauth_repository::revoke_access_token_for_client(&mut connection, &repeated)
        .await.expect("repeat revocation");
    assert_eq!(already_revoked, 0);

    let stored: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id = 'access-id'",
    ).fetch_one(&mut connection).await.expect("read token");
    assert_eq!(stored.as_deref(), Some(FIXTURE_TIME));
}

#[tokio::test]
async fn refresh_token_revocation_is_client_scoped_and_idempotent() {

    let mut connection = fixture_connection().await;

    let wrong_client = TokenRevocation {
        token_hash: "synthetic-refresh-hash",
        authenticated_client_id: "client-a",
        revoked_at: FIXTURE_TIME,
    };
    let denied = mcp_oauth_repository::revoke_refresh_token_for_client(&mut connection, &wrong_client)
        .await.expect("execute scoped revocation");
    assert_eq!(denied, 0);

    let owner = TokenRevocation {
        token_hash: "synthetic-refresh-hash",
        authenticated_client_id: "client-b",
        revoked_at: FIXTURE_TIME,
    };
    let revoked = mcp_oauth_repository::revoke_refresh_token_for_client(&mut connection, &owner)
        .await.expect("revoke owned token");
    assert_eq!(revoked, 1);

    let repeated = mcp_oauth_repository::revoke_refresh_token_for_client(&mut connection, &owner)
        .await.expect("repeat revocation");
    assert_eq!(repeated, 0);

    let stored: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id = 'refresh-id'",
    ).fetch_one(&mut connection).await.expect("read token");
    assert_eq!(stored.as_deref(), Some(FIXTURE_TIME));
}

#[tokio::test]
async fn owner_revocation_preserves_other_users_of_shared_public_client() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','2026-12-04','2026-12-04'),
                ('owner-b','fixture-b','synthetic','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('legacy-client-id','legacy-client','synthetic','Legacy','principal-a',
                 'profile-a','owner-a','[]','[]','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_access_tokens
         (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
         VALUES ('public-a','hash-public-a','shared-public','principal-a','owner-a','resource','[]','2026-12-05','2026-12-04'),
                ('public-b','hash-public-b','shared-public','principal-b','owner-b','resource','[]','2026-12-05','2026-12-04'),
                ('legacy-a','hash-legacy-a','legacy-client','principal-a',NULL,'resource','[]','2026-12-05','2026-12-04');
         INSERT INTO mcp_oauth_refresh_tokens
         (id,token_hash,token_family_id,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
         VALUES ('refresh-a','hash-refresh-a','family-a','shared-public','principal-a','owner-a','resource','[]','2026-12-05','2026-12-04'),
                ('refresh-b','hash-refresh-b','family-b','shared-public','principal-b','owner-b','resource','[]','2026-12-05','2026-12-04'),
                ('refresh-legacy','hash-refresh-legacy','family-legacy','legacy-client','principal-a',NULL,'resource','[]','2026-12-05','2026-12-04');",
    ).execute(&mut connection).await.expect("seed owner fixtures");

    let missing = mcp_oauth_repository::revoke_all_tokens_by_owner(
        &mut connection, "", FIXTURE_TIME,
    ).await.expect("empty owner does not revoke");
    assert_eq!(missing.access_revoked, 0);
    assert_eq!(missing.refresh_revoked, 0);

    let revoked = mcp_oauth_repository::revoke_all_tokens_by_owner(
        &mut connection, "owner-a", FIXTURE_TIME,
    ).await.expect("revoke only selected owner");
    assert_eq!(revoked.access_revoked, 2);
    assert_eq!(revoked.refresh_revoked, 2);

    let other_access: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id = 'public-b'",
    ).fetch_one(&mut connection).await.expect("read other owner");
    let other_refresh: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id = 'refresh-b'",
    ).fetch_one(&mut connection).await.expect("read other owner refresh");
    assert!(other_access.is_none());
    assert!(other_refresh.is_none());

    let repeated = mcp_oauth_repository::revoke_all_tokens_by_owner(
        &mut connection, "owner-a", FIXTURE_TIME,
    ).await.expect("idempotent owner revoke");
    assert_eq!(repeated.access_revoked, 0);
    assert_eq!(repeated.refresh_revoked, 0);
}

#[tokio::test]
async fn owner_revocation_rolls_back_access_update_when_refresh_update_fails() {

    let mut connection = fixture_connection().await;
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','2026-12-04','2026-12-04');
         UPDATE mcp_oauth_access_tokens SET owner_user_id = 'owner-a';
         UPDATE mcp_oauth_refresh_tokens SET owner_user_id = 'owner-a';
         CREATE TRIGGER fixture_reject_refresh BEFORE UPDATE OF revoked_at ON mcp_oauth_refresh_tokens
         BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
    ).execute(&mut connection).await.expect("seed rollback fixture");

    let rejected = mcp_oauth_repository::revoke_all_tokens_by_owner(
        &mut connection, "owner-a", FIXTURE_TIME,
    ).await;
    assert!(matches!(rejected, Err(mcp_oauth_repository::ExchangeError::Database(_))));

    let access: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id = 'access-id'",
    ).fetch_one(&mut connection).await.expect("read restored access");
    let refresh: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id = 'refresh-id'",
    ).fetch_one(&mut connection).await.expect("read restored refresh");
    assert!(access.is_none());
    assert!(refresh.is_none());
}
