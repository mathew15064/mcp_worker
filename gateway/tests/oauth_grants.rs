use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::mcp_oauth_repository;

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,status,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','active','2026-12-04','2026-12-04'),
                ('owner-b','fixture-b','synthetic','disabled','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-row','client-a','synthetic','Fixture','principal-a','profile-a',
                 'owner-a','[\"https://example.invalid/callback\"]','[\"mcp_worker.read\",7]','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_authorization_codes
         (id,code_hash,client_id,user_id,principal_id,redirect_uri,resource,scopes_json,
          code_challenge,code_challenge_method,expires_at,created_at)
         VALUES ('code-row','code-hash','client-a','owner-a','principal-a',
                 'https://example.invalid/callback','https://example.invalid/mcp',
                 '[\"mcp_worker.read\",null]','fixture-challenge','S256','2026-12-05','2026-12-04');
         INSERT INTO mcp_oauth_access_tokens
         (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
         VALUES ('access-a','access-hash','client-a','principal-b','owner-b','resource','[\"mcp_worker.read\"]','2026-12-05','2026-12-04'),
                ('legacy-a','legacy-hash','client-a','principal-a',NULL,'resource','bad-json','2026-12-05','2026-12-04'),
                ('orphan','orphan-hash','missing-client','principal-a',NULL,'resource','[]','2026-12-05','2026-12-04');
         INSERT INTO mcp_oauth_refresh_tokens
         (id,token_hash,token_family_id,client_id,principal_id,owner_user_id,resource,scopes_json,
          expires_at,created_at,revoked_at,replaced_by_hash)
         VALUES ('refresh-a','refresh-hash','family-a','client-a','principal-b','owner-b',
                 'resource','[]','2026-12-05','2026-12-04','2026-12-04','replacement-hash');",
    ).execute(&mut connection).await.expect("seed synthetic grant fixtures");

    connection
}

#[tokio::test]
async fn client_lookup_distinguishes_record_id_and_client_id() {

    let mut connection = fixture_connection().await;
    let client = mcp_oauth_repository::find_client_by_client_id(&mut connection, "client-a")
        .await.expect("read client").expect("client exists");

    assert_eq!(client.id, "client-row");
    assert_eq!(client.owner_user_status.as_deref(), Some("active"));
    assert_eq!(client.allowed_scopes, vec!["mcp_worker.read"]);
    assert_eq!(client.redirect_uris, vec!["https://example.invalid/callback"]);

    let wrong_id = mcp_oauth_repository::find_client_by_client_id(&mut connection, "client-row")
        .await.expect("read database ID as client ID");
    assert!(wrong_id.is_none());
}

#[tokio::test]
async fn code_lookup_preserves_original_grant_and_filters_non_string_scopes() {

    let mut connection = fixture_connection().await;
    let code = mcp_oauth_repository::find_auth_code_by_hash(&mut connection, "code-hash")
        .await.expect("read code").expect("code exists");

    assert_eq!(code.id, "code-row");
    assert_eq!(code.user_id, "owner-a");
    assert_eq!(code.code_challenge_method, "S256");
    assert_eq!(code.scopes, vec!["mcp_worker.read"]);
    assert!(code.used_at.is_none());
}

#[tokio::test]
async fn access_grant_uses_explicit_owner_before_legacy_client_owner() {

    let mut connection = fixture_connection().await;
    let access = mcp_oauth_repository::find_access_token_by_hash(&mut connection, "access-hash")
        .await.expect("read access grant").expect("grant exists");

    assert_eq!(access.owner_user_id.as_deref(), Some("owner-b"));
    assert_eq!(access.owner_user_status.as_deref(), Some("disabled"));

    let legacy = mcp_oauth_repository::find_access_token_by_hash(&mut connection, "legacy-hash")
        .await.expect("read legacy grant").expect("grant exists");
    assert_eq!(legacy.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(legacy.owner_user_status.as_deref(), Some("active"));
    assert!(legacy.scopes.is_empty());

    let missing_client = mcp_oauth_repository::find_access_token_by_hash(&mut connection, "orphan-hash")
        .await.expect("read grant with missing client");
    assert!(missing_client.is_none());
}

#[tokio::test]
async fn refresh_lookup_exposes_reuse_and_current_owner_state() {

    let mut connection = fixture_connection().await;
    let refresh = mcp_oauth_repository::find_refresh_token_by_hash(&mut connection, "refresh-hash")
        .await.expect("read refresh grant").expect("grant exists");

    assert_eq!(refresh.token_family_id, "family-a");
    assert_eq!(refresh.replaced_by_hash.as_deref(), Some("replacement-hash"));
    assert_eq!(refresh.owner_user_status.as_deref(), Some("disabled"));
    assert!(refresh.revoked_at.is_some());

    sqlx::query("UPDATE mcp_oauth_clients SET status = 'disabled' WHERE client_id = 'client-a'")
        .execute(&mut connection).await.expect("disable client fixture");

    let disabled = mcp_oauth_repository::find_refresh_token_by_hash(&mut connection, "refresh-hash")
        .await.expect("read updated refresh").expect("grant exists");
    assert_eq!(disabled.client_status, "disabled");
}

#[tokio::test]
async fn record_usage_updates_only_the_selected_token() {

    let mut connection = fixture_connection().await;
    let affected = mcp_oauth_repository::record_access_token_usage(
        &mut connection, "access-a", "2026-12-04T12:00:00Z",
    ).await.expect("record access usage");

    assert_eq!(affected, 1);
    let selected: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE id = 'access-a'",
    ).fetch_one(&mut connection).await.expect("read selected token");
    let other: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE id = 'legacy-a'",
    ).fetch_one(&mut connection).await.expect("read unrelated token");

    assert_eq!(selected.as_deref(), Some("2026-12-04T12:00:00Z"));
    assert!(other.is_none());
}
