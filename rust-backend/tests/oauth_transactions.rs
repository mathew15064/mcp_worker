use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::mcp_oauth_repository::{
    self, CodeExchange, ExchangeError, NewRefreshToken, NewToken, RefreshRotation, TokenGrant,
};

const ISSUED_AT: &str = "2026-12-04T00:00:00.000Z";
const EXPIRES_AT: &str = "2026-12-05T00:00:00.000Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture");
    seed_fixture(&mut connection).await;

    connection
}

async fn seed_fixture(connection: &mut SqliteConnection) {

    migrations::migrate_schema(connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO mcp_oauth_authorization_codes
         (id,code_hash,client_id,user_id,principal_id,redirect_uri,resource,scopes_json,
          code_challenge,code_challenge_method,expires_at,created_at)
         VALUES ('code-id','synthetic-code-hash','client-a','env-admin','principal-a',
          'https://example.invalid/callback','https://example.invalid/mcp','[]',
          'synthetic-challenge','S256','2026-12-05','2026-12-04');
         INSERT INTO mcp_oauth_refresh_tokens
         (id,token_hash,token_family_id,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('old-refresh','old-refresh-hash','family-a','client-a','principal-a',
          'https://example.invalid/mcp','[]','2026-12-05','2026-12-04'),
          ('other-refresh','other-refresh-hash','family-a','client-b','principal-b',
          'https://example.invalid/mcp','[]','2026-12-05','2026-12-04');",
    ).execute(connection).await.expect("seed disposable grant fixtures");
}

fn grant(client_id: &str) -> TokenGrant<'_> {

    TokenGrant {
        client_id,
        principal_id: "principal-a",
        owner_user_id: None,
        resource: "https://example.invalid/mcp",
        scopes_json: "[]",
    }
}

fn exchange(client_id: &str) -> CodeExchange<'_> {

    CodeExchange {
        code_id: "code-id",
        grant: grant(client_id),
        access_token: NewToken {
            id: "access-id", token_hash: "access-hash", expires_at: EXPIRES_AT,
        },
        refresh_token: Some(NewRefreshToken {
            token: NewToken {
                id: "refresh-id", token_hash: "refresh-hash", expires_at: EXPIRES_AT,
            },
            token_family_id: "new-family",
        }),
        issued_at: ISSUED_AT,
    }
}

fn rotation(client_id: &str) -> RefreshRotation<'_> {

    RefreshRotation {
        current_token_hash: "old-refresh-hash",
        grant: grant(client_id),
        replacement: NewRefreshToken {
            token: NewToken {
                id: "replacement-id", token_hash: "replacement-hash", expires_at: EXPIRES_AT,
            },
            token_family_id: "family-a",
        },
        access_token: NewToken {
            id: "rotation-access-id", token_hash: "rotation-access-hash", expires_at: EXPIRES_AT,
        },
        issued_at: ISSUED_AT,
    }
}

#[tokio::test]
async fn code_exchange_is_client_scoped_and_one_time() {

    let mut connection = fixture_connection().await;
    let wrong_client = mcp_oauth_repository::consume_auth_code_and_issue_tokens(
        &mut connection, &exchange("client-b"),
    ).await;
    assert!(matches!(wrong_client, Err(ExchangeError::ConcurrentConsumption)));

    mcp_oauth_repository::consume_auth_code_and_issue_tokens(
        &mut connection, &exchange("client-a"),
    ).await.expect("consume grant once");

    let replay = mcp_oauth_repository::consume_auth_code_and_issue_tokens(
        &mut connection, &exchange("client-a"),
    ).await;
    assert!(matches!(replay, Err(ExchangeError::ConcurrentConsumption)));

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT used_at FROM mcp_oauth_authorization_codes WHERE id = 'code-id'",
    ).fetch_one(&mut connection).await.expect("read grant");
    let access_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens",
    ).fetch_one(&mut connection).await.expect("count issued access");
    let refresh_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE token_family_id = 'new-family'",
    ).fetch_one(&mut connection).await.expect("count issued refresh");

    assert_eq!(used_at.as_deref(), Some(ISSUED_AT));
    assert_eq!(access_count, 1);
    assert_eq!(refresh_count, 1);
}

#[tokio::test]
async fn access_only_code_exchange_does_not_issue_refresh() {

    let mut connection = fixture_connection().await;
    let mut request = exchange("client-a");
    request.refresh_token = None;

    mcp_oauth_repository::consume_auth_code_and_issue_tokens(&mut connection, &request)
        .await.expect("issue access only");

    let refresh_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens",
    ).fetch_one(&mut connection).await.expect("count original refresh tokens");

    assert_eq!(refresh_count, 2);
}

#[tokio::test]
async fn failed_refresh_insert_restores_code_and_removes_access_token() {

    let mut connection = fixture_connection().await;
    let mut request = exchange("client-a");
    request.refresh_token.as_mut().expect("fixture refresh").token.token_hash = "old-refresh-hash";

    let failed = mcp_oauth_repository::consume_auth_code_and_issue_tokens(&mut connection, &request)
        .await;
    assert!(matches!(failed, Err(ExchangeError::Database(_))));

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT used_at FROM mcp_oauth_authorization_codes WHERE id = 'code-id'",
    ).fetch_one(&mut connection).await.expect("read unconsumed grant");
    let access_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_access_tokens")
        .fetch_one(&mut connection).await.expect("count access tokens");

    assert!(used_at.is_none());
    assert_eq!(access_count, 0);

    mcp_oauth_repository::consume_auth_code_and_issue_tokens(&mut connection, &exchange("client-a"))
        .await.expect("grant remains usable after rollback");
}

#[tokio::test]
async fn refresh_rotation_is_client_and_family_scoped_and_one_time() {

    let mut connection = fixture_connection().await;
    let wrong_client = mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &rotation("client-b"),
    ).await;
    assert!(matches!(wrong_client, Err(ExchangeError::ConcurrentRefreshRotation)));

    let mut wrong_family = rotation("client-a");
    wrong_family.replacement.token_family_id = "unrelated-family";
    let denied = mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &wrong_family,
    ).await;
    assert!(matches!(denied, Err(ExchangeError::ConcurrentRefreshRotation)));

    mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &rotation("client-a"),
    ).await.expect("rotate once");

    let replay = mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &rotation("client-a"),
    ).await;
    assert!(matches!(replay, Err(ExchangeError::ConcurrentRefreshRotation)));

    let original: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT revoked_at, replaced_by_hash FROM mcp_oauth_refresh_tokens WHERE id = 'old-refresh'",
    ).fetch_one(&mut connection).await.expect("read rotated token");
    assert_eq!(original, (Some(ISSUED_AT.into()), Some("replacement-hash".into())));

    let affected = mcp_oauth_repository::revoke_token_family(
        &mut connection, "client-a", "family-a", ISSUED_AT,
    ).await.expect("revoke compromised refresh family");
    assert_eq!(affected, 1);

    let unrelated: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id = 'other-refresh'",
    ).fetch_one(&mut connection).await.expect("read other client");
    assert!(unrelated.is_none());
}

#[tokio::test]
async fn rotation_rolls_back_replacement_and_old_token_when_access_insert_fails() {

    let mut connection = fixture_connection().await;
    mcp_oauth_repository::consume_auth_code_and_issue_tokens(
        &mut connection, &exchange("client-a"),
    ).await.expect("seed conflicting access token");

    let mut request = rotation("client-a");
    request.access_token.token_hash = "access-hash";
    let failed = mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &request,
    ).await;
    assert!(matches!(failed, Err(ExchangeError::Database(_))));

    let original: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT revoked_at, replaced_by_hash FROM mcp_oauth_refresh_tokens WHERE id = 'old-refresh'",
    ).fetch_one(&mut connection).await.expect("read restored refresh");
    let replacement_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE id = 'replacement-id'",
    ).fetch_one(&mut connection).await.expect("count rolled back replacement");

    assert_eq!(original, (None, None));
    assert_eq!(replacement_count, 0);

    mcp_oauth_repository::rotate_refresh_token_and_issue_access(
        &mut connection, &rotation("client-a"),
    ).await.expect("old token remains usable after rollback");
}

async fn file_fixture() -> (tempfile::TempDir, SqliteConnection, SqliteConnection) {

    let directory = tempfile::tempdir().expect("create temporary database directory");

    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(directory.path().join("oauth-fixture.sqlite"))
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let mut first_connection = SqliteConnection::connect_with(&options)
        .await.expect("open first fixture connection");
    seed_fixture(&mut first_connection).await;

    let second_connection = SqliteConnection::connect_with(&options)
        .await.expect("open second fixture connection");

    (directory, first_connection, second_connection)
}

#[tokio::test]
async fn concurrent_code_exchange_commits_exactly_once() {

    let (_directory, mut first_connection, mut second_connection) = file_fixture().await;

    let first_exchange = exchange("client-a");
    let mut second_exchange = exchange("client-a");
    second_exchange.access_token.id = "second-access-id";
    second_exchange.access_token.token_hash = "second-access-hash";
    second_exchange.refresh_token = None;

    let (first_result, second_result) = tokio::join!(
        mcp_oauth_repository::consume_auth_code_and_issue_tokens(
            &mut first_connection, &first_exchange,
        ),
        mcp_oauth_repository::consume_auth_code_and_issue_tokens(
            &mut second_connection, &second_exchange,
        ),
    );

    assert!(matches!((&first_result, &second_result),
        (Ok(()), Err(ExchangeError::ConcurrentConsumption))
        | (Err(ExchangeError::ConcurrentConsumption), Ok(()))));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_access_tokens")
        .fetch_one(&mut first_connection).await.expect("count committed tokens");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn concurrent_refresh_rotation_commits_exactly_once() {

    let (_directory, mut first_connection, mut second_connection) = file_fixture().await;

    let first_rotation = rotation("client-a");
    let mut second_rotation = rotation("client-a");
    second_rotation.replacement.token.id = "second-refresh-id";
    second_rotation.replacement.token.token_hash = "second-refresh-hash";
    second_rotation.access_token.id = "second-access-id";
    second_rotation.access_token.token_hash = "second-access-hash";

    let (first_result, second_result) = tokio::join!(
        mcp_oauth_repository::rotate_refresh_token_and_issue_access(
            &mut first_connection, &first_rotation,
        ),
        mcp_oauth_repository::rotate_refresh_token_and_issue_access(
            &mut second_connection, &second_rotation,
        ),
    );

    assert!(matches!((&first_result, &second_result),
        (Ok(()), Err(ExchangeError::ConcurrentRefreshRotation))
        | (Err(ExchangeError::ConcurrentRefreshRotation), Ok(()))));

    let access_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_access_tokens")
        .fetch_one(&mut first_connection).await.expect("count committed access tokens");
    let refresh_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE client_id = 'client-a' AND revoked_at IS NULL",
    ).fetch_one(&mut first_connection).await.expect("count active refresh tokens");
    assert_eq!(access_count, 1);
    assert_eq!(refresh_count, 1);
}
