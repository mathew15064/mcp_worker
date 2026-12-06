use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::activation::{activate_schema, ActivationError};
use app::database::migrations::migrate_schema;

const FIXTURE_TIMESTAMP: &str = "2026-12-04T00:00:00Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");

    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut connection)
        .await.expect("enable foreign keys");

    connection
}

#[tokio::test]
async fn fresh_activation_creates_single_ledger_row_and_preserves_timestamp() {

    let mut connection = fixture_connection().await;
    activate_schema(&mut connection, FIXTURE_TIMESTAMP)
        .await.expect("activate fresh fixture");
    activate_schema(&mut connection, "2026-12-05T00:00:00Z")
        .await.expect("repeat activation");

    let versions: Vec<(String, String)> = sqlx::query_as(
        "SELECT version, applied_at FROM schema_versions",
    ).fetch_all(&mut connection).await.expect("read ledger");

    assert_eq!(versions, vec![("2026-11-12-initial".into(), FIXTURE_TIMESTAMP.into())]);
}

#[tokio::test]
async fn legacy_ledger_is_renamed_and_existing_rows_preserved() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "CREATE TABLE railway_schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         INSERT INTO railway_schema_versions VALUES ('2026-11-12-initial','2026-11-12T00:00:00Z');
         INSERT INTO system_settings (key,value,updated_at)
         VALUES ('recovery.marker','preserved','2026-11-12T00:00:00Z');",
    ).execute(&mut connection).await.expect("create legacy fixture");

    activate_schema(&mut connection, FIXTURE_TIMESTAMP)
        .await.expect("activate legacy fixture");

    let version: (String, String) = sqlx::query_as(
        "SELECT version, applied_at FROM schema_versions",
    ).fetch_one(&mut connection).await.expect("read renamed ledger");
    assert_eq!(version, ("2026-11-12-initial".into(), "2026-11-12T00:00:00Z".into()));

    let marker: String = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'recovery.marker'",
    ).fetch_one(&mut connection).await.expect("read marker");
    assert_eq!(marker, "preserved");

    let old_ledger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'railway_schema_versions'",
    ).fetch_one(&mut connection).await.expect("inspect old ledger");
    assert_eq!(old_ledger_count, 0);
}

#[tokio::test]
async fn ambiguous_ledgers_are_rejected_without_modification() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "CREATE TABLE railway_schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         CREATE TABLE schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         INSERT INTO railway_schema_versions VALUES ('2026-11-12-initial','2026-11-12T00:00:00Z');
         INSERT INTO schema_versions VALUES ('2026-11-12-initial','2026-11-13T00:00:00Z');",
    ).execute(&mut connection).await.expect("create ambiguous ledger fixture");

    let activation = activate_schema(&mut connection, FIXTURE_TIMESTAMP).await;
    assert!(matches!(activation, Err(ActivationError::UnsupportedLedger)));

    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
    ).fetch_one(&mut connection).await.expect("inspect original tables");
    assert_eq!(table_count, 2);
}

#[tokio::test]
async fn unsupported_legacy_version_rolls_back_ledger_rename() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "CREATE TABLE railway_schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         INSERT INTO railway_schema_versions VALUES ('unsupported-version','2026-11-12T00:00:00Z');",
    ).execute(&mut connection).await.expect("create unsupported version fixture");

    let activation = activate_schema(&mut connection, FIXTURE_TIMESTAMP).await;
    assert!(matches!(activation, Err(ActivationError::UnsupportedLedger)));

    let version: String = sqlx::query_scalar("SELECT version FROM railway_schema_versions")
        .fetch_one(&mut connection).await.expect("read original ledger");
    assert_eq!(version, "unsupported-version");

    let new_ledger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'schema_versions'",
    ).fetch_one(&mut connection).await.expect("inspect rename rollback");
    assert_eq!(new_ledger_count, 0);
}

#[tokio::test]
async fn schema_validation_failure_rolls_back_ledger_and_additive_changes() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "CREATE TABLE users (id TEXT PRIMARY KEY);
         INSERT INTO users VALUES ('preserved-user');
         CREATE TABLE railway_schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         INSERT INTO railway_schema_versions VALUES ('2026-11-12-initial','2026-11-12T00:00:00Z');",
    ).execute(&mut connection).await.expect("create incomplete schema fixture");

    let activation = activate_schema(&mut connection, FIXTURE_TIMESTAMP).await;
    assert!(matches!(activation, Err(ActivationError::Schema(_))));

    let user_id: String = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&mut connection).await.expect("read original user");
    assert_eq!(user_id, "preserved-user");

    let column_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('users')")
        .fetch_one(&mut connection).await.expect("inspect original columns");
    assert_eq!(column_count, 1);

    let version: String = sqlx::query_scalar("SELECT version FROM railway_schema_versions")
        .fetch_one(&mut connection).await.expect("read original ledger");
    assert_eq!(version, "2026-11-12-initial");

    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
    ).fetch_one(&mut connection).await.expect("inspect rollback");
    assert_eq!(table_count, 2);
}
