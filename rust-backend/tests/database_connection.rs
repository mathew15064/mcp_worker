use std::fs;
use std::path::Path;
use std::os::unix::fs::{symlink, PermissionsExt};

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteConnectOptions;

use app::database::connection::{open_existing_fixture, ConnectionError, DatabaseState};

const FIXTURE_TIMESTAMP: &str = "2026-12-04T00:00:00.000Z";

fn private_directory() -> tempfile::TempDir {

    let directory = tempfile::tempdir().expect("create isolated fixture");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("restrict fixture directory");

    directory
}

async fn create_fixture(directory: &Path) -> SqliteConnection {

    let options = SqliteConnectOptions::new()
        .filename(directory.join("mcp_worker.sqlite"))
        .create_if_missing(true);

    SqliteConnection::connect_with(&options)
        .await.expect("create disposable database")
}

#[tokio::test]
async fn missing_database_is_not_created() {

    let directory = private_directory();
    let state = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;

    assert!(matches!(state, Ok(DatabaseState::Unconfigured)));
    assert!(!directory.path().join("mcp_worker.sqlite").exists());
}

#[tokio::test]
async fn refuses_legacy_filename_and_obsolete_bootstrap() {

    let directory = private_directory();
    fs::write(directory.path().join("bot_report.sqlite"), "legacy marker")
        .expect("write synthetic legacy marker");

    let legacy = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(legacy, Err(ConnectionError::LegacyMigrationRequired)));
    assert!(!directory.path().join("mcp_worker.sqlite").exists());

    fs::write(directory.path().join("bootstrap-config.json"), "{}")
        .expect("write synthetic bootstrap");

    let obsolete = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(obsolete, Err(ConnectionError::ObsoleteBootstrap)));
}

#[tokio::test]
async fn refuses_symlink_directory_and_database_and_sidecar() {

    let directory = private_directory();
    let target = private_directory();
    let link = target.path().join("linked-directory");
    symlink(directory.path(), &link).expect("link fixture directory");

    let linked_directory = open_existing_fixture(&link, FIXTURE_TIMESTAMP).await;
    assert!(matches!(linked_directory, Err(ConnectionError::InvalidDirectory)));

    let target_file = target.path().join("synthetic");
    fs::write(&target_file, "marker").expect("write marker");
    let database_path = directory.path().join("mcp_worker.sqlite");
    symlink(&target_file, &database_path).expect("link database fixture");

    let linked_database = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(linked_database, Err(ConnectionError::InvalidDatabaseFile)));

    fs::remove_file(&database_path).expect("remove fixture link");
    create_fixture(directory.path()).await.close().await.expect("close fixture");
    symlink(&target_file, directory.path().join("mcp_worker.sqlite-wal"))
        .expect("link sidecar fixture");

    let linked_sidecar = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(linked_sidecar, Err(ConnectionError::InvalidDatabaseFile)));
    assert_eq!(fs::read_to_string(target_file).expect("read marker"), "marker");
}

#[tokio::test]
async fn refuses_shared_directory_and_hardlinked_database() {

    let directory = private_directory();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755))
        .expect("make fixture directory shared");

    let shared = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(shared, Err(ConnectionError::InvalidDirectory)));

    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("restore private fixture directory");
    create_fixture(directory.path()).await.close().await.expect("close fixture");
    fs::hard_link(directory.path().join("mcp_worker.sqlite"), directory.path().join("copy"))
        .expect("create fixture hardlink");

    let hardlinked = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(hardlinked, Err(ConnectionError::InvalidDatabaseFile)));
}

#[tokio::test]
async fn file_backed_activation_preserves_data_and_connection_policy_after_reopen() {

    let directory = private_directory();
    let fixture = create_fixture(directory.path()).await;
    fixture.close().await.expect("close initial fixture");

    let DatabaseState::Ready(mut connection) = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP)
        .await.expect("activate disposable file") else {
        panic!("existing fixture must be ready");
    };

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut connection).await.expect("read journal mode");
    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut connection).await.expect("read foreign keys");
    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(&mut connection).await.expect("read synchronous");
    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&mut connection).await.expect("read busy timeout");

    assert_eq!(journal_mode, "wal");
    assert_eq!(foreign_keys, 1);
    assert_eq!(synchronous, 1);
    assert_eq!(busy_timeout, 5000);

    sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES (?, ?, ?)")
        .bind("fixture.marker").bind("preserved").bind(FIXTURE_TIMESTAMP)
        .execute(&mut connection).await.expect("write synthetic marker");
    connection.close().await.expect("close activated database");

    let DatabaseState::Ready(mut reopened) = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP)
        .await.expect("reopen fixture") else {
        panic!("existing fixture must remain ready");
    };

    let marker: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind("fixture.marker")
        .fetch_one(&mut reopened).await.expect("read marker");
    assert_eq!(marker, "preserved");
}

#[tokio::test]
async fn failed_file_backed_activation_preserves_original_legacy_data() {

    let directory = private_directory();
    let mut connection = create_fixture(directory.path()).await;

    sqlx::raw_sql(
        "CREATE TABLE users (id TEXT PRIMARY KEY);
         INSERT INTO users VALUES ('legacy-user');
         CREATE TABLE railway_schema_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);
         INSERT INTO railway_schema_versions VALUES ('2026-11-12-initial','2026-11-12T00:00:00Z');",
    ).execute(&mut connection).await.expect("create incompatible fixture");
    connection.close().await.expect("close fixture");

    let rejected = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(matches!(rejected, Err(ConnectionError::Activation(_))));

    let options = SqliteConnectOptions::new()
        .filename(directory.path().join("mcp_worker.sqlite"))
        .read_only(true)
        .create_if_missing(false);

    let mut reopened = SqliteConnection::connect_with(&options)
        .await.expect("reopen without writes");

    let user_id: String = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&mut reopened).await.expect("read original user");
    let original_ledger: String = sqlx::query_scalar("SELECT version FROM railway_schema_versions")
        .fetch_one(&mut reopened).await.expect("read original ledger");
    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
    ).fetch_one(&mut reopened).await.expect("inspect rollback");

    assert_eq!(user_id, "legacy-user");
    assert_eq!(original_ledger, "2026-11-12-initial");
    assert_eq!(table_count, 2);
}

#[tokio::test]
async fn corrupt_database_is_not_replaced() {

    let directory = private_directory();
    let database_path = directory.path().join("mcp_worker.sqlite");
    let marker = b"not a SQLite database";
    fs::write(&database_path, marker).expect("write corrupt fixture");

    let rejected = open_existing_fixture(directory.path(), FIXTURE_TIMESTAMP).await;
    assert!(rejected.is_err());
    assert_eq!(fs::read(database_path).expect("read original fixture"), marker);
}
