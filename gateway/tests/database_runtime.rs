use std::fs;
use std::os::unix::fs::PermissionsExt;

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteConnectOptions;

use app::database::{migrations, runtime::DatabaseRuntime};

const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";

fn private_directory() -> tempfile::TempDir {

    let directory = tempfile::tempdir().expect("create disposable directory");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("restrict directory");

    directory
}

#[tokio::test]
async fn unconfigured_and_degraded_states_never_expose_connection() {

    let directory = private_directory();

    let missing = DatabaseRuntime::initialize_fixture(directory.path(), FIXTURE_TIME).await;
    assert_eq!(missing.label(), "not-connected");
    assert!(missing.connection().is_none());

    fs::write(directory.path().join("mcp_worker.sqlite"), "corrupt fixture")
        .expect("write corrupt fixture");

    let degraded = DatabaseRuntime::initialize_fixture(directory.path(), FIXTURE_TIME).await;
    assert_eq!(degraded.label(), "degraded");
    assert!(degraded.connection().is_none());
}

#[tokio::test]
async fn valid_fixture_exposes_single_activated_connection() {

    let directory = private_directory();

    let options = SqliteConnectOptions::new()
        .filename(directory.path().join("mcp_worker.sqlite"))
        .create_if_missing(true);

    let initial = SqliteConnection::connect_with(&options)
        .await.expect("create disposable file");
    initial.close().await.expect("close initial file");

    let ready = DatabaseRuntime::initialize_fixture(directory.path(), FIXTURE_TIME).await;
    assert_eq!(ready.label(), "fixture-ready");

    let mut connection = ready.connection().expect("operational fixture").lock().await;
    let version: String = sqlx::query_scalar("SELECT version FROM schema_versions")
        .fetch_one(&mut *connection).await.expect("read activated ledger");

    assert_eq!(version, "2026-11-12-initial");
}

#[tokio::test]
async fn activated_file_fixture_does_not_automatically_grant_broker_startup() {

    let directory = private_directory();
    let options = SqliteConnectOptions::new()
        .filename(directory.path().join("mcp_worker.sqlite")).create_if_missing(true);
    let connection = stale_presence_database(&options).await;
    connection.close().await.expect("close initial fixture");

    let ready = DatabaseRuntime::initialize_fixture(directory.path(),FIXTURE_TIME).await;
    assert_eq!(ready.label(),"fixture-ready");
    assert!(app::worker_controller::WorkerEndpoint::new(ready).await.is_none(),
        "file activation alone cannot establish exclusive broker ownership");
    let mut connection = SqliteConnection::connect_with(&options).await.expect("reopen fixture");
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE status='online'")
        .fetch_one(&mut connection).await.expect("presence unchanged");
    assert_eq!(count,2,"refused startup never resets persisted presence");
}

#[tokio::test]
async fn test_connection_state_is_distinct_from_file_fixture() {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let runtime = DatabaseRuntime::for_tests(connection);
    assert_eq!(runtime.label(), "test-sqlite");
    assert!(runtime.connection().is_some());
}

async fn stale_presence_database(options: &SqliteConnectOptions) -> SqliteConnection {

    let mut connection = SqliteConnection::connect_with(options).await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate schema");
    sqlx::raw_sql("INSERT INTO workers (id,name,public_key,capabilities_json,enabled,status,last_seen_at,created_at,updated_at)
        VALUES ('stale-one','Fixture one','synthetic','[]',1,'online','2026-12-04T01:00:00Z','2026-12-04','2026-12-04'),
        ('stale-two','Fixture two','synthetic','[]',0,'online','2026-12-04T02:00:00Z','2026-12-04','2026-12-04'),
        ('already-offline','Fixture three','synthetic','[]',1,'offline',NULL,'2026-12-04','2026-12-04')")
        .execute(&mut connection).await.expect("seed stale fixture presence");

    connection
}

#[tokio::test]
async fn exclusive_broker_startup_reconciles_persisted_stale_presence_without_faking_heartbeat() {

    use app::worker_controller::WorkerEndpoint;
    let directory = private_directory();
    let options = SqliteConnectOptions::new().filename(directory.path().join("presence.sqlite")).create_if_missing(true);
    let connection = stale_presence_database(&options).await;
    connection.close().await.expect("close prior fixture");
    let connection = SqliteConnection::connect_with(&options).await.expect("reopen after prior broker loss");
    let endpoint = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("startup reconciliation");
    let mut connection = endpoint.database().connection().expect("fixture").lock().await;

    let records:Vec<(String,i64,String,Option<String>,String)> = sqlx::query_as("SELECT id,enabled,status,last_seen_at,updated_at FROM workers ORDER BY id")
        .fetch_all(&mut *connection).await.expect("reconciled presence");
    assert_eq!(records.len(),3);
    assert_eq!(records[0],("already-offline".into(),1,"offline".into(),None,"2026-12-04".into()));
    assert_eq!((&*records[1].0,records[1].1,&*records[1].2,records[1].3.as_deref()),("stale-one",1,"offline",Some("2026-12-04T01:00:00Z")));
    assert_eq!((&*records[2].0,records[2].1,&*records[2].2,records[2].3.as_deref()),("stale-two",0,"offline",Some("2026-12-04T02:00:00Z")));
    assert_ne!(records[1].4,"2026-12-04");
    assert_eq!(records[1].4,records[2].4);
    drop(connection);
    assert_eq!(endpoint.shutdown().await,Ok(()));
}

#[tokio::test]
async fn broker_startup_fails_closed_if_reconciliation_write_aborts_atomically() {

    use app::worker_controller::WorkerEndpoint;
    let directory = private_directory();
    let options = SqliteConnectOptions::new().filename(directory.path().join("presence.sqlite")).create_if_missing(true);
    let mut connection = stale_presence_database(&options).await;
    sqlx::raw_sql("CREATE TRIGGER reject_repair BEFORE UPDATE OF status ON workers WHEN OLD.id='stale-two'
        BEGIN SELECT RAISE(ABORT,'fixture reconciliation failure'); END;")
        .execute(&mut connection).await.expect("inject startup failure");
    assert!(WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.is_none());
    let mut connection = SqliteConnection::connect_with(&options).await.expect("verify persisted state");
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE status='online'")
        .fetch_one(&mut connection).await.expect("rollback verification");
    assert_eq!(count,2);
    assert!(WorkerEndpoint::new(DatabaseRuntime::Unconfigured).await.is_none());
}
