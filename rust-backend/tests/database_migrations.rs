use serde::Deserialize;
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations::{migrate_schema, MigrationError};

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct SchemaObject {
    #[serde(rename = "type")]
    object_type: String,
    name: String,
    tbl_name: String,
    sql: String,
}

#[derive(Deserialize)]
struct BaselineContracts {
    schema: Vec<SchemaObject>,
}

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");

    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut connection)
        .await.expect("enable foreign keys");

    connection
}

#[tokio::test]
async fn fresh_schema_matches_node_fixture_and_can_restart() {

    let mut connection = fixture_connection().await;
    let fixture: BaselineContracts = serde_json::from_str(
        include_str!("fixtures/baseline-contracts.json"),
    ).expect("parse Node fixture");

    migrate_schema(&mut connection).await.expect("fresh migration");
    migrate_schema(&mut connection).await.expect("repeat migration");

    let rows = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type,name",
    )
    .fetch_all(&mut connection)
    .await.expect("inspect migrated schema");

    let mut actual_schema = Vec::new();
    for (object_type, name, tbl_name, sql) in rows {
        actual_schema.push(SchemaObject { object_type, name, tbl_name, sql });
    }

    assert_eq!(actual_schema.len(), 40);
    assert_eq!(actual_schema, fixture.schema);
}

#[tokio::test]
async fn legacy_worker_row_and_unknown_table_survive() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "CREATE TABLE workers (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
            capabilities_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'offline', last_seen_at TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX idx_workers_name_nocase ON workers(name COLLATE NOCASE);
        INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at)
            VALUES ('legacy-1','Worker','key','[]','2026-01-01','2026-01-01');
        CREATE TABLE legacy_preserved (id TEXT PRIMARY KEY);
        INSERT INTO legacy_preserved VALUES ('preserved');",
    ).execute(&mut connection).await.expect("create legacy fixture");

    migrate_schema(&mut connection).await.expect("legacy migration");
    migrate_schema(&mut connection).await.expect("repeat migration");

    let stored: (String, Option<String>, String) = sqlx::query_as(
        "SELECT name, owner_user_id, execution_mode FROM workers WHERE id = ?",
    )
    .bind("legacy-1")
    .fetch_one(&mut connection)
    .await.expect("read legacy worker");

    assert_eq!(stored, ("Worker".into(), None, "legacy".into()));

    let preserved: String = sqlx::query_scalar("SELECT id FROM legacy_preserved")
        .fetch_one(&mut connection).await.expect("read unknown legacy table");
    assert_eq!(preserved, "preserved");

    let old_index_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'idx_workers_name_nocase'",
    ).fetch_one(&mut connection).await.expect("inspect legacy index");

    assert_eq!(old_index_count, 0);
}

#[tokio::test]
async fn owner_scoped_names_enforce_case_insensitive_uniqueness() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    let insert = "INSERT INTO workers
        (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at)
        VALUES (?, ?, 'synthetic-key', '[]', ?, '2026-01-01', '2026-01-01')";

    for (worker_id, worker_name, owner_id) in [
        ("admin-1", "Worker", None),
        ("personal-1", "Worker", Some("owner-1")),
        ("personal-2", "worker", Some("owner-2")),
    ] {
        sqlx::query(insert).bind(worker_id).bind(worker_name).bind(owner_id)
            .execute(&mut connection).await.expect("insert distinct ownership scope");
    }

    for (worker_id, owner_id) in [("admin-2", None), ("personal-3", Some("owner-1"))] {
        let duplicate = sqlx::query(insert).bind(worker_id).bind("WORKER").bind(owner_id)
            .execute(&mut connection).await;
        assert!(duplicate.is_err());
    }
}

#[tokio::test]
async fn failed_migration_rolls_back_prior_schema_changes() {

    let mut connection = fixture_connection().await;

    // Duplicate legacy names make the new owner-scoped unique index fail.
    sqlx::raw_sql(
        "CREATE TABLE workers (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
            capabilities_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'offline', last_seen_at TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at)
            VALUES ('legacy-1','Worker','key','[]','2026-01-01','2026-01-01'),
                   ('legacy-2','worker','key','[]','2026-01-01','2026-01-01');",
    ).execute(&mut connection).await.expect("create conflicting fixture");

    let migration = migrate_schema(&mut connection).await;
    assert!(matches!(migration, Err(MigrationError::Database(_))));

    let worker_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers")
        .fetch_one(&mut connection).await.expect("read original rows");
    assert_eq!(worker_count, 2);

    let added_column_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('workers') WHERE name = 'owner_user_id'",
    ).fetch_one(&mut connection).await.expect("inspect rollback");
    assert_eq!(added_column_count, 0);

    let new_table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'users'",
    ).fetch_one(&mut connection).await.expect("inspect rollback");
    assert_eq!(new_table_count, 0);
}

#[tokio::test]
async fn disabled_foreign_keys_reject_migration() {

    let mut connection = fixture_connection().await;
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut connection).await.expect("disable foreign keys on fixture");

    let migration = migrate_schema(&mut connection).await;
    assert!(matches!(migration, Err(MigrationError::ForeignKeysDisabled)));

    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
    ).fetch_one(&mut connection).await.expect("inspect unchanged fixture");
    assert_eq!(table_count, 0);
}
