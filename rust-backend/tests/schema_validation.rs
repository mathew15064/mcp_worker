use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations::migrate_schema;
use app::database::schema_validation::{validate_schema, SchemaError};

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");

    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut connection)
        .await.expect("enable foreign keys");

    connection
}

#[tokio::test]
async fn canonical_and_additive_schema_are_accepted() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");
    validate_schema(&mut connection).await.expect("validate canonical schema");

    sqlx::raw_sql(
        "CREATE TABLE legacy_preserved (id TEXT PRIMARY KEY);
         ALTER TABLE users ADD COLUMN legacy_note TEXT;
         CREATE INDEX idx_legacy_note ON users(legacy_note);",
    ).execute(&mut connection).await.expect("create additive schema");

    validate_schema(&mut connection).await.expect("accept additive schema");
}

#[tokio::test]
async fn missing_named_index_is_rejected() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    sqlx::query("DROP INDEX idx_mcp_access_tokens_client")
        .execute(&mut connection)
        .await.expect("remove required index");

    let validation = validate_schema(&mut connection).await;

    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "mcp_oauth_access_tokens" && detail.contains("index")));
}

#[tokio::test]
async fn partial_legacy_table_is_rejected() {

    let mut connection = fixture_connection().await;

    sqlx::query("CREATE TABLE users (id TEXT PRIMARY KEY)")
        .execute(&mut connection)
        .await.expect("create incomplete legacy table");
    migrate_schema(&mut connection).await.expect("run additive migration");

    let validation = validate_schema(&mut connection).await;

    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "users" && detail.contains("column")));
}

#[tokio::test]
async fn missing_ownership_foreign_key_is_rejected() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "CREATE TABLE mcp_oauth_clients (
            id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL UNIQUE,
            client_secret_hash TEXT NOT NULL,
            is_public INTEGER NOT NULL DEFAULT 0 CHECK(is_public IN (0, 1)),
            display_name TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            profile_id TEXT NOT NULL,
            owner_user_id TEXT,
            redirect_uris_json TEXT NOT NULL,
            allowed_scopes_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled', 'revoked')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_authorized_at TEXT
        );",
    ).execute(&mut connection).await.expect("create table without ownership FK");
    migrate_schema(&mut connection).await.expect("run additive migration");

    let validation = validate_schema(&mut connection).await;

    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "mcp_oauth_clients" && detail == "foreign key"));
}

#[tokio::test]
async fn orphaned_ownership_reference_is_rejected() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    sqlx::raw_sql(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('orphan','orphan-client','hashed','Orphan','principal:orphan',
                 'profile:orphan','missing-user','[]','[]','2026-01-01','2026-01-01');
         PRAGMA foreign_keys = ON;",
    ).execute(&mut connection).await.expect("create orphaned fixture");

    let validation = validate_schema(&mut connection).await;

    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "database" && detail == "orphaned foreign key row"));
}

#[tokio::test]
async fn disabled_foreign_keys_are_rejected() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut connection)
        .await.expect("disable foreign keys");

    let validation = validate_schema(&mut connection).await;

    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "database" && detail == "foreign_keys disabled"));
}

#[tokio::test]
async fn incorrect_owner_index_predicate_is_rejected() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    sqlx::raw_sql(
        "DROP INDEX idx_workers_owner_name_nocase;
         CREATE UNIQUE INDEX idx_workers_owner_name_nocase
         ON workers(owner_user_id, name COLLATE NOCASE)
         WHERE owner_user_id IS NULL;",
    ).execute(&mut connection).await.expect("replace fixture index");

    let validation = validate_schema(&mut connection).await;
    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "workers" && detail.contains("index")));
}

#[tokio::test]
async fn partial_index_cannot_replace_required_full_index() {

    let mut connection = fixture_connection().await;
    migrate_schema(&mut connection).await.expect("migrate schema");

    sqlx::raw_sql(
        "DROP INDEX idx_mcp_access_tokens_client;
         CREATE INDEX idx_mcp_access_tokens_client
         ON mcp_oauth_access_tokens(client_id) WHERE revoked_at IS NULL;",
    ).execute(&mut connection).await.expect("replace fixture index");

    let validation = validate_schema(&mut connection).await;
    assert!(matches!(validation, Err(SchemaError::Incompatible { table, detail })
        if table == "mcp_oauth_access_tokens" && detail.contains("index")));
}
