use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection, Sqlite};
use laravel::db::sqlx::Transaction;

const BASELINE_SCHEMA: &str = include_str!("schema.sql");

// Fixed migration definitions from Node baseline 702d72b.
// No identifier or SQL fragment comes from request input.
struct ColumnMigration {
    table: &'static str,
    column: &'static str,
    statement: &'static str,
}

const COLUMN_MIGRATIONS: &[ColumnMigration] = &[
    ColumnMigration {
        table: "users",
        column: "email",
        statement: "ALTER TABLE users ADD COLUMN email TEXT",
    },
    ColumnMigration {
        table: "users",
        column: "display_name",
        statement: "ALTER TABLE users ADD COLUMN display_name TEXT",
    },
    ColumnMigration {
        table: "users",
        column: "status",
        statement: "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
    },
    ColumnMigration {
        table: "users",
        column: "principal_id",
        statement: "ALTER TABLE users ADD COLUMN principal_id TEXT",
    },
    ColumnMigration {
        table: "users",
        column: "profile_id",
        statement: "ALTER TABLE users ADD COLUMN profile_id TEXT",
    },
    ColumnMigration {
        table: "users",
        column: "session_version",
        statement: "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1",
    },
    ColumnMigration {
        table: "users",
        column: "last_login_at",
        statement: "ALTER TABLE users ADD COLUMN last_login_at TEXT",
    },
    ColumnMigration {
        table: "terminal_profiles",
        column: "host_key_fingerprint",
        statement: "ALTER TABLE terminal_profiles ADD COLUMN host_key_fingerprint TEXT",
    },
    ColumnMigration {
        table: "mcp_oauth_clients",
        column: "profile_id",
        statement: "ALTER TABLE mcp_oauth_clients ADD COLUMN profile_id TEXT NOT NULL DEFAULT 'legacy_profile'",
    },
    ColumnMigration {
        table: "mcp_oauth_clients",
        column: "owner_user_id",
        statement: "ALTER TABLE mcp_oauth_clients ADD COLUMN owner_user_id TEXT",
    },
    ColumnMigration {
        table: "mcp_oauth_clients",
        column: "is_public",
        statement: "ALTER TABLE mcp_oauth_clients ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0",
    },
    ColumnMigration {
        table: "mcp_oauth_access_tokens",
        column: "owner_user_id",
        statement: "ALTER TABLE mcp_oauth_access_tokens ADD COLUMN owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE",
    },
    ColumnMigration {
        table: "mcp_oauth_refresh_tokens",
        column: "owner_user_id",
        statement: "ALTER TABLE mcp_oauth_refresh_tokens ADD COLUMN owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE",
    },
    ColumnMigration {
        table: "mcp_oauth_clients",
        column: "last_authorized_at",
        statement: "ALTER TABLE mcp_oauth_clients ADD COLUMN last_authorized_at TEXT",
    },
    ColumnMigration {
        table: "workers",
        column: "owner_user_id",
        statement: "ALTER TABLE workers ADD COLUMN owner_user_id TEXT",
    },
    ColumnMigration {
        table: "workers",
        column: "hosted_isolated",
        statement: "ALTER TABLE workers ADD COLUMN hosted_isolated INTEGER NOT NULL DEFAULT 0 CHECK(hosted_isolated IN (0,1))",
    },
    ColumnMigration {
        table: "worker_enrollment_tokens",
        column: "owner_user_id",
        statement: "ALTER TABLE worker_enrollment_tokens ADD COLUMN owner_user_id TEXT",
    },
    ColumnMigration {
        table: "worker_enrollment_tokens",
        column: "enrollment_type",
        statement: "ALTER TABLE worker_enrollment_tokens ADD COLUMN enrollment_type TEXT NOT NULL DEFAULT 'legacy' CHECK(enrollment_type IN ('legacy', 'personal', 'hosted'))",
    },
    ColumnMigration {
        table: "workers",
        column: "execution_mode",
        statement: "ALTER TABLE workers ADD COLUMN execution_mode TEXT NOT NULL DEFAULT 'legacy' CHECK(execution_mode IN ('legacy', 'personal', 'hosted'))",
    },
    ColumnMigration {
        table: "mcp_oauth_access_tokens",
        column: "last_used_at",
        statement: "ALTER TABLE mcp_oauth_access_tokens ADD COLUMN last_used_at TEXT",
    },
    ColumnMigration {
        table: "mcp_oauth_refresh_tokens",
        column: "last_used_at",
        statement: "ALTER TABLE mcp_oauth_refresh_tokens ADD COLUMN last_used_at TEXT",
    },
    ColumnMigration {
        table: "mcp_oauth_refresh_tokens",
        column: "replaced_by_hash",
        statement: "ALTER TABLE mcp_oauth_refresh_tokens ADD COLUMN replaced_by_hash TEXT",
    },
    ColumnMigration {
        table: "mcp_request_audit",
        column: "request_payload",
        statement: "ALTER TABLE mcp_request_audit ADD COLUMN request_payload TEXT",
    },
    ColumnMigration {
        table: "mcp_request_audit",
        column: "response_payload",
        statement: "ALTER TABLE mcp_request_audit ADD COLUMN response_payload TEXT",
    },
    ColumnMigration {
        table: "mcp_request_audit",
        column: "request_truncated",
        statement: "ALTER TABLE mcp_request_audit ADD COLUMN request_truncated INTEGER NOT NULL DEFAULT 0",
    },
    ColumnMigration {
        table: "mcp_request_audit",
        column: "response_truncated",
        statement: "ALTER TABLE mcp_request_audit ADD COLUMN response_truncated INTEGER NOT NULL DEFAULT 0",
    },
];

const INDEX_MIGRATIONS: &[&str] = &[
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique ON users(email) WHERE email IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_principal_unique ON users(principal_id) WHERE principal_id IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_profile_unique ON users(profile_id) WHERE profile_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_mcp_clients_owner_user ON mcp_oauth_clients(owner_user_id)",
    "DROP INDEX IF EXISTS idx_workers_name_nocase",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_workers_admin_name_nocase ON workers(name COLLATE NOCASE) WHERE owner_user_id IS NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_workers_owner_name_nocase ON workers(owner_user_id, name COLLATE NOCASE) WHERE owner_user_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_workers_owner_user ON workers(owner_user_id)",
    "CREATE INDEX IF NOT EXISTS idx_worker_enrollment_owner_user ON worker_enrollment_tokens(owner_user_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_terminal_profiles_name_nocase ON terminal_profiles(name COLLATE NOCASE)",
];

#[derive(Debug)]
pub enum MigrationError {
    ForeignKeysDisabled,
    Database(sqlx::Error),
    Rollback {
        migration: sqlx::Error,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for MigrationError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// migrate_schema
///
/// @description Apply the baseline additive schema changes atomically.
/// This development module is not wired into server startup. The caller
/// must supply an isolated connection; ledger and readiness checks are
/// separate acceptance work.
pub async fn migrate_schema(connection: &mut SqliteConnection) -> Result<(), MigrationError> {

    let foreign_keys_enabled: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *connection)
        .await?;

    if foreign_keys_enabled != 1 {
        return Err(MigrationError::ForeignKeysDisabled);
    }

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    if let Err(migration_error) = migrate_schema_in_transaction(&mut transaction).await {
        if let Err(rollback_error) = transaction.rollback().await {
            return Err(MigrationError::Rollback {
                migration: migration_error,
                rollback: rollback_error,
            });
        }

        return Err(MigrationError::Database(migration_error));
    }

    transaction.commit().await?;

    Ok(())
}

pub(crate) async fn migrate_schema_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<(), sqlx::Error> {

    sqlx::raw_sql(BASELINE_SCHEMA)
        .execute(&mut **transaction)
        .await?;

    for migration in COLUMN_MIGRATIONS {
        let column_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?",
        )
        .bind(migration.table)
        .bind(migration.column)
        .fetch_one(&mut **transaction)
        .await?;

        if column_count != 0 {
            continue;
        }

        sqlx::query(migration.statement)
            .execute(&mut **transaction)
            .await?;
    }

    for statement in INDEX_MIGRATIONS {
        sqlx::query(*statement)
            .execute(&mut **transaction)
            .await?;
    }

    Ok(())
}
