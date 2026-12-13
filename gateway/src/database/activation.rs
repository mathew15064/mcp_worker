use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, Sqlite, SqliteConnection, Transaction};

use crate::database::{migrations, schema_validation};

const SCHEMA_VERSION: &str = "2026-11-12-initial";

#[derive(Debug)]
pub enum ActivationError {
    Database(sqlx::Error),
    IntegrityCheckFailed,
    UnsupportedLedger,
    Schema(schema_validation::SchemaError),
    Rollback {
        original: Box<ActivationError>,
        rollback: sqlx::Error,
    },
}

impl From<sqlx::Error> for ActivationError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

/// activate_schema
///
/// @description Preserve the existing SQLite ledger, apply additive migrations
/// and validate the schema before committing. The caller owns the connection
/// and supplies the UTC timestamp. Only fixture connections are used at this
/// stage; filesystem guards and server startup are not connected yet.
pub async fn activate_schema(
    connection: &mut SqliteConnection,
    applied_at: &str,
) -> Result<(), ActivationError> {

    check_integrity(connection).await?;

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;

    if let Err(error) = activate_in_transaction(&mut transaction, applied_at).await {
        if let Err(rollback) = transaction.rollback().await {
            let rollback_error = ActivationError::Rollback {
                original: Box::new(error),
                rollback,
            };
            return Err(rollback_error);
        }

        return Err(error);
    }

    transaction.commit().await?;
    check_integrity(connection).await?;

    Ok(())
}

async fn activate_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    applied_at: &str,
) -> Result<(), ActivationError> {

    let old_ledger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema
         WHERE type = 'table' AND name = 'railway_schema_versions'",
    )
    .fetch_one(&mut **transaction)
    .await?;

    let current_ledger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema
         WHERE type = 'table' AND name = 'schema_versions'",
    )
    .fetch_one(&mut **transaction)
    .await?;

    if old_ledger_count != 0 && current_ledger_count != 0 {
        return Err(ActivationError::UnsupportedLedger);
    }

    if old_ledger_count != 0 {
        sqlx::query("ALTER TABLE railway_schema_versions RENAME TO schema_versions")
            .execute(&mut **transaction)
            .await?;
    }

    if old_ledger_count != 0 || current_ledger_count != 0 {
        let versions: Vec<String> = sqlx::query_scalar("SELECT version FROM schema_versions")
            .fetch_all(&mut **transaction)
            .await?;

        if versions.len() != 1 || versions[0] != SCHEMA_VERSION {
            return Err(ActivationError::UnsupportedLedger);
        }
    }

    migrations::migrate_schema_in_transaction(transaction).await?;

    schema_validation::validate_schema(transaction)
        .await
        .map_err(ActivationError::Schema)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_versions
         (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)",
    )
    .execute(&mut **transaction)
    .await?;

    sqlx::query("INSERT OR IGNORE INTO schema_versions (version, applied_at) VALUES (?, ?)")
        .bind(SCHEMA_VERSION)
        .bind(applied_at)
        .execute(&mut **transaction)
        .await?;

    Ok(())
}

async fn check_integrity(connection: &mut SqliteConnection) -> Result<(), ActivationError> {

    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(connection)
        .await?;

    if integrity != "ok" {
        return Err(ActivationError::IntegrityCheckFailed);
    }

    Ok(())
}
