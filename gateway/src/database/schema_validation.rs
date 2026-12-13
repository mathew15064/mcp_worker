use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use crate::database::migrations;

#[derive(Debug)]
pub enum SchemaError {
    Database(sqlx::Error),
    Reference(migrations::MigrationError),
    Incompatible {
        table: String,
        detail: String,
    },
}

impl From<sqlx::Error> for SchemaError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Column {
    name: String,
    declared_type: String,
    not_null: i64,
    primary_key: i64,
}

#[derive(Debug, PartialEq, Eq)]
struct IndexField {
    name: Option<String>,
    collation: String,
    descending: i64,
}

#[derive(Debug, PartialEq, Eq)]
struct IndexSignature {
    unique: i64,
    partial: i64,
    fields: Vec<IndexField>,
}

#[derive(Debug)]
struct Index {
    name: String,
    signature: IndexSignature,
    partial_definition: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct ForeignKey {
    target_table: String,
    source_column: String,
    target_column: Option<String>,
    on_delete: String,
}

/// validate_schema
///
/// @description Compare the candidate schema with a fresh migrated reference.
/// Existing additive tables, columns and indexes are tolerated, matching the
/// Node baseline. This does not by itself prove data or application readiness.
pub async fn validate_schema(connection: &mut SqliteConnection) -> Result<(), SchemaError> {

    let foreign_keys_enabled: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *connection)
        .await?;

    if foreign_keys_enabled != 1 {
        let error = incompatible("database", "foreign_keys disabled");
        return Err(error);
    }

    let mut reference = SqliteConnection::connect("sqlite::memory:").await?;
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut reference)
        .await?;

    migrations::migrate_schema(&mut reference)
        .await
        .map_err(SchemaError::Reference)?;

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table'
         AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&mut reference)
    .await?;

    for table in tables {
        validate_columns(connection, &mut reference, &table).await?;
        validate_indexes(connection, &mut reference, &table).await?;
        validate_foreign_keys(connection, &mut reference, &table).await?;
    }

    let orphan_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_foreign_key_check",
    )
    .fetch_one(connection)
    .await?;

    if orphan_count != 0 {
        let error = incompatible("database", "orphaned foreign key row");
        return Err(error);
    }

    Ok(())
}

async fn validate_columns(
    connection: &mut SqliteConnection,
    reference: &mut SqliteConnection,
    table: &str,
) -> Result<(), SchemaError> {

    let expected_columns = read_columns(reference, table).await?;
    let actual_columns = read_columns(connection, table).await?;

    for expected in expected_columns {
        if !actual_columns.contains(&expected) {
            let detail = format!("column {}", expected.name);
            let error = incompatible(table, &detail);
            return Err(error);
        }
    }

    Ok(())
}

async fn validate_indexes(
    connection: &mut SqliteConnection,
    reference: &mut SqliteConnection,
    table: &str,
) -> Result<(), SchemaError> {

    let expected_indexes = read_indexes(reference, table).await?;
    let actual_indexes = read_indexes(connection, table).await?;

    for expected in expected_indexes {
        let mut matching_signature = false;
        let mut matching_name = false;

        for actual in &actual_indexes {
            if actual.signature != expected.signature
                || actual.partial_definition != expected.partial_definition
            {
                continue;
            }

            matching_signature = true;

            if actual.name == expected.name {
                matching_name = true;
            }
        }

        if !matching_signature {
            let detail = format!("index {}", expected.name);
            let error = incompatible(table, &detail);
            return Err(error);
        }

        if !expected.name.starts_with("sqlite_autoindex_") && !matching_name {
            let detail = format!("named index {}", expected.name);
            let error = incompatible(table, &detail);
            return Err(error);
        }
    }

    Ok(())
}

async fn validate_foreign_keys(
    connection: &mut SqliteConnection,
    reference: &mut SqliteConnection,
    table: &str,
) -> Result<(), SchemaError> {

    let expected_keys = read_foreign_keys(reference, table).await?;
    let actual_keys = read_foreign_keys(connection, table).await?;

    for expected in expected_keys {
        if !actual_keys.contains(&expected) {
            let error = incompatible(table, "foreign key");
            return Err(error);
        }
    }

    Ok(())
}

async fn read_columns(
    connection: &mut SqliteConnection,
    table: &str,
) -> Result<Vec<Column>, sqlx::Error> {

    let rows = sqlx::query_as::<_, (String, String, i64, i64)>(
        "SELECT name, type, \"notnull\", pk FROM pragma_table_info(?) ORDER BY cid",
    )
    .bind(table)
    .fetch_all(connection)
    .await?;

    let mut columns = Vec::new();
    for (name, declared_type, not_null, primary_key) in rows {
        let column = Column {
            name,
            declared_type: declared_type.to_uppercase(),
            not_null,
            primary_key,
        };
        columns.push(column);
    }

    Ok(columns)
}

async fn read_indexes(
    connection: &mut SqliteConnection,
    table: &str,
) -> Result<Vec<Index>, sqlx::Error> {

    let rows = sqlx::query_as::<_, (String, i64, i64)>(
        "SELECT name, \"unique\", partial FROM pragma_index_list(?) ORDER BY name",
    )
    .bind(table)
    .fetch_all(&mut *connection)
    .await?;

    let mut indexes = Vec::new();
    for (name, unique, partial) in rows {
        let field_rows = sqlx::query_as::<_, (Option<String>, String, i64)>(
            "SELECT name, coll, \"desc\" FROM pragma_index_xinfo(?)
             WHERE \"key\" = 1 ORDER BY seqno",
        )
        .bind(&name)
        .fetch_all(&mut *connection)
        .await?;

        let mut fields = Vec::new();
        for (field_name, collation, descending) in field_rows {
            let field = IndexField {
                name: field_name,
                collation,
                descending,
            };
            fields.push(field);
        }

        // SQLite's index_xinfo omits WHERE predicates. For a partial index,
        // require the exact baseline definition rather than guessing that
        // different SQL text is semantically equivalent.
        let partial_definition = if partial != 0 {
            let definition: String = sqlx::query_scalar(
                "SELECT sql FROM sqlite_schema WHERE type = 'index' AND name = ?",
            )
            .bind(&name)
            .fetch_one(&mut *connection)
            .await?;
            Some(definition)
        } else {
            None
        };

        let index = Index {
            name,
            signature: IndexSignature { unique, partial, fields },
            partial_definition,
        };
        indexes.push(index);
    }

    Ok(indexes)
}

async fn read_foreign_keys(
    connection: &mut SqliteConnection,
    table: &str,
) -> Result<Vec<ForeignKey>, sqlx::Error> {

    let rows = sqlx::query_as::<_, (String, String, Option<String>, String)>(
        "SELECT \"table\", \"from\", \"to\", on_delete FROM pragma_foreign_key_list(?)",
    )
    .bind(table)
    .fetch_all(connection)
    .await?;

    let mut keys = Vec::new();
    for (target_table, source_column, target_column, on_delete) in rows {
        let key = ForeignKey {
            target_table,
            source_column,
            target_column,
            on_delete,
        };
        keys.push(key);
    }

    Ok(keys)
}

fn incompatible(table: &str, detail: &str) -> SchemaError {

    SchemaError::Incompatible {
        table: table.to_owned(),
        detail: detail.to_owned(),
    }
}
