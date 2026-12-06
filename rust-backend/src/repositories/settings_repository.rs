use laravel::db::sqlx;
use laravel::db::sqlx::SqliteConnection;

pub struct Setting {
    pub key: String,
    pub value: String,
    pub updated_at: String,
}

/// get
///
/// @description Read a setting without hiding database failures or inventing
/// defaults. The service decides what an absent value means.
pub async fn get(
    connection: &mut SqliteConnection,
    setting_key: &str,
) -> Result<Option<String>, sqlx::Error> {

    let value = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = ?",
    )
    .bind(setting_key)
    .fetch_optional(connection)
    .await?;

    Ok(value)
}

/// set
///
/// @description Upsert an already normalized string using the baseline SQL.
/// A single SQLite statement is atomic. Multi-step callers own transactions.
pub async fn set(
    connection: &mut SqliteConnection,
    setting: &Setting,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query(
        "INSERT INTO system_settings (key, value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value,
                                        updated_at = excluded.updated_at",
    )
    .bind(&setting.key)
    .bind(&setting.value)
    .bind(&setting.updated_at)
    .execute(connection)
    .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// delete
///
/// @description Remove a single setting by its bound key.
pub async fn delete(
    connection: &mut SqliteConnection,
    setting_key: &str,
) -> Result<u64, sqlx::Error> {

    let write_result = sqlx::query("DELETE FROM system_settings WHERE key = ?")
        .bind(setting_key)
        .execute(connection)
        .await?;

    let affected_rows = write_result.rows_affected();

    Ok(affected_rows)
}

/// all
///
/// @description Return the complete internal settings snapshot in key order.
/// This data is internal; do not serialize it to public API responses.
pub async fn all(connection: &mut SqliteConnection) -> Result<Vec<Setting>, sqlx::Error> {

    let rows = sqlx::query_as::<_, (String, String, String)>(
        "SELECT key, value, updated_at FROM system_settings ORDER BY key",
    )
    .fetch_all(connection)
    .await?;

    let mut settings = Vec::new();

    for (key, value, updated_at) in rows {
        let setting = Setting { key, value, updated_at };
        settings.push(setting);
    }

    Ok(settings)
}
