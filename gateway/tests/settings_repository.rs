use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::settings_repository::{self, Setting};

const FIXTURE_TIMESTAMP: &str = "2026-12-04T00:00:00.000Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    connection
}

fn fixture_setting(key: &str, value: &str, updated_at: &str) -> Setting {

    Setting {
        key: key.to_owned(),
        value: value.to_owned(),
        updated_at: updated_at.to_owned(),
    }
}

#[tokio::test]
async fn absent_and_empty_settings_remain_distinct() {

    let mut connection = fixture_connection().await;

    let absent = settings_repository::get(&mut connection, "fixture.empty")
        .await.expect("read missing setting");
    assert_eq!(absent, None);

    let setting = fixture_setting("fixture.empty", "", FIXTURE_TIMESTAMP);
    let rows = settings_repository::set(&mut connection, &setting)
        .await.expect("write empty value");
    assert_eq!(rows, 1);

    let stored = settings_repository::get(&mut connection, "fixture.empty")
        .await.expect("read empty value");
    assert_eq!(stored.as_deref(), Some(""));
}

#[tokio::test]
async fn upsert_preserves_key_and_updates_value_and_timestamp() {

    let mut connection = fixture_connection().await;
    let initial = fixture_setting("fixture.key", "initial", FIXTURE_TIMESTAMP);
    settings_repository::set(&mut connection, &initial).await.expect("insert");

    let updated_at = "2026-12-05T00:00:00.000Z";
    let updated = fixture_setting("fixture.key", "updated", updated_at);
    settings_repository::set(&mut connection, &updated).await.expect("upsert");

    let settings = settings_repository::all(&mut connection).await.expect("read snapshot");
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0].key, "fixture.key");
    assert_eq!(settings[0].value, "updated");
    assert_eq!(settings[0].updated_at, updated_at);
}

#[tokio::test]
async fn bound_keys_are_not_interpreted_as_sql_and_delete_is_scoped() {

    let mut connection = fixture_connection().await;
    let unusual_key = "fixture.' OR '1'='1";
    let first = fixture_setting(unusual_key, "first", FIXTURE_TIMESTAMP);
    let second = fixture_setting("fixture.other", "second", FIXTURE_TIMESTAMP);
    settings_repository::set(&mut connection, &first).await.expect("insert first");
    settings_repository::set(&mut connection, &second).await.expect("insert second");

    let deleted = settings_repository::delete(&mut connection, unusual_key)
        .await.expect("delete one");
    assert_eq!(deleted, 1);

    let repeated = settings_repository::delete(&mut connection, unusual_key)
        .await.expect("repeat delete");
    assert_eq!(repeated, 0);

    let other = settings_repository::get(&mut connection, "fixture.other")
        .await.expect("read remaining");
    assert_eq!(other.as_deref(), Some("second"));
}

#[tokio::test]
async fn all_returns_stable_key_order() {

    let mut connection = fixture_connection().await;

    for key in ["fixture.z", "fixture.a", "fixture.m"] {
        let setting = fixture_setting(key, "value", FIXTURE_TIMESTAMP);
        settings_repository::set(&mut connection, &setting).await.expect("insert");
    }

    let settings = settings_repository::all(&mut connection).await.expect("read snapshot");

    assert_eq!(settings[0].key, "fixture.a");
    assert_eq!(settings[1].key, "fixture.m");
    assert_eq!(settings[2].key, "fixture.z");
}

#[tokio::test]
async fn caller_owned_transaction_rolls_back_repository_operations() {

    let mut connection = fixture_connection().await;
    let setting = fixture_setting("fixture.key", "before", FIXTURE_TIMESTAMP);
    settings_repository::set(&mut connection, &setting).await.expect("insert baseline");

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await.expect("start transaction");

    let changed = fixture_setting("fixture.key", "after", FIXTURE_TIMESTAMP);
    settings_repository::set(&mut transaction, &changed).await.expect("update in transaction");

    let second = fixture_setting("fixture.second", "inserted", FIXTURE_TIMESTAMP);
    settings_repository::set(&mut transaction, &second).await.expect("insert in transaction");
    transaction.rollback().await.expect("rollback");

    let first = settings_repository::get(&mut connection, "fixture.key")
        .await.expect("read unchanged");
    let second = settings_repository::get(&mut connection, "fixture.second")
        .await.expect("read rolled back");

    assert_eq!(first.as_deref(), Some("before"));
    assert_eq!(second, None);
}

#[tokio::test]
async fn database_error_is_not_a_missing_setting() {

    let mut connection = fixture_connection().await;
    sqlx::query("DROP TABLE system_settings").execute(&mut connection)
        .await.expect("remove fixture table");

    let read = settings_repository::get(&mut connection, "fixture.key").await;
    assert!(read.is_err());
}
