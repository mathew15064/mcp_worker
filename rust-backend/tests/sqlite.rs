use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

#[tokio::test]
async fn sqlite_transaction_rolls_back() -> Result<(), sqlx::Error> {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await?;

    sqlx::query("CREATE TABLE fixture (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        .execute(&mut connection)
        .await?;

    let mut transaction = connection.begin().await?;

    sqlx::query("INSERT INTO fixture (id, name) VALUES (?, ?)")
        .bind(1_i64)
        .bind("synthetic-worker")
        .execute(&mut *transaction)
        .await?;

    transaction.rollback().await?;

    let row_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM fixture")
        .fetch_one(&mut connection)
        .await?;

    assert_eq!(row_count, 0);

    Ok(())
}
