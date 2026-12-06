use serde::Deserialize;
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::auth::user_login_service;
use app::repositories::user_repository::{self, VerifiedLogin};

const LOGGED_IN_AT: &str = "2026-12-04T12:00:00.000Z";

#[derive(Deserialize)]
struct NodeFixture {
    password: String,
    hash: String,
}

fn fixture() -> NodeFixture {

    serde_json::from_str(include_str!("fixtures/bcrypt.json"))
        .expect("read synthetic bcrypt fixture")
}

async fn connection_fixture() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    let fixture = fixture();

    sqlx::query(
        "INSERT INTO users (id,username,password_hash,role,status,session_version,created_at,updated_at)
         VALUES ('fixture-user','Fixture',?,'user','active',1,'2026-12-04','2026-12-04')",
    )
    .bind(fixture.hash)
    .execute(&mut connection).await.expect("seed synthetic user");

    connection
}

#[tokio::test]
async fn active_user_can_login_and_public_record_omits_hash() {

    let mut connection = connection_fixture().await;
    let fixture = fixture();
    let user = user_login_service::authenticate_user(
        &mut connection, " Fixture ", &fixture.password, LOGGED_IN_AT,
    ).await.expect("authenticate fixture").expect("active user");

    assert_eq!(user.id, "fixture-user");
    assert_eq!(user.last_login_at.as_deref(), Some(LOGGED_IN_AT));

    let public_json = serde_json::to_value(user).expect("serialize public user");
    assert!(public_json.get("password_hash").is_none());
}

#[tokio::test]
async fn incorrect_password_and_missing_account_do_not_record_login() {

    let mut connection = connection_fixture().await;
    let wrong = user_login_service::authenticate_user(
        &mut connection, "Fixture", "wrong-password", LOGGED_IN_AT,
    ).await.expect("deny wrong password");
    assert!(wrong.is_none());

    let missing = user_login_service::authenticate_user(
        &mut connection, "Unknown", "wrong-password", LOGGED_IN_AT,
    ).await.expect("deny unknown account");
    assert!(missing.is_none());

    let stored = user_repository::find_by_id(&mut connection, "fixture-user")
        .await.expect("read fixture").expect("user exists");
    assert!(stored.user.last_login_at.is_none());
}

#[tokio::test]
async fn inactive_accounts_and_wrong_roles_are_denied() {

    let mut connection = connection_fixture().await;
    let fixture = fixture();

    for status in ["pending", "disabled", "rejected"] {
        user_repository::set_status(&mut connection, "fixture-user", status, LOGGED_IN_AT)
            .await.expect("change fixture status");

        let denied = user_login_service::authenticate_user(
            &mut connection, "Fixture", &fixture.password, LOGGED_IN_AT,
        ).await.expect("deny inactive user");
        assert!(denied.is_none());
    }

    let wrong_role = user_login_service::current_user(
        &mut connection, "fixture-user", "admin", 1,
    ).await.expect("deny wrong role");
    assert!(wrong_role.is_none());
}

#[tokio::test]
async fn session_version_and_status_are_rechecked() {

    let mut connection = connection_fixture().await;
    let active = user_login_service::current_user(
        &mut connection, "fixture-user", "user", 1,
    ).await.expect("resolve current account");
    assert!(active.is_some());

    user_repository::update_password(
        &mut connection, "fixture-user", "changed-synthetic-hash", LOGGED_IN_AT,
    ).await.expect("reset fixture password");

    let stale = user_login_service::current_user(
        &mut connection, "fixture-user", "user", 1,
    ).await.expect("deny stale session");
    assert!(stale.is_none());

    user_repository::set_status(
        &mut connection, "fixture-user", "disabled", LOGGED_IN_AT,
    ).await.expect("disable fixture");

    let disabled = user_login_service::current_user(
        &mut connection, "fixture-user", "user", 3,
    ).await.expect("deny disabled account");
    assert!(disabled.is_none());
}

#[tokio::test]
async fn stale_verified_login_cannot_record_after_password_reset() {

    let mut connection = connection_fixture().await;
    let fixture = fixture();

    user_repository::update_password(
        &mut connection, "fixture-user", "changed-synthetic-hash", LOGGED_IN_AT,
    ).await.expect("reset fixture password");

    let login = VerifiedLogin {
        user_id: "fixture-user",
        expected_password_hash: &fixture.hash,
        expected_session_version: 1,
        logged_in_at: LOGGED_IN_AT,
    };

    let rejected = user_repository::record_verified_login(&mut connection, &login)
        .await.expect("reject stale login");
    assert!(rejected.is_none());

    let stored = user_repository::find_by_id(&mut connection, "fixture-user")
        .await.expect("read fixture").expect("user exists");
    assert!(stored.user.last_login_at.is_none());
}
