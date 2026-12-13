use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::user_repository::{self, NewUser, UserProfile};

const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";

fn user_fixture(user_id: &str, username: &str) -> NewUser {

    NewUser {
        id: user_id.to_owned(),
        username: username.to_owned(),
        email: None,
        display_name: username.to_owned(),
        password_hash: "synthetic-hash".to_owned(),
        role: "user".to_owned(),
        status: "active".to_owned(),
        principal_id: format!("principal:user:{user_id}"),
        profile_id: Some(format!("profile:user:{user_id}")),
        session_version: 1,
        created_at: FIXTURE_TIME.to_owned(),
        updated_at: FIXTURE_TIME.to_owned(),
    }
}

async fn connection_fixture() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    connection
}

async fn insert_fixture(connection: &mut SqliteConnection, user: &NewUser) {

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await.expect("begin fixture transaction");
    user_repository::create_in_transaction(&mut transaction, user)
        .await.expect("insert fixture user");
    transaction.commit().await.expect("commit fixture user");
}

#[tokio::test]
async fn create_and_read_keep_public_and_internal_credentials_separate() {

    let mut connection = connection_fixture().await;
    let fixture = user_fixture("usr_fixture_1", "Example");
    insert_fixture(&mut connection, &fixture).await;

    let user_record = user_repository::find_by_username(&mut connection, " Example ")
        .await.expect("read user").expect("user exists");
    assert_eq!(user_record.user.id, fixture.id);
    assert_eq!(user_record.password_hash, "synthetic-hash");

    let wrong_case = user_repository::find_by_username(&mut connection, "example")
        .await.expect("read wrong case");
    assert!(wrong_case.is_none());

    let absent = user_repository::find_by_id(&mut connection, "unknown")
        .await.expect("read absent user");
    assert!(absent.is_none());

    let listed = user_repository::list(&mut connection).await.expect("list users");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].username, "Example");
}

#[tokio::test]
async fn password_and_status_changes_invalidate_sessions_without_touching_other_users() {

    let mut connection = connection_fixture().await;
    insert_fixture(&mut connection, &user_fixture("usr_fixture_1", "one")).await;
    insert_fixture(&mut connection, &user_fixture("usr_fixture_2", "two")).await;

    let updated = user_repository::update_password(
        &mut connection, "usr_fixture_1", "changed-synthetic-hash", FIXTURE_TIME,
    ).await.expect("change password");
    assert_eq!(updated, 1);

    let updated = user_repository::set_status(
        &mut connection, "usr_fixture_1", "disabled", FIXTURE_TIME,
    ).await.expect("disable account");
    assert_eq!(updated, 1);

    let first = user_repository::find_by_id(&mut connection, "usr_fixture_1")
        .await.expect("read first").expect("first exists");
    let second = user_repository::find_by_id(&mut connection, "usr_fixture_2")
        .await.expect("read second").expect("second exists");

    assert_eq!(first.user.session_version, 3);
    assert_eq!(first.user.status, "disabled");
    assert_eq!(first.password_hash, "changed-synthetic-hash");
    assert_eq!(second.user.session_version, 1);
    assert_eq!(second.user.status, "active");
}

#[tokio::test]
async fn duplicate_username_is_rejected_and_caller_can_roll_back() {

    let mut connection = connection_fixture().await;
    insert_fixture(&mut connection, &user_fixture("usr_fixture_1", "duplicate")).await;

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await.expect("begin fixture transaction");
    let duplicate = user_repository::create_in_transaction(
        &mut transaction, &user_fixture("usr_fixture_2", "duplicate"),
    ).await;

    assert!(duplicate.is_err());
    transaction.rollback().await.expect("rollback duplicate");
    assert_eq!(user_repository::list(&mut connection).await.expect("list users").len(), 1);
}

#[tokio::test]
async fn profile_and_login_changes_follow_caller_transaction() {

    let mut connection = connection_fixture().await;
    insert_fixture(&mut connection, &user_fixture("usr_fixture_1", "one")).await;

    let mut transaction = connection.begin_with("BEGIN IMMEDIATE")
        .await.expect("begin fixture transaction");

    let profile = UserProfile {
        display_name: "Updated".to_owned(),
        email: Some("fixture@example.invalid".to_owned()),
    };

    let changed = user_repository::update_profile_in_transaction(
        &mut transaction, "usr_fixture_1", &profile, FIXTURE_TIME,
    ).await.expect("update profile").expect("user exists");
    assert_eq!(changed.user.display_name.as_deref(), Some("Updated"));

    let login = user_repository::record_login_in_transaction(
        &mut transaction, "usr_fixture_1", FIXTURE_TIME,
    ).await.expect("record login").expect("user exists");
    assert_eq!(login.user.last_login_at.as_deref(), Some(FIXTURE_TIME));

    transaction.rollback().await.expect("rollback");

    let original = user_repository::find_by_id(&mut connection, "usr_fixture_1")
        .await.expect("read original").expect("user exists");
    assert_eq!(original.user.display_name.as_deref(), Some("one"));
    assert!(original.user.last_login_at.is_none());
}

#[tokio::test]
async fn public_list_order_matches_baseline() {

    let mut connection = connection_fixture().await;
    for (user_id, username) in [("usr_z","z"),("usr_a","a"),("usr_A","A")] {
        insert_fixture(&mut connection, &user_fixture(user_id, username)).await;
    }

    let users = user_repository::list(&mut connection).await.expect("list users");
    assert_eq!(users[0].username, "A");
    assert_eq!(users[1].username, "a");
    assert_eq!(users[2].username, "z");
}
