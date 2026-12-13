use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::passkey_repository::{self, NewPasskey, UserOwner};

const RP_ID: &str = "example.invalid";

async fn fixture() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active',1,'2026-12-04','2026-12-04'),
                ('owner-b','fixture-b','synthetic','user','active',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed synthetic owners");

    connection
}

fn owner(user_id: &str) -> UserOwner<'_> {

    UserOwner { user_id, session_version: 1 }
}

fn credential<'a>(id: &'a str, credential_id: &'a str) -> NewPasskey<'a> {

    // Opaque synthetic bytes test persistence only, not WebAuthn verification.
    NewPasskey {
        id,
        user_handle: "synthetic-handle",
        rp_id: RP_ID,
        credential_id,
        public_key: b"synthetic-public-key",
        counter: 0,
        transports: "[\"internal\"]",
        name: "Fixture key",
        created_at: "2026-12-04T12:00:00.000Z",
    }
}

#[tokio::test]
async fn credential_round_trip_and_owner_list_preserve_binary_key() {

    let mut connection = fixture().await;
    let inserted = passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store synthetic credential");
    assert_eq!(inserted, 1);

    let record = passkey_repository::find_by_credential_id(&mut connection, "credential-a")
        .await.expect("read credential").expect("credential exists");
    assert_eq!(record.public_key, b"synthetic-public-key");
    assert_eq!(record.owner_binding, "user-version:1");
    assert_eq!(record.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(record.rp_id, RP_ID);
    assert!(record.last_used_at.is_none());

    let other = passkey_repository::list_for_owner(&mut connection, "owner-b")
        .await.expect("list other owner");
    assert!(other.is_empty());
}

#[tokio::test]
async fn stale_or_inactive_owner_cannot_insert() {

    let mut connection = fixture().await;
    let mut stale = owner("owner-a");
    stale.session_version = 0;
    let input = credential("key-a", "credential-a");
    assert_eq!(passkey_repository::insert_user_credential(&mut connection, &stale, &input)
        .await.expect("deny stale version"), 0);

    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable fixture");
    assert_eq!(passkey_repository::insert_user_credential(&mut connection, &owner("owner-a"), &input)
        .await.expect("deny inactive owner"), 0);
}

#[tokio::test]
async fn capacity_and_unique_credential_are_enforced() {

    let mut connection = fixture().await;

    for index in 0..20 {
        let id = format!("key-{index}");
        let input = credential(&id, &id);
        assert_eq!(passkey_repository::insert_user_credential(&mut connection, &owner("owner-a"), &input)
            .await.expect("insert fixture"), 1);
    }

    let overflow = credential("overflow", "overflow");
    assert_eq!(passkey_repository::insert_user_credential(&mut connection, &owner("owner-a"), &overflow)
        .await.expect("deny above capacity"), 0);

    let duplicate = credential("different-row", "key-0");
    assert!(passkey_repository::insert_user_credential(&mut connection, &owner("owner-b"), &duplicate)
        .await.is_err());

    assert_eq!(passkey_repository::list_for_owner(&mut connection, "owner-a")
        .await.expect("count owner credentials").len(), 20);
}

#[tokio::test]
async fn credential_validity_checks_owner_version_status_and_rp() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    assert!(passkey_repository::user_credential_is_current(
        &mut connection, &owner("owner-a"), "key-a", RP_ID,
    ).await.expect("check current credential"));

    assert!(!passkey_repository::user_credential_is_current(
        &mut connection, &owner("owner-b"), "key-a", RP_ID,
    ).await.expect("deny different owner"));

    assert!(!passkey_repository::user_credential_is_current(
        &mut connection, &owner("owner-a"), "key-a", "other.invalid",
    ).await.expect("deny wrong RP"));

    sqlx::query("UPDATE users SET session_version=2 WHERE id='owner-a'")
        .execute(&mut connection).await.expect("invalidate old binding");
    assert!(!passkey_repository::user_credential_is_current(
        &mut connection, &owner("owner-a"), "key-a", RP_ID,
    ).await.expect("deny stale binding"));

    let fresh = UserOwner { user_id: "owner-a", session_version: 2 };
    assert!(!passkey_repository::user_credential_is_current(
        &mut connection, &fresh, "key-a", RP_ID,
    ).await.expect("deny old credential even with fresh session"));

    assert_eq!(passkey_repository::remove_user_credential(&mut connection, &fresh, "key-a")
        .await.expect("remove old credential after reauthentication"), 1);
}

#[tokio::test]
async fn cross_owner_and_stale_deletion_denied_and_deleted_key_is_invalid() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    assert_eq!(passkey_repository::remove_user_credential(&mut connection, &owner("owner-b"), "key-a")
        .await.expect("deny other owner"), 0);

    let stale = UserOwner { user_id: "owner-a", session_version: 0 };
    assert_eq!(passkey_repository::remove_user_credential(&mut connection, &stale, "key-a")
        .await.expect("deny stale session"), 0);

    assert_eq!(passkey_repository::remove_user_credential(&mut connection, &owner("owner-a"), "key-a")
        .await.expect("delete owned credential"), 1);

    assert!(!passkey_repository::user_credential_is_current(
        &mut connection, &owner("owner-a"), "key-a", RP_ID,
    ).await.expect("deleted credential is invalid"));
}

fn counter_update(expected_counter: i64, new_counter: i64) -> passkey_repository::VerifiedCounterUpdate<'static> {

    passkey_repository::VerifiedCounterUpdate {
        passkey_id: "key-a",
        rp_id: RP_ID,
        expected_public_key: b"synthetic-public-key",
        expected_counter,
        new_counter,
        used_at: "2026-12-04T13:00:00.000Z",
    }
}

#[tokio::test]
async fn verified_counter_persistence_updates_timestamp_and_rejects_stale_counter() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    let update = counter_update(0, 1);
    assert!(passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-a"), &update)
        .await.expect("record synthetic counter update"));
    assert!(!passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-a"), &update)
        .await.expect("reject stale counter"));
    assert!(!passkey_repository::record_verified_user_counter(
        &mut connection, &owner("owner-a"), &counter_update(1, 0),
    ).await.expect("reject decreasing counter"));

    let stored = passkey_repository::find_by_credential_id(&mut connection, "credential-a")
        .await.expect("read credential").expect("stored fixture");
    assert_eq!(stored.counter, 1);
    assert_eq!(stored.last_used_at.as_deref(), Some(update.used_at));

    let login_at: Option<String> = sqlx::query_scalar("SELECT last_login_at FROM users WHERE id='owner-a'")
        .fetch_one(&mut connection).await.expect("read login timestamp");
    assert_eq!(login_at.as_deref(), Some(update.used_at));
}

#[tokio::test]
async fn counter_update_requires_original_key_rp_owner_and_current_version() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    let mut update = counter_update(0, 1);
    update.expected_public_key = b"different-synthetic-key";
    assert!(!passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-a"), &update)
        .await.expect("deny changed key"));

    update = counter_update(0, 1);
    update.rp_id = "other.invalid";
    assert!(!passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-a"), &update)
        .await.expect("deny changed RP"));

    update = counter_update(0, 1);
    assert!(!passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-b"), &update)
        .await.expect("deny different owner"));

    sqlx::query("UPDATE users SET session_version=2 WHERE id='owner-a'")
        .execute(&mut connection).await.expect("invalidate fixture owner");
    assert!(!passkey_repository::record_verified_user_counter(&mut connection, &owner("owner-a"), &update)
        .await.expect("deny stale owner"));

    let stored = passkey_repository::find_by_credential_id(&mut connection, "credential-a")
        .await.expect("read credential").expect("stored fixture");
    assert_eq!(stored.counter, 0);
    assert!(stored.last_used_at.is_none());
}

#[tokio::test]
async fn failed_login_timestamp_write_rolls_back_counter_update() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    sqlx::raw_sql(
        "CREATE TRIGGER reject_fixture_login BEFORE UPDATE OF last_login_at ON users
         BEGIN SELECT RAISE(ABORT,'synthetic write error'); END;",
    ).execute(&mut connection).await.expect("create rollback fixture");

    let rejected = passkey_repository::record_verified_user_counter(
        &mut connection, &owner("owner-a"), &counter_update(0, 1),
    ).await;
    assert!(rejected.is_err());

    let stored = passkey_repository::find_by_credential_id(&mut connection, "credential-a")
        .await.expect("read credential").expect("stored fixture");
    assert_eq!(stored.counter, 0);
    assert!(stored.last_used_at.is_none());
}

#[tokio::test]
async fn counterless_authenticator_preserves_zero_counter_after_external_verification() {

    let mut connection = fixture().await;
    passkey_repository::insert_user_credential(
        &mut connection, &owner("owner-a"), &credential("key-a", "credential-a"),
    ).await.expect("store fixture");

    assert!(passkey_repository::record_verified_user_counter(
        &mut connection, &owner("owner-a"), &counter_update(0, 0),
    ).await.expect("record synthetic counterless persistence"));

    let stored = passkey_repository::find_by_credential_id(&mut connection, "credential-a")
        .await.expect("read credential").expect("stored fixture");
    assert_eq!(stored.counter, 0);
    assert!(stored.last_used_at.is_some());
}
