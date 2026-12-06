use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::passkey_challenge_repository::{self, ChallengeInput, ChallengeError, Operation};

const REQUEST_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NOW_MS: i64 = 1000;

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate schema");

    connection
}

fn challenge_input(request_id: &str) -> ChallengeInput<'_> {

    ChallengeInput {
        request_id,
        session_binding: "synthetic-session-binding",
        operation: Operation::Login,
        owner_id: None,
        owner_binding: None,
        user_handle: None,
        challenge: "synthetic-challenge",
        origin: "https://example.invalid",
        rp_id: "example.invalid",
    }
}

#[tokio::test]
async fn challenge_can_only_be_consumed_by_matching_session_and_operation_once() {

    let mut connection = fixture_connection().await;
    let input = challenge_input(REQUEST_ID);

    passkey_challenge_repository::create_challenge(&mut connection, &input, NOW_MS)
        .await.expect("create fixture challenge");

    let wrong_session = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, "other-session", Operation::Login, NOW_MS,
    ).await.expect("check session binding");
    assert!(wrong_session.is_none());

    let wrong_operation = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, input.session_binding, Operation::Register, NOW_MS,
    ).await.expect("check operation binding");
    assert!(wrong_operation.is_none());

    let consumed = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, input.session_binding, Operation::Login, NOW_MS,
    ).await.expect("consume challenge").expect("matching fixture exists");

    assert_eq!(consumed.challenge, input.challenge);
    assert_eq!(consumed.origin, input.origin);
    assert_eq!(consumed.rp_id, input.rp_id);
    assert_eq!(consumed.expires_at, NOW_MS + 300_000);

    let replay = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, input.session_binding, Operation::Login, NOW_MS,
    ).await.expect("check replay");
    assert!(replay.is_none());
}

#[tokio::test]
async fn expiry_boundary_and_invalid_request_id_are_rejected() {

    let mut connection = fixture_connection().await;
    let input = challenge_input(REQUEST_ID);
    passkey_challenge_repository::create_challenge(&mut connection, &input, NOW_MS)
        .await.expect("create fixture challenge");

    let malformed = passkey_challenge_repository::consume_challenge(
        &mut connection, "invalid", input.session_binding, Operation::Login, NOW_MS,
    ).await.expect("check malformed request ID");
    assert!(malformed.is_none());

    let expired = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, input.session_binding, Operation::Login, NOW_MS + 300_000,
    ).await.expect("check expiry boundary");
    assert!(expired.is_none());
}

#[tokio::test]
async fn replacement_invalidates_old_challenge_but_not_other_operation() {

    let mut connection = fixture_connection().await;
    let login = challenge_input(REQUEST_ID);
    passkey_challenge_repository::create_challenge(&mut connection, &login, NOW_MS)
        .await.expect("create login fixture");

    let mut registration = challenge_input("cccccccccccccccccccccccccccccccccccccccccccccccc");
    registration.operation = Operation::Register;
    passkey_challenge_repository::create_challenge(&mut connection, &registration, NOW_MS)
        .await.expect("create registration fixture");

    let replacement = challenge_input(SECOND_ID);
    passkey_challenge_repository::create_challenge(&mut connection, &replacement, NOW_MS)
        .await.expect("replace login fixture");

    let old = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, login.session_binding, Operation::Login, NOW_MS,
    ).await.expect("check replaced challenge");
    assert!(old.is_none());

    let registration_challenge = passkey_challenge_repository::consume_challenge(
        &mut connection, registration.request_id, registration.session_binding, Operation::Register, NOW_MS,
    ).await.expect("consume separate operation");
    assert!(registration_challenge.is_some());
}

#[tokio::test]
async fn failed_replacement_restores_previous_challenge() {

    let mut connection = fixture_connection().await;
    let original = challenge_input(REQUEST_ID);
    passkey_challenge_repository::create_challenge(&mut connection, &original, NOW_MS)
        .await.expect("create original");

    let mut other = challenge_input(SECOND_ID);
    other.session_binding = "other-binding";
    passkey_challenge_repository::create_challenge(&mut connection, &other, NOW_MS)
        .await.expect("create other challenge");

    let conflicting = challenge_input(SECOND_ID);
    let rejected = passkey_challenge_repository::create_challenge(
        &mut connection, &conflicting, NOW_MS,
    ).await;
    assert!(matches!(rejected, Err(ChallengeError::Database(_))));

    let restored = passkey_challenge_repository::consume_challenge(
        &mut connection, REQUEST_ID, original.session_binding, Operation::Login, NOW_MS,
    ).await.expect("read restored challenge");
    assert!(restored.is_some());
}

#[tokio::test]
async fn capacity_is_bounded_and_expired_entries_are_cleaned() {

    let mut connection = fixture_connection().await;

    sqlx::raw_sql(
        "WITH RECURSIVE ids(number) AS (SELECT 1 UNION ALL SELECT number+1 FROM ids WHERE number<5000)
         INSERT INTO passkey_challenges
         (request_id,session_binding,operation,challenge,origin,rp_id,expires_at)
         SELECT printf('%048x',number),printf('fixture-%d',number),'login','synthetic',
                'https://example.invalid','example.invalid',2000 FROM ids;",
    ).execute(&mut connection).await.expect("seed bounded fixture capacity");

    let input = challenge_input(REQUEST_ID);
    let full = passkey_challenge_repository::create_challenge(&mut connection, &input, NOW_MS).await;
    assert!(matches!(full, Err(ChallengeError::CapacityReached)));

    passkey_challenge_repository::create_challenge(&mut connection, &input, 2000)
        .await.expect("expired entries free capacity");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey_challenges")
        .fetch_one(&mut connection).await.expect("count challenges");
    assert_eq!(count, 1);
}
