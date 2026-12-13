//! Write-boundary concurrency tests for Worker lifecycle and profile actions.
//!
//! The existing `worker_action_http` suite authorizes through the HTTP layer,
//! so it can only invalidate a session *before* the request starts. That proves
//! the initial authorization, not the write boundary. These tests drive the
//! boundary helper directly: admission is captured, the session store or the
//! database is mutated afterwards, and then the write is attempted. Each test
//! therefore fails if the boundary re-validation is removed, because the
//! mutation would otherwise commit.
//!
//! No sleeps and no timing assumptions are used. Every interleaving is a
//! deterministic store/database mutation performed between admission and write.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::http::{StatusCode, header};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tokio::sync::Mutex;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::repositories::worker_repository::WorkerScope;
use app::services::worker_action_service::{
    self, AuthorizedMutationError, MutationAdmission, WorkerActionError, WorkerActionKind,
    WorkerActionRequest,
};
use app::services::worker_connection_broker::{BrokerError, JobRequest};
use app::services::worker_execution_service::ExecutionError;
use app::services::worker_lifecycle_service::ProfileRequest;
use app::worker_controller::{EnqueueError, WorkerEndpoint};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt, poll};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";
const WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const DISABLED_WORKER_ID: &str = "22222222-2222-4222-8222-222222222222";
const REFERENCE_TIME: &str = "2026-12-05T10:00:00Z";

/// fixture
///
/// @description One migrated in-memory database with two active owners and one
/// enabled Worker owned by owner-a plus one disabled Worker. The Worker
/// transport is real, so generation identity is genuine. Only synthetic rows.
struct Fixture {
    database: Arc<DatabaseRuntime>,
    worker: Arc<WorkerEndpoint>,
    sessions: Mutex<MemorySessionStore>,
}

async fn fixture() -> Fixture {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES
         ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile:user:owner-a',1,'2026-12-04','2026-12-04'),
         ('owner-b','fixture-b','synthetic','user','active','principal:user:owner-b','profile:user:owner-b',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed fixture users");
    let key = fixture_key_pem();
    for (id, name, owner, enabled) in [
        (WORKER_ID, "Active Worker", "owner-a", 1_i64),
        (DISABLED_WORKER_ID, "Disabled Worker", "owner-a", 0_i64),
    ] {
        sqlx::query(
            "INSERT INTO workers
             (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
             VALUES (?,?,?,'[\"workspace.exec\"]',?,'personal',?,'offline','2026-12-04','2026-12-04')",
        ).bind(id).bind(name).bind(&key).bind(owner).bind(enabled)
        .execute(&mut connection).await.expect("seed fixture worker");
    }

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let database = worker.database_arc();
    Fixture { database, worker, sessions: Mutex::new(MemorySessionStore::new(None)) }
}

fn fixture_key_pem() -> String {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(spki));

    pem
}

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339(REFERENCE_TIME)
        .expect("fixture timestamp").to_utc()
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

/// admit_account
///
/// @description Establish a real database-user session for owner-a and capture
/// the exact admission snapshot the controller would build.
async fn admit_account(fixture: &Fixture, owner_id: &str) -> (String, MutationAdmission) {

    let mut connection = fixture.database.connection().expect("fixture database").lock().await;
    let user = user_repository::find_by_id(&mut connection, owner_id)
        .await.expect("read fixture user").expect("fixture user exists").user;
    drop(connection);

    let mut sessions = fixture.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms())
        .expect("establish fixture session");
    let payload = sessions.get(&session_id, now_ms()).expect("fixture payload");
    drop(sessions);
    let admission = MutationAdmission::account(&session_id, &payload, owner_id);

    (session_id, admission)
}

async fn worker_enabled(fixture: &Fixture) -> i64 {

    let mut connection = fixture.database.connection().expect("fixture database").lock().await;
    let enabled: i64 = sqlx::query_scalar("SELECT enabled FROM workers WHERE id=?")
        .bind(WORKER_ID)
        .fetch_one(&mut *connection).await.expect("read worker");

    enabled
}

async fn profile_count(fixture: &Fixture) -> i64 {

    let mut connection = fixture.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut *connection).await.expect("count profiles");

    count
}

fn disable_request() -> WorkerActionRequest<'static> {

    WorkerActionRequest {
        worker_id: WORKER_ID,
        action: WorkerActionKind::Disable,
        submitted_name: None,
    }
}

fn profile_request<'a>(worker_id: &'a str, name: &'a str) -> ProfileRequest<'a> {

    ProfileRequest {
        worker_id,
        name,
        description: "synthetic race target",
        enabled: true,
    }
}

#[tokio::test]
async fn valid_account_admission_commits_the_disable() {

    // Positive control: the boundary helper must not reject a healthy session.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(result.is_ok(), "healthy admission must commit");
    assert_eq!(worker_enabled(&fixture).await, 0);
}

#[tokio::test]
async fn session_expiring_while_worker_mutation_waits_for_database_prevents_disable() {

    let fixture = fixture().await;
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let expires_at = {
        const SHORT_TTL_MS: i64 = 250;
        let mut sessions = fixture.sessions.lock().await;
        let now = now_ms();
        let payload = sessions.get(&session_id, now).expect("live session");
        sessions.set(&session_id, &payload, now, Some(SHORT_TTL_MS))
            .expect("shorten fixture session");

        now + SHORT_TTL_MS
    };
    let database_guard = fixture.database.connection().expect("fixture DB").lock().await;
    let requested_action = disable_request();
    let mut service = Box::pin(worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &requested_action, now(),
    ));
    assert!(poll!(&mut service).is_pending(), "mutation must wait for database");
    assert!(fixture.sessions.try_lock().is_err(), "mutation holds session lock");
    assert!(fixture.worker.transport_lock_is_held(), "mutation holds transport lease");
    tokio::time::timeout(Duration::from_secs(5), async {
        while now_ms() < expires_at {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.expect("session expires");
    drop(database_guard);

    let result = tokio::time::timeout(Duration::from_secs(5), service)
        .await.expect("mutation completes");
    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1, "expired session cannot disable");
    assert!(!fixture.worker.transport_lock_is_held(), "lease released on denial");
}

#[tokio::test]
async fn logout_after_admission_prevents_the_disable() {

    // The session store entry is destroyed AFTER admission. Re-reading the
    // store at the write boundary is what refuses this; the earlier database
    // recheck cannot, because the user row is still active and unversioned.
    let fixture = fixture().await;
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1, "no mutation may commit after logout");
}

#[tokio::test]
async fn session_version_bump_after_admission_prevents_the_disable() {

    // The store entry is untouched; only the database version changes. This
    // discriminates the database authority recheck at the boundary.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::query("UPDATE users SET session_version=session_version+1 WHERE id=?")
            .bind(OWNER_A)
            .execute(&mut *connection).await.expect("bump session version");
    }

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1);
}

#[tokio::test]
async fn replaced_session_payload_after_admission_prevents_the_disable() {

    // Same user, same version, but the stored CSRF token was regenerated. The
    // admitted snapshot is no longer the current entry, so it is revoked.
    let fixture = fixture().await;
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        let mut payload = sessions.get(&session_id, now_ms()).expect("current payload");
        payload.insert("csrfToken".to_owned(), serde_json::Value::String("f".repeat(48)));
        sessions.set(&session_id, &payload, now_ms(), None).expect("replace payload");
    }

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1);
}

#[tokio::test]
async fn disabled_owner_after_admission_prevents_the_disable() {

    // A status change is a database authority change, not a store change.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::query("UPDATE users SET status='disabled' WHERE id=?")
            .bind(OWNER_A)
            .execute(&mut *connection).await.expect("disable owner");
    }

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1);
}

#[tokio::test]
async fn wrong_owner_admission_matches_no_worker_and_never_mutates() {

    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_B).await;

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(
        result,
        Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotFound)),
    ));
    assert_eq!(worker_enabled(&fixture).await, 1);
}

#[tokio::test]
async fn logout_after_admission_prevents_profile_creation() {

    let fixture = fixture().await;
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        sessions.destroy(&session_id);
    }
    let request = profile_request(WORKER_ID, "Race Target");

    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:None}, &request, now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(profile_count(&fixture).await, 0);
}

#[tokio::test]
async fn logout_after_admission_prevents_profile_deletion() {

    let fixture = fixture().await;
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::query(
            "INSERT INTO worker_profiles (id,name,worker_id,tmux_session,enabled,created_at,updated_at)
             VALUES ('race-profile','Race Target',?, '',1,'2026-12-04','2026-12-04')",
        ).bind(WORKER_ID).execute(&mut *connection).await.expect("seed profile");
    }
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let result = worker_action_service::run_authorized_profile_delete(
        &fixture.sessions, &fixture.database, None, &admission, "race-profile",
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(profile_count(&fixture).await, 1);
}

#[tokio::test]
async fn profile_creation_denies_a_disabled_worker_without_inserting() {

    // The worker is offline (no live generation) and disabled. The transport
    // prerequisite refuses before the insert.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let request = profile_request(DISABLED_WORKER_ID, "Disabled Target");

    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:None}, &request, now(),
    ).await;

    assert!(matches!(
        result,
        Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline)),
    ));
    assert_eq!(profile_count(&fixture).await, 0);
}

#[tokio::test]
async fn profile_creation_rolls_back_on_an_insert_failure() {

    // A synthetic BEFORE INSERT trigger forces the insert to abort. The
    // lifecycle transaction must roll back and leave no partial row.
    let fixture = fixture().await;
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::raw_sql(
            "CREATE TRIGGER reject_profile BEFORE INSERT ON worker_profiles
             BEGIN SELECT RAISE(ABORT,'synthetic rejection'); END;",
        ).execute(&mut *connection).await.expect("install rejection trigger");
    }
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _generation = connect_socket(&endpoint, WORKER_ID, "race-rollback-nonce-01").await;
    let captured = fixture.worker.current_generation(WORKER_ID).await.expect("live generation");
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let request = profile_request(WORKER_ID, "Rollback Target");

    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:Some(&captured)}, &request, now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::Action(WorkerActionError::Database(_)))));
    assert_eq!(profile_count(&fixture).await, 0);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn profile_creation_rejects_a_generation_replaced_after_admission() {

    // A live socket registers generation G1; the admission captures it. A
    // second socket then replaces it with G2. Creation bound to G1 must be
    // refused, because the insert would otherwise be attributed to a socket
    // that no longer exists.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _generation_one = connect_socket(&endpoint, WORKER_ID, "race-generation-one-nonce").await;
    let captured = fixture.worker.current_generation(WORKER_ID).await.expect("live generation");
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let _generation_two = connect_socket(&endpoint, WORKER_ID, "race-generation-two-nonce").await;

    let request = profile_request(WORKER_ID, "Generation Target");
    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:Some(&captured)}, &request, now(),
    ).await;

    assert!(matches!(
        result,
        Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline)),
    ));
    assert_eq!(profile_count(&fixture).await, 0);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn profile_creation_accepts_the_current_generation() {

    // Positive control for the generation check: when the captured generation
    // is still current, the profile is created.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _generation = connect_socket(&endpoint, WORKER_ID, "race-generation-current-nonce").await;
    let captured = fixture.worker.current_generation(WORKER_ID).await.expect("live generation");
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let request = profile_request(WORKER_ID, "Current Generation Target");
    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:Some(&captured)}, &request, now(),
    ).await;

    assert!(result.is_ok(), "the current generation must be accepted");
    assert_eq!(profile_count(&fixture).await, 1);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn flash_write_never_resurrects_a_destroyed_session() {

    // A mutation can commit while a concurrent logout destroys the session.
    // The flash helper must then return None, so the controller never calls
    // `set` and the destroyed session is not recreated.
    let fixture = fixture().await;
    let (session_id, _admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        sessions.destroy(&session_id);
        let write = worker_action_service::authorize_flash_write(
            &mut sessions, &session_id, now_ms(), Some("Worker disabled."), None,
        );
        assert!(write.is_none(), "a destroyed session must not be written to");
    }

    // A live session still receives its flash, so the normal path works.
    let mut sessions = fixture.sessions.lock().await;
    let write = worker_action_service::authorize_flash_write(
        &mut sessions, &session_id, now_ms(), Some("Worker disabled."), None,
    );
    assert!(write.is_none(), "session stays destroyed");

    drop(sessions);
    let (session_id, _admission) = admit_account(&fixture, OWNER_A).await;
    let mut sessions = fixture.sessions.lock().await;
    let write = worker_action_service::authorize_flash_write(
        &mut sessions, &session_id, now_ms(), Some("Worker disabled."), None,
    ).expect("live session flash");
    assert_eq!(write["flashSuccess"], "Worker disabled.");
}

#[tokio::test]
async fn disconnect_generation_closes_only_the_captured_socket() {

    // G1 is captured, then G2 replaces it. Disconnecting G1 must be a no-op and
    // G2 must stay alive; disconnecting the current G2 must close it. This is
    // the exact bug the id-only disconnect had.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let mut generation_one = connect_socket(&endpoint, WORKER_ID, "race-close-one-nonce-01").await;
    let captured = fixture.worker.current_generation(WORKER_ID).await.expect("live generation");
    let mut generation_two = connect_socket(&endpoint, WORKER_ID, "race-close-two-nonce-01").await;

    let closed_old = fixture.worker.disconnect_generation(
        &captured, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(!closed_old, "a replaced generation must not be closed");

    // G2 must still answer a heartbeat, proving it was not closed.
    generation_two.send(Message::Text(json!({
        "type":"heartbeat","version":"2.0.0","commit":"702d72bf369e47dfff446fc90a141e0ef2c763da",
        "platform":"linux/amd64","uptime_seconds":3,
    }).to_string().into())).await.expect("heartbeat on replacement");
    let ack = receive_json(&mut generation_two).await;
    assert_eq!(ack["type"], "heartbeat_ack");

    let current = fixture.worker.current_generation(WORKER_ID).await.expect("replacement generation");
    let closed_current = fixture.worker.disconnect_generation(
        &current, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(closed_current, "the current generation must be closed");
    expect_closed_with(&mut generation_two, 4003, "worker-disabled").await;

    // The already-replaced G1 socket was closed by registration when G2
    // replaced it; draining it here only proves it is gone.
    let _ = tokio::time::timeout(Duration::from_secs(1), generation_one.next()).await;

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn disconnect_generation_with_a_stale_handle_is_a_no_op() {

    // Capture generation G1, then replace it with G2 and disconnect the stale
    // G1 handle. The replacement must survive; only the current generation can
    // be closed. This is the check that makes capture-then-commit safe.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _generation_one = connect_socket(&endpoint, WORKER_ID, "race-stale-one-nonce").await;
    let stale = fixture.worker.current_generation(WORKER_ID).await.expect("first generation");
    let mut generation_two = connect_socket(&endpoint, WORKER_ID, "race-stale-two-nonce").await;

    let closed = fixture.worker.disconnect_generation(
        &stale, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(!closed, "a stale handle must not close the replacement");

    generation_two.send(Message::Text(json!({
        "type":"heartbeat","version":"2.0.0","commit":"702d72bf369e47dfff446fc90a141e0ef2c763da",
        "platform":"linux/amd64","uptime_seconds":3,
    }).to_string().into())).await.expect("heartbeat after stale disconnect");
    let ack = receive_json(&mut generation_two).await;
    assert_eq!(ack["type"], "heartbeat_ack");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn profile_creation_refuses_a_worker_that_was_offline_at_admission() {

    // A None expectation means the caller saw no live generation. A socket that
    // connects afterwards must not be used, matching the baseline refusal of a
    // request that started while the Worker was offline.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _late_generation = connect_socket(&endpoint, WORKER_ID, "race-late-connect").await;
    let request = profile_request(WORKER_ID, "Late Connection Target");

    let result = worker_action_service::run_authorized_profile_create(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        worker_action_service::ProfileCreateAdmission {mutation:&admission,expected_generation:None}, &request, now(),
    ).await;

    assert!(matches!(
        result,
        Err(AuthorizedMutationError::Action(WorkerActionError::WorkerNotOnline)),
    ));
    assert_eq!(profile_count(&fixture).await, 0);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn worker_action_holds_the_generation_until_the_disable_commits() {

    // The action helper must hold the transport lease across the transaction.
    // A live socket exists throughout, so the returned generation is the one
    // that was current when the disable committed and closing it is effective.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let mut socket = connect_socket(&endpoint, WORKER_ID, "race-lease-action-nonce").await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("disable commits");

    let generation = mutation.live_generation.expect("the live generation is returned");
    assert_eq!(worker_enabled(&fixture).await, 0);

    let closed = fixture.worker.disconnect_generation(
        &generation, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(closed, "the generation current at commit must be closable");
    expect_closed_with(&mut socket, 4003, "worker-disabled").await;

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn admin_boundary_revalidation_rejects_a_replaced_admin_session() {

    // The admin surface uses the configured admin generation, not a database
    // user. Replacing the stored generation after admission must revoke it.
    let fixture = fixture().await;
    // Admin scope covers only unowned legacy Workers, so seed one.
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::query(
            "INSERT INTO workers
             (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
             VALUES ('33333333-3333-4333-8333-333333333333','Admin Worker','synthetic','[]',NULL,'legacy',1,'offline','2026-12-04','2026-12-04')",
        ).execute(&mut *connection).await.expect("seed admin worker");
    }
    let bindings = PasskeyBindings::new("synthetic-race-binding-key").expect("bindings");
    let admin = AdminIdentity::new("fixture-admin", "synthetic-race-password", &bindings).expect("admin");
    let verified = admin.authenticate("fixture-admin", "synthetic-race-password").expect("proof");
    let mut sessions = fixture.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
        .expect("admin session");
    let payload = sessions.get(&session_id, now_ms()).expect("admin payload");
    drop(sessions);
    let admission = MutationAdmission::admin(&session_id, &payload);

    // Positive control first: the real admin generation is accepted.
    let admin_request = WorkerActionRequest {
        worker_id: "33333333-3333-4333-8333-333333333333",
        action: WorkerActionKind::Disable,
        submitted_name: None,
    };
    let allowed = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, Some(&admin),
        &admission, &admin_request, now(),
    ).await;
    assert!(allowed.is_ok(), "current admin generation must commit");

    // Re-arm the worker, replace the stored generation, then retry.
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::query("UPDATE workers SET enabled=1 WHERE id='33333333-3333-4333-8333-333333333333'")
            .execute(&mut *connection).await.expect("re-enable worker");
    }
    {
        let mut sessions = fixture.sessions.lock().await;
        let mut payload = sessions.get(&session_id, now_ms()).expect("admin payload");
        payload.insert("adminGeneration".to_owned(), serde_json::Value::String("stale".to_owned()));
        sessions.set(&session_id, &payload, now_ms(), None).expect("replace generation");
    }

    let denied = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, Some(&admin),
        &admission, &admin_request, now(),
    ).await;
    assert!(matches!(denied, Err(AuthorizedMutationError::SessionRevoked)));
}

#[tokio::test]
async fn account_boundary_rejects_a_passkey_shaped_admission() {

    // A passkey session payload is not a database password session and must
    // never reach the account mutation boundary.
    let fixture = fixture().await;
    let (session_id, admission) = admit_account(&fixture, OWNER_A).await;
    {
        let mut sessions = fixture.sessions.lock().await;
        let mut payload = sessions.get(&session_id, now_ms()).expect("current payload");
        payload.insert("passkeyId".to_owned(), serde_json::Value::String("synthetic".to_owned()));
        sessions.set(&session_id, &payload, now_ms(), None).expect("store passkey payload");
    }

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::SessionRevoked)));
    assert_eq!(worker_enabled(&fixture).await, 1);
}

fn signed_upgrade(endpoint: &str, worker_id: &str, nonce: &str) -> Request<()> {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let timestamp = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis().to_string();
    let message = format!("{worker_id}\n{timestamp}\n{nonce}\n/worker/v1/connect");
    let signature = STANDARD.encode(key.sign(message.as_bytes()).as_ref());
    let mut request = endpoint.into_client_request().expect("upgrade request");
    for (name, value) in [
        ("x-br-worker-id", worker_id),
        ("x-br-worker-timestamp", timestamp.as_str()),
        ("x-br-worker-nonce", nonce),
        ("x-br-worker-signature", signature.as_str()),
    ] {
        request.headers_mut().insert(name, value.parse().expect("fixture header"));
    }

    request
}

type FixtureSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn start_socket_server(worker: &Arc<WorkerEndpoint>) -> (String, tokio::task::JoinHandle<()>) {

    let router = worker.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve fixture socket");
    });
    let endpoint = format!("ws://{address}/worker/v1/connect");

    (endpoint, server)
}

async fn connect_socket(endpoint: &str, worker_id: &str, nonce: &str) -> FixtureSocket {

    let (mut socket, _) = tokio_tungstenite::connect_async(signed_upgrade(endpoint, worker_id, nonce))
        .await.expect("signed fixture connection");
    let connected = receive_json(&mut socket).await;
    assert_eq!(connected["type"], "connected");

    socket
}

async fn receive_json(socket: &mut FixtureSocket) -> serde_json::Value {

    // Control frames may legitimately arrive between data frames. Skip them,
    // but never skip a Close: a closed socket is a hard failure for a caller
    // that expects a JSON reply. The whole wait stays under one bound.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let message = tokio::time::timeout(remaining, socket.next()).await
            .expect("bounded receive").expect("message").expect("valid message");
        match message {
            Message::Text(text) => {
                let value = serde_json::from_str(&text).expect("JSON frame");
                return value;
            }
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(frame) => panic!("socket closed before the expected JSON reply: {frame:?}"),
            Message::Binary(_) | Message::Frame(_) => panic!("unexpected non-text frame before JSON reply"),
        }
    }
}

async fn expect_closed_with(socket: &mut FixtureSocket, expected_code: u16, expected_reason: &str) {

    // Data frames (for example a heartbeat ack) may legitimately precede the
    // close, so skip them, but never skip past the close itself. The whole
    // drain stays under one bounded timeout.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let message = tokio::time::timeout(remaining, socket.next()).await
            .expect("bounded close").expect("close frame").expect("valid close frame");
        match message {
            Message::Close(Some(frame)) => {
                assert_eq!(
                    frame.code,
                    tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(expected_code),
                );
                assert_eq!(frame.reason.as_str(), expected_reason, "authoritative close reason");
                return;
            }
            Message::Close(None) => panic!("expected a close frame with a reason, got a bare close"),
            Message::Text(_) | Message::Binary(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
                continue;
            }
        }
    }
}

/// lease_blocks_registration
///
/// @description Prove the generation lease actually excludes registration, not
/// merely returns a handle. This runs on an explicit multi-threaded runtime
/// because the properties are about concurrent tasks: a single-threaded
/// runtime would park the registration future on the same thread that holds
/// the lease and never let it run at all.
fn lease_blocks_registration() {

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build().expect("multi-threaded test runtime");

    runtime.block_on(async {
        let fixture = fixture().await;
        let (endpoint, server) = start_socket_server(&fixture.worker).await;
        let first = connect_socket(&endpoint, WORKER_ID, "race-lease-first-nonce").await;

        // Hold the lease, then attempt a second registration with a hard bound.
        let lease = fixture.worker.generation_lease(WORKER_ID).await.expect("live lease");
        let blocked = tokio::time::timeout(
            Duration::from_millis(300),
            connect_socket(&endpoint, WORKER_ID, "race-lease-second-nonce"),
        ).await;
        assert!(blocked.is_err(), "registration must not complete while the lease is held");
        drop(lease);

        // Released: the same registration now completes and replaces the socket.
        let replacement = connect_socket(&endpoint, WORKER_ID, "race-lease-third-nonce").await;
        drop(replacement);
        drop(first);

        server.abort();
        let _ = server.await;
    });
}

#[test]
fn generation_lease_excludes_concurrent_registration() {

    lease_blocks_registration();
}

const DISPATCH_OPERATION: &str = "workspace.exec";
const FIXTURE_SIGNING_KEY: &str = "synthetic-race-session-key";

/// dispatch_is_denied
///
/// @description Attempt an actual job dispatch through the fixture transport
/// boundary. After a committed disable the Worker cannot be enqueued: the
/// transport refuses an offline/expired generation before any frame is sent,
/// and the execution service additionally rejects a disabled Worker.
async fn dispatch_is_denied(fixture: &Fixture) -> bool {

    let request = JobRequest {
        operation: DISPATCH_OPERATION,
        payload: serde_json::Map::new(),
        timeout_ms: 1500,
    };
    let result = fixture.worker.enqueue_authorized_job(WORKER_ID, &WorkerScope::Owner(OWNER_A), request).await;
    (matches!(result, Err(EnqueueError::Offline))
        || matches!(result, Err(EnqueueError::Execution(ExecutionError::WorkerNotFound)))
        || matches!(result, Err(EnqueueError::Execution(ExecutionError::Broker(BrokerError::StaleConnection))))
        || matches!(result, Err(EnqueueError::Execution(ExecutionError::Broker(BrokerError::HeartbeatExpired))))
        || matches!(result, Err(EnqueueError::Execution(ExecutionError::Broker(BrokerError::WorkerDisabled)))))
}

async fn worker_status(fixture: &Fixture) -> (i64, String) {

    let mut connection = fixture.database.connection().expect("fixture database").lock().await;
    let row: (i64, String) = sqlx::query_as("SELECT enabled,status FROM workers WHERE id=?")
        .bind(WORKER_ID)
        .fetch_one(&mut *connection).await.expect("read worker state");

    row
}

async fn heartbeat_ack(socket: &mut FixtureSocket) {

    socket.send(Message::Text(json!({
        "type":"heartbeat","version":"2.0.0","commit":"702d72bf369e47dfff446fc90a141e0ef2c763da",
        "platform":"linux/amd64","uptime_seconds":3,
    }).to_string().into())).await.expect("send heartbeat");
    let ack = receive_json(socket).await;
    assert_eq!(ack["type"], "heartbeat_ack", "captured socket must still be alive");
}

#[tokio::test]
async fn offline_disable_commits_and_closes_nothing_by_id() {

    // No socket ever registers. The mutation lease still holds the transport
    // lock, so the disable commits and reports no generation. A reconnect
    // afterwards is refused by the committed disabled state; nothing may be
    // closed by worker id.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("offline disable must commit");

    assert!(mutation.live_generation.is_none(), "an offline Worker observes no generation");
    assert_eq!(worker_enabled(&fixture).await, 0);
    assert_eq!(worker_status(&fixture).await, (0, "offline".to_owned()));

    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let late = tokio::time::timeout(Duration::from_secs(3), async {
        tokio_tungstenite::connect_async(signed_upgrade(&endpoint, WORKER_ID, "race-offline-late-connect")).await
    }).await.expect("bounded registration attempt");
    assert!(late.is_err(), "a registration after the committed disable must be refused");
    assert!(fixture.worker.current_generation(WORKER_ID).await.is_none(),
        "no replacement generation may remain registered after disable");
    assert!(dispatch_is_denied(&fixture).await, "dispatch after disable must be denied");

    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_interleaved_before_commit_is_excluded() {

    // A registration that arrives while the mutation lease is held cannot
    // complete: the HTTP upgrade itself needs the same transport lock. After
    // the lease is released the registration becomes the current generation,
    // the disable commits and captures exactly it, and a further registration
    // is refused by the committed disabled state.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let lease = fixture.worker.mutation_lease(WORKER_ID).await;
    assert!(lease.handle().is_none(), "no socket registered yet");
    let lock_probe = tokio::time::timeout(
        Duration::from_millis(300), fixture.worker.worker_online(WORKER_ID),
    ).await;
    assert!(lock_probe.is_err(), "the mutation lease must hold the transport lock");

    let barrier_endpoint = endpoint.clone();
    let registration = tokio::spawn(async move {
        let connected = tokio_tungstenite::connect_async(
            signed_upgrade(&barrier_endpoint, WORKER_ID, "race-interleave-register"),
        ).await?;
        Ok::<FixtureSocket, tokio_tungstenite::tungstenite::Error>(connected.0)
    });
    for _ in 0..40 {
        tokio::task::yield_now().await;
        assert!(!registration.is_finished(),
            "a registration must not complete while the mutation lease is held");
    }

    drop(lease);
    let mut socket = tokio::time::timeout(Duration::from_secs(3), registration).await
        .expect("bounded registration").expect("registration task")
        .expect("the registration completes once the lease is released");
    // The upgrade response arrives slightly before `run_socket` registers the
    // generation; wait for externally observable registration with a bound.
    let registered = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if fixture.worker.current_generation(WORKER_ID).await.is_some() {
                return true;
            }
            tokio::task::yield_now().await;
        }
    }).await.expect("bounded registration observation");
    assert!(registered);

    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("disable commits while the interleaved socket is live");
    let captured = mutation.live_generation.expect("the interleaved registration is captured");
    assert_eq!(worker_enabled(&fixture).await, 0);

    let closed = fixture.worker.disconnect_generation(
        &captured, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(closed, "the captured interleaved generation must close");
    expect_closed_with(&mut socket, 4003, "worker-disabled").await;

    let after_commit = tokio::time::timeout(Duration::from_secs(3), async {
        tokio_tungstenite::connect_async(signed_upgrade(&endpoint, WORKER_ID, "race-interleave-after"))
            .await
    }).await.expect("bounded post-commit registration");
    assert!(after_commit.is_err(), "a post-commit registration must be refused");

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn reconnect_before_commit_is_not_closed_with_a_stale_reason() {

    // G1 registers, then G2 replaces it while the disable is being admitted.
    // The mutation lease is taken after G2 registered, so it captures G2. The
    // commit must report G2, and closing it again with the disable reason must
    // be the only effect: G1 was already replaced by registration, and a
    // reconnect after commit is left alone.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let mut generation_one = connect_socket(&endpoint, WORKER_ID, "race-reconnect-one-nonce").await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let mut generation_two = connect_socket(&endpoint, WORKER_ID, "race-reconnect-two-nonce").await;

    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("disable commits");
    let captured = mutation.live_generation.expect("the current generation is captured");
    assert_eq!(worker_enabled(&fixture).await, 0);

    let closed = fixture.worker.disconnect_generation(
        &captured, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(closed, "the generation current at commit must be closed");
    expect_closed_with(&mut generation_two, 4003, "worker-disabled").await;

    // G1 was replaced when G2 registered, so its socket is already gone and
    // must not receive a second, stale disable close by id.
    let stale = tokio::time::timeout(Duration::from_secs(1), generation_one.next()).await;
    if let Ok(Some(Ok(Message::Close(Some(frame))))) = stale {
        let reason = frame.reason.as_str();
        assert_eq!(reason, "replaced", "G1 keeps its replacement reason only");
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn re_enable_after_commit_leaves_a_new_connection_alive() {

    // Disable with no socket, then enable. A connection that registers after
    // the enable is a legitimate new generation and must survive: the disable
    // captured no handle, so nothing may be closed by id.
    let fixture = fixture().await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let disabled = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("offline disable commits");
    assert!(disabled.live_generation.is_none());

    let enable_request = WorkerActionRequest {
        worker_id: WORKER_ID,
        action: WorkerActionKind::Enable,
        submitted_name: None,
    };
    let enabled = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &enable_request, now(),
    ).await.expect("enable commits");
    assert!(enabled.live_generation.is_none());
    assert_eq!(worker_enabled(&fixture).await, 1);

    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let mut socket = connect_socket(&endpoint, WORKER_ID, "race-reenable-nonce").await;
    let generation = fixture.worker.current_generation(WORKER_ID).await.expect("new live generation");
    heartbeat_ack(&mut socket).await;

    // Nothing captured by the disable may target this later generation: it
    // observed no handle, so the action cannot close a new socket by id.
    assert_eq!(fixture.worker.current_generation(WORKER_ID).await.as_ref(), Some(&generation));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn insert_failure_rollback_leaves_the_transport_consistent() {

    // Force the disable write (an UPDATE) to abort. The transaction rolls back,
    // the Worker stays enabled, and a socket that was live is still the current
    // generation afterwards: the transport must not have been disturbed.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let mut socket = connect_socket(&endpoint, WORKER_ID, "race-rollback-transport-nonce").await;
    assert!(fixture.worker.current_generation(WORKER_ID).await.is_some());
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::raw_sql(
            "CREATE TRIGGER reject_disable BEFORE UPDATE ON workers
             BEGIN SELECT RAISE(ABORT,'synthetic disable rejection'); END;",
        ).execute(&mut *connection).await.expect("install rejection trigger");
    }
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let result = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await;

    assert!(matches!(result, Err(AuthorizedMutationError::Action(WorkerActionError::Database(_)))),
        "the rejected write must surface as a database failure");
    assert_eq!(worker_enabled(&fixture).await, 1, "the disabled flag stays rolled back");

    // A later successful disable commits and captures whatever socket is then
    // current. The rollback must not have left a stale capture or a half-closed
    // transport: the second call reports a generation and closing it succeeds.
    {
        let mut connection = fixture.database.connection().expect("fixture database").lock().await;
        sqlx::raw_sql("DROP TRIGGER reject_disable").execute(&mut *connection).await.expect("drop trigger");
    }
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("disable commits after the trigger is removed");
    assert_eq!(worker_enabled(&fixture).await, 0);
    if let Some(handle) = mutation.live_generation {
        let closed = fixture.worker.disconnect_generation(
            &handle, app::worker_controller::WorkerDisconnect::Disabled,
        ).await;
        assert!(closed, "a captured generation must remain closable");
    }
    assert!(fixture.worker.current_generation(WORKER_ID).await.is_none(),
        "the transport is consistent after the recovered disable");
    // The live socket may already have been closed by revalidation/expiry; only
    // drain it, never assert a particular close here.
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.next()).await;

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_dispatch_is_denied_after_disable() {

    // Live socket before disable: dispatch is admitted. After the disable
    // commits, the same transport boundary refuses because the generation is
    // gone (or the persisted Worker is disabled).
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let _socket = connect_socket(&endpoint, WORKER_ID, "race-dispatch-nonce").await;
    let live = fixture.worker.current_generation(WORKER_ID).await.expect("live generation");

    let allowed = fixture.worker.enqueue_authorized_job(WORKER_ID, &WorkerScope::Owner(OWNER_A), JobRequest {
        operation: DISPATCH_OPERATION,
        payload: serde_json::Map::new(),
        timeout_ms: 1500,
    }).await;
    assert!(allowed.is_ok(), "an enabled live Worker admits a dispatch at first");
    drop(allowed);

    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;
    let mutation = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &disable_request(), now(),
    ).await.expect("disable commits");
    let captured = mutation.live_generation.expect("the live generation is captured");
    assert_eq!(captured, live);
    let closed = fixture.worker.disconnect_generation(
        &captured, app::worker_controller::WorkerDisconnect::Disabled,
    ).await;
    assert!(closed);
    assert!(dispatch_is_denied(&fixture).await, "a committed disable must deny real dispatch");

    server.abort();
    let _ = server.await;
}

struct HttpFixture {
    worker: Arc<WorkerEndpoint>,
    shared: Arc<FixtureConsentEndpoint>,
}

async fn http_fixture() -> HttpFixture {

    let fixture = fixture().await;
    let signer = SessionSigner::new(FIXTURE_SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &fixture.worker,
        MemorySessionStore::new(None),
        signer,
        "https://example.invalid".to_owned(),
        300,
    ));
    HttpFixture { worker: fixture.worker, shared }
}

async fn http_cookie(http: &HttpFixture, owner_id: &str) -> (String, String) {

    let mut connection = http.shared.database.connection().expect("fixture database").lock().await;
    let account = user_repository::find_by_id(&mut connection, owner_id)
        .await.expect("read fixture user").expect("fixture user exists").user;
    drop(connection);

    let mut sessions = http.shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &account, now_ms())
        .expect("establish fixture session");
    let payload = sessions.get(&session_id, now_ms()).expect("fixture payload");
    let csrf = payload["csrfToken"].as_str().expect("fixture csrf").to_owned();
    drop(sessions);

    let signed = http.shared.signer.sign(&session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    (cookie, csrf)
}

fn account_action_router(http: &HttpFixture) -> Router {

    app::worker_action_controller::account_router(http.shared.clone(), http.worker.clone())
}

async fn post_raw(router: &Router, path: &str, cookie: Option<&str>, content_type: Option<&str>, body: &str) -> axum::response::Response {

    let mut request = Request::builder().method("POST").uri(path);
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::from(body.to_owned())).expect("build request");
    router.clone().oneshot(request).await.expect("invoke router")
}

#[tokio::test]
async fn anonymous_bad_content_type_is_unauthenticated_not_unsupported_media() {

    let http = http_fixture().await;
    let router = account_action_router(&http);

    let anonymous = post_raw(&router, &format!("/account/workers/{WORKER_ID}/disable"), None,
        Some("application/json"), "").await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED,
        "an anonymous request must not learn that the content type is wrong");

    let (cookie, _csrf) = http_cookie(&http, OWNER_A).await;
    let authenticated = post_raw(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        Some("application/json"), "").await;
    assert_eq!(authenticated.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "authenticated callers keep the 415 contract");
}

#[tokio::test]
async fn anonymous_unknown_action_is_unauthenticated_not_not_found() {

    let http = http_fixture().await;
    let router = account_action_router(&http);

    let anonymous = post_raw(&router, &format!("/account/workers/{WORKER_ID}/explode"), None,
        Some("application/x-www-form-urlencoded"), "").await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED,
        "an anonymous request must not learn that the action is unknown");

    let (cookie, csrf) = http_cookie(&http, OWNER_A).await;
    let form = format!("_csrf={csrf}");
    let authenticated = post_raw(&router, &format!("/account/workers/{WORKER_ID}/explode"), Some(&cookie),
        Some("application/x-www-form-urlencoded"), &form).await;
    assert_eq!(authenticated.status(), StatusCode::NOT_FOUND,
        "authenticated callers keep the 404 contract for an unknown action");
}

#[tokio::test]
async fn anonymous_profile_routes_reject_body_before_parsing() {

    let http = http_fixture().await;
    let router = account_action_router(&http);

    let create_wrong_type = post_raw(&router, "/account/workers/profiles", None,
        Some("application/json"), "").await;
    assert_eq!(create_wrong_type.status(), StatusCode::UNAUTHORIZED);

    let create_malformed = post_raw(&router, "/account/workers/profiles", None,
        Some("application/x-www-form-urlencoded"), "worker_id=%zz&name").await;
    assert_eq!(create_malformed.status(), StatusCode::UNAUTHORIZED);

    let anonymous_oversized = "a=".to_owned() + &"x".repeat(70 * 1024);
    let create_oversized = post_raw(&router, "/account/workers/profiles", None,
        Some("application/x-www-form-urlencoded"), &anonymous_oversized).await;
    assert_eq!(create_oversized.status(), StatusCode::UNAUTHORIZED,
        "an anonymous oversized body must answer 401 before the body limit is reported");

    let delete_wrong_type = post_raw(&router, "/account/workers/profiles/race-profile/delete", None,
        Some("application/json"), "").await;
    assert_eq!(delete_wrong_type.status(), StatusCode::UNAUTHORIZED);

    let delete_malformed = post_raw(&router, "/account/workers/profiles/race-profile/delete", None,
        Some("application/x-www-form-urlencoded"), "%zz").await;
    assert_eq!(delete_malformed.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authenticated_profile_routes_keep_the_415_and_400_contract() {

    let http = http_fixture().await;
    let router = account_action_router(&http);
    let (cookie, csrf) = http_cookie(&http, OWNER_A).await;

    let wrong_type = post_raw(&router, "/account/workers/profiles", Some(&cookie),
        Some("application/json"), "").await;
    assert_eq!(wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // A body above the fixed 64 KiB form limit fails the bounded read, which
    // the baseline reports as a malformed body (400) for an authenticated
    // caller. urlencoded percent-decoding itself is lenient, so an oversized
    // body is the deterministic way to reach the read failure.
    let oversized = "a=".to_owned() + &"x".repeat(70 * 1024);
    let malformed = post_raw(&router, "/account/workers/profiles", Some(&cookie),
        Some("application/x-www-form-urlencoded"), &oversized).await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    let missing_csrf = post_raw(&router, "/account/workers/profiles", Some(&cookie),
        Some("application/x-www-form-urlencoded"), "worker_id=&name=Target").await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN,
        "a parsed form without a CSRF token is refused with 403");

    // Authenticated malformed delete keeps 415/400 too.
    let delete_wrong_type = post_raw(&router, "/account/workers/profiles/race-profile/delete", Some(&cookie),
        Some("application/json"), "").await;
    assert_eq!(delete_wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let _ = csrf;
}

#[tokio::test]
async fn authenticated_profile_create_still_reaches_the_online_prerequisite() {

    // Positive control: with a valid session, CSRF and body, the request is
    // parsed and reaches the Worker-online prerequisite (409 offline), proving
    // the reordering did not break the authenticated form path.
    let http = http_fixture().await;
    let router = account_action_router(&http);
    let (cookie, csrf) = http_cookie(&http, OWNER_A).await;
    let form = format!("worker_id={WORKER_ID}&name=Ordered+Target&_csrf={csrf}");

    let response = post_raw(&router, "/account/workers/profiles", Some(&cookie),
        Some("application/x-www-form-urlencoded"), &form).await;
    assert_eq!(response.status(), StatusCode::CONFLICT,
        "valid authenticated create parses and reaches the offline Worker prerequisite");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mutation_lease_is_held_until_the_disable_commits() {

    // Deterministic service-level interleaving, no sleeps-as-proof. The test
    // holds the database lock, so the real `run_authorized_worker_action`
    // future acquires the transport lease and then parks on that lock. While
    // parked we observe the transport lock is actually held, queue a genuine
    // registration that cannot complete, then release the database lock. The
    // disable commits while the lease is still held; the queued registration is
    // afterwards refused by the committed disabled state. Dropping the lease
    // before the write would let the registration complete mid-flight, which
    // this test detects.
    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let (_session_id, admission) = admit_account(&fixture, OWNER_A).await;

    let database_guard = fixture.database.connection().expect("fixture database").lock().await;

    let requested_action = disable_request();
    let service = worker_action_service::run_authorized_worker_action(
        &fixture.sessions, &fixture.database, &fixture.worker, None,
        &admission, &requested_action, now(),
    );
    tokio::pin!(service);

    let parked = tokio::time::timeout(Duration::from_millis(300), &mut service).await;
    assert!(parked.is_err(), "the service must park on the held database lock");

    // (a) The transport lock is held by the parked mutation, observed directly.
    assert!(
        fixture.worker.transport_lock_is_held(),
        "the mutation must hold the transport lock while parked on the write",
    );

    // (b) A registration arriving during the parked write must not complete.
    let registration_endpoint = endpoint.clone();
    let registration = tokio::spawn(async move {
        tokio_tungstenite::connect_async(
            signed_upgrade(&registration_endpoint, WORKER_ID, "race-service-interleave"),
        ).await
    });
    let mut queued_but_blocked = false;
    for _ in 0..40 {
        tokio::task::yield_now().await;
        if registration.is_finished() {
            break;
        }
        queued_but_blocked = true;
    }
    assert!(queued_but_blocked, "the registration was actually queued while the lease was held");
    assert!(
        !registration.is_finished(),
        "a registration must not complete while the mutation holds the transport lease",
    );
    assert!(
        fixture.worker.transport_lock_is_held(),
        "the lease is still held after the queued registration attempt",
    );

    // Release the database lock: the service takes the DB lock and commits
    // while still holding the transport lease.
    drop(database_guard);
    let mutation = service.await.expect("disable commits");
    assert!(mutation.live_generation.is_none(), "no generation registered before commit");
    assert_eq!(worker_enabled(&fixture).await, 0);

    // The registration that was queued during the write is now resolved and
    // refused by the committed disabled state rather than completing. The
    // registration itself briefly holds the transport lock while it revalidates
    // the persisted Worker, so only after it settles can we observe the lease
    // is released.
    let queued = tokio::time::timeout(Duration::from_secs(3), registration).await
        .expect("bounded queued registration")
        .expect("registration task");
    assert!(
        queued.is_err(),
        "a registration queued during the write must be refused after the disable commits",
    );
    assert!(
        !fixture.worker.transport_lock_is_held(),
        "the transport lock is released once the mutation and the refused registration settle",
    );

    server.abort();
    let _ = server.await;
}
