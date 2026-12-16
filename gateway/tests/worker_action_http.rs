use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde_json::json;
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::worker_action_controller;
use app::worker_controller::WorkerEndpoint;

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";
const WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_WORKER_ID: &str = "22222222-2222-4222-8222-222222222222";
const ADMIN_WORKER_ID: &str = "33333333-3333-4333-8333-333333333333";
const PROFILE_ID: &str = "44444444-4444-4444-8444-444444444444";
const OTHER_OWNER_PROFILE_ID: &str = "55555555-5555-4555-8555-555555555555";
const ADMIN_PROFILE_ID: &str = "66666666-6666-4666-8666-666666666666";
const SIGNING_KEY: &str = "synthetic-worker-action-session-key";
const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";

fn fixture_key_pem() -> String {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(spki));

    pem
}

async fn seed_worker(
    connection: &mut SqliteConnection,
    worker_id: &str,
    name: &str,
    owner: Option<&str>,
    enabled: bool,
    status: &str,
    public_key: &str,
) {

    let enabled_flag = i64::from(enabled);
    let execution_mode = if owner.is_some() { "personal" } else { "legacy" };
    sqlx::query(
        "INSERT INTO workers
        (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
        VALUES (?,?,?,'[\"workspace.exec\"]',?,?,?,?,'2026-12-04','2026-12-04')",
    )
    .bind(worker_id)
    .bind(name)
    .bind(public_key)
    .bind(owner)
    .bind(execution_mode)
    .bind(enabled_flag)
    .bind(status)
    .execute(&mut *connection)
    .await
    .expect("seed fixture worker");
}

async fn seed_profile(connection: &mut SqliteConnection, profile_id: &str, name: &str, worker_id: &str) {

    sqlx::query(
        "INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
        VALUES (?,?,NULL,?,'',1,'2026-12-04','2026-12-04')",
    )
    .bind(profile_id)
    .bind(name)
    .bind(worker_id)
    .execute(&mut *connection)
    .await
    .expect("seed fixture profile");
}

/// disposable_database
///
/// @description Build one migrated in-memory database with two owners, one
/// personal Worker each and one admin-owned legacy Worker. Only synthetic rows.
async fn disposable_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    seed_database(&mut connection).await;
    connection
}

async fn seed_database(connection: &mut SqliteConnection) {

    for owner in [OWNER_A, OWNER_B] {
        sqlx::query(
            "INSERT INTO users (id,username,password_hash,role,status,session_version,created_at,updated_at)
            VALUES (?,?,'synthetic','user','active',1,'2026-12-04','2026-12-04')",
        )
        .bind(owner)
        .bind(owner)
        .execute(&mut *connection)
        .await
        .expect("seed fixture owner");
    }
    let key = fixture_key_pem();
    seed_worker(connection, WORKER_ID, "Active Worker", Some(OWNER_A), true, "offline", &key).await;
    seed_worker(connection, OTHER_WORKER_ID, "Other Worker", Some(OWNER_B), true, "offline", &key).await;
    seed_worker(connection, ADMIN_WORKER_ID, "Admin Worker", None, true, "offline", &key).await;

}

struct Fixture {
    worker: Arc<WorkerEndpoint>,
    shared: Arc<FixtureConsentEndpoint>,
    endpoint: String,
    server: tokio::task::JoinHandle<()>,
}

async fn start_fixture() -> Fixture {

    let connection = disposable_database().await;
    start_fixture_with_database(DatabaseRuntime::for_tests(connection)).await
}

async fn start_fixture_with_database(database: DatabaseRuntime) -> Fixture {

    let worker = WorkerEndpoint::new(database)
        .await
        .expect("disposable worker endpoint");
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker,
        MemorySessionStore::new(None),
        signer,
        "https://example.invalid".to_owned(),
        300,
    ));
    let router = worker.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve fixture socket");
    });
    let endpoint = format!("ws://{address}/worker/v1/connect");

    Fixture { worker, shared, endpoint, server }
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn user_cookie(shared: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let record = user_repository::find_by_id(&mut connection, user_id)
        .await
        .expect("read fixture user")
        .expect("fixture user exists")
        .user;
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_user_session(&mut sessions, None, &record, now_ms())
        .expect("establish fixture session");
    let payload = sessions.get(&session_id, now_ms()).expect("fixture session payload");
    let csrf = payload["csrfToken"].as_str().expect("fixture csrf").to_owned();
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    drop(connection);

    // Replace the fresh store's session into the shared store so the router
    // can resolve it. Both stores use the same expiry semantics.
    let mut shared_sessions = shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store fixture session");

    (cookie, csrf)
}

async fn admin_cookie(shared: &FixtureConsentEndpoint, bindings: &PasskeyBindings) -> (String, String) {

    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, bindings).expect("fixture admin");
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("fixture admin proof");
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms()).expect("admin payload");
    let csrf = payload["csrfToken"].as_str().expect("admin csrf").to_owned();
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign admin session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    let mut shared_sessions = shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store admin session");

    (cookie, csrf)
}

async fn account_router(fixture: &Fixture) -> Router {

    worker_action_controller::account_router(fixture.shared.clone(), fixture.worker.clone())
}

async fn admin_router(fixture: &Fixture, bindings: &PasskeyBindings) -> Router {

    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, bindings).expect("fixture admin");
    worker_action_controller::admin_router(
        fixture.shared.clone(),
        fixture.worker.clone(),
        admin,
    )
}

fn action_form(name: Option<&str>, csrf: Option<&str>) -> String {

    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if let Some(name) = name {
        pairs.push(("name", name));
    }
    if let Some(csrf) = csrf {
        pairs.push(("_csrf", csrf));
    }
    serde_urlencoded::to_string(pairs).expect("encode action form")
}

async fn post_form(router: &Router, path: &str, cookie: Option<&str>, form: String) -> axum::response::Response {

    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::from(form)).expect("build action request");
    router.clone().oneshot(request).await.expect("invoke action router")
}

async fn worker_row(shared: &FixtureConsentEndpoint, worker_id: &str) -> Option<(String, i64, String)> {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_as::<_, (String, i64, String)>("SELECT name,enabled,status FROM workers WHERE id=?")
        .bind(worker_id)
        .fetch_optional(&mut *connection)
        .await
        .expect("read fixture worker")
}

async fn profile_count(shared: &FixtureConsentEndpoint) -> i64 {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut *connection)
        .await
        .expect("count fixture profiles");

    count
}

async fn session_flash(shared: &FixtureConsentEndpoint, cookie: &str) -> serde_json::Map<String, serde_json::Value> {

    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    let session_id = shared.signer.verify(&decoded).expect("verify cookie");
    let mut sessions = shared.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms()).expect("session exists");
    let mut flash = serde_json::Map::new();
    if let Some(success) = payload.get("flashSuccess") {
        flash.insert("flashSuccess".into(), success.clone());
    }
    if let Some(error) = payload.get("flashError") {
        flash.insert("flashError".into(), error.clone());
    }

    flash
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

async fn connect_socket(endpoint: &str, worker_id: &str, nonce: &str) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {

    let (mut socket, _) = tokio_tungstenite::connect_async(signed_upgrade(endpoint, worker_id, nonce))
        .await
        .expect("signed fixture connection");
    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded connect").expect("connect frame").expect("valid frame");
    let text = message.into_text().expect("text frame");
    let value: serde_json::Value = serde_json::from_str(&text).expect("connect JSON");
    assert_eq!(value["type"], "connected");

    socket
}

/// expect_closed_with
///
/// @description Await the authoritative close frame and assert the exact
/// baseline code and reason. The fixture's `disconnect_worker` signals the
/// business reason (4003 worker-disabled / 4004 worker-removed) before
/// teardown, so a generic 1000 close would be a regression, not an acceptable
/// substitute.
async fn expect_closed_with(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    expected_code: u16,
    expected_reason: &str,
) {

    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded close").expect("close frame").expect("valid close frame");
    let Message::Close(Some(frame)) = message else {
        panic!("expected a close frame, got {message:?}");
    };
    let actual_code = frame.code;
    let actual_reason: &str = frame.reason.as_ref();
    assert_eq!(actual_code, tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(expected_code));
    assert_eq!(actual_reason, expected_reason);
}

#[tokio::test]
async fn enable_disable_and_rename_persist_for_the_owner() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    sqlx::query("UPDATE workers SET enabled=0,status='offline' WHERE id=?")
        .bind(WORKER_ID)
        .execute(&mut *fixture.shared.database.connection().expect("db").lock().await)
        .await
        .expect("seed disabled fixture");

    let enabled = post_form(&router, &format!("/account/workers/{WORKER_ID}/enable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(enabled.status(), StatusCode::SEE_OTHER);
    let location = enabled.headers()[header::LOCATION].to_str().expect("location");
    assert_eq!(location, format!("/account/workers?check={WORKER_ID}"));
    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);

    let disabled = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(disabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(disabled.headers()[header::LOCATION], "/account/workers");
    let (_, enabled_flag, status) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 0);
    assert_eq!(status, "offline");

    let renamed = post_form(&router, &format!("/account/workers/{WORKER_ID}/edit"), Some(&cookie),
        action_form(Some("Renamed Worker"), Some(&csrf))).await;
    assert_eq!(renamed.status(), StatusCode::SEE_OTHER);
    let (name, _, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(name, "Renamed Worker");
    let flash = session_flash(&fixture.shared, &cookie).await;
    assert_eq!(flash["flashSuccess"], "Worker name updated.");

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn wrong_owner_id_is_not_found_and_never_mutates() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_B).await;
    let router = account_router(&fixture).await;

    // OWNER_B submits OWNER_A's worker id through their own session.
    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);

    let missing = post_form(&router, "/account/workers/99999999-9999-4999-8999-999999999999/enable", Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn missing_or_wrong_csrf_is_forbidden_and_never_mutates() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let missing = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, None)).await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);

    let wrong = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some("wrong"))).await;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);

    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);
    assert_ne!(csrf.len(), 0);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn unauthenticated_missing_cookie_stale_version_and_disabled_user_are_rejected() {

    let fixture = start_fixture().await;
    let router = account_router(&fixture).await;

    let anonymous = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), None,
        action_form(None, None)).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        sqlx::query("UPDATE users SET session_version=2 WHERE id=?").bind(OWNER_A)
            .execute(&mut *connection).await.expect("bump version");
    }
    let stale = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);

    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        sqlx::query("UPDATE users SET status='disabled' WHERE id=?").bind(OWNER_A)
            .execute(&mut *connection).await.expect("disable user");
    }
    let disabled = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(disabled.status(), StatusCode::FORBIDDEN);

    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn disable_disconnects_a_live_signed_socket() {

    let fixture = start_fixture().await;
    let mut socket = connect_socket(&fixture.endpoint, WORKER_ID, "synthetic-action-disable").await;
    assert!(fixture.worker.worker_online(WORKER_ID).await);
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    expect_closed_with(&mut socket, 4003, "worker-disabled").await;
    assert!(!fixture.worker.worker_online(WORKER_ID).await);
    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 0);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn profile_create_requires_online_worker_then_succeeds_with_live_socket() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;
    let form = || serde_urlencoded::to_string([
        ("worker_id", WORKER_ID), ("name", "Fixture Target"),
        ("description", "synthetic"), ("enabled", "true"), ("_csrf", csrf.as_str()),
    ]).expect("encode profile form");

    let offline = post_form(&router, "/account/workers/profiles", Some(&cookie), form()).await;
    assert_eq!(offline.status(), StatusCode::CONFLICT);
    assert_eq!(profile_count(&fixture.shared).await, 0);

    let mut socket = connect_socket(&fixture.endpoint, WORKER_ID, "synthetic-profile-online").await;
    let created = post_form(&router, "/account/workers/profiles", Some(&cookie), form()).await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert_eq!(created.headers()[header::LOCATION], "/account/workers");
    assert_eq!(profile_count(&fixture.shared).await, 1);
    let flash = session_flash(&fixture.shared, &cookie).await;
    assert_eq!(flash["flashSuccess"], "Execution target created through the active Worker.");

    // A foreign worker id must be 404 even while that Worker is online.
    let foreign = post_form(&router, "/account/workers/profiles", Some(&cookie),
        serde_urlencoded::to_string([
            ("worker_id", OTHER_WORKER_ID), ("name", "Stolen Target"),
            ("enabled", "true"), ("_csrf", csrf.as_str()),
        ]).expect("foreign form")).await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(profile_count(&fixture.shared).await, 1);

    socket.send(Message::Close(None)).await.expect("close fixture socket");
    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn profile_delete_is_owner_scoped() {

    let fixture = start_fixture().await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        seed_profile(&mut connection, PROFILE_ID, "Own Profile", WORKER_ID).await;
        seed_profile(&mut connection, OTHER_OWNER_PROFILE_ID, "Other Profile", OTHER_WORKER_ID).await;
    }
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let foreign = post_form(&router, &format!("/account/workers/profiles/{OTHER_OWNER_PROFILE_ID}/delete"),
        Some(&cookie), action_form(None, Some(&csrf))).await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(profile_count(&fixture.shared).await, 2);

    let deleted = post_form(&router, &format!("/account/workers/profiles/{PROFILE_ID}/delete"),
        Some(&cookie), action_form(None, Some(&csrf))).await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert_eq!(profile_count(&fixture.shared).await, 1);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn admin_rejects_user_and_stale_admin_sessions_then_acts_on_legacy_worker() {

    let fixture = start_fixture().await;
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("bindings");
    let router = admin_router(&fixture, &bindings).await;

    // A plain database user session must not pass the admin surface.
    let (user_cookie_value, user_csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let denied = post_form(&router, &format!("/admin/workers/{ADMIN_WORKER_ID}/disable"), Some(&user_cookie_value),
        action_form(None, Some(&user_csrf))).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let (_, enabled_flag, _) = worker_row(&fixture.shared, ADMIN_WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);

    let (admin_cookie_value, admin_csrf) = admin_cookie(&fixture.shared, &bindings).await;
    {
        let (_, encoded) = admin_cookie_value.split_once('=').expect("cookie pair");
        let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode");
        let session_id = fixture.shared.signer.verify(&decoded).expect("verify admin");
        let mut sessions = fixture.shared.sessions.lock().await;
        let mut payload = sessions.get(session_id, now_ms()).expect("admin session");
        payload.insert("adminGeneration".into(), json!("stale-generation"));
        sessions.set(session_id, &payload, now_ms(), None).expect("invalidate generation");
    }
    let stale = post_form(&router, &format!("/admin/workers/{ADMIN_WORKER_ID}/disable"), Some(&admin_cookie_value),
        action_form(None, Some(&admin_csrf))).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);

    let (admin_cookie_value, admin_csrf) = admin_cookie(&fixture.shared, &bindings).await;
    let disabled = post_form(&router, &format!("/admin/workers/{ADMIN_WORKER_ID}/disable"), Some(&admin_cookie_value),
        action_form(None, Some(&admin_csrf))).await;
    assert_eq!(disabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(disabled.headers()[header::LOCATION], "/admin/workers");
    let (_, enabled_flag, _) = worker_row(&fixture.shared, ADMIN_WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 0);

    let enabled = post_form(&router, &format!("/admin/workers/{ADMIN_WORKER_ID}/enable"), Some(&admin_cookie_value),
        action_form(None, Some(&admin_csrf))).await;
    assert_eq!(enabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(enabled.headers()[header::LOCATION], format!("/admin/workers?check={ADMIN_WORKER_ID}"));
    let (_, enabled_flag, _) = worker_row(&fixture.shared, ADMIN_WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn admin_profile_delete_removes_admin_owned_profile() {

    let fixture = start_fixture().await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        seed_profile(&mut connection, ADMIN_PROFILE_ID, "Admin Target", ADMIN_WORKER_ID).await;
        seed_profile(&mut connection, PROFILE_ID, "Owned Target", WORKER_ID).await;
    }
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("bindings");
    let router = admin_router(&fixture, &bindings).await;
    let (admin_cookie_value, admin_csrf) = admin_cookie(&fixture.shared, &bindings).await;

    let deleted = post_form(&router, &format!("/admin/workers/profiles/{ADMIN_PROFILE_ID}/delete"),
        Some(&admin_cookie_value), action_form(None, Some(&admin_csrf))).await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert_eq!(deleted.headers()[header::LOCATION], "/admin/workers");
    assert_eq!(profile_count(&fixture.shared).await, 1);

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn unsupported_action_is_not_found_and_leaves_worker_unchanged() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/explode"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let (name, enabled_flag, status) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!((name.as_str(), enabled_flag, status.as_str()), ("Active Worker", 1, "offline"));

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn rename_conflict_is_reported_and_rolls_back() {

    let fixture = start_fixture().await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        seed_worker(&mut connection, "77777777-7777-4777-8777-777777777777", "Taken Name", Some(OWNER_A), true, "offline", &fixture_key_pem()).await;
    }
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let conflict = post_form(&router, &format!("/account/workers/{WORKER_ID}/edit"), Some(&cookie),
        action_form(Some("taken name"), Some(&csrf))).await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let (name, _, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(name, "Active Worker");

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn enable_does_not_disconnect_a_live_socket() {

    let fixture = start_fixture().await;
    let mut socket = connect_socket(&fixture.endpoint, WORKER_ID, "synthetic-action-enable").await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/enable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(fixture.worker.worker_online(WORKER_ID).await);
    let frame = tokio::time::timeout(Duration::from_millis(250), socket.next()).await;
    assert!(frame.is_err(), "enable must not close the live socket");

    socket.send(Message::Close(None)).await.expect("close fixture socket");
    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn admin_profile_create_requires_online_worker() {

    let fixture = start_fixture().await;
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("bindings");
    let router = admin_router(&fixture, &bindings).await;
    let (admin_cookie_value, admin_csrf) = admin_cookie(&fixture.shared, &bindings).await;
    let form = || serde_urlencoded::to_string([
        ("worker_id", ADMIN_WORKER_ID), ("name", "Admin Target"),
        ("enabled", "true"), ("_csrf", admin_csrf.as_str()),
    ]).expect("encode admin profile form");

    let offline = post_form(&router, "/admin/workers/profiles", Some(&admin_cookie_value), form()).await;
    assert_eq!(offline.status(), StatusCode::CONFLICT);
    assert_eq!(profile_count(&fixture.shared).await, 0);

    let mut socket = connect_socket(&fixture.endpoint, ADMIN_WORKER_ID, "synthetic-admin-profile-online").await;
    let created = post_form(&router, "/admin/workers/profiles", Some(&admin_cookie_value), form()).await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert_eq!(profile_count(&fixture.shared).await, 1);

    // A personally owned Worker is outside the admin (ownerless) fleet scope.
    let foreign = post_form(&router, "/admin/workers/profiles", Some(&admin_cookie_value),
        serde_urlencoded::to_string([
            ("worker_id", WORKER_ID), ("name", "Stolen Target"),
            ("enabled", "true"), ("_csrf", admin_csrf.as_str()),
        ]).expect("foreign form")).await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    socket.send(Message::Close(None)).await.expect("close fixture socket");
    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn remove_without_remote_ack_is_conflict_and_keeps_the_record() {

    let fixture = start_fixture().await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/remove"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(worker_row(&fixture.shared, WORKER_ID).await.is_some());
    let flash = session_flash(&fixture.shared, &cookie).await;
    assert!(!flash.contains_key("flashSuccess"));

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn remove_rust_preflight_and_legacy_rejection_preserve_record() {

    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir_in("/tmp").expect("disposable dev directory");
    std::fs::set_permissions(directory.path(),std::fs::Permissions::from_mode(0o700)).expect("private directory");
    std::fs::File::create(directory.path().join("mcp_worker.sqlite")).expect("disposable database");
    let database = DatabaseRuntime::open_owned_dev(directory.path(),"2026-12-16T00:00:00Z").await.expect("owned dev database");
    {
        let mut connection = database.connection().expect("database").lock().await;
        seed_database(&mut connection).await;
    }
    let fixture = start_fixture_with_database(database).await;
    let (cookie,csrf) = user_cookie(&fixture.shared,OWNER_A).await;
    let router = account_router(&fixture).await;
    let path = format!("/account/workers/{WORKER_ID}/remove");
    let mut socket = connect_socket(&fixture.endpoint,WORKER_ID,"synthetic-remove-runtime").await;
    socket.send(Message::Text(json!({"type":"heartbeat","runtime":"rust","version":"3.0.11","platform":"linux/amd64"}).to_string().into())).await.expect("Rust heartbeat");
    let ack = tokio::time::timeout(Duration::from_secs(3),socket.next()).await.expect("heartbeat deadline").expect("heartbeat ack").expect("frame");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&ack.into_text().expect("text")).expect("JSON")["type"],"heartbeat_ack");

    let response = post_form(&router,&path,Some(&cookie),action_form(None,Some(&csrf))).await;
    assert_eq!(response.status(),StatusCode::CONFLICT);
    let body = axum::body::to_bytes(response.into_body(),4096).await.expect("error response");
    assert!(String::from_utf8_lossy(&body).contains("machine owner must uninstall it locally"));
    assert!(worker_row(&fixture.shared,WORKER_ID).await.is_some());
    assert!(tokio::time::timeout(Duration::from_millis(100),socket.next()).await.is_err(),"Rust must not receive an uninstall job");

    // Older Go agents report no uninstall capability. Preserve their existing
    // authenticated remote control, and surface only allowlisted denial codes.
    socket.send(Message::Text(json!({"type":"heartbeat","runtime":"go","version":"2.4.5","platform":"linux/amd64"}).to_string().into())).await.expect("legacy heartbeat");
    let ack = tokio::time::timeout(Duration::from_secs(3),socket.next()).await.expect("heartbeat deadline").expect("ack").expect("frame");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&ack.into_text().expect("text")).expect("JSON")["type"],"heartbeat_ack");
    let (response,()) = tokio::join!(
        post_form(&router,&path,Some(&cookie),action_form(None,Some(&csrf))),
        async {
            let frame = tokio::time::timeout(Duration::from_secs(3),socket.next()).await.expect("job deadline").expect("job").expect("frame");
            let job:serde_json::Value = serde_json::from_str(&frame.into_text().expect("text")).expect("JSON");
            assert_eq!(job["operation"],"worker.self_uninstall");
            socket.send(Message::Text(json!({"type":"result","job_id":job["job_id"],"ok":false,"error":{"code":"WORKER_SERVICE_MANAGED","message":"untrusted text"}}).to_string().into())).await.expect("rejection");
        }
    );
    assert_eq!(response.status(),StatusCode::CONFLICT);
    let body = axum::body::to_bytes(response.into_body(),4096).await.expect("error response");
    assert!(String::from_utf8_lossy(&body).contains("machine owner must uninstall it locally"));
    assert!(!String::from_utf8_lossy(&body).contains("untrusted text"));
    assert!(worker_row(&fixture.shared,WORKER_ID).await.is_some());

    // Only a valid acknowledgement on the same authenticated connection
    // can delete the synthetic row.
    let (response,()) = tokio::join!(
        post_form(&router,&path,Some(&cookie),action_form(None,Some(&csrf))),
        async {
            let frame = tokio::time::timeout(Duration::from_secs(3),socket.next()).await.expect("job deadline").expect("job").expect("frame");
            let job:serde_json::Value = serde_json::from_str(&frame.into_text().expect("text")).expect("JSON");
            assert_eq!(job["operation"],"worker.self_uninstall");
            socket.send(Message::Text(json!({"type":"result","job_id":job["job_id"],"ok":true,"result":{"code":"UNINSTALLED"}}).to_string().into())).await.expect("ack");
        }
    );
    assert!(response.status().is_redirection());
    assert!(worker_row(&fixture.shared,WORKER_ID).await.is_none());
    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn injected_database_failure_leaves_worker_unchanged() {

    let fixture = start_fixture().await;
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        sqlx::raw_sql("CREATE TRIGGER reject_fixture_action BEFORE UPDATE ON workers
            BEGIN SELECT RAISE(ABORT,'synthetic action failure'); END;")
            .execute(&mut *connection).await.expect("inject failure");
    }
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;
    let router = account_router(&fixture).await;

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/edit"), Some(&cookie),
        action_form(Some("Should Not Persist"), Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (name, _, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(name, "Active Worker");

    fixture.server.abort();
    let _ = fixture.server.await;
}

#[tokio::test]
async fn session_invalidated_after_authorization_does_not_commit_a_mutation() {

    // The request is authorized and CSRF-valid when the session is read. A
    // race that bumps session_version after that read but before the write
    // must not commit. The mutation-boundary revalidation is what catches it;
    // without it the stale snapshot would still apply the disable.
    let fixture = start_fixture().await;
    let router = account_router(&fixture).await;
    let (cookie, csrf) = user_cookie(&fixture.shared, OWNER_A).await;

    // Bump the version after the cookie/session snapshot exists but before the
    // handler runs its write path.
    {
        let mut connection = fixture.shared.database.connection().expect("db").lock().await;
        sqlx::query("UPDATE users SET session_version=session_version+1 WHERE id=?").bind(OWNER_A)
            .execute(&mut *connection).await.expect("bump version");
    }

    let response = post_form(&router, &format!("/account/workers/{WORKER_ID}/disable"), Some(&cookie),
        action_form(None, Some(&csrf))).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (_, enabled_flag, _) = worker_row(&fixture.shared, WORKER_ID).await.expect("worker exists");
    assert_eq!(enabled_flag, 1, "no mutation may be committed by an invalidated session");
}
