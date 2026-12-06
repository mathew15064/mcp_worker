//! Isolated HTTP tests for the admin read-only update check.
//!
//! The route dispatches exactly one fixed control operation. These tests pin
//! the authorization surface, the not-found/offline contract, the honest
//! "no approved package" projection, and the invariant that the response can
//! never assert an update is available.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::worker_controller::WorkerEndpoint;

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{Ed25519KeyPair, KeyPair};

const ADMIN_WORKER_ID: &str = "33333333-3333-4333-8333-333333333333";
const OWNED_WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const OFFLINE_WORKER_ID: &str = "44444444-4444-4444-8444-444444444444";
const SIGNING_KEY: &str = "synthetic-update-check-session-key";
const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-update-check-password";

fn fixture_key_pem() -> String {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(spki));

    pem
}

async fn disposable_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::query(
        "INSERT INTO users (id,username,password_hash,role,status,session_version,created_at,updated_at)
         VALUES ('owner-a','owner-a','synthetic','user','active',1,'2026-12-04','2026-12-04')",
    ).execute(&mut connection).await.expect("seed owner");
    let key = fixture_key_pem();
    for (id, name, owner, enabled, status) in [
        (ADMIN_WORKER_ID, "Admin Worker", None, 1, "offline"),
        (OWNED_WORKER_ID, "Owned Worker", Some("owner-a"), 1, "offline"),
        (OFFLINE_WORKER_ID, "Disabled Worker", None, 0, "offline"),
    ] {
        let owner_value: Option<&str> = owner;
        sqlx::query(
            "INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
             VALUES (?,?,?,'[]',?,'legacy',?,?,'2026-12-04','2026-12-04')",
        )
        .bind(id).bind(name).bind(&key).bind(owner_value).bind(enabled).bind(status)
        .execute(&mut connection).await.expect("seed worker");
    }

    connection
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn fixture() -> (Arc<WorkerEndpoint>, Arc<FixtureConsentEndpoint>) {

    let connection = disposable_database().await;
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable worker endpoint");
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, MemorySessionStore::new(None), signer,
        "https://example.invalid".to_owned(), 300,
    ));

    (worker, shared)
}

fn admin_identity() -> AdminIdentity {

    let bindings = PasskeyBindings::new("synthetic-update-check-binding").expect("bindings");
    AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin")
}

async fn admin_cookie(shared: &FixtureConsentEndpoint) -> (String, String) {

    let admin = admin_identity();
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("admin proof");
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
        .expect("admin session");
    let payload = sessions.get(&session_id, now_ms()).expect("admin payload");
    let csrf = payload["csrfToken"].as_str().expect("admin csrf").to_owned();
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    let mut shared_sessions = shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store admin session");

    (cookie, csrf)
}

async fn user_cookie(shared: &FixtureConsentEndpoint) -> String {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let record = app::repositories::user_repository::find_by_id(&mut connection, "owner-a")
        .await.expect("read owner").expect("owner exists");
    drop(connection);
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms())
        .expect("user session");
    let payload = sessions.get(&session_id, now_ms()).expect("user payload");
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    let mut shared_sessions = shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store user session");

    cookie
}

fn router(worker: &Arc<WorkerEndpoint>, shared: &Arc<FixtureConsentEndpoint>) -> Router {

    app::worker_update_check_controller::router(
        shared.clone(), worker.clone(), admin_identity(),
    )
}

// NOTE: retained only if the controller owner keeps this router signature.
// The owner is actively rewriting the controller; this file is placeholder-safe
// until reconciled.

async fn post_check(
    router: &Router,
    worker_id: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> axum::response::Response {

    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/admin/workers/{worker_id}/update-check"));
    if let Some(cookie) = cookie {
        builder = builder.header(axum::http::header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    let request = builder.body(Body::empty()).expect("build update-check request");
    router.clone().oneshot(request).await.expect("invoke update-check route")
}

async fn read_json(response: axum::response::Response) -> (StatusCode, serde_json::Value) {

    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536).await.expect("read body");
    let value = serde_json::from_slice(&bytes).expect("parse JSON body");

    (status, value)
}

fn signed_upgrade(endpoint: &str, worker_id: &str, nonce: &str) -> Request<()> {

    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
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

#[tokio::test]
async fn anonymous_and_user_sessions_are_refused() {

    let (worker, shared) = fixture().await;
    let router = router(&worker, &shared);

    let (status, body) = read_json(post_check(&router, ADMIN_WORKER_ID, None, None).await).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "LOGIN_REQUIRED");

    let cookie = user_cookie(&shared).await;
    let (status, body) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), None).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "ADMIN_REQUIRED");
}

#[tokio::test]
async fn unknown_owned_and_disabled_workers_are_rejected() {

    let (worker, shared) = fixture().await;
    let router = router(&worker, &shared);
    let (cookie, csrf) = admin_cookie(&shared).await;

    let (status, body) = read_json(post_check(&router, "99999999-9999-4999-8999-999999999999", Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "WORKER_NOT_FOUND");

    // Admin scope excludes personally owned Workers even for an admin session.
    let (status, body) = read_json(post_check(&router, OWNED_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "WORKER_NOT_FOUND");

    // Disabled Worker is a conflict, not a served check.
    let (status, body) = read_json(post_check(&router, OFFLINE_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "WORKER_OFFLINE");
}

#[tokio::test]
async fn enabled_but_offline_worker_is_a_conflict() {

    let (worker, shared) = fixture().await;
    let router = router(&worker, &shared);
    let (cookie, csrf) = admin_cookie(&shared).await;

    // The admin Worker row is enabled=1 but no socket is registered.
    let (status, body) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "WORKER_OFFLINE");
}

#[tokio::test]
async fn connected_worker_without_protocol_support_reports_legacy_and_never_update_available() {

    let (worker, shared) = fixture().await;
    let (endpoint, server) = start_socket_server(&worker).await;
    let router = router(&worker, &shared);
    let (cookie, csrf) = admin_cookie(&shared).await;

    let (mut socket, _) = tokio_tungstenite::connect_async(signed_upgrade(&endpoint, ADMIN_WORKER_ID, "synthetic-update-check"))
        .await.expect("signed fixture connection");
    use futures_util::StreamExt;
    let _connected = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded connect").expect("connect frame");
    assert!(worker.worker_online(ADMIN_WORKER_ID).await);

    let (status, body) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["code"], "LEGACY_WORKER");
    assert_eq!(body["updateAvailable"], false);
    assert!(body.get("runtime").is_some());

    server.abort();
    let _ = server.await;
}
