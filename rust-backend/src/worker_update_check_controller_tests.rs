//! Unit tests for the isolated Worker update-check controller.
//!
//! Split out of `worker_update_check_controller.rs` so the controller module
//! stays readable and its tests remain focused. The tests are compiled only
//! with `cfg(test)` and use `super::*` to reach the private shaping helpers.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::MemorySessionStore;
use crate::auth::passkey_bindings::PasskeyBindings;
use crate::auth::session_security::{self, SessionSigner};
use crate::database::migrations;
use crate::database::runtime::DatabaseRuntime;
use crate::oauth_consent_controller::FixtureConsentEndpoint;
use crate::repositories::user_repository;
use crate::services::worker_connection_broker::JobOutcome;
use crate::services::worker_update_check_service::{self, sanitize_local_check, UpdateCheckRunner};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const ADMIN_WORKER_ID: &str = "33333333-3333-4333-8333-333333333333";
const OWNED_WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const DISABLED_WORKER_ID: &str = "44444444-4444-4444-8444-444444444444";
const ADMIN_USERNAME: &str = "fixture-update-check-admin";
const ADMIN_PASSWORD: &str = "synthetic-update-check-password";
const SIGNING_KEY: &str = "synthetic-update-check-session-key";
const BINDING_KEY: &str = "synthetic-update-check-binding-key";
const SUPPORTED_COMMIT: &str = "702d72bf369e47dfff446fc90a141e0ef2c763da";

fn fixture_key_pem() -> String {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(spki));

    pem
}

async fn disposable_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::query(
        "INSERT INTO users (id,username,password_hash,role,status,session_version,created_at,updated_at)
         VALUES ('owner-a','owner-a','synthetic','user','active',1,'2026-12-04','2026-12-04')",
    ).execute(&mut connection).await.expect("seed owner");
    let key = fixture_key_pem();
    for (id, name, owner, enabled) in [
        (ADMIN_WORKER_ID, "Admin Worker", None, 1),
        (OWNED_WORKER_ID, "Owned Worker", Some("owner-a"), 1),
        (DISABLED_WORKER_ID, "Disabled Worker", None, 0),
    ] {
        let owner_value: Option<&str> = owner;
        sqlx::query(
            "INSERT INTO workers
             (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
             VALUES (?,?,?,'[]',?,'legacy',?,'offline','2026-12-04','2026-12-04')",
        )
        .bind(id).bind(name).bind(&key).bind(owner_value).bind(enabled)
        .execute(&mut connection).await.expect("seed worker");
    }

    connection
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

struct Fixture {
    worker: Arc<WorkerEndpoint>,
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

async fn fixture() -> Fixture {

    let connection = disposable_database().await;
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable worker endpoint");
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, MemorySessionStore::new(None), signer,
        "https://example.invalid".to_owned(), 300,
    ));
    let bindings = PasskeyBindings::new(BINDING_KEY).expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");

    Fixture { worker, shared, admin }
}

async fn admin_session(fixture: &Fixture) -> (String, String) {

    let verified = fixture.admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("admin proof");
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
        .expect("admin session");
    let payload = sessions.get(&session_id, now_ms()).expect("admin payload");
    let csrf = payload["csrfToken"].as_str().expect("admin csrf").to_owned();
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign admin session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    let mut shared_sessions = fixture.shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store admin session");

    (cookie, csrf)
}

async fn user_session(fixture: &Fixture) -> (String, String) {

    let mut connection = fixture.shared.database.connection().expect("fixture db").lock().await;
    let record = user_repository::find_by_id(&mut connection, "owner-a")
        .await.expect("read owner").expect("owner exists");
    drop(connection);
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms())
        .expect("user session");
    let payload = sessions.get(&session_id, now_ms()).expect("user payload");
    let csrf = payload["csrfToken"].as_str().expect("user csrf").to_owned();
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign user session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");
    let mut shared_sessions = fixture.shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store user session");

    (cookie, csrf)
}

fn router(fixture: &Fixture) -> axum::Router {

    super::router(fixture.shared.clone(), fixture.worker.clone(), AdminIdentity::new(
        ADMIN_USERNAME, ADMIN_PASSWORD,
        &PasskeyBindings::new(BINDING_KEY).expect("fixture bindings"),
    ).expect("fixture admin"))
}

async fn post_check(
    router: &axum::Router,
    worker_id: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> axum::response::Response {

    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/admin/workers/{worker_id}/update-check"));
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    let request = builder.body(Body::empty()).expect("build update-check request");
    router.clone().oneshot(request).await.expect("invoke update-check route")
}

async fn read_json(response: axum::response::Response) -> (StatusCode, Value, Option<String>) {

    let status = response.status();
    let cache = response.headers().get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok()).map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("read body");
    let value = serde_json::from_slice(&bytes).expect("parse JSON body");

    (status, value, cache)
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

type FixtureSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_socket(endpoint: &str, worker_id: &str, nonce: &str) -> FixtureSocket {

    let (mut socket, _) = tokio_tungstenite::connect_async(signed_upgrade(endpoint, worker_id, nonce))
        .await.expect("signed fixture connection");
    let connected = receive_json(&mut socket).await;
    assert_eq!(connected["type"], "connected");

    socket
}

async fn receive_json(socket: &mut FixtureSocket) -> Value {

    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded receive").expect("message").expect("valid message");
    let text = message.into_text().expect("text frame");
    serde_json::from_str(&text).expect("JSON frame")
}

async fn report_support(socket: &mut FixtureSocket) {

    let heartbeat = json!({
        "type":"heartbeat","version":"2.0.0","commit":SUPPORTED_COMMIT,
        "platform":"linux/amd64","uptime_seconds":3,"update_check_protocol":1,
    });
    socket.send(Message::Text(heartbeat.to_string().into())).await.expect("supported heartbeat");
    let ack = receive_json(socket).await;
    assert_eq!(ack["type"], "heartbeat_ack");
}

#[tokio::test]
async fn anonymous_and_user_sessions_are_refused_before_any_lookup() {

    let fixture = fixture().await;
    let router = router(&fixture);

    let (status, body, cache) = read_json(post_check(&router, ADMIN_WORKER_ID, None, None).await).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "LOGIN_REQUIRED");
    assert_eq!(cache.as_deref(), Some("no-store"));

    let (cookie, csrf) = user_session(&fixture).await;
    let (status, body, _) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "ADMIN_REQUIRED");

    // A valid admin session without the CSRF header is still refused.
    let (admin_cookie, _admin_csrf) = admin_session(&fixture).await;
    let (status, body, _) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&admin_cookie), None).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "CSRF_REQUIRED");
}

#[tokio::test]
async fn missing_foreign_and_disabled_workers_are_rejected() {

    let fixture = fixture().await;
    let router = router(&fixture);
    let (cookie, csrf) = admin_session(&fixture).await;

    let (status, body, _) = read_json(post_check(&router,
        "99999999-9999-4999-8999-999999999999", Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "WORKER_NOT_FOUND");

    // Admin scope excludes personally owned Workers even for an admin.
    let (status, body, _) = read_json(post_check(&router, OWNED_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "WORKER_NOT_FOUND");

    let (status, body, _) = read_json(post_check(&router, DISABLED_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "WORKER_OFFLINE");
}

#[tokio::test]
async fn enabled_but_offline_worker_is_a_conflict() {

    let fixture = fixture().await;
    let router = router(&fixture);
    let (cookie, csrf) = admin_session(&fixture).await;

    let (status, body, _) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "WORKER_OFFLINE");
}

#[tokio::test]
async fn connected_worker_without_support_reports_legacy_and_no_update() {

    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let router = router(&fixture);
    let (cookie, csrf) = admin_session(&fixture).await;
    let _socket = connect_socket(&endpoint, ADMIN_WORKER_ID, "synthetic-legacy-check").await;

    let (status, body, cache) = read_json(post_check(&router, ADMIN_WORKER_ID, Some(&cookie), Some(&csrf)).await).await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["code"], "LEGACY_WORKER");
    assert_eq!(body["updateAvailable"], false);
    assert!(body.get("runtime").is_some());
    assert_eq!(cache.as_deref(), Some("no-store"));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn supported_worker_dispatch_is_fixed_sanitized_and_never_update_available() {

    let fixture = fixture().await;
    let (endpoint, server) = start_socket_server(&fixture.worker).await;
    let router = router(&fixture);
    let (cookie, csrf) = admin_session(&fixture).await;
    let mut socket = connect_socket(&endpoint, ADMIN_WORKER_ID, "synthetic-supported-check").await;
    report_support(&mut socket).await;

    let request_router = router.clone();
    let request_cookie = cookie.clone();
    let request_csrf = csrf.clone();
    let handler = tokio::spawn(async move {
        post_check(&request_router, ADMIN_WORKER_ID, Some(&request_cookie), Some(&request_csrf)).await
    });

    // The dispatched frame must be the fixed read-only operation with an
    // empty payload; nothing from the HTTP request can alter it.
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["type"], "job");
    assert_eq!(frame["operation"], "worker.update_check");
    assert_eq!(frame["payload"], json!({}));
    let job_id = frame["job_id"].as_str().expect("job id").to_owned();
    let result = json!({"type":"result","job_id":job_id,"ok":true,
        "result":{"code":"NATIVE_INSTALLER_REQUIRED","path":"/tmp/untrusted","url":"https://evil.invalid"}});
    socket.send(Message::Text(result.to_string().into())).await.expect("synthetic result");

    let (status, body, _) = read_json(handler.await.expect("bounded handler")).await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["code"], "NO_APPROVED_PACKAGE");
    assert_eq!(body["localCheck"], "NATIVE_INSTALLER_REQUIRED");
    assert_eq!(body["updateAvailable"], false);
    // The untrusted extra fields are not echoed back.
    assert!(body.get("path").is_none());
    assert!(body.get("url").is_none());

    socket.send(Message::Close(None)).await.expect("close");
    server.abort();
    let _ = server.await;
}

const LOCAL_CHECKS: [&str; 4] = [
    "SIGNED_INSTALL_PRESENT", "MIGRATION_REQUIRED",
    "NATIVE_INSTALLER_REQUIRED", "INVALID_ORIGIN",
];

#[tokio::test]
async fn sanitizer_allows_only_the_fixed_set_and_never_mutates_codes() {

    for code in LOCAL_CHECKS {
        let result = json!({"code": code});
        assert_eq!(sanitize_local_check(&result), code);
    }
    for untrusted in [
        json!({"code": "UPDATE_AVAILABLE"}),
        json!({"code": "signed_install_present"}),
        json!({"code": ""}),
        json!({"code": 7}),
        json!({"result": {"code": "MIGRATION_REQUIRED"}}),
        json!(null),
        json!([{"code": "MIGRATION_REQUIRED"}]),
        json!({"code": "MIGRATION_REQUIRED "}),
        json!({"code": "MIGRATION_REQUIRED\u{0}"}),
    ] {
        assert_eq!(sanitize_local_check(&untrusted), "UNKNOWN", "untrusted {untrusted}");
    }
}

/// StubRunner
///
/// @description Deterministic transport double used only to exercise
/// service-to-controller shaping that a real socket cannot easily force,
/// such as an out-of-set result code and a never-settled outcome.
struct StubRunner {
    online: bool,
    supported: bool,
    outcome: Option<JobOutcome>,
    settle: bool,
}

impl UpdateCheckRunner for StubRunner {

    async fn worker_online(&self, _worker_id: &str) -> bool {

        self.online
    }

    async fn runtime_report(&self, _worker_id: &str) -> Option<super::RuntimeReport> {

        if !self.supported {
            return None;
        }
        let report = super::RuntimeReport {
            version: Some("2.0.0".to_owned()),
            commit: Some(SUPPORTED_COMMIT.to_owned()),
            platform: Some("linux/amd64".to_owned()),
            uptime_seconds: Some(3),
            update_check_supported: true,
            reported_at: "2026-12-05T00:00:00.000Z".to_owned(),
        };

        Some(report)
    }

    async fn dispatch_update_check(
        &self,
        _worker_id: &str,
        _scope: &WorkerScope<'_>,
    ) -> Result<JobOutcome, UpdateCheckError> {

        let (_sender, receiver) = tokio::sync::oneshot::channel();
        let job = FixtureJob { job_id: "stub_job".to_owned(), outcome: receiver };
        if !self.settle {
            return await_bounded_outcome(job, Duration::from_millis(20)).await;
        }
        match self.outcome.as_ref() {
            Some(JobOutcome::Success(value)) => Ok(JobOutcome::Success(value.clone())),
            Some(JobOutcome::Failure(_)) => Ok(JobOutcome::Failure(None)),
            Some(JobOutcome::TimedOut) => Ok(JobOutcome::TimedOut),
            Some(JobOutcome::NotDispatched) | None => Ok(JobOutcome::NotDispatched),
        }
    }
}

fn worker_record(enabled: bool) -> crate::repositories::worker_repository::WorkerRecord {

    crate::repositories::worker_repository::WorkerRecord {
        id: "stub-worker".to_owned(),
        name: "Stub Worker".to_owned(),
        public_key: "unused".to_owned(),
        capabilities: Vec::new(),
        owner_user_id: None,
        hosted_isolated: false,
        execution_mode: "legacy".to_owned(),
        enabled,
        status: "online".to_owned(),
        last_seen_at: None,
    }
}

#[tokio::test]
async fn out_of_set_result_code_becomes_unknown_and_never_asserts_an_update() {

    let runner = StubRunner {
        online: true,
        supported: true,
        outcome: Some(JobOutcome::Success(json!({"code": "PLEASE_INSTALL"}))),
        settle: true,
    };
    let worker = worker_record(true);
    let outcome = worker_update_check_service::run_update_check(&worker, &runner)
        .await.expect("service outcome");
    let response = outcome_response(outcome);
    let (status, body, _) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["code"], "NO_APPROVED_PACKAGE");
    assert_eq!(body["localCheck"], "UNKNOWN");
    assert_eq!(body["updateAvailable"], false);
}

#[tokio::test]
async fn failed_or_unsent_outcomes_are_unknown_and_bounded() {

    // A Worker-side failure or an unsent frame is a successful observation
    // with an unknown local code. A job timeout is different: the baseline
    // rejects it, so it must surface as a typed error rather than a 200.
    for job_outcome in [JobOutcome::Failure(None), JobOutcome::NotDispatched] {
        let runner = StubRunner {
            online: true, supported: true,
            outcome: Some(job_outcome), settle: true,
        };
        let worker = worker_record(true);
        let outcome = worker_update_check_service::run_update_check(&worker, &runner)
            .await.expect("service outcome");
        let response = outcome_response(outcome);
        let (status, body, _) = read_json(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["localCheck"], "UNKNOWN");
        assert_eq!(body["updateAvailable"], false);
    }

    let timed_out = StubRunner {
        online: true, supported: true,
        outcome: Some(JobOutcome::TimedOut), settle: true,
    };
    let worker = worker_record(true);
    let outcome = worker_update_check_service::run_update_check(&worker, &timed_out).await;
    assert!(matches!(outcome, Err(UpdateCheckError::TimedOut)));
}

#[tokio::test]
async fn never_settled_outcome_times_out_within_the_backstop() {

    let runner = StubRunner {
        online: true, supported: true, outcome: None, settle: false,
    };
    let worker = worker_record(true);
    let started = Instant::now();
    let outcome = worker_update_check_service::run_update_check(&worker, &runner).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let error = match outcome {
        Err(error) => error,
        Ok(_) => panic!("expected a bounded timeout"),
    };
    assert!(matches!(error, UpdateCheckError::TimedOut));

    let response = error_response(error);
    let (status, body, cache) = read_json(response).await;
    // Baseline answers a broker/job timeout with 503, not 504: the check
    // failed, it did not succeed with an unknown observation.
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "WORKER_JOB_TIMEOUT");
    assert_eq!(cache.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn service_rejects_disabled_and_owned_workers_before_dispatch() {

    let mut connection = disposable_database().await;
    let disabled = worker_update_check_service::load_admin_worker(&mut connection, DISABLED_WORKER_ID)
        .await.expect("admin worker load");
    let owned = match worker_update_check_service::load_admin_worker(&mut connection, OWNED_WORKER_ID).await {
        Err(error) => error,
        Ok(_) => panic!("owned worker must be excluded from Admin scope"),
    };

    let runner = StubRunner {
        online: true, supported: true,
        outcome: Some(JobOutcome::Success(json!({"code": "INVALID_ORIGIN"}))), settle: true,
    };
    let disabled_outcome = match worker_update_check_service::run_update_check(&disabled, &runner).await {
        Err(error) => error,
        Ok(_) => panic!("disabled worker must be offline"),
    };
    assert!(matches!(disabled_outcome, UpdateCheckError::WorkerOffline));
    assert!(matches!(owned, UpdateCheckError::WorkerNotFound));
}

#[tokio::test]
async fn unavailable_runtime_report_is_null_and_legacy_is_never_update_available() {

    // A connected Worker with no report yields LEGACY_WORKER with a null
    // runtime, never a fabricated observation.
    let runner = StubRunner {
        online: true,
        supported: false,
        outcome: Some(JobOutcome::Success(json!({"code": "MIGRATION_REQUIRED"}))),
        settle: true,
    };
    let worker = worker_record(true);
    let outcome = worker_update_check_service::run_update_check(&worker, &runner)
        .await.expect("legacy outcome");
    let response = outcome_response(outcome);
    let (status, body, _) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["code"], "LEGACY_WORKER");
    assert_eq!(body["runtime"], Value::Null);
    assert_eq!(body["updateAvailable"], false);
}
