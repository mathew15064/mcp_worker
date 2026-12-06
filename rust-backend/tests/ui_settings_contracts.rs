//! Browser settings contract for the unchanged React admin pages.
//!
//! The React app reads `data.mcp` and `data.turnstile` from `/api/ui/state`
//! using the baseline camelCase keys. These tests exercise the real isolated
//! HTTP router over a disposable in-memory database; no source inspection is
//! substituted for an executed request.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::runtime::DatabaseRuntime;
use app::database::{connection::ConnectionError, migrations};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::worker_controller::WorkerEndpoint;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-ui-settings-password";
const SIGNER_KEY: &str = "synthetic-ui-settings-signer";
const SITE_KEY: &str = "1x00000000000000000000AA";
const SECRET_MARKER: &str = "synthetic-turnstile-secret-envelope";

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::query(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a','2026-12-04','2026-12-04')",
    ).execute(&mut connection).await.expect("seed fixture user");

    connection
}

async fn admin_router(connection: SqliteConnection) -> (axum::Router, Arc<WorkerEndpoint>) {

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNER_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let bindings = PasskeyBindings::new("synthetic-ui-settings-binding").expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let router = app::browser_auth_controller::fixture_router_with_worker(shared, Some(admin), worker.clone())
        .expect("isolated admin router");

    (router, worker)
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.21:4321".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn anonymous_login(router: &axum::Router) -> (String, String) {

    let request = Request::builder().method("GET").uri("/login")
        .body(Body::empty()).expect("login page request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke login page");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_from(&response);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("login body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("login JSON");
    let csrf = json["csrfToken"].as_str().expect("anonymous CSRF").to_owned();

    (cookie, csrf)
}

async fn admin_login(router: &axum::Router) -> String {

    let (cookie, csrf) = anonymous_login(router).await;
    let form = serde_urlencoded::to_string([
        ("username", ADMIN_USERNAME), ("password", ADMIN_PASSWORD),
        ("_csrf", &csrf), ("returnTo", "/admin"),
    ]).expect("encode login form");
    let request = Request::builder().method("POST").uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(form)).expect("login request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke login");
    assert_eq!(response.status(), StatusCode::OK);

    cookie_from(&response)
}

fn cookie_from(response: &axum::response::Response) -> String {

    let header = response.headers()[header::SET_COOKIE].to_str().expect("cookie header");
    header.split(';').next().expect("cookie pair").to_owned()
}

async fn ui_state(router: &axum::Router, cookie: &str, view: &str) -> (StatusCode, serde_json::Value) {

    let query = serde_urlencoded::to_string([("view", view)]).expect("view query");
    let request = Request::builder().method("GET").uri(format!("/api/ui/state?{query}"))
        .header(header::COOKIE, cookie)
        .body(Body::empty()).expect("UI request");
    let response = router.clone().oneshot(request).await.expect("invoke UI state");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 131072).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status, value)
}

fn wall_time_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

#[tokio::test]
async fn admin_settings_mcp_returns_baseline_defaults() {

    let connection = migrated_connection().await;
    let (router, _worker) = admin_router(connection).await;
    let cookie = admin_login(&router).await;

    let (status, body) = ui_state(&router, &cookie, "/admin/settings/mcp").await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["data"]["section"], "mcp");

    // Every key the unchanged React MCP form reads must be present.
    let mcp = body["data"]["mcp"].as_object().expect("mcp object");
    for key in [
        "enabled",
        "publicBaseUrl",
        "accessTokenTtlSeconds",
        "refreshTokenTtlSeconds",
        "authCodeTtlSeconds",
        "rateLimitPerMinute",
    ] {
        assert!(mcp.contains_key(key), "missing mcp key {key}");
    }

    // Persisted defaults mirror the baseline mcpConfig getters.
    assert_eq!(body["data"]["mcp"]["enabled"], true);
    assert_eq!(body["data"]["mcp"]["publicBaseUrl"], "http://localhost:3333");
    assert_eq!(body["data"]["mcp"]["accessTokenTtlSeconds"].as_i64(), Some(900));
    assert_eq!(body["data"]["mcp"]["refreshTokenTtlSeconds"].as_i64(), Some(2_592_000));
    assert_eq!(body["data"]["mcp"]["authCodeTtlSeconds"].as_i64(), Some(300));
    assert_eq!(body["data"]["mcp"]["rateLimitPerMinute"].as_i64(), Some(120));
    assert!(body["data"]["mcp"]["publicBaseUrl"].is_string());
}

#[tokio::test]
async fn admin_settings_mcp_and_turnstile_reflect_persisted_values_without_secret() {

    let connection = migrated_connection().await;
    let (router, worker) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql(
            "INSERT INTO system_settings (key,value,updated_at) VALUES
                ('mcp.enabled','true','2026-12-04'),
                ('mcp.public_base_url','https://mcp.example.invalid','2026-12-04'),
                ('mcp.access_token_ttl_seconds','1234','2026-12-04'),
                ('mcp.refresh_token_ttl_seconds','7200','2026-12-04'),
                ('mcp.auth_code_ttl_seconds','240','2026-12-04'),
                ('mcp.rate_limit_per_minute','250','2026-12-04'),
                ('turnstile.enabled','false','2026-12-04'),
                ('turnstile.site_key','1x00000000000000000000AA','2026-12-04'),
                ('turnstile.secret_key','enc:v1:synthetic-turnstile-secret-envelope','2026-12-04');",
        ).execute(&mut *connection).await.expect("seed settings");
    }
    let cookie = admin_login(&router).await;

    let (status, body) = ui_state(&router, &cookie, "/admin/settings/mcp").await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["data"]["mcp"]["accessTokenTtlSeconds"], 1234);
    assert_eq!(body["data"]["mcp"]["refreshTokenTtlSeconds"], 7200);
    assert_eq!(body["data"]["mcp"]["authCodeTtlSeconds"], 240);
    assert_eq!(body["data"]["mcp"]["rateLimitPerMinute"], 250);
    assert_eq!(body["data"]["mcp"]["publicBaseUrl"], "https://mcp.example.invalid");

    // Turnstile disabled keeps the browser challenge gate open. The site key
    // and secret presence must still be projected; `active` follows the
    // baseline formula enabled && siteKey && hasSecret.
    let turnstile = body["data"]["turnstile"].as_object().expect("turnstile object");
    assert_eq!(turnstile["enabled"], false);
    assert_eq!(turnstile["siteKey"], SITE_KEY);
    assert_eq!(turnstile["hasSecret"], true);
    assert_eq!(turnstile["active"], false);

    let serialized = body.to_string();
    assert!(!serialized.contains(SECRET_MARKER), "raw Turnstile secret leaked");
    assert!(!serialized.contains("enc:v1:"), "secret envelope leaked");
}

#[tokio::test]
async fn turnstile_active_follows_enabled_site_key_and_secret() {

    // A configured Turnstile challenge deliberately fails the browser state
    // closed (503) in this fixture, so `active == true` is proven against the
    // same persisted snapshot the projection consumes, not through an HTTP read
    // that the fail-closed challenge gate would reject.
    let connection = migrated_connection().await;
    let (_router, worker) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql(
            "INSERT INTO system_settings (key,value,updated_at) VALUES
                ('turnstile.enabled','true','2026-12-04'),
                ('turnstile.site_key','1x00000000000000000000AA','2026-12-04'),
                ('turnstile.secret_key','enc:v1:synthetic-turnstile-secret-envelope','2026-12-04');",
        ).execute(&mut *connection).await.expect("seed enabled turnstile");
    }
    let snapshot = {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        app::services::admin_settings_service::read_settings_snapshot(&mut connection, "turnstile")
            .await.expect("read turnstile snapshot")
    };
    assert!(snapshot.turnstile.enabled);
    assert_eq!(snapshot.turnstile.site_key, SITE_KEY);
    assert!(snapshot.turnstile.has_secret);
    assert!(snapshot.turnstile.active);
}

#[tokio::test]
async fn admin_settings_turnstile_returns_every_monitoring_field() {

    let connection = migrated_connection().await;
    let (router, worker) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql(
            "INSERT INTO system_settings (key,value,updated_at) VALUES
                ('turnstile.enabled','false','2026-12-04'),
                ('turnstile.site_key','1x00000000000000000000AA','2026-12-04'),
                ('turnstile.secret_key','enc:v1:synthetic-turnstile-secret-envelope','2026-12-04'),
                ('turnstile.passed','9','2026-12-04'),
                ('turnstile.failed','2','2026-12-04'),
                ('turnstile.last_checked_at','2026-12-04T10:00:00.000Z','2026-12-04'),
                ('turnstile.last_result','PASSED','2026-12-04'),
                ('turnstile.last_error','synthetic last error','2026-12-04');",
        ).execute(&mut *connection).await.expect("seed turnstile monitoring");
    }
    let cookie = admin_login(&router).await;

    let (status, body) = ui_state(&router, &cookie, "/admin/settings/turnstile").await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["data"]["section"], "turnstile");
    let turnstile = body["data"]["turnstile"].as_object().expect("turnstile object");
    for key in [
        "enabled",
        "active",
        "siteKey",
        "hasSecret",
        "passed",
        "failed",
        "lastCheckedAt",
        "lastResult",
        "lastError",
    ] {
        assert!(turnstile.contains_key(key), "missing turnstile key {key}");
    }
    assert_eq!(turnstile["siteKey"], SITE_KEY);
    assert_eq!(turnstile["hasSecret"], true);
    assert_eq!(turnstile["passed"], 9);
    assert_eq!(turnstile["failed"], 2);
    assert_eq!(turnstile["lastCheckedAt"], "2026-12-04T10:00:00.000Z");
    assert_eq!(turnstile["lastResult"], "PASSED");
    assert_eq!(turnstile["lastError"], "synthetic last error");

    let serialized = body.to_string();
    assert!(!serialized.contains(SECRET_MARKER), "raw Turnstile secret leaked");
    assert!(!serialized.contains("enc:v1:"), "secret envelope leaked");
}

#[tokio::test]
async fn plain_user_session_cannot_read_admin_settings() {

    let connection = migrated_connection().await;
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let mut sessions = MemorySessionStore::new(None);
    let session_id = {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        let user = user_repository::find_by_id(&mut connection, "owner-a")
            .await.expect("read owner").expect("owner exists").user;
        drop(connection);
        session_security::establish_user_session(&mut sessions, None, &user, wall_time_ms())
            .expect("user session")
    };
    let signer = SessionSigner::new(SIGNER_KEY).expect("signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let router = app::browser_auth_controller::fixture_router_with_worker(shared, None, worker.clone())
        .expect("isolated user router");
    let cookie = format!("mcp_worker.sid={}", utf8_percent_encode(&signed, NON_ALPHANUMERIC));

    let (status, denied) = ui_state(&router, &cookie, "/admin/settings/mcp").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
    assert!(denied.get("data").is_none(), "denial must not carry page data");
}

#[tokio::test]
async fn runtime_status_state_matches_baseline_vocabulary() {

    let connection = migrated_connection().await;
    let test_runtime = DatabaseRuntime::for_tests(connection);
    assert_eq!(test_runtime.status_state(), "READY");
    // The sanitized health/readiness label must stay untouched.
    assert_eq!(test_runtime.label(), "test-sqlite");

    let unconfigured = DatabaseRuntime::Unconfigured;
    assert_eq!(unconfigured.status_state(), "UNCONFIGURED");
    assert_eq!(unconfigured.label(), "not-connected");

    let degraded = DatabaseRuntime::Degraded(ConnectionError::InvalidDirectory);
    assert_eq!(degraded.status_state(), "DEGRADED");
    assert_eq!(degraded.label(), "degraded");
}
