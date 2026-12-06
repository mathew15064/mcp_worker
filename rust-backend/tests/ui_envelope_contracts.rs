//! UI envelope contracts for the public registration pages.
//!
//! The React `RegisterPage`/`RegistrationPendingPage` load `/api/ui/state`
//! for `/register` and `/registration-pending` and render from the envelope
//! alone. These tests pin the baseline contract over a disposable database:
//! the public pages are not role-guarded, and `registrationEnabled` reports
//! the persisted policy instead of a constant. Every assertion comes from an
//! executed request, never from source inspection.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::memory_session_store::MemorySessionStore;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::worker_controller::WorkerEndpoint;

const SIGNER_KEY: &str = "synthetic-ui-envelope-signer";
const OWNER_ID: &str = "owner-a";
const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";
const VALID_PASSWORD: &str = "synthetic-password";

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed owner row");

    connection
}

async fn fixture(
    connection: SqliteConnection,
) -> (axum::Router, Arc<WorkerEndpoint>, Arc<FixtureConsentEndpoint>) {

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNER_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let router = app::browser_auth_controller::fixture_router_with_worker(shared.clone(), None, worker.clone())
        .expect("isolated browser router");

    (router, worker, shared)
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

fn cookie_from(response: &axum::response::Response) -> String {

    let header = response.headers()[header::SET_COOKIE].to_str().expect("cookie header");
    header.split(';').next().expect("cookie pair").to_owned()
}

async fn ui_state(router: &axum::Router, cookie: Option<&str>, view: &str) -> (StatusCode, serde_json::Value) {

    let query = serde_urlencoded::to_string([("view", view)]).expect("view query");
    let mut builder = Request::builder().method("GET").uri(format!("/api/ui/state?{query}"));
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::empty()).expect("UI request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke UI state");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status, value)
}

async fn set_setting(worker: &WorkerEndpoint, key: &str, value: &str) {

    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    sqlx::query(
        "INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed fixture setting");
}

async fn user_cookie(shared: &FixtureConsentEndpoint, worker: &WorkerEndpoint) -> String {

    let connection = worker.database().connection().expect("fixture DB");
    let mut connection = connection.lock().await;
    let user = app::repositories::user_repository::find_by_id(&mut connection, OWNER_ID)
        .await.expect("read owner").expect("owner exists").user;
    drop(connection);

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms)
        .expect("user session");
    drop(sessions);
    let signer = SessionSigner::new(SIGNER_KEY).expect("signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let cookie = format!("mcp_worker.sid={}", percent_encoding::utf8_percent_encode(
        &signed, percent_encoding::NON_ALPHANUMERIC,
    ));

    cookie
}

#[tokio::test]
async fn anonymous_register_view_returns_the_public_envelope() {

    let connection = migrated_connection().await;
    let (router, _worker, _shared) = fixture(connection).await;

    let (status, body) = ui_state(&router, None, "/register").await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["role"], serde_json::Value::Null);
    assert_eq!(body["data"], serde_json::json!({}));
    // The policy is absent, so the baseline default (open) applies.
    assert_eq!(body["registrationEnabled"], true);
    // No live Turnstile verifier exists; the envelope honestly reports it off.
    assert_eq!(body["turnstile"]["enabled"], false);
    assert_eq!(body["turnstile"]["siteKey"], "");
    let csrf = body["csrfToken"].as_str().expect("anonymous CSRF token");
    assert_eq!(csrf.len(), 48);
}

#[tokio::test]
async fn anonymous_registration_pending_view_returns_the_public_envelope() {

    let connection = migrated_connection().await;
    let (router, _worker, _shared) = fixture(connection).await;

    let (status, body) = ui_state(&router, None, "/registration-pending").await;
    assert_eq!(status, StatusCode::OK, "body {body}");
    assert_eq!(body["role"], serde_json::Value::Null);
    assert_eq!(body["data"], serde_json::json!({}));
}

#[tokio::test]
async fn registration_enabled_follows_the_persisted_policy() {

    let connection = migrated_connection().await;
    let (router, worker, _shared) = fixture(connection).await;

    set_setting(&worker, "registration.enabled", "false").await;
    let (status, closed) = ui_state(&router, None, "/register").await;
    assert_eq!(status, StatusCode::OK, "body {closed}");
    assert_eq!(closed["registrationEnabled"], false);

    set_setting(&worker, "registration.enabled", "true").await;
    let (status, opened) = ui_state(&router, None, "/register").await;
    assert_eq!(status, StatusCode::OK, "body {opened}");
    assert_eq!(opened["registrationEnabled"], true);
}

#[tokio::test]
async fn register_view_is_not_role_guarded_but_admin_stays_admin_only() {

    let connection = migrated_connection().await;
    let (router, worker, shared) = fixture(connection).await;
    let cookie = user_cookie(&shared, &worker).await;

    let (status, register) = ui_state(&router, Some(&cookie), "/register").await;
    assert_eq!(status, StatusCode::OK, "body {register}");
    assert_eq!(register["data"], serde_json::json!({}));

    // The new punch-through arms must not weaken the existing admin guard.
    let (status, denied) = ui_state(&router, Some(&cookie), "/admin").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
}

#[tokio::test]
async fn closed_policy_read_and_post_paths_agree() {

    let connection = migrated_connection().await;
    let (router, worker, shared) = fixture(connection).await;

    // The public registration surface is a separate router over the same
    // disposable database and session store.
    let registration_router = app::registration_controller::router(shared.clone());

    let request = Request::builder().method("GET").uri("/register")
        .body(Body::empty()).expect("register page request");
    let response = registration_router.clone().oneshot(with_peer(request)).await
        .expect("invoke register page");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_from(&response);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("register page body");
    let page: serde_json::Value = serde_json::from_slice(&bytes).expect("register page JSON");
    let csrf = page["csrfToken"].as_str().expect("registration CSRF").to_owned();

    set_setting(&worker, "registration.enabled", "false").await;

    let (status, envelope) = ui_state(&router, None, "/register").await;
    assert_eq!(status, StatusCode::OK, "body {envelope}");
    assert_eq!(envelope["registrationEnabled"], false);

    let form = serde_urlencoded::to_string([
        ("_csrf", csrf.as_str()),
        ("username", "closed_policy_user"),
        ("email", "closed.policy@example.invalid"),
        ("display_name", "Closed Policy"),
        ("password", VALID_PASSWORD),
    ]).expect("encode registration form");
    let request = Request::builder().method("POST").uri("/register")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(form)).expect("register POST request");
    let response = registration_router.clone().oneshot(with_peer(request)).await
        .expect("invoke register POST");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("register POST body");
    let closed: serde_json::Value = serde_json::from_slice(&bytes).expect("register POST JSON");
    assert_eq!(closed["error"], "Registration is closed.");

    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let created: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username='closed_policy_user'")
        .fetch_one(&mut *connection).await.expect("count registered users");
    assert_eq!(created, 0, "a closed policy must not create a user");
}
