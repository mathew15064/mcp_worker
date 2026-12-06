//! One-time client-secret handoff from the session into the UI envelope.
//!
//! The baseline `/account/clients` and `/admin/clients` create/rotate routes
//! leave the raw secret in the session under `oauthOneTimeSecret`; the next
//! list read surfaces it once and removes it. These tests exercise the real
//! HTTP `/api/ui/state` path over a disposable migrated database and assert
//! both the envelope value and the persisted session state after the request.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::worker_controller::WorkerEndpoint;

const ADMIN_PASSWORD: &str = "synthetic-secret-handoff-password";
const SIGNER_KEY: &str = "synthetic-secret-handoff-signer";
const OWNER_ID: &str = "owner-a";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";
const CLIENT_ID: &str = "br_client_handoff";
const CLIENT_SECRET: &str = "br_sec_synthetic_handoff_value";

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed owner row");

    connection
}

async fn fixture_router(
    connection: SqliteConnection,
) -> (axum::Router, Arc<WorkerEndpoint>, Arc<FixtureConsentEndpoint>) {

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNER_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let bindings = PasskeyBindings::new("synthetic-secret-handoff-binding").expect("fixture bindings");
    let admin = AdminIdentity::new("fixture-admin", ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let router = app::browser_auth_controller::fixture_router_with_worker(shared.clone(), Some(admin), worker.clone())
        .expect("isolated router");

    (router, worker, shared)
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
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
        ("username", "fixture-admin"), ("password", ADMIN_PASSWORD),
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

/// user_cookie
///
/// @description Establish a real database-user session in the shared store and
/// return its signed cookie plus the live session id for payload seeding.
async fn user_cookie(shared: &FixtureConsentEndpoint) -> (String, String) {

    let user = {
        let mut connection = shared.database.connection().expect("fixture DB").lock().await;
        let record = app::repositories::user_repository::find_by_id(&mut connection, OWNER_ID)
            .await.expect("read owner").expect("owner exists");
        record.user
    };
    let now_ms = current_time_millis();
    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms)
        .expect("user session");
    drop(sessions);
    let cookie = sign_cookie(shared, &session_id);

    (cookie, session_id)
}

fn sign_cookie(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

/// session_id_from_cookie
///
/// @description Recover the live session id from a signed cookie so a test can
/// seed or inspect the server-side payload behind the same request.
fn session_id_from_cookie(shared: &FixtureConsentEndpoint, cookie: &str) -> String {

    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    shared.signer.verify(&decoded).expect("verify fixture cookie").to_owned()
}

async fn seed_secret(shared: &FixtureConsentEndpoint, session_id: &str, value: serde_json::Value) {

    let now_ms = current_time_millis();
    let mut sessions = shared.sessions.lock().await;
    let mut payload = sessions.get(session_id, now_ms).expect("live fixture session");
    payload.insert(ONE_TIME_SECRET_KEY.into(), value);
    sessions.set(session_id, &payload, now_ms, None).expect("persist seeded secret");
}

async fn stored_secret(shared: &FixtureConsentEndpoint, session_id: &str) -> Option<serde_json::Value> {

    let now_ms = current_time_millis();
    let mut sessions = shared.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms).expect("live fixture session");
    payload.get(ONE_TIME_SECRET_KEY).cloned()
}

fn current_time_millis() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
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

fn pending_secret() -> serde_json::Value {

    let secret = serde_json::json!({"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET});

    secret
}

#[tokio::test]
async fn user_client_view_shows_the_pending_secret_exactly_once() {

    let connection = migrated_connection().await;
    let (router, _worker, shared) = fixture_router(connection).await;
    let (cookie, session_id) = user_cookie(&shared).await;
    seed_secret(&shared, &session_id, pending_secret()).await;

    let (status, first) = ui_state(&router, Some(&cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::OK, "body {first}");
    assert_eq!(first["secret"], pending_secret(), "body {first}");

    let (status, second) = ui_state(&router, Some(&cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::OK, "body {second}");
    assert!(second["secret"].is_null(), "a consumed secret must not be shown again: {second}");
    assert_eq!(stored_secret(&shared, &session_id).await, None, "the key must be removed from the live session");
}

#[tokio::test]
async fn admin_client_view_shows_the_pending_secret_exactly_once() {

    let connection = migrated_connection().await;
    let (router, _worker, shared) = fixture_router(connection).await;
    let admin_cookie = admin_login(&router).await;
    let session_id = session_id_from_cookie(&shared, &admin_cookie);
    seed_secret(&shared, &session_id, pending_secret()).await;

    let (status, first) = ui_state(&router, Some(&admin_cookie), "/admin/clients").await;
    assert_eq!(status, StatusCode::OK, "body {first}");
    assert_eq!(first["secret"], pending_secret(), "body {first}");

    let (status, second) = ui_state(&router, Some(&admin_cookie), "/admin/clients").await;
    assert_eq!(status, StatusCode::OK, "body {second}");
    assert!(second["secret"].is_null(), "a consumed secret must not be shown again: {second}");
    assert_eq!(stored_secret(&shared, &session_id).await, None, "the key must be removed from the live session");
}

#[tokio::test]
async fn malformed_pending_secret_is_dropped_and_never_shown() {

    let connection = migrated_connection().await;
    let (router, _worker, shared) = fixture_router(connection).await;
    let (cookie, session_id) = user_cookie(&shared).await;
    seed_secret(&shared, &session_id, serde_json::json!("not-a-secret-object")).await;

    let (status, first) = ui_state(&router, Some(&cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::OK, "body {first}");
    assert!(first["secret"].is_null(), "a malformed value must project as null: {first}");
    assert_eq!(stored_secret(&shared, &session_id).await, None, "the malformed key must still be removed");

    let (status, second) = ui_state(&router, Some(&cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::OK, "body {second}");
    assert!(second["secret"].is_null(), "the malformed value must not reappear: {second}");
}

#[tokio::test]
async fn other_views_do_not_consume_the_pending_secret() {

    let connection = migrated_connection().await;
    let (router, _worker, shared) = fixture_router(connection).await;
    let (cookie, session_id) = user_cookie(&shared).await;
    seed_secret(&shared, &session_id, pending_secret()).await;

    // `/account/workers` has no secret slot: it must not leak or consume it.
    let (status, workers) = ui_state(&router, Some(&cookie), "/account/workers").await;
    assert_eq!(status, StatusCode::OK, "body {workers}");
    assert!(workers.get("secret").is_none(), "another view must not expose a secret: {workers}");
    assert_eq!(stored_secret(&shared, &session_id).await, Some(pending_secret()), "another view must not consume the secret");

    // The owning client list still shows it once after the unrelated read.
    let (status, clients) = ui_state(&router, Some(&cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::OK, "body {clients}");
    assert_eq!(clients["secret"], pending_secret(), "body {clients}");
    assert_eq!(stored_secret(&shared, &session_id).await, None, "the owning view consumes it once");
}

#[tokio::test]
async fn admin_denied_the_account_view_does_not_receive_or_consume_the_secret() {

    let connection = migrated_connection().await;
    let (router, _worker, shared) = fixture_router(connection).await;
    let admin_cookie = admin_login(&router).await;
    let session_id = session_id_from_cookie(&shared, &admin_cookie);
    seed_secret(&shared, &session_id, pending_secret()).await;

    let (status, denied) = ui_state(&router, Some(&admin_cookie), "/account/clients").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
    assert!(denied.get("secret").is_none(), "a denied response must not carry a secret: {denied}");
    assert_eq!(
        stored_secret(&shared, &session_id).await,
        Some(pending_secret()),
        "a denied cross-role read must not consume the pending secret",
    );

    // The admin's own list still surfaces the still-pending secret once.
    let (status, allowed) = ui_state(&router, Some(&admin_cookie), "/admin/clients").await;
    assert_eq!(status, StatusCode::OK, "body {allowed}");
    assert_eq!(allowed["secret"], pending_secret(), "body {allowed}");

    // A user denied the admin view likewise receives no secret and consumes none.
    let (user_cookie, user_session_id) = user_cookie(&shared).await;
    seed_secret(&shared, &user_session_id, pending_secret()).await;
    let (status, denied) = ui_state(&router, Some(&user_cookie), "/admin/clients").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert!(denied.get("secret").is_none(), "a denied response must not carry a secret: {denied}");
    assert_eq!(
        stored_secret(&shared, &user_session_id).await,
        Some(pending_secret()),
        "the user's denied cross-role read must not consume the pending secret",
    );
}
