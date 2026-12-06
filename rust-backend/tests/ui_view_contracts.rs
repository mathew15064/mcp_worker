//! Account and security UI view contracts over a disposable database.
//!
//! These tests pin the baseline React contract for the role-guarded views that
//! previously fell through to "unsupported": `/account/profile`,
//! `/account/security`, `/admin/security` and `/account/telegram`. They assert
//! only executed HTTP status and body; no source inspection stands in for a
//! real request and no synthetic page data is accepted.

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

const ADMIN_PASSWORD: &str = "synthetic-ui-view-password";
const SIGNER_KEY: &str = "synthetic-ui-view-signer";
const OWNER_ID: &str = "owner-a";
const STORED_TOKEN: &str = "synthetic-stored-token-value";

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
    let bindings = PasskeyBindings::new("synthetic-ui-view-binding").expect("fixture bindings");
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
    let response = router.clone().oneshot(request).await.expect("invoke UI state");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status, value)
}

async fn seed_telegram_settings(worker: &WorkerEndpoint, enabled: &str, chat_id: &str, token: &str) {

    let keys = [
        (format!("user.{OWNER_ID}.telegram.enabled"), enabled),
        (format!("user.{OWNER_ID}.telegram.chat_id"), chat_id),
        (format!("user.{OWNER_ID}.telegram.bot_token"), token),
    ];
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    for (key, value) in keys {
        sqlx::query("INSERT OR REPLACE INTO system_settings (key,value,updated_at) VALUES (?,?,'2026-12-04')")
            .bind(key)
            .bind(value)
            .execute(&mut *connection).await.expect("seed telegram setting");
    }
}

#[tokio::test]
async fn profile_and_security_views_follow_the_baseline_role_split() {

    let connection = migrated_connection().await;
    let (router, worker, shared) = fixture_router(connection).await;
    let cookie = user_cookie(&shared, &worker).await;

    let (status, profile) = ui_state(&router, Some(&cookie), "/account/profile").await;
    assert_eq!(status, StatusCode::OK, "body {profile}");
    assert_eq!(profile["data"], serde_json::json!({}), "profile view carries exactly the baseline empty object");

    let (status, security) = ui_state(&router, Some(&cookie), "/account/security").await;
    assert_eq!(status, StatusCode::OK, "body {security}");
    assert_eq!(security["data"], serde_json::json!({}), "account security view carries exactly the baseline empty object");

    // A user session must never read the admin security view.
    let (status, denied) = ui_state(&router, Some(&cookie), "/admin/security").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
}

#[tokio::test]
async fn admin_security_view_is_admin_only_and_empty() {

    let connection = migrated_connection().await;
    let (router, worker, shared) = fixture_router(connection).await;
    let admin_cookie = admin_login(&router).await;

    let (status, security) = ui_state(&router, Some(&admin_cookie), "/admin/security").await;
    assert_eq!(status, StatusCode::OK, "body {security}");
    assert_eq!(security["data"], serde_json::json!({}));

    // An admin session must never inherit the user-owned security view.
    let (status, denied) = ui_state(&router, Some(&admin_cookie), "/account/security").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert_eq!(denied["code"], "LOGIN_REQUIRED");

    // The user security view stays reachable for its own role in this fixture.
    let cookie = user_cookie(&shared, &worker).await;
    let (status, account_security) = ui_state(&router, Some(&cookie), "/account/security").await;
    assert_eq!(status, StatusCode::OK, "body {account_security}");
    assert_eq!(account_security["data"], serde_json::json!({}));
}

#[tokio::test]
async fn account_telegram_reports_defaults_then_persisted_settings_without_the_token() {

    let connection = migrated_connection().await;
    let (router, worker, shared) = fixture_router(connection).await;
    let cookie = user_cookie(&shared, &worker).await;

    let (status, defaults) = ui_state(&router, Some(&cookie), "/account/telegram").await;
    assert_eq!(status, StatusCode::OK, "body {defaults}");
    assert_eq!(defaults["data"]["telegram"], serde_json::json!({"enabled":false,"chatId":"","hasToken":false}), "body {defaults}");

    seed_telegram_settings(&worker, "true", "-100777", STORED_TOKEN).await;

    let (status, configured) = ui_state(&router, Some(&cookie), "/account/telegram").await;
    assert_eq!(status, StatusCode::OK, "body {configured}");
    assert_eq!(configured["data"]["telegram"]["enabled"], true);
    assert_eq!(configured["data"]["telegram"]["chatId"], "-100777");
    assert_eq!(configured["data"]["telegram"]["hasToken"], true);
    assert!(
        !configured.to_string().contains(STORED_TOKEN),
        "the stored token must never reach the browser",
    );
}

#[tokio::test]
async fn account_telegram_requires_a_session() {

    let connection = migrated_connection().await;
    let (router, _worker, _shared) = fixture_router(connection).await;

    let (status, denied) = ui_state(&router, None, "/account/telegram").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied}");
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
}
