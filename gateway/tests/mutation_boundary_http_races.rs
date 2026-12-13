//! Real fixture HTTP handlers, with deterministic post-admission interleavings.
//!
//! Tokio's FIFO mutex lets the test queue a session change between the
//! handler's admission and write-boundary acquisitions. No sleeps, custom
//! body implementation, production test hooks or external services are needed.

use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use futures_util::poll;
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const USER_ID: &str = "http-race-user";
const SETTINGS_KEY: &str = "mcp.public_base_url";
const SETTINGS_VALUE: &str = "https://http-race.example.invalid";
const CLIENT_DISPLAY_NAME: &str = "http-race-client";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";
const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum SessionChange {
    Destroy,
    RotateCsrf,
    Expire,
    Unchanged,
}

#[tokio::test]
async fn settings_destroyed_session_after_admission_writes_nothing() {

    check_settings(SessionChange::Destroy, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn settings_replaced_session_after_admission_writes_nothing() {

    check_settings(SessionChange::RotateCsrf, StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn settings_expired_session_after_admission_writes_nothing() {

    check_settings(SessionChange::Expire, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn settings_unchanged_session_after_admission_writes_the_row() {

    check_settings(SessionChange::Unchanged, StatusCode::SEE_OTHER).await;
}

#[tokio::test]
async fn account_client_destroyed_session_after_admission_writes_nothing() {

    check_account_client(SessionChange::Destroy, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn account_client_replaced_session_after_admission_leaks_no_secret() {

    check_account_client(SessionChange::RotateCsrf, StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn account_client_expired_session_after_admission_writes_nothing() {

    check_account_client(SessionChange::Expire, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn account_client_unchanged_session_after_admission_writes_the_row() {

    check_account_client(SessionChange::Unchanged, StatusCode::SEE_OTHER).await;
}

/// check_settings
///
/// @description Exercise the real settings POST, then verify persistence and
/// that denied requests cannot resurrect a session or write flash state.
async fn check_settings(change: SessionChange, expected_status: StatusCode) {

    let shared = fixture().await;
    let bindings = PasskeyBindings::new("synthetic-http-race-binding-key")
        .expect("fixture passkey bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("fixture admin identity");
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD)
        .expect("fixture admin proof");
    let session_id = {
        let mut sessions = shared.sessions.lock().await;
        session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
            .expect("establish admin session")
    };
    let csrf = csrf_token(&shared, &session_id).await;
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("public_base_url", SETTINGS_VALUE),
        ("access_token_ttl_seconds", "900"),
        ("refresh_token_ttl_seconds", "2592000"),
        ("auth_code_ttl_seconds", "300"),
        ("rate_limit_per_minute", "120"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode settings form");
    let router = app::admin_settings_controller::router(shared.clone(), admin);
    let request = form_request(&shared, &session_id, "/admin/settings/mcp", form);

    let response = interleave_session_change(&shared, router, request, &session_id, change).await;
    assert_eq!(response.status(), expected_status);

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(SETTINGS_KEY)
        .fetch_optional(&mut *connection)
        .await.expect("read setting");
    drop(connection);

    if matches!(change, SessionChange::Unchanged) {
        assert_eq!(stored.as_deref(), Some(SETTINGS_VALUE));
    } else {
        assert_eq!(stored, None);
        assert_denied_session(&shared, &session_id, change).await;
    }
}

/// check_account_client
///
/// @description Use a real database-user session (not an admin session) and
/// confirm the create route commits a client and one-time secret only when
/// its admitted authority is unchanged.
async fn check_account_client(change: SessionChange, expected_status: StatusCode) {

    let shared = fixture().await;
    let session_id = establish_user(&shared).await;
    let csrf = csrf_token(&shared, &session_id).await;
    let form = serde_urlencoded::to_string([
        ("display_name", CLIENT_DISPLAY_NAME),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("scopes", "mcp_worker.terminal"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode client form");
    let router = app::account_clients_controller::router(shared.clone());
    let request = form_request(&shared, &session_id, "/account/clients", form);

    let response = interleave_session_change(&shared, router, request, &session_id, change).await;
    assert_eq!(response.status(), expected_status);

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_clients WHERE display_name = ? AND owner_user_id = ?",
    )
    .bind(CLIENT_DISPLAY_NAME)
    .bind(USER_ID)
    .fetch_one(&mut *connection)
    .await.expect("count client rows");
    drop(connection);

    if matches!(change, SessionChange::Unchanged) {
        assert_eq!(count, 1);
        let mut sessions = shared.sessions.lock().await;
        let payload = sessions.get(&session_id, now_ms()).expect("live user session");
        let secret = payload.get(ONE_TIME_SECRET_KEY).expect("one-time secret");
        assert!(secret.is_object());
    } else {
        assert_eq!(count, 0);
        assert_denied_session(&shared, &session_id, change).await;
    }
}

/// interleave_session_change
///
/// @description Queue the HTTP request first and the session change second
/// behind a held mutex. Polling the handler after releasing that mutex lets
/// it admit the session, but FIFO ordering forces its next lock acquisition
/// behind our queued change. Both pending assertions and the immediate lock
/// acquisition below fail if the expected ordering is not reached.
async fn interleave_session_change(
    shared: &FixtureConsentEndpoint,
    router: Router,
    request: Request<Body>,
    session_id: &str,
    change: SessionChange,
) -> Response {

    let initial_guard = shared.sessions.lock().await;
    let mut handler = Box::pin(router.oneshot(request));
    assert!(poll!(&mut handler).is_pending(), "request must wait for admission lock");

    let mut queued_change = Box::pin(shared.sessions.lock());
    assert!(poll!(&mut queued_change).is_pending(), "session change must queue behind admission");
    drop(initial_guard);

    assert!(poll!(&mut handler).is_pending(), "handler must wait at write boundary");
    let mut sessions = match poll!(&mut queued_change) {
        Poll::Ready(sessions) => sessions,
        Poll::Pending => panic!("handler did not release admission lock"),
    };
    match change {
        SessionChange::Destroy => sessions.destroy(session_id),
        SessionChange::RotateCsrf => {
            let now = now_ms();
            let mut payload = sessions.get(session_id, now).expect("admitted session");
            payload.insert("csrfToken".into(), Value::String("rotated-http-race-csrf".into()));
            sessions.set(session_id, &payload, now, None).expect("rotate fixture CSRF");
        }
        SessionChange::Expire => {
            let now = now_ms();
            let payload = sessions.get(session_id, now).expect("admitted session");
            const EXPIRY_DELAY_MS: i64 = 20;
            let expiry = now + EXPIRY_DELAY_MS;
            sessions.set(session_id, &payload, now, Some(EXPIRY_DELAY_MS))
                .expect("shorten fixture session TTL");
            tokio::time::timeout(RESPONSE_TIMEOUT, async {
                while now_ms() < expiry {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }).await.expect("session must expire while queued");
        }
        SessionChange::Unchanged => {}
    }
    drop(sessions);

    tokio::time::timeout(RESPONSE_TIMEOUT, handler)
        .await.expect("handler must finish")
        .expect("invoke real fixture HTTP handler")
}

/// assert_denied_session
///
/// @description Denial leaves a destroyed session absent and a replacement
/// intact, without a flash update or newly created one-time secret.
async fn assert_denied_session(
    shared: &FixtureConsentEndpoint,
    session_id: &str,
    change: SessionChange,
) {

    let mut sessions = shared.sessions.lock().await;
    let stored = sessions.get(session_id, now_ms());
    match change {
        SessionChange::Destroy | SessionChange::Expire => {
            assert!(stored.is_none(), "session resurrected");
        }
        SessionChange::RotateCsrf => {
            let payload = stored.expect("replacement must remain");
            assert_eq!(payload.get("csrfToken").and_then(Value::as_str), Some("rotated-http-race-csrf"));
            assert!(!payload.contains_key(ONE_TIME_SECRET_KEY));
            assert!(!payload.contains_key("flashSuccess"));
            assert!(!payload.contains_key("flashError"));
        }
        SessionChange::Unchanged => panic!("expected denied session"),
    }
}

async fn fixture() -> Arc<FixtureConsentEndpoint> {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");
    let signer = SessionSigner::new("synthetic-http-race-signing-key")
        .expect("fixture session signer");
    Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(MemorySessionStore::new(None)),
        signer,
        resource: "https://example.invalid/mcp".to_owned(),
        issuer: "https://example.invalid".to_owned(),
        code_ttl_seconds: 300,
    })
}

async fn establish_user(shared: &FixtureConsentEndpoint) -> String {

    let user = {
        let mut connection = shared.database.connection().expect("fixture database").lock().await;
        sqlx::query(
            "INSERT INTO users
             (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
             VALUES (?,?,'synthetic-hash','user','active',?,?,1,?,?)",
        )
        .bind(USER_ID)
        .bind(USER_ID)
        .bind(format!("principal:user:{USER_ID}"))
        .bind(format!("profile:user:{USER_ID}"))
        .bind(FIXTURE_TIME)
        .bind(FIXTURE_TIME)
        .execute(&mut *connection)
        .await.expect("seed fixture user");
        let record = user_repository::find_by_id(&mut connection, USER_ID)
            .await.expect("read fixture user").expect("fixture user exists");
        record.user
    };
    let mut sessions = shared.sessions.lock().await;
    session_security::establish_user_session(&mut sessions, None, &user, now_ms())
        .expect("establish database-user session")
}

async fn csrf_token(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let mut sessions = shared.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms()).expect("live session");
    payload.get("csrfToken").and_then(Value::as_str)
        .expect("session CSRF token").to_owned()
}

fn form_request(
    shared: &FixtureConsentEndpoint,
    session_id: &str,
    path: &str,
    form: String,
) -> Request<Body> {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .body(Body::from(form))
        .expect("build POST request")
}

fn now_ms() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}
