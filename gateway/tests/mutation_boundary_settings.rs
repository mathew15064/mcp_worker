//! Mutation-boundary session authority for admin settings.
//!
//! These tests exercise the real `mutation_boundary_service` helper with a
//! deterministic interleaving: the session is admitted exactly as the
//! controller admits it, then the stored session is destroyed, replaced,
//! re-versioned or has its CSRF token rotated BEFORE the write boundary is
//! taken. Every test asserts the resulting database state, not only the
//! returned status. A final positive control proves an unchanged session still
//! writes.

use std::sync::Arc;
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
use app::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const BINDING_SECRET: &str = "synthetic-boundary-binding-key";
const SIGNING_KEY: &str = "synthetic-boundary-signing-key";
const SETTINGS_KEY: &str = "mcp.public_base_url";
const SETTINGS_VALUE: &str = "https://boundary.example.invalid";

async fn fixture() -> (Arc<FixtureConsentEndpoint>, AdminIdentity) {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");

    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture passkey bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("fixture admin identity");

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture session signer");
    let sessions = MemorySessionStore::new(None);
    let shared = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(sessions),
        signer,
        resource: "https://example.invalid/mcp".to_owned(),
        issuer: "https://example.invalid".to_owned(),
        code_ttl_seconds: 300,
    });

    (shared, admin)
}

fn now_ms() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

/// establish_admin_session
///
/// @description Create a real admin session in the shared store and return its
/// server-side id plus the admitted payload, exactly as the controller captures
/// them after authentication.
async fn establish_admin_session(
    shared: &FixtureConsentEndpoint,
    admin: &AdminIdentity,
) -> (String, serde_json::Map<String, Value>) {

    let now_ms = now_ms();
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD)
        .expect("fixture admin proof");

    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");

    (session_id, payload)
}

/// write_setting
///
/// @description Perform the real database write the controller performs, under
/// the caller's held sessions lock. Bound parameters only.
async fn write_setting(shared: &FixtureConsentEndpoint) {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    sqlx::query("INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)")
        .bind(SETTINGS_KEY)
        .bind(SETTINGS_VALUE)
        .bind("2026-12-05T00:00:00.000Z")
        .execute(&mut *connection)
        .await
        .expect("insert fixture setting");
}

async fn setting_rows(shared: &FixtureConsentEndpoint) -> i64 {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_settings WHERE key = ?")
        .bind(SETTINGS_KEY)
        .fetch_one(&mut *connection)
        .await
        .expect("count settings rows");

    count
}

/// signed_cookie
///
/// @description Build the signed cookie value for a session id, matching the
/// controller's `signed_session_cookie` parser input.
fn signed_cookie(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

#[tokio::test]
async fn destroyed_session_after_admission_blocks_the_write_and_writes_no_flash() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // Invalidate AFTER admission, BEFORE the write boundary.
    {
        let mut sessions = shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionGone));

    // The guard is never obtained, so the write is never attempted.
    if boundary.is_ok() {
        write_setting(&shared).await;
    }
    assert_eq!(setting_rows(&shared).await, 0, "no settings row may be written");

    let mut sessions = shared.sessions.lock().await;
    assert!(sessions.get(&session_id, now_ms()).is_none(), "session must not be resurrected");
}

#[tokio::test]
async fn replaced_session_payload_after_admission_blocks_the_write() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // Replace the stored entry with a different sessionVersion after admission.
    {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        let mut replaced = sessions.get(&session_id, now).expect("live session");
        replaced.insert("sessionVersion".into(), Value::from(999));
        sessions.set(&session_id, &replaced, now, None).expect("replace session");
    }

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    if boundary.is_ok() {
        write_setting(&shared).await;
    }
    assert_eq!(setting_rows(&shared).await, 0, "no settings row may be written");
}

#[tokio::test]
async fn rotated_csrf_token_after_admission_blocks_the_write() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let csrf_before = payload.get("csrfToken").and_then(Value::as_str)
        .expect("admitted csrf token").to_owned();
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // Rotate the stored CSRF token after admission.
    {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        let mut replaced = sessions.get(&session_id, now).expect("live session");
        replaced.insert("csrfToken".into(), Value::String("f".repeat(48)));
        sessions.set(&session_id, &replaced, now, None).expect("rotate csrf");
    }

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    if boundary.is_ok() {
        write_setting(&shared).await;
    }
    assert_eq!(setting_rows(&shared).await, 0, "no settings row may be written");

    let stored = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now).expect("session still present")
    };
    assert_ne!(
        stored.get("csrfToken").and_then(Value::as_str),
        Some(csrf_before.as_str()),
        "the rotated token is what the store now holds",
    );
}

#[tokio::test]
async fn admin_generation_bump_after_admission_blocks_the_write() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // A different configured admin (new credentials) has a new generation.
    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture bindings");
    let rotated_admin = AdminIdentity::new(ADMIN_USERNAME, "rotated-boundary-password", &bindings)
        .expect("rotated admin identity");

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &rotated_admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    if boundary.is_ok() {
        write_setting(&shared).await;
    }
    assert_eq!(setting_rows(&shared).await, 0, "no settings row may be written");
}

#[tokio::test]
async fn unchanged_session_still_writes_and_commits_a_flash() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // A valid signed cookie exists for this live session; the boundary alone is
    // what the controller then wraps the write in.
    let _cookie = signed_cookie(&shared, &session_id);

    let mut guard = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await.expect("unchanged session is admitted");

    // Hold the sessions lock (via the guard) while the database write runs,
    // exactly as the controller does.
    write_setting(&shared).await;
    guard.record_flash(Some("MCP settings saved to database."), None)
        .expect("flash committed under the held lock");
    // Release the sessions lock before inspecting the store again; the guard
    // owns the same non-reentrant mutex.
    drop(guard);

    assert_eq!(setting_rows(&shared).await, 1, "positive control must write the row");

    let stored = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now).expect("session still present")
    };
    assert_eq!(
        stored.get("flashSuccess").and_then(Value::as_str),
        Some("MCP settings saved to database."),
    );
}

#[tokio::test]
async fn http_settings_post_with_destroyed_session_is_unauthorized_and_writes_nothing() {

    let (shared, admin) = fixture().await;
    let (session_id, _payload) = establish_admin_session(&shared, &admin).await;
    let cookie = signed_cookie(&shared, &session_id);

    // Destroy the session BEFORE the request, so admission itself fails; this
    // pins the 401 contract for a valid-cookie/destroyed-session request.
    {
        let mut sessions = shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let router = app::admin_settings_controller::router(shared.clone(), admin);
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("public_base_url", SETTINGS_VALUE),
        ("access_token_ttl_seconds", "900"),
        ("refresh_token_ttl_seconds", "2592000"),
        ("auth_code_ttl_seconds", "300"),
        ("rate_limit_per_minute", "120"),
        ("_csrf", "f".repeat(48).as_str()),
    ]).expect("encode MCP form");

    let response = post_form(&router, "/admin/settings/mcp", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(setting_rows(&shared).await, 0, "no settings row may be written");
}

#[tokio::test]
async fn http_settings_post_with_unchanged_session_persists_the_setting() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let cookie = signed_cookie(&shared, &session_id);
    let csrf = payload.get("csrfToken").and_then(Value::as_str)
        .expect("admin csrf token").to_owned();

    let router = app::admin_settings_controller::router(shared.clone(), admin);
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("public_base_url", SETTINGS_VALUE),
        ("access_token_ttl_seconds", "900"),
        ("refresh_token_ttl_seconds", "2592000"),
        ("auth_code_ttl_seconds", "300"),
        ("rate_limit_per_minute", "120"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode MCP form");

    let response = post_form(&router, "/admin/settings/mcp", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(setting_rows(&shared).await, 1, "the positive control must persist the row");
}

#[tokio::test]
async fn http_settings_session_expiring_while_waiting_for_database_writes_nothing() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let cookie = signed_cookie(&shared, &session_id);
    let csrf = payload.get("csrfToken").and_then(Value::as_str)
        .expect("admin csrf token");
    let router = app::admin_settings_controller::router(shared.clone(), admin);
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("public_base_url", SETTINGS_VALUE),
        ("access_token_ttl_seconds", "900"),
        ("refresh_token_ttl_seconds", "2592000"),
        ("auth_code_ttl_seconds", "300"),
        ("rate_limit_per_minute", "120"),
        ("_csrf", csrf),
    ]).expect("encode MCP form");

    // Hold the DB lock before starting the request. The handler must hold
    // the session guard while waiting; an early denial is not a valid test.
    let expires_at = shorten_session(&shared, &session_id, &payload).await;
    let database_guard = shared.database.connection().expect("fixture DB").lock().await;
    let mut handler = Box::pin(post_form(&router, "/admin/settings/mcp", &form, &cookie));
    assert!(poll!(&mut handler).is_pending(), "handler must wait for database");
    assert!(shared.sessions.try_lock().is_err(), "handler must hold the session guard");
    wait_for_expiry(expires_at).await;
    drop(database_guard);

    let response = tokio::time::timeout(Duration::from_secs(5), handler)
        .await.expect("handler completes");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(setting_rows(&shared).await, 0);
    let mut sessions = shared.sessions.lock().await;
    assert!(sessions.get(&session_id, now_ms()).is_none());
}

#[tokio::test]
async fn expired_guard_cannot_persist_flash_or_payload() {

    // Exercise the two persistence methods independently: neither may
    // extend an expired record using the time captured before the write.
    for persist_flash in [true, false] {
        let (shared, admin) = fixture().await;
        let (session_id, payload) = establish_admin_session(&shared, &admin).await;
        let admission = SessionMutationAdmission::capture(&session_id, &payload);
        let expires_at = shorten_session(&shared, &session_id, &payload).await;
        let mut guard = mutation_boundary_service::begin_admin_mutation(
            &shared.sessions, &admin, &admission,
        ).await.expect("session initially live");
        wait_for_expiry(expires_at).await;
        let outcome = if persist_flash {
            guard.record_flash(Some("fixture success"), None)
        } else {
            guard.payload_mut().insert("oauthOneTimeSecret".into(), Value::String("synthetic".into()));
            guard.commit_payload()
        };
        assert_eq!(outcome, Err(MutationBoundaryError::SessionGone));
        drop(guard);

        let mut sessions = shared.sessions.lock().await;
        assert!(sessions.get(&session_id, now_ms()).is_none(), "session must not be revived");
    }
}

async fn shorten_session(
    shared: &FixtureConsentEndpoint,
    session_id: &str,
    payload: &serde_json::Map<String, Value>,
) -> i64 {

    const SHORT_SESSION_TTL_MS: i64 = 250;
    let mut sessions = shared.sessions.lock().await;
    let now = now_ms();
    sessions.set(session_id, payload, now, Some(SHORT_SESSION_TTL_MS))
        .expect("set short fixture TTL");
    now + SHORT_SESSION_TTL_MS
}

async fn wait_for_expiry(expires_at: i64) {

    tokio::time::timeout(Duration::from_secs(5), async {
        while now_ms() < expires_at {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.expect("wall clock reaches expiry");
}

async fn post_form(router: &Router, path: &str, form: &str, cookie: &str) -> Response {

    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .body(Body::from(form.to_owned()))
        .expect("build POST request");
    router.clone().oneshot(request).await.expect("invoke POST handler")
}
