//! Account profile and password HTTP actions against a disposable in-memory
//! migrated database. Every session, cookie and CSRF token is synthetic and
//! built through the production helpers; nothing reads real credentials.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::Router;
use chrono::{DateTime, Utc};
use laravel::db::sqlx::{self, Connection, Row, SqliteConnection};
use tokio::sync::Mutex;
use tower::ServiceExt;

use app::account_profile_controller;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::password_service;
use app::auth::user_login_service;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;

const SIGNING_KEY: &str = "synthetic-account-profile-signing-key";
const OWNER_ID: &str = "owner-a";
const OTHER_ID: &str = "owner-b";
const ORIGINAL_PASSWORD: &str = "original-password-123";

struct Fixture {
    router: Router,
    shared: Arc<FixtureConsentEndpoint>,
    cookie: String,
    csrf: String,
    session_id: String,
}

struct SeededTokens {
    owner_access: String,
    owner_refresh: String,
    other_access: String,
    other_refresh: String,
}

async fn fixture() -> (Fixture, SeededTokens) {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate disposable database");

    let original_hash = password_service::hash_new_password(ORIGINAL_PASSWORD)
        .await.expect("hash synthetic password");

    sqlx::query(
        "INSERT INTO users
         (id,username,email,display_name,password_hash,role,status,principal_id,profile_id,
          session_version,created_at,updated_at)
         VALUES (?,?,?,?,?,'user','active',?,?,1,'2026-12-04T12:00:00Z','2026-12-04T12:00:00Z')",
    )
    .bind(OWNER_ID)
    .bind("fixture-a")
    .bind("fixture-a@example.invalid")
    .bind("Fixture A")
    .bind(&original_hash)
    .bind(format!("principal:user:{OWNER_ID}"))
    .bind(format!("profile:user:{OWNER_ID}"))
    .execute(&mut connection).await.expect("seed owner user");

    sqlx::query(
        "INSERT INTO users
         (id,username,email,display_name,password_hash,role,status,principal_id,profile_id,
          session_version,created_at,updated_at)
         VALUES (?,?,?,?,?,'user','active',?,?,1,'2026-12-04T12:00:00Z','2026-12-04T12:00:00Z')",
    )
    .bind(OTHER_ID)
    .bind("fixture-b")
    .bind("fixture-b@example.invalid")
    .bind("Fixture B")
    .bind(&original_hash)
    .bind(format!("principal:user:{OTHER_ID}"))
    .bind(format!("profile:user:{OTHER_ID}"))
    .execute(&mut connection).await.expect("seed other user");

    // One confidential client per owner so tokens can carry owner_user_id.
    sqlx::query(
        "INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-a-row','client-a','synthetic',0,'Fixture A','principal:user:owner-a',
                 'profile:user:owner-a','owner-a','[]','[\"mcp_worker.read\"]','2026-12-04','2026-12-04'),
                ('client-b-row','client-b','synthetic',0,'Fixture B','principal:user:owner-b',
                 'profile:user:owner-b','owner-b','[]','[\"mcp_worker.read\"]','2026-12-04','2026-12-04')",
    )
    .execute(&mut connection).await.expect("seed oauth clients");

    let tokens = seed_tokens(&mut connection).await;

    let record = user_repository::find_by_id(&mut connection, OWNER_ID)
        .await.expect("read owner").expect("owner exists");
    let mut sessions = MemorySessionStore::new(None);
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms)
        .expect("establish synthetic authenticated session");
    let payload = sessions.get(&session_id, now_ms).expect("read synthetic session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("read csrf token").to_owned();
    sessions.set(&session_id, &payload, now_ms, None).expect("restore session after read");

    let signer = SessionSigner::new(SIGNING_KEY).expect("create signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    let shared = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: Mutex::new(sessions),
        signer,
        resource: "https://example.invalid/mcp".into(),
        issuer: "https://example.invalid".into(),
        code_ttl_seconds: 300,
    });
    let router = account_profile_controller::router(shared.clone());

    let fixture = Fixture { router, shared, cookie, csrf, session_id };

    (fixture, tokens)
}

async fn seed_tokens(connection: &mut SqliteConnection) -> SeededTokens {

    let tokens = SeededTokens {
        owner_access: "owner-access-hash".into(),
        owner_refresh: "owner-refresh-hash".into(),
        other_access: "other-access-hash".into(),
        other_refresh: "other-refresh-hash".into(),
    };

    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id,owner_user_id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('access-owner-a','owner-a',?,'client-a','principal:user:owner-a',
                 'https://example.invalid/mcp','[\"mcp_worker.read\"]','2099-12-31T00:00:00Z','2026-12-04'),
                ('access-owner-b','owner-b',?,'client-b','principal:user:owner-b',
                 'https://example.invalid/mcp','[\"mcp_worker.read\"]','2099-12-31T00:00:00Z','2026-12-04')",
    )
    .bind(&tokens.owner_access)
    .bind(&tokens.other_access)
    .execute(&mut *connection).await.expect("seed access tokens");

    sqlx::query(
        "INSERT INTO mcp_oauth_refresh_tokens
         (id,owner_user_id,token_hash,token_family_id,client_id,principal_id,resource,
          scopes_json,expires_at,created_at)
         VALUES ('refresh-owner-a','owner-a',?,'family-a','client-a','principal:user:owner-a',
                 'https://example.invalid/mcp','[\"mcp_worker.read\"]','2099-12-31T00:00:00Z','2026-12-04'),
                ('refresh-owner-b','owner-b',?,'family-b','client-b','principal:user:owner-b',
                 'https://example.invalid/mcp','[\"mcp_worker.read\"]','2099-12-31T00:00:00Z','2026-12-04')",
    )
    .bind(&tokens.owner_refresh)
    .bind(&tokens.other_refresh)
    .execute(&mut *connection).await.expect("seed refresh tokens");

    tokens
}

fn profile_form(display_name: &str, email: &str, csrf: &str) -> String {

    serde_urlencoded::to_string([
        ("display_name", display_name), ("email", email), ("_csrf", csrf),
    ]).expect("encode profile form")
}

fn password_form(password: &str, csrf: &str) -> String {

    serde_urlencoded::to_string([
        ("password", password), ("_csrf", csrf),
    ]).expect("encode password form")
}

async fn post_form(
    router: &Router,
    uri: &str,
    form: String,
    cookie: Option<&str>,
    content_type: Option<&str>,
) -> axum::response::Response {

    let mut request = Request::builder().method("POST").uri(uri);
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::from(form)).expect("build form request");

    router.clone().oneshot(request).await.expect("invoke account handler")
}

async fn profile_row(shared: &FixtureConsentEndpoint, user_id: &str) -> (String, Option<String>) {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let row = sqlx::query("SELECT display_name, email FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&mut *connection).await.expect("read user row");
    let display_name: Option<String> = row.try_get("display_name").expect("display name column");
    let email: Option<String> = row.try_get("email").expect("email column");

    (display_name.unwrap_or_default(), email)
}

async fn session_version(shared: &FixtureConsentEndpoint, user_id: &str) -> i64 {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let row = sqlx::query("SELECT session_version FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&mut *connection).await.expect("read user row");
    let version: i64 = row.try_get("session_version").expect("session version column");

    version
}

async fn password_hash(shared: &FixtureConsentEndpoint, user_id: &str) -> String {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let row = sqlx::query("SELECT password_hash FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&mut *connection).await.expect("read user row");
    let hash: String = row.try_get("password_hash").expect("password hash column");

    hash
}

async fn token_revoked_at(shared: &FixtureConsentEndpoint, table: &str, id: &str) -> Option<String> {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    // Static, whitelisted table names keep this helper free of request SQL.
    let statement = match table {
        "access" => "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id = ?",
        "refresh" => "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id = ?",
        _ => panic!("unsupported fixture table"),
    };
    let row = sqlx::query(statement)
        .bind(id)
        .fetch_one(&mut *connection).await.expect("read token row");
    let revoked_at: Option<String> = row.try_get("revoked_at").expect("revoked_at column");

    revoked_at
}

async fn session_exists(shared: &FixtureConsentEndpoint, session_id: &str) -> bool {

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = shared.sessions.lock().await;

    sessions.get(session_id, now_ms).is_some()
}

#[tokio::test]
async fn profile_update_persists_display_name_and_email() {

    let (fixture, _) = fixture().await;
    let form = profile_form(" Updated Name ", "NEW@Example.Invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Updated Name");
    assert_eq!(email.as_deref(), Some("new@example.invalid"));

    let payload = session_payload(&fixture).await;
    assert_eq!(payload["flashSuccess"], "Profile updated.");
    assert_eq!(payload["username"], "fixture-a");
}

#[tokio::test]
async fn return_path_allowlist_rejects_admin_and_non_account_paths() {

    let (fixture, _) = fixture().await;
    let rejected = [
        "/admin", "/admin/users", "/", "/accountx", "https://evil.invalid/account/clients",
        "//evil.invalid/account/clients", "/account/../admin", "/oauth/authorize",
    ];

    for requested in rejected {
        let form = serde_urlencoded::to_string([
            ("display_name", "Name"), ("email", "name@example.invalid"),
            ("_csrf", fixture.csrf.as_str()), ("return_to", requested),
        ]).expect("encode form");
        let response = post_form(
            &fixture.router, "/account/profile", form, Some(&fixture.cookie),
            Some("application/x-www-form-urlencoded"),
        ).await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION], "/account/clients",
            "requested {requested} must not escape the account allowlist",
        );
    }

    // The bare `/account` page is not under `/account/`, so it also falls back.
    let form = serde_urlencoded::to_string([
        ("display_name", "Name"), ("email", "name@example.invalid"),
        ("_csrf", fixture.csrf.as_str()), ("return_to", "/account"),
    ]).expect("encode form");
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");
}

#[tokio::test]
async fn profile_update_redirects_to_safe_local_return_path() {

    let (fixture, _) = fixture().await;
    let form = serde_urlencoded::to_string([
        ("display_name", "Name"), ("email", "name@example.invalid"),
        ("_csrf", fixture.csrf.as_str()), ("return_to", "/account/clients?tab=owned"),
    ]).expect("encode form");
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients?tab=owned");

    let unsafe_form = serde_urlencoded::to_string([
        ("display_name", "Name"), ("email", "name@example.invalid"),
        ("_csrf", fixture.csrf.as_str()), ("return_to", "//evil.invalid/account/clients"),
    ]).expect("encode form");
    let response = post_form(
        &fixture.router, "/account/profile", unsafe_form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");
}

#[tokio::test]
async fn invalid_email_is_rejected_and_unchanged() {

    let (fixture, _) = fixture().await;
    let form = profile_form("Valid Name", "not-an-email", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
    assert_eq!(email.as_deref(), Some("fixture-a@example.invalid"));
}

#[tokio::test]
async fn duplicate_email_is_rejected_with_conflict_and_unchanged() {

    let (fixture, _) = fixture().await;
    let form = profile_form("Valid Name", "fixture-b@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::CONFLICT);

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
    assert_eq!(email.as_deref(), Some("fixture-a@example.invalid"));
}

#[tokio::test]
async fn missing_display_name_falls_back_to_username_and_blank_is_rejected() {

    let (fixture, _) = fixture().await;
    let form = profile_form("   ", "fixture-a@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let form = profile_form("", "fixture-a@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "fixture-a");
    assert_eq!(email.as_deref(), Some("fixture-a@example.invalid"));
}

#[tokio::test]
async fn unauthenticated_profile_update_is_rejected_without_cookie() {

    let (fixture, _) = fixture().await;
    let form = profile_form("Hacked", "hacked@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, None,
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(response.status(), StatusCode::OK);

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
    assert_eq!(email.as_deref(), Some("fixture-a@example.invalid"));
}

#[tokio::test]
async fn stale_session_version_is_rejected_with_forbidden_or_unauthorized() {

    let (fixture, _) = fixture().await;
    // Bump the stored version so the session no longer matches the database.
    {
        let connection = fixture.shared.database.connection().expect("fixture database");
        let mut connection = connection.lock().await;
        sqlx::query("UPDATE users SET session_version = session_version + 1 WHERE id = ?")
            .bind(OWNER_ID)
            .execute(&mut *connection).await.expect("bump stored version");
    }

    let form = profile_form("Hacked", "hacked@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (display_name, _) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
}

#[tokio::test]
async fn bad_csrf_is_rejected_and_profile_unchanged() {

    let (fixture, _) = fixture().await;
    let form = profile_form("Hacked", "hacked@example.invalid", "wrong-csrf-token");
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response_body(response).await;
    assert_eq!(
        body["error"],
        "Invalid or missing CSRF token. Reload the page and try again.",
    );

    let (display_name, email) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
    assert_eq!(email.as_deref(), Some("fixture-a@example.invalid"));
}

#[tokio::test]
async fn wrong_content_type_is_rejected() {

    let (fixture, _) = fixture().await;
    let form = profile_form("Updated", "updated@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", form, Some(&fixture.cookie),
        Some("application/json"),
    ).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let (display_name, _) = profile_row(&fixture.shared, OWNER_ID).await;
    assert_eq!(display_name, "Fixture A");
}

#[tokio::test]
async fn password_change_bumps_version_revokes_owner_tokens_and_invalidates_cookie() {

    let (fixture, tokens) = fixture().await;
    let new_password = "brand-new-password-456";
    let form = password_form(new_password, &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/password", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/login");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let set_cookie = response.headers()[header::SET_COOKIE].to_str().expect("clear cookie");
    assert!(set_cookie.starts_with("mcp_worker.sid=;"));
    assert!(set_cookie.contains("Max-Age=0"));

    assert_eq!(session_version(&fixture.shared, OWNER_ID).await, 2);
    let stored_hash = password_hash(&fixture.shared, OWNER_ID).await;
    assert_ne!(stored_hash, new_password);
    let body = to_bytes(response.into_body(), 65536).await.expect("password update response");
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(new_password));
    assert!(!text.contains(&stored_hash));
    {
        let mut connection = fixture.shared.database.connection().expect("fixture DB").lock().await;
        let login_time = "2026-12-07T00:00:00Z";
        let rejected = user_login_service::authenticate_user(
            &mut connection, "fixture-a", ORIGINAL_PASSWORD, login_time,
        ).await.expect("verify prior credential rejection");
        assert!(rejected.is_none());
        let authenticated = user_login_service::authenticate_user(
            &mut connection, "fixture-a", new_password, login_time,
        ).await.expect("verify updated credential").expect("updated account");
        assert_eq!(authenticated.id, OWNER_ID);
        assert_eq!(authenticated.session_version, 2);
        let unrelated = user_login_service::authenticate_user(
            &mut connection, "fixture-b", ORIGINAL_PASSWORD, login_time,
        ).await.expect("verify unrelated account").expect("unrelated account");
        assert_eq!(unrelated.id, OTHER_ID);
    }

    // The old browser session must no longer resolve.
    assert!(!session_exists(&fixture.shared, &fixture.session_id).await);

    // Every owner token is revoked; the other owner's tokens are untouched.
    assert!(token_revoked_at(&fixture.shared, "access", "access-owner-a").await.is_some());
    assert!(token_revoked_at(&fixture.shared, "refresh", "refresh-owner-a").await.is_some());
    assert!(token_revoked_at(&fixture.shared, "access", "access-owner-b").await.is_none());
    assert!(token_revoked_at(&fixture.shared, "refresh", "refresh-owner-b").await.is_none());
    let _ = tokens;

    // The revoked cookie cannot be replayed against either action.
    let replay = profile_form("Replay", "replay@example.invalid", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/profile", replay, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn weak_password_is_rejected_and_hash_unchanged() {

    let (fixture, _) = fixture().await;
    let before = password_hash(&fixture.shared, OWNER_ID).await;
    let form = password_form("short", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/password", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(password_hash(&fixture.shared, OWNER_ID).await, before);
    assert_eq!(session_version(&fixture.shared, OWNER_ID).await, 1);
    assert!(session_exists(&fixture.shared, &fixture.session_id).await);
}

#[tokio::test]
async fn password_change_requires_csrf() {

    let (fixture, _) = fixture().await;
    let before = password_hash(&fixture.shared, OWNER_ID).await;
    let form = password_form("brand-new-password-456", "wrong-csrf-token");
    let response = post_form(
        &fixture.router, "/account/password", form, Some(&fixture.cookie),
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(password_hash(&fixture.shared, OWNER_ID).await, before);
    assert_eq!(session_version(&fixture.shared, OWNER_ID).await, 1);
}

#[tokio::test]
async fn password_change_requires_signed_session() {

    let (fixture, _) = fixture().await;
    let form = password_form("brand-new-password-456", &fixture.csrf);
    let response = post_form(
        &fixture.router, "/account/password", form, None,
        Some("application/x-www-form-urlencoded"),
    ).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(session_version(&fixture.shared, OWNER_ID).await, 1);
}

#[tokio::test]
async fn profile_get_redirects_to_clients() {

    let (fixture, _) = fixture().await;
    let request = Request::builder().method("GET").uri("/account/profile")
        .header(header::COOKIE, fixture.cookie.as_str())
        .body(Body::empty()).expect("build GET request");
    let response = fixture.router.clone().oneshot(request).await.expect("invoke profile GET");

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");
}

async fn response_body(response: axum::response::Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read response body");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("parse JSON error body");

    value
}

async fn session_payload(fixture: &Fixture) -> serde_json::Value {

    let mut sessions = fixture.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let payload = sessions.get(&fixture.session_id, now_ms).expect("session exists");
    serde_json::Value::Object(payload)
}
