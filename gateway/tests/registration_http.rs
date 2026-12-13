//! Public registration HTTP tests over a disposable in-memory database.
//!
//! These tests exercise the isolated `registration_controller` router through
//! real axum `oneshot` requests with a transport peer, and assert persisted
//! database state rather than only response bodies. No live provider or
//! network call is made: a configured Turnstile challenge fails closed.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::memory_session_store::MemorySessionStore;
use app::auth::session_security::SessionSigner;
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;

const SIGNING_SECRET: &str = "synthetic-registration-signing-key";
const RESOURCE: &str = "https://example.invalid/mcp";
const ISSUER: &str = "https://example.invalid";
const CODE_TTL_SECONDS: i64 = 300;
const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";
const VALID_PASSWORD: &str = "synthetic-password";

struct Fixture {
    context: Arc<FixtureConsentEndpoint>,
    router: Router,
}

impl Fixture {

    async fn connection(&self) -> tokio::sync::MutexGuard<'_, SqliteConnection> {

        let connection = self.context.database.connection().expect("fixture database");
        connection.lock().await
    }

    async fn user_count(&self) -> i64 {

        let mut connection = self.connection().await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *connection)
            .await
            .expect("count users");

        count
    }

    async fn set_setting(&self, key: &str, value: &str) {

        let mut connection = self.connection().await;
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

    async fn seed_user(&self, user_id: &str, username: &str, status: &str) {

        let mut connection = self.connection().await;
        sqlx::query(
            "INSERT INTO users
             (id, username, password_hash, role, status, principal_id, created_at, updated_at)
             VALUES (?, ?, 'synthetic-hash', 'user', ?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(username)
        .bind(status)
        .bind(format!("principal:user:{user_id}"))
        .bind(FIXTURE_TIME)
        .bind(FIXTURE_TIME)
        .execute(&mut *connection)
        .await
        .expect("seed fixture user");
    }
}

async fn new_fixture() -> Fixture {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let signer = SessionSigner::new(SIGNING_SECRET).expect("fixture signer");
    let context = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(MemorySessionStore::new(None)),
        signer,
        resource: RESOURCE.to_owned(),
        issuer: ISSUER.to_owned(),
        code_ttl_seconds: CODE_TTL_SECONDS,
    });
    let router = app::registration_controller::router(context.clone());

    Fixture { context, router }
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

fn cookie_from(response: &Response) -> Option<String> {

    let header_value = response.headers().get(header::SET_COOKIE)?;
    let value = header_value.to_str().ok()?;
    let pair = value.split(';').next()?;

    Some(pair.to_owned())
}

async fn read_json(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read fixture body");
    serde_json::from_slice(&bytes).expect("parse fixture JSON")
}

async fn get_register_metadata(fixture: &Fixture) -> (String, String) {

    let request = Request::builder().method("GET").uri("/register")
        .body(Body::empty()).expect("build register GET");
    let response = fixture.router.clone().oneshot(with_peer(request)).await
        .expect("invoke register page");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let cookie = cookie_from(&response).expect("anonymous session cookie");
    let json = read_json(response).await;
    let csrf = json["csrfToken"].as_str().expect("registration CSRF").to_owned();

    (cookie, csrf)
}

fn form(fields: &[(&str, &str)]) -> String {

    serde_urlencoded::to_string(fields).expect("encode fixture form")
}

async fn post_form(
    fixture: &Fixture,
    body: String,
    cookie: Option<&str>,
    accept_json: bool,
) -> Response {

    let mut request = Request::builder().method("POST").uri("/register")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if accept_json {
        request = request.header(header::ACCEPT, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::from(body)).expect("build fixture POST");
    fixture.router.clone().oneshot(with_peer(request)).await
        .expect("invoke register POST")
}

fn registration_form(csrf: &str, username: &str, password: &str) -> String {

    form(&[
        ("_csrf", csrf),
        ("username", username),
        ("email", "new.user@example.invalid"),
        ("display_name", "New User"),
        ("password", password),
    ])
}

#[tokio::test]
async fn register_page_returns_metadata_and_anonymous_csrf() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;

    assert!(cookie.starts_with("mcp_worker.sid="));
    assert_eq!(csrf.len(), 48);
    assert!(csrf.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[tokio::test]
async fn register_page_reports_closed_policy() {

    let fixture = new_fixture().await;
    fixture.set_setting("registration.enabled", "false").await;

    let request = Request::builder().method("GET").uri("/register")
        .body(Body::empty()).expect("build register GET");
    let response = fixture.router.clone().oneshot(with_peer(request)).await
        .expect("invoke register page");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let json = read_json(response).await;
    assert_eq!(json["open"], false);
    assert_eq!(json["turnstile"]["enabled"], false);
}

#[tokio::test]
async fn valid_registration_creates_pending_user_without_password_hash() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;

    let body = registration_form(&csrf, "fixture_user", VALID_PASSWORD);
    let response = post_form(&fixture, body, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let json = read_json(response).await;
    assert_eq!(json["redirectTo"], "/registration-pending");
    assert!(json.get("password_hash").is_none());
    assert!(json.get("passwordHash").is_none());

    let mut connection = fixture.connection().await;
    let (status, stored_hash): (String, String) = sqlx::query_as(
        "SELECT status, password_hash FROM users WHERE username = 'fixture_user'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read created user");
    assert_eq!(status, "pending");
    assert!(stored_hash.starts_with("$2"), "bcrypt hash expected");
    drop(connection);

    // Non-JSON request redirects with 303 to the pending page in a fresh fixture.
    let html_fixture = new_fixture().await;
    let (html_cookie, html_csrf) = get_register_metadata(&html_fixture).await;
    let html_body = registration_form(&html_csrf, "fixture_html", VALID_PASSWORD);
    let response = post_form(&html_fixture, html_body, Some(&html_cookie), false).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/registration-pending");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn duplicate_username_is_rejected_without_a_second_row() {

    let fixture = new_fixture().await;
    fixture.seed_user("usr_existing", "fixture_user", "active").await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;

    let body = registration_form(&csrf, "fixture_user", VALID_PASSWORD);
    let response = post_form(&fixture, body, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let json = read_json(response).await;
    assert_eq!(json["error"], "Username or email is already in use.");
    assert_eq!(fixture.user_count().await, 1);
}

#[tokio::test]
async fn invalid_username_and_password_are_rejected_without_inserting() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;

    let short_username = registration_form(&csrf, "ab", VALID_PASSWORD);
    let response = post_form(&fixture, short_username, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = read_json(response).await;
    assert_eq!(
        json["error"],
        "Username must be 3-64 characters using letters, numbers, dot, underscore, or hyphen.",
    );
    assert_eq!(fixture.user_count().await, 0);

    let short_password = registration_form(&csrf, "fixture_user", "short");
    let response = post_form(&fixture, short_password, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fixture.user_count().await, 0);

    let bad_email = form(&[
        ("_csrf", &csrf),
        ("username", "fixture_user"),
        ("email", "not-an-email"),
        ("password", VALID_PASSWORD),
    ]);
    let response = post_form(&fixture, bad_email, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fixture.user_count().await, 0);
}

#[tokio::test]
async fn disabled_registration_policy_is_forbidden_without_inserting() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;
    fixture.set_setting("registration.enabled", "false").await;

    let body = registration_form(&csrf, "fixture_user", VALID_PASSWORD);
    let response = post_form(&fixture, body, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let json = read_json(response).await;
    assert_eq!(json["error"], "Registration is closed.");
    assert_eq!(fixture.user_count().await, 0);
}

#[tokio::test]
async fn configured_turnstile_fails_closed_without_inserting() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;
    fixture.set_setting("turnstile.enabled", "true").await;

    let body = registration_form(&csrf, "fixture_user", VALID_PASSWORD);
    let response = post_form(&fixture, body, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let json = read_json(response).await;
    assert_eq!(json["code"], "CHALLENGE_UNAVAILABLE");
    assert_eq!(fixture.user_count().await, 0);
}

#[tokio::test]
async fn missing_or_incorrect_csrf_is_forbidden_without_inserting() {

    let fixture = new_fixture().await;
    let (cookie, _csrf) = get_register_metadata(&fixture).await;

    let missing = form(&[
        ("username", "fixture_user"),
        ("password", VALID_PASSWORD),
    ]);
    let response = post_form(&fixture, missing, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.user_count().await, 0);

    let incorrect = form(&[
        ("_csrf", "000000000000000000000000000000000000000000000000"),
        ("username", "fixture_user"),
        ("password", VALID_PASSWORD),
    ]);
    let response = post_form(&fixture, incorrect, Some(&cookie), true).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.user_count().await, 0);

    // No cookie at all cannot submit a matching CSRF token.
    let without_cookie = form(&[("_csrf", "000000000000000000000000000000000000000000000000")]);
    let response = post_form(&fixture, without_cookie, None, true).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.user_count().await, 0);
}

#[tokio::test]
async fn oversized_form_body_is_rejected_without_inserting() {

    let fixture = new_fixture().await;
    let (cookie, csrf) = get_register_metadata(&fixture).await;

    let mut body = format!("_csrf={csrf}&username=fixture_user&password={VALID_PASSWORD}&padding=");
    body.push_str(&"x".repeat(64 * 1024));
    let response = post_form(&fixture, body, Some(&cookie), true).await;
    assert_ne!(response.status(), StatusCode::CREATED);
    assert!(response.status().is_client_error(), "oversized body should be rejected");
    assert_eq!(fixture.user_count().await, 0);
}

#[tokio::test]
async fn registration_pending_returns_pending_status() {

    let fixture = new_fixture().await;

    let request = Request::builder().method("GET").uri("/registration-pending")
        .body(Body::empty()).expect("build pending GET");
    let response = fixture.router.clone().oneshot(with_peer(request)).await
        .expect("invoke pending page");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let json = read_json(response).await;
    assert_eq!(json["status"], "pending");
}


#[tokio::test]
async fn sixth_signup_attempt_is_rate_limited_and_creates_no_user() {

    // The baseline allows five public sign-up attempts per hour per address.
    // Each attempt uses a fresh anonymous session so a successful CSRF check
    // is not the thing being measured.
    let fixture = new_fixture().await;
    for index in 0..5 {
        let (cookie, csrf) = get_register_metadata(&fixture).await;
        // The fixture registration form carries a fixed email; each admitted
        // sign-up needs its own so the unique constraint is not what rejects.
        let username = format!("rate_user_{index}");
        let email = format!("rate_user_{index}@example.invalid");
        let body = form(&[
            ("_csrf", &csrf),
            ("username", &username),
            ("email", &email),
            ("display_name", "New User"),
            ("password", VALID_PASSWORD),
        ]);
        let response = post_form(&fixture, body, Some(&cookie), true).await;
        assert_eq!(response.status(), StatusCode::CREATED, "attempt {index} should be admitted");
    }
    let users_after_admitted = fixture.user_count().await;
    assert_eq!(users_after_admitted, 5);

    let (cookie, csrf) = get_register_metadata(&fixture).await;
    let body = registration_form(&csrf, "rate_user_blocked", VALID_PASSWORD);
    let blocked = post_form(&fixture, body, Some(&cookie), true).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(fixture.user_count().await, users_after_admitted);
}
