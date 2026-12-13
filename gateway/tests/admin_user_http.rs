use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use tower::util::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::{password_service, user_login_service};
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository::PublicUser;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const BINDING_SECRET: &str = "synthetic-admin-binding-key";
const SIGNING_SECRET: &str = "synthetic-admin-signing-key";
const RESOURCE: &str = "https://example.invalid/mcp";
const ISSUER: &str = "https://example.invalid";
const CODE_TTL_SECONDS: i64 = 300;
const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";

struct Fixture {
    context: Arc<FixtureConsentEndpoint>,
}

impl Fixture {

    fn router(&self) -> Router {

        let admin = admin_identity(ADMIN_PASSWORD);
        app::admin_user_controller::router(self.context.clone(), admin)
    }

    async fn connection(&self) -> tokio::sync::MutexGuard<'_, SqliteConnection> {

        let connection = self.context.database.connection().expect("fixture database");
        connection.lock().await
    }
}

fn admin_identity(password: &str) -> AdminIdentity {

    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture bindings");
    AdminIdentity::new(ADMIN_USERNAME, password, &bindings).expect("fixture admin")
}

async fn fixture() -> Fixture {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let signer = SessionSigner::new(SIGNING_SECRET).expect("fixture signer");
    let sessions = MemorySessionStore::new(None);
    let context = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(sessions),
        signer,
        resource: RESOURCE.to_owned(),
        issuer: ISSUER.to_owned(),
        code_ttl_seconds: CODE_TTL_SECONDS,
    });

    Fixture { context }
}

fn current_time_millis() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

async fn establish_admin_cookie(context: &FixtureConsentEndpoint) -> (String, String) {

    let admin = admin_identity(ADMIN_PASSWORD);
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("verify fixture admin");
    let now_ms = current_time_millis();

    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("admin CSRF").to_owned();
    drop(sessions);

    let cookie = sign_cookie(context, &session_id);

    (cookie, csrf)
}

async fn establish_user_cookie(context: &FixtureConsentEndpoint) -> (String, String) {

    let public_user = PublicUser {
        id: "usr_plain".to_owned(),
        username: "plain".to_owned(),
        email: None,
        display_name: Some("Plain".to_owned()),
        role: "user".to_owned(),
        status: "active".to_owned(),
        principal_id: Some("principal:user:usr_plain".to_owned()),
        profile_id: Some("profile:user:usr_plain".to_owned()),
        session_version: 1,
        last_login_at: None,
        created_at: FIXTURE_TIME.to_owned(),
        updated_at: FIXTURE_TIME.to_owned(),
    };
    let now_ms = current_time_millis();

    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &public_user, now_ms)
        .expect("establish user session");
    let payload = sessions.get(&session_id, now_ms).expect("read user session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("user CSRF").to_owned();
    drop(sessions);

    let cookie = sign_cookie(context, &session_id);

    (cookie, csrf)
}

async fn seed_user(
    fixture: &Fixture,
    user_id: &str,
    username: &str,
    role: &str,
    status: &str,
    session_version: i64,
) {

    let mut connection = fixture.connection().await;
    sqlx::query(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
         VALUES (?, ?, 'synthetic-hash', ?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(username)
    .bind(role)
    .bind(status)
    .bind(format!("principal:user:{user_id}"))
    .bind(session_version)
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed fixture user");
}

async fn seed_owner_tokens(fixture: &Fixture, owner_user_id: &str) {

    let mut connection = fixture.connection().await;
    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id,owner_user_id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('tok_a',?1,'hash_a','fixture-client',?2,?3,'[\"mcp_worker.read\"]',
                 '2099-01-01T00:00:00.000Z',?4)",
    )
    .bind(owner_user_id)
    .bind(format!("principal:user:{owner_user_id}"))
    .bind(RESOURCE)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed access token");

    sqlx::query(
        "INSERT INTO mcp_oauth_refresh_tokens
         (id,owner_user_id,token_hash,token_family_id,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES ('ref_a',?1,'rhash_a','family_a','fixture-client',?2,?3,'[\"mcp_worker.read\"]',
                 '2099-01-01T00:00:00.000Z',?4)",
    )
    .bind(owner_user_id)
    .bind(format!("principal:user:{owner_user_id}"))
    .bind(RESOURCE)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed refresh token");
}

fn form(fields: &[(&str, &str)]) -> String {

    serde_urlencoded::to_string(fields).expect("encode fixture form")
}

async fn post_form(router: &Router, uri: &str, body: String, cookie: Option<&str>) -> Response {

    let mut request = Request::builder().method("POST").uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::from(body)).expect("build fixture POST");
    router.clone().oneshot(request).await.expect("invoke admin handler")
}

async fn get(router: &Router, uri: &str, cookie: Option<&str>) -> Response {

    let mut request = Request::builder().method("GET").uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::empty()).expect("build fixture GET");
    router.clone().oneshot(request).await.expect("invoke admin handler")
}

async fn read_json(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read fixture body");
    serde_json::from_slice(&bytes).expect("parse fixture JSON")
}

async fn user_count(fixture: &Fixture) -> i64 {

    let mut connection = fixture.connection().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *connection)
        .await
        .expect("count users");

    count
}

#[tokio::test]
async fn create_user_persists_and_returns_no_password_hash() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;

    let body = form(&[
        ("_csrf", &csrf),
        ("username", "fixture_user"),
        ("email", "User@Example.INVALID"),
        ("display_name", "Fixture User"),
        ("password", "synthetic-password"),
    ]);
    let response = post_form(&router, "/admin/users", body, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/users");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let list = get(&router, "/admin/users", Some(&cookie)).await;
    assert_eq!(list.status(), StatusCode::OK);
    assert_eq!(list.headers()[header::CACHE_CONTROL], "no-store");
    let json = read_json(list).await;
    let users = json["users"].as_array().expect("users array");
    assert_eq!(users.len(), 1);
    let created = &users[0];
    assert_eq!(created["username"], "fixture_user");
    assert_eq!(created["email"], "user@example.invalid");
    assert_eq!(created["display_name"], "Fixture User");
    assert_eq!(created["role"], "user");
    assert_eq!(created["status"], "active");
    assert!(created.get("password_hash").is_none());

    let mut connection = fixture.connection().await;
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE username = 'fixture_user'")
        .fetch_one(&mut *connection)
        .await
        .expect("read stored hash");
    assert!(stored_hash.starts_with("$2"), "bcrypt hash expected");
}

#[tokio::test]
async fn invalid_create_inputs_are_rejected_without_inserting() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;

    let cases = [
        form(&[("_csrf", &csrf), ("username", "ab"), ("password", "synthetic-password")]),
        form(&[("_csrf", &csrf), ("username", "fixture_user"), ("password", "short")]),
        form(&[("_csrf", &csrf), ("username", "fixture_user"), ("email", "not-an-email"), ("password", "synthetic-password")]),
    ];

    for (index, body) in cases.iter().enumerate() {
        let response = post_form(&router, "/admin/users", body.clone(), Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {index}");
        assert_eq!(user_count(&fixture).await, 0, "case {index}");
    }
}

#[tokio::test]
async fn duplicate_username_returns_conflict_and_keeps_one_row() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_existing", "fixture_user", "user", "active", 1).await;

    let body = form(&[
        ("_csrf", &csrf),
        ("username", "fixture_user"),
        ("password", "synthetic-password"),
    ]);
    let response = post_form(&router, "/admin/users", body, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    assert_eq!(user_count(&fixture).await, 1);
}

#[tokio::test]
async fn absent_plain_user_and_stale_admin_sessions_are_denied_without_mutation() {

    let fixture = fixture().await;
    let (admin_cookie, admin_csrf) = establish_admin_cookie(&fixture.context).await;

    // Absent session: no cookie at all.
    let router = fixture.router();
    let body = form(&[
        ("_csrf", &admin_csrf),
        ("username", "fixture_user"),
        ("password", "synthetic-password"),
    ]);
    let absent = post_form(&router, "/admin/users", body.clone(), None).await;
    assert_eq!(absent.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(user_count(&fixture).await, 0);

    // Plain database-user session cannot pass the admin check.
    let (user_cookie, user_csrf) = establish_user_cookie(&fixture.context).await;
    let user_body = form(&[
        ("_csrf", &user_csrf),
        ("username", "fixture_user"),
        ("password", "synthetic-password"),
    ]);
    let denied = post_form(&router, "/admin/users", user_body, Some(&user_cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(user_count(&fixture).await, 0);

    // A live admin session is not current for a router built with changed credentials.
    let changed_admin = admin_identity("changed-fixture-password");
    let changed_router = app::admin_user_controller::router(fixture.context.clone(), changed_admin);
    let stale = post_form(&changed_router, "/admin/users", body, Some(&admin_cookie)).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    assert_eq!(user_count(&fixture).await, 0);
}

#[tokio::test]
async fn missing_or_incorrect_csrf_is_forbidden_without_mutation() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, _csrf) = establish_admin_cookie(&fixture.context).await;

    let missing = form(&[("username", "fixture_user"), ("password", "synthetic-password")]);
    let response = post_form(&router, "/admin/users", missing, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(user_count(&fixture).await, 0);

    let incorrect = form(&[
        ("_csrf", "000000000000000000000000000000000000000000000000"),
        ("username", "fixture_user"),
        ("password", "synthetic-password"),
    ]);
    let response = post_form(&router, "/admin/users", incorrect, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(user_count(&fixture).await, 0);
}

#[tokio::test]
async fn non_form_content_type_is_rejected() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;

    let body = format!("_csrf={csrf}&enabled=true");
    let request = Request::builder().method("POST").uri("/admin/registration")
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::COOKIE, &cookie)
        .body(Body::from(body)).expect("build text POST");
    let response = router.clone().oneshot(request).await.expect("invoke admin handler");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut connection = fixture.connection().await;
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key='registration.enabled'")
        .fetch_optional(&mut *connection)
        .await
        .expect("read setting");
    assert!(stored.is_none());
}

#[tokio::test]
async fn unknown_action_and_missing_user_return_not_found() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_one", "fixture_one", "user", "active", 1).await;

    let unknown = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_one/unknown-action", unknown, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let json = read_json(response).await;
    assert_eq!(json["code"], "UNKNOWN_USER_ACTION");

    let missing = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_missing/disable", missing, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let mut connection = fixture.connection().await;
    let status: String = sqlx::query_scalar("SELECT status FROM users WHERE id='usr_one'")
        .fetch_one(&mut *connection)
        .await
        .expect("read status");
    assert_eq!(status, "active");
}

#[tokio::test]
async fn disable_sets_status_revokes_tokens_and_bumps_session_version() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_one", "fixture_one", "user", "active", 1).await;
    seed_owner_tokens(&fixture, "usr_one").await;

    let body = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_one/disable", body, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let mut connection = fixture.connection().await;
    let (status, session_version): (String, i64) = sqlx::query_as(
        "SELECT status, session_version FROM users WHERE id='usr_one'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read disabled user");
    assert_eq!(status, "disabled");
    assert_eq!(session_version, 2);

    let access_revoked: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id='tok_a'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read access revocation");
    assert!(access_revoked.is_some());

    let refresh_revoked: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id='ref_a'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read refresh revocation");
    assert!(refresh_revoked.is_some());
}

#[tokio::test]
async fn approve_re_enables_a_disabled_user() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_one", "fixture_one", "user", "disabled", 3).await;

    let body = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_one/approve", body, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let mut connection = fixture.connection().await;
    let (status, session_version): (String, i64) = sqlx::query_as(
        "SELECT status, session_version FROM users WHERE id='usr_one'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read approved user");
    assert_eq!(status, "active");
    assert_eq!(session_version, 4);
}

#[tokio::test]
async fn reset_password_changes_hash_revokes_tokens_and_validates_first() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_one", "fixture_one", "user", "active", 1).await;
    seed_owner_tokens(&fixture, "usr_one").await;
    let original_password = "synthetic-prior-password";
    let new_password = "synthetic-new-password";
    let original_hash = password_service::hash_new_password(original_password)
        .await.expect("hash synthetic prior password");
    {
        let mut connection = fixture.connection().await;
        sqlx::query("UPDATE users SET password_hash=? WHERE id='usr_one'")
            .bind(&original_hash).execute(&mut *connection).await.expect("seed prior credential");
    }
    let path = "/admin/users/usr_one/reset-password";
    let (user_cookie, user_csrf) = establish_user_cookie(&fixture.context).await;
    let denied = post_form(&router, path, form(&[("_csrf", &user_csrf), ("password", new_password)]), Some(&user_cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = post_form(&router, path, form(&[("_csrf", "wrong-csrf"), ("password", new_password)]), Some(&cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let weak = form(&[("_csrf", &csrf), ("password", "short")]);
    let response = post_form(&router, "/admin/users/usr_one/reset-password", weak, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut connection = fixture.connection().await;
    let unchanged: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id='usr_one'")
        .fetch_one(&mut *connection)
        .await
        .expect("read hash");
    assert_eq!(unchanged, original_hash);
    drop(connection);

    let valid = form(&[("_csrf", &csrf), ("password", new_password)]);
    let response = post_form(&router, path, valid, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(response.into_body(), 65536).await.expect("reset response");
    assert!(!String::from_utf8_lossy(&body).contains(new_password));

    let mut connection = fixture.connection().await;
    let changed: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id='usr_one'")
        .fetch_one(&mut *connection)
        .await
        .expect("read changed hash");
    assert_ne!(changed, original_hash);
    assert!(changed.starts_with("$2"));
    assert!(!String::from_utf8_lossy(&body).contains(&changed));
    let old = user_login_service::authenticate_user(
        &mut connection, "fixture_one", original_password, FIXTURE_TIME,
    ).await.expect("verify prior password");
    assert!(old.is_none());
    let updated = user_login_service::authenticate_user(
        &mut connection, "fixture_one", new_password, FIXTURE_TIME,
    ).await.expect("verify updated password").expect("updated user");
    assert_eq!(updated.id, "usr_one");
    assert_eq!(updated.session_version, 2);

    let access_revoked: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_access_tokens WHERE id='tok_a'",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("read access revocation");
    assert!(access_revoked.is_some());
    let refresh_revoked: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE id='ref_a'",
    ).fetch_one(&mut *connection).await.expect("read refresh revocation");
    assert!(refresh_revoked.is_some());
}

#[tokio::test]
async fn policy_posts_persist_true_and_false_for_supported_keys() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;

    let routes = [
        ("/admin/registration", "registration.enabled"),
        ("/admin/personal-enrollment", "workers.personal_enrollment.enabled"),
    ];

    for (route, key) in routes {
        let enable = form(&[("_csrf", &csrf), ("enabled", "true")]);
        let response = post_form(&router, route, enable, Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{route} enable");

        let mut connection = fixture.connection().await;
        let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key=?")
            .bind(key)
            .fetch_one(&mut *connection)
            .await
            .expect("read enabled policy");
        assert_eq!(stored, "true", "{route}");
        drop(connection);

        let disable = form(&[("_csrf", &csrf), ("enabled", "false")]);
        let response = post_form(&router, route, disable, Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{route} disable");

        let mut connection = fixture.connection().await;
        let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key=?")
            .bind(key)
            .fetch_one(&mut *connection)
            .await
            .expect("read disabled policy");
        assert_eq!(stored, "false", "{route}");
        drop(connection);
    }
}

#[tokio::test]
async fn rate_limit_reset_completes_for_a_regular_user_and_requires_a_regular_user() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;
    seed_user(&fixture, "usr_one", "fixture_one", "user", "active", 1).await;
    seed_user(&fixture, "usr_admin", "fixture_admin_user", "admin", "active", 1).await;

    // The reset is now a real account-budget clear, matching the baseline
    // `resetPersonalEnrollmentRateLimit`; a regular user target succeeds.
    let body = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_one/reset-enrollment-rate-limit", body, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    // A non-user target is a uniform 404 and performs no operation.
    let non_user = form(&[("_csrf", &csrf)]);
    let response = post_form(&router, "/admin/users/usr_admin/reset-enrollment-rate-limit", non_user, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn persisted_policy_flags_are_reflected_in_the_admin_users_ui_state() {

    let fixture = fixture().await;
    let (cookie, csrf) = establish_admin_cookie(&fixture.context).await;

    let admin = admin_identity(ADMIN_PASSWORD);
    let browser = app::browser_auth_controller::fixture_router_with_admin(
        fixture.context.clone(), Some(admin),
    ).expect("disposable browser router");
    let router = fixture.router().merge(browser);

    let defaults = get(&router, "/api/ui/state?view=%2Fadmin%2Fusers", Some(&cookie)).await;
    assert_eq!(defaults.status(), StatusCode::OK);
    let json = read_json(defaults).await;
    assert_eq!(json["data"]["registrationEnabled"], true);
    assert_eq!(json["data"]["personalEnrollmentEnabled"], true);
    assert!(json["data"].get("hostedExecutionEnabled").is_none());

    let disable_registration = form(&[("_csrf", &csrf), ("enabled", "false")]);
    let response = post_form(&router, "/admin/registration", disable_registration, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let mut connection = fixture.connection().await;
    sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('hosted.execution.enabled','false','2026-12-06')")
        .execute(&mut *connection).await.expect("historical hosted policy");
    drop(connection);

    let enable_hosted = form(&[("_csrf", &csrf), ("enabled", "true")]);
    let response = post_form(&router, "/admin/hosted", enable_hosted, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let mut connection = fixture.connection().await;
    let preserved:String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key='hosted.execution.enabled'")
        .fetch_one(&mut *connection).await.expect("historical hosted policy preserved");
    assert_eq!(preserved,"false");
    drop(connection);

    let updated = get(&router, "/api/ui/state?view=%2Fadmin%2Fusers", Some(&cookie)).await;
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(updated.headers()[header::CACHE_CONTROL], "no-store, private");
    let json = read_json(updated).await;
    assert_eq!(json["data"]["registrationEnabled"], false);
    assert_eq!(json["data"]["personalEnrollmentEnabled"], true);
    assert!(json["data"].get("hostedExecutionEnabled").is_none());
}
