//! One-time Worker enrollment handoff from an HTML form submit into the UI
//! envelope, and the preserved JSON issuance contract.
//!
//! The baseline `POST /account/workers/enrollment` and its admin counterpart
//! store `{token, expires_at}` in the session under `workerEnrollment` and
//! redirect to the workers page; the next workers read surfaces the token once
//! and removes it. These tests drive the real controller routes and the real
//! `/api/ui/state` projection over a disposable migrated database. Every
//! identity is synthetic and never read from the environment.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::worker_controller::WorkerEndpoint;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-enrollment-handoff-password";
const ADMIN_BINDING_KEY: &str = "synthetic-enrollment-handoff-binding";
const SIGNING_KEY: &str = "synthetic-enrollment-handoff-signer";
const WORKER_ENROLLMENT_KEY: &str = "workerEnrollment";

struct Fixture {
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
    admin: AdminIdentity,
}

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a',1,'2026-12-04','2026-12-04');",
    )
    .execute(&mut connection).await.expect("seed synthetic owner");

    connection
}

async fn setup() -> Fixture {

    let connection = migrated_connection().await;
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("explicit disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker,
        sessions,
        signer,
        "https://example.invalid".into(),
        300,
    ));
    let bindings = PasskeyBindings::new(ADMIN_BINDING_KEY).expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("explicit fixture admin");
    Fixture { shared, worker, admin }
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn user_session(context: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let record = {
        let mut connection = context.database.connection().expect("fixture database").lock().await;
        user_repository::find_by_id(&mut connection, user_id)
            .await.expect("read owner").expect("owner exists")
    };
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms)
        .expect("establish synthetic user session");
    let payload = sessions.get(&session_id, now_ms).expect("read user session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str()).expect("csrf token").to_owned();
    drop(sessions);

    let cookie = sign_cookie(context, &session_id);

    (cookie, csrf)
}

async fn admin_session(context: &FixtureConsentEndpoint, admin: &AdminIdentity) -> (String, String) {

    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("fixture admin proof");
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish synthetic admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str()).expect("csrf token").to_owned();
    drop(sessions);

    let cookie = sign_cookie(context, &session_id);

    (cookie, csrf)
}

fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    cookie
}

fn session_id_from_cookie(context: &FixtureConsentEndpoint, cookie: &str) -> String {

    let encoded = cookie.split_once('=').expect("cookie pair").1;
    let decoded = percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    context.signer.verify(&decoded).expect("verify cookie").to_owned()
}

async fn stored_enrollment(
    context: &FixtureConsentEndpoint,
    session_id: &str,
) -> Option<serde_json::Value> {

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = context.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms).expect("live fixture session");
    payload.get(WORKER_ENROLLMENT_KEY).cloned()
}

struct PostVariant<'a> {
    accept: Option<&'a str>,
    cookie: &'a str,
}

async fn post_form(
    router: &Router,
    path: &str,
    form: String,
    variant: PostVariant<'_>,
) -> axum::response::Response {

    let mut builder = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, variant.cookie);
    if let Some(accept) = variant.accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    let request = builder.body(Body::from(form)).expect("build POST request");
    router.clone().oneshot(with_peer(request)).await.expect("invoke POST handler")
}

async fn ui_state(router: &Router, cookie: &str, view: &str) -> (StatusCode, serde_json::Value) {

    let query = serde_urlencoded::to_string([("view", view)]).expect("view query");
    let request = Request::builder().method("GET").uri(format!("/api/ui/state?{query}"))
        .header(header::COOKIE, cookie)
        .body(Body::empty()).expect("UI request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke UI state");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status, value)
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read body");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

fn enrollment_form(csrf: &str, return_to: Option<&str>) -> String {

    let pairs: Vec<(&str, &str)> = match return_to {
        Some(return_to) => vec![("_csrf", csrf), ("ttl_seconds", "600"), ("return_to", return_to)],
        None => vec![("_csrf", csrf), ("ttl_seconds", "600")],
    };
    serde_urlencoded::to_string(pairs).expect("encode enrollment form")
}

fn account_router(fixture: &Fixture) -> Router {

    app::worker_enrollment_controller::account_router(
        fixture.shared.clone(),
        fixture.worker.clone(),
    )
}

fn admin_router(fixture: &Fixture) -> Router {

    app::worker_enrollment_controller::admin_router(
        fixture.shared.clone(),
        fixture.worker.clone(),
        fixture.admin.clone(),
    )
}

async fn stored_token_rows(context: &FixtureConsentEndpoint) -> i64 {

    let mut connection = context.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_enrollment_tokens")
        .fetch_one(&mut *connection).await.expect("count enrollment tokens");

    count
}

/// ui_router
///
/// @description The browser UI state read is mounted by the browser controller,
/// not the enrollment controller. Build the exact disposable browser router over
/// the same shared database and session store so the handoff is consumed by the
/// real `/api/ui/state` path.
fn ui_router(fixture: &Fixture) -> Router {

    app::browser_auth_controller::fixture_router_with_worker(
        fixture.shared.clone(),
        Some(fixture.admin.clone()),
        fixture.worker.clone(),
    ).expect("isolated browser router")
}

fn location(response: &axum::response::Response) -> &str {

    (response.headers()[header::LOCATION].to_str().expect("location header")) as _
}

#[tokio::test]
async fn json_accept_keeps_the_201_contract_and_writes_no_session_key() {

    let fixture = setup().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    let session_id = session_id_from_cookie(&fixture.shared, &cookie);

    let response = post_form(
        &router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some("/account/workers?tab=install")),
        PostVariant { accept: Some("application/json"), cookie: &cookie },
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED, "explicit JSON must keep 201");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = response_json(response).await;
    let token = body["enrollment"]["token"].as_str().expect("raw token");
    assert!(token.starts_with("br_enroll_"));
    assert_eq!(body["enrollment"]["owner_user_id"], "owner-a");
    assert_eq!(stored_token_rows(&fixture.shared).await, 1);
    // The JSON branch must never park the raw token in the session.
    assert_eq!(stored_enrollment(&fixture.shared, &session_id).await, None);
}

#[tokio::test]
async fn no_accept_header_keeps_the_existing_201_json_contract() {

    let fixture = setup().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    let session_id = session_id_from_cookie(&fixture.shared, &cookie);

    let response = post_form(
        &router, "/account/workers/enrollment", enrollment_form(&csrf, None),
        PostVariant { accept: None, cookie: &cookie },
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED, "absent Accept preserves 201");
    let body = response_json(response).await;
    assert!(body["enrollment"]["token"].as_str().is_some_and(|token| token.starts_with("br_enroll_")));
    assert_eq!(stored_enrollment(&fixture.shared, &session_id).await, None);
}

#[tokio::test]
async fn html_accept_redirects_and_the_workers_view_shows_the_token_exactly_once() {

    let fixture = setup().await;
    let router = account_router(&fixture);
    let browser = ui_router(&fixture);
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    let session_id = session_id_from_cookie(&fixture.shared, &cookie);

    let response = post_form(
        &router, "/account/workers/enrollment", enrollment_form(&csrf, None),
        PostVariant { accept: Some("text/html"), cookie: &cookie },
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/account/workers");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(response.headers().get(header::LOCATION).is_some());

    let stored = stored_enrollment(&fixture.shared, &session_id).await
        .expect("the session must hold the one-time token");
    let token = stored["token"].as_str().expect("stored token").to_owned();
    let expires_at = stored["expires_at"].as_str().expect("stored expiry").to_owned();
    assert!(token.starts_with("br_enroll_"));
    assert_eq!(stored_token_rows(&fixture.shared).await, 1);

    let (status, first) = ui_state(&browser, &cookie, "/account/workers").await;
    assert_eq!(status, StatusCode::OK, "body {first}");
    assert_eq!(first["enrollment"]["token"], token, "body {first}");
    assert_eq!(first["enrollment"]["expires_at"], expires_at, "body {first}");
    assert_eq!(stored_enrollment(&fixture.shared, &session_id).await, None, "the key must be removed");

    let (status, second) = ui_state(&browser, &cookie, "/account/workers").await;
    assert_eq!(status, StatusCode::OK, "body {second}");
    assert!(second["enrollment"].is_null(), "a consumed token must not be shown again: {second}");
}

#[tokio::test]
async fn install_return_to_is_accepted_and_an_external_value_falls_back() {

    let fixture = setup().await;
    let router = account_router(&fixture);

    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    let accepted = post_form(
        &router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some("/account/workers?tab=install")),
        PostVariant { accept: Some("text/html"), cookie: &cookie },
    ).await;
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&accepted), "/account/workers?tab=install");

    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    let external = post_form(
        &router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some("https://evil.example/")),
        PostVariant { accept: Some("text/html"), cookie: &cookie },
    ).await;
    assert_eq!(external.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&external), "/account/workers", "an external return_to must not redirect");
}

#[tokio::test]
async fn admin_handoff_is_visible_once_and_role_separated_from_the_account_view() {

    let fixture = setup().await;
    let router = admin_router(&fixture);
    let browser = ui_router(&fixture);
    let (cookie, csrf) = admin_session(&fixture.shared, &fixture.admin).await;
    let session_id = session_id_from_cookie(&fixture.shared, &cookie);

    let response = post_form(
        &router, "/admin/workers/enrollment", enrollment_form(&csrf, None),
        PostVariant { accept: Some("text/html"), cookie: &cookie },
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/admin/workers");
    let stored = stored_enrollment(&fixture.shared, &session_id).await
        .expect("the admin session must hold the one-time token");
    let token = stored["token"].as_str().expect("stored token").to_owned();

    // An admin session calling the account route is still refused.
    let (user_cookie, user_csrf) = user_session(&fixture.shared, "owner-a").await;
    let denied = post_form(
        &router, "/admin/workers/enrollment", enrollment_form(&user_csrf, None),
        PostVariant { accept: Some("text/html"), cookie: &user_cookie },
    ).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // An admin reading the account view is refused and must not see the token.
    let (status, denied_view) = ui_state(&browser, &cookie, "/account/workers").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body {denied_view}");
    assert!(denied_view.get("enrollment").is_none(), "denied view must not carry a token: {denied_view}");
    assert!(
        stored_enrollment(&fixture.shared, &session_id).await.is_some(),
        "a denied cross-role read must not consume the admin token",
    );

    // The admin's own workers view shows the token once.
    let (status, first) = ui_state(&browser, &cookie, "/admin/workers").await;
    assert_eq!(status, StatusCode::OK, "body {first}");
    assert_eq!(first["enrollment"]["token"], token, "body {first}");
    assert_eq!(stored_enrollment(&fixture.shared, &session_id).await, None);

    let (status, second) = ui_state(&browser, &cookie, "/admin/workers").await;
    assert_eq!(status, StatusCode::OK, "body {second}");
    assert!(second["enrollment"].is_null(), "the admin token must be consumed once: {second}");
}

#[tokio::test]
async fn wrong_csrf_is_forbidden_without_a_token_row_or_session_key() {

    let fixture = setup().await;
    let router = account_router(&fixture);
    let (cookie, _) = user_session(&fixture.shared, "owner-a").await;
    let session_id = session_id_from_cookie(&fixture.shared, &cookie);

    let wrong_csrf = "0".repeat(48);
    let response = post_form(
        &router, "/account/workers/enrollment", enrollment_form(&wrong_csrf, None),
        PostVariant { accept: Some("text/html"), cookie: &cookie },
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(stored_token_rows(&fixture.shared).await, 0, "no token row");
    assert_eq!(stored_enrollment(&fixture.shared, &session_id).await, None, "no session key");
}
