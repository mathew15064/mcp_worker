use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde_json::Value;
use tower::ServiceExt;

use app::admin_audit_controller;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;

const SIGNING_KEY: &str = "synthetic-telegram-lock-signing-key";
const APPLICATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ISSUER: &str = "https://example.invalid";
const USER_A: &str = "usr_33333333-3333-4333-8333-333333333333";
const USER_ROLE: &str = "user";
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const SECOND_OPERATION_TIMEOUT: Duration = Duration::from_millis(300);
const READY_TIMEOUT: Duration = Duration::from_secs(3);
const RAW_TOKEN: &str = "fixture-lock-bot-token";

struct Fixture {
    shared: Arc<FixtureConsentEndpoint>,
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn disposable_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    let username = USER_A.trim_start_matches("usr_");
    let principal = format!("principal:user:{USER_A}");
    laravel::db::sqlx::query(
        "INSERT INTO users
            (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
         VALUES (?,?,'synthetic',?,'active',?,1,'2026-12-04','2026-12-04')",
    )
    .bind(USER_A)
    .bind(username)
    .bind(USER_ROLE)
    .bind(principal)
    .execute(&mut connection)
    .await
    .expect("seed synthetic user");

    connection
}

async fn fixture() -> Fixture {

    let connection = disposable_database().await;
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(MemorySessionStore::new(None)),
        signer,
        resource: format!("{ISSUER}/mcp"),
        issuer: ISSUER.to_owned(),
        code_ttl_seconds: 300,
    });

    Fixture { shared }
}

fn cookie_from_session(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    cookie
}

/// user_cookie
///
/// @description Seed a live synthetic database-user session with a known CSRF
/// token and return its signed cookie, session id and CSRF value.
async fn user_cookie(shared: &FixtureConsentEndpoint) -> (String, String, String) {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let record = user_repository::find_by_id(&mut connection, USER_A)
        .await.expect("read fixture user").expect("fixture user exists").user;
    drop(connection);

    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_user_session(&mut sessions, None, &record, now_ms())
        .expect("establish user session");
    let payload = sessions.get(&session_id, now_ms()).expect("user session payload");
    let csrf = payload["csrfToken"].as_str().expect("user csrf").to_owned();
    let cookie = cookie_from_session(shared, &session_id);

    let mut shared_sessions = shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store user session");

    (cookie, session_id, csrf)
}

fn account_router(fixture: &Fixture) -> Router {

    admin_audit_controller::account_telegram_router_with_keys(
        fixture.shared.clone(),
        Some(APPLICATION_KEY.to_owned()),
        None,
        None,
        None,
    )
}

async fn post_form(
    router: &Router,
    path: &str,
    cookie: Option<&str>,
    content_type: Option<&str>,
    form: &str,
) -> axum::response::Response {

    let mut request = Request::builder().method("POST").uri(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let request = request.body(Body::from(form.to_owned())).expect("build POST request");

    router.clone().oneshot(request).await.expect("invoke router")
}

async fn body_json(response: axum::response::Response) -> Value {

    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.expect("read response body");
    serde_json::from_slice(&bytes).expect("parse JSON response")
}

async fn stored_setting(fixture: &Fixture, key: &str) -> Option<String> {

    let mut connection = fixture.shared.database.connection().expect("fixture database").lock().await;
    laravel::db::sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *connection)
        .await
        .expect("read fixture setting")
}

fn telegram_enabled_key() -> String {

    let key = format!("user.{USER_A}.telegram.enabled");

    key
}

/// parked_form_request
///
/// @description Build an authenticated account-Telegram save request whose
/// body never yields. `ready` fires as soon as the body stream is first
/// polled, so the test can prove the handler reached the body read.
fn parked_form_request(
    cookie: &str,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Request<Body> {

    let stream = futures_util::stream::once(async move {
        let _ = ready.send(());
        std::future::pending::<()>().await;
        Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(b""))
    });
    Request::builder()
        .method("POST")
        .uri("/account/telegram")
        .header(header::CONTENT_TYPE, FORM_MEDIA_TYPE)
        .header(header::COOKIE, cookie)
        .body(Body::from_stream(stream))
        .expect("parked request")
}

/// A request body that never completes must not hold the global session store:
/// a second operation that needs the sessions lock must succeed while the
/// first handler is parked on the body read.
#[tokio::test]
async fn parked_save_body_does_not_hold_the_session_lock() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, session_id, _csrf) = user_cookie(&fixture.shared).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let request = parked_form_request(&cookie, ready_tx);
    let parked = tokio::spawn(router.clone().oneshot(request));

    tokio::time::timeout(READY_TIMEOUT, ready_rx).await
        .expect("handler reaches the body read").expect("ready signal");

    // On the vulnerable order the handler holds the sessions mutex across the
    // never-completing body read, so this acquisition blocks and the timeout
    // fires. On the fixed order the mutex is free.
    let lock_acquired = tokio::time::timeout(SECOND_OPERATION_TIMEOUT, async {
        let mut sessions = fixture.shared.sessions.lock().await;
        sessions.get(&session_id, now_ms())
    }).await;
    let session_still_live = lock_acquired.expect("session lock is free while the body is parked");
    assert!(session_still_live.is_some(), "live synthetic session is still readable");

    parked.abort();
    let _ = parked.await;
}

/// Anonymous callers get 401 before any body-shape or content-type error; an
/// authenticated caller with a wrong content type gets 415.
#[tokio::test]
async fn authentication_precedes_content_type_validation() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, _session_id, _csrf) = user_cookie(&fixture.shared).await;

    let anonymous = post_form(
        &router,
        "/account/telegram",
        None,
        Some("text/plain"),
        "anything",
    ).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let invalid_cookie = post_form(
        &router,
        "/account/telegram",
        Some("mcp_worker.sid=not-a-signed-value"),
        Some("text/plain"),
        "anything",
    ).await;
    assert_eq!(invalid_cookie.status(), StatusCode::UNAUTHORIZED);

    let wrong_type = post_form(
        &router,
        "/account/telegram",
        Some(&cookie),
        Some("text/plain"),
        "anything",
    ).await;
    assert_eq!(wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Same ordering on the test-action route.
    let test_anonymous = post_form(
        &router,
        "/account/telegram/test",
        None,
        Some("text/plain"),
        "anything",
    ).await;
    assert_eq!(test_anonymous.status(), StatusCode::UNAUTHORIZED);

    let test_wrong_type = post_form(
        &router,
        "/account/telegram/test",
        Some(&cookie),
        Some("text/plain"),
        "anything",
    ).await;
    assert_eq!(test_wrong_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

/// A valid authenticated form with a wrong CSRF token is 403 and writes
/// nothing, on both the save and test routes.
#[tokio::test]
async fn wrong_csrf_is_forbidden_and_writes_nothing() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, _session_id, _csrf) = user_cookie(&fixture.shared).await;

    let form = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf=wrong-token");
    let rejected = post_form(
        &router,
        "/account/telegram",
        Some(&cookie),
        Some(FORM_MEDIA_TYPE),
        &form,
    ).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(stored_setting(&fixture, &telegram_enabled_key()).await, None);

    let test_form = "_csrf=wrong-token";
    let rejected_test = post_form(
        &router,
        "/account/telegram/test",
        Some(&cookie),
        Some(FORM_MEDIA_TYPE),
        test_form,
    ).await;
    assert_eq!(rejected_test.status(), StatusCode::FORBIDDEN);
    assert_eq!(stored_setting(&fixture, &telegram_enabled_key()).await, None);
}

/// A malformed authenticated body is still 400 after the admission check.
#[tokio::test]
async fn malformed_authenticated_form_is_bad_request() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, _session_id, _csrf) = user_cookie(&fixture.shared).await;

    // A repeated struct field is not valid for the typed form, so the bounded
    // form deserializer must reject the body instead of using either value.
    let malformed = "enabled=true&enabled=false";
    let rejected = post_form(
        &router,
        "/account/telegram",
        Some(&cookie),
        Some(FORM_MEDIA_TYPE),
        malformed,
    ).await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = body_json(rejected).await;
    assert_eq!(body["error"], "Invalid Telegram settings request");
}

#[tokio::test]
async fn disabled_user_after_body_admission_cannot_save_telegram_settings() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie,session_id,csrf) = user_cookie(&fixture.shared).await;
    let (ready_tx,ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx,release_rx) = tokio::sync::oneshot::channel();
    let form = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf={csrf}");
    let stream = futures_util::stream::once(async move {
        ready_tx.send(()).expect("body polled");
        release_rx.await.expect("release body");
        Ok::<_,std::convert::Infallible>(axum::body::Bytes::from(form))
    });
    let request = Request::builder().method("POST").uri("/account/telegram")
        .header(header::CONTENT_TYPE,FORM_MEDIA_TYPE).header(header::COOKIE,&cookie)
        .body(Body::from_stream(stream)).expect("parked request");
    let handler = tokio::spawn(router.oneshot(request));
    tokio::time::timeout(READY_TIMEOUT,ready_rx).await.expect("body deadline").expect("body ready");
    {
        let mut connection = fixture.shared.database.connection().expect("DB").lock().await;
        laravel::db::sqlx::query("UPDATE users SET status='disabled',session_version=session_version+1 WHERE id=?")
            .bind(USER_A).execute(&mut *connection).await.expect("disable user");
    }
    assert!(fixture.shared.sessions.lock().await.get(&session_id,now_ms()).is_some(),"unchanged session remains in store");
    release_tx.send(()).expect("release request");
    let response = tokio::time::timeout(READY_TIMEOUT,handler).await.expect("handler deadline")
        .expect("handler joins").expect("response");
    assert_eq!(response.status(),StatusCode::FORBIDDEN);
    assert_eq!(stored_setting(&fixture,&telegram_enabled_key()).await,None);
}
