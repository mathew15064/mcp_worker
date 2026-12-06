//! Account-keyed personal enrollment limit at the real handler.
//!
//! The baseline limits personal enrollment to five attempts per ACCOUNT per
//! hour (`src/services/personalEnrollmentRateLimit.ts`), keyed on
//! `req.currentUser.id`, not on the transport address. These tests drive the
//! real `account_router` handler so the check cannot pass by exercising only
//! the limiter type in isolation.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::worker_controller::WorkerEndpoint;

const SIGNING_KEY: &str = "synthetic-personal-limit-signing-key";

async fn migrated() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a',1,'2026-12-04','2026-12-04'),
                ('owner-b','fixture-b','synthetic','user','active','principal:user:owner-b',1,'2026-12-04','2026-12-04');",
    )
    .execute(&mut connection).await.expect("seed synthetic owners");

    connection
}

async fn router_over(connection: SqliteConnection) -> (Router, Arc<FixtureConsentEndpoint>) {

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("explicit disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker,
        sessions,
        signer,
        "https://example.invalid".to_owned(),
        300,
    ));
    let admin = admin_identity();
    let router = app::gateway_router::canonical_fixture_router(shared.clone(), admin, worker).expect("canonical gateway");

    (router, shared)
}

fn admin_identity() -> AdminIdentity {

    let bindings = PasskeyBindings::new("synthetic-quota-reset-binding").expect("fixture bindings");
    AdminIdentity::new("fixture-admin","synthetic-quota-reset-password",&bindings).expect("fixture admin")
}

async fn admin_session(shared: &FixtureConsentEndpoint) -> (String,String) {

    let admin = admin_identity();
    let verified = admin.authenticate("fixture-admin","synthetic-quota-reset-password").expect("admin proof");
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions,None,&verified,now_ms).expect("admin session");
    let payload = sessions.get(&session_id,now_ms).expect("session payload");
    let csrf = payload["csrfToken"].as_str().expect("csrf").to_owned();
    let signed = shared.signer.sign(&session_id).expect("signed session");
    let cookie = format!("{}={}",session_security::COOKIE_NAME,utf8_percent_encode(&signed,NON_ALPHANUMERIC));

    (cookie,csrf)
}

async fn post_reset(router: &Router, cookie: &str, csrf: &str) -> axum::response::Response {

    let form = serde_urlencoded::to_string([("_csrf",csrf)]).expect("reset form");
    let request = Request::builder().method("POST").uri("/admin/users/owner-a/reset-enrollment-rate-limit")
        .header(header::CONTENT_TYPE,"application/x-www-form-urlencoded")
        .header(header::COOKIE,cookie).body(Body::from(form)).expect("reset request");
    router.clone().oneshot(with_peer(request)).await.expect("admin reset")
}

async fn user_session(shared: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let record = {
        let mut connection = shared.database.connection().expect("fixture DB").lock().await;
        user_repository::find_by_id(&mut connection, user_id)
            .await.expect("read owner").expect("owner exists")
    };

    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms)
        .expect("establish synthetic user session");
    let payload = sessions.get(&session_id, now_ms).expect("read session");
    let csrf = payload["csrfToken"].as_str().expect("csrf token").to_owned();
    drop(sessions);

    let signed = shared.signer.sign(&session_id).expect("sign session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    (cookie, csrf)
}

fn with_peer(request: Request<Body>) -> Request<Body> {

    let peer: SocketAddr = "192.0.2.30:5432".parse().expect("fixture peer");
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn post_enrollment(router: &Router, cookie: &str, csrf: &str) -> axum::response::Response {

    let form = serde_urlencoded::to_string([("_csrf", csrf), ("ttl_seconds", "600")])
        .expect("encode enrollment form");
    let request = Request::builder().method("POST").uri("/account/workers/enrollment")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(form)).expect("build enrollment request");
    router.clone().oneshot(with_peer(request)).await.expect("invoke enrollment")
}

async fn token_count(shared: &FixtureConsentEndpoint) -> i64 {

    let mut connection = shared.database.connection().expect("fixture DB").lock().await;
    sqlx::query_scalar("SELECT COUNT(*) FROM worker_enrollment_tokens")
        .fetch_one(&mut *connection).await.expect("token count")
}

/// mark_all_tokens_consumed
///
/// @description The existing 3-token outstanding quota (a separate, correct
/// rule) would answer before the hourly budget on the fourth issuance. Mark
/// the earlier tokens consumed, as a Worker would by enrolling, so this test
/// isolates the ACCOUNT hourly budget it is actually pinning.
async fn mark_all_tokens_consumed(shared: &FixtureConsentEndpoint, stamp: &str) {

    let mut connection = shared.database.connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE worker_enrollment_tokens SET used_at=? WHERE used_at IS NULL")
        .bind(stamp)
        .execute(&mut *connection).await.expect("consume fixture tokens");
}

#[tokio::test]
async fn sixth_personal_enrollment_is_rate_limited_without_a_new_token() {

    let connection = migrated().await;
    let (router, shared) = router_over(connection).await;
    let (cookie, csrf) = user_session(&shared, "owner-a").await;

    for attempt in 1..=5 {
        let response = post_enrollment(&router, &cookie, &csrf).await;
        assert_eq!(response.status(), StatusCode::CREATED, "attempt {attempt} is within the budget");
        // Keep the separate outstanding-token quota from firing first.
        mark_all_tokens_consumed(&shared, "2026-12-05T00:00:00Z").await;
    }

    let limited = post_enrollment(&router, &cookie, &csrf).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS, "the sixth attempt is denied");
    assert!(limited.headers()[header::RETRY_AFTER].to_str().is_ok(), "Retry-After is present");
    assert_eq!(limited.headers()["ratelimit-limit"], "5");
    assert_eq!(limited.headers()["ratelimit-remaining"], "0");
    // Five real attempts issued five tokens; the denied attempt issued none.
    assert_eq!(token_count(&shared).await, 5, "a denied attempt stores no token");
}

#[tokio::test]
async fn the_budget_is_keyed_on_the_account_not_the_transport_address() {

    let connection = migrated().await;
    let (router, shared) = router_over(connection).await;
    let (owner_a_cookie, owner_a_csrf) = user_session(&shared, "owner-a").await;
    let (owner_b_cookie, owner_b_csrf) = user_session(&shared, "owner-b").await;

    // Both sessions share the SAME transport peer through `with_peer`.
    for _attempt in 1..=5 {
        let response = post_enrollment(&router, &owner_a_cookie, &owner_a_csrf).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        mark_all_tokens_consumed(&shared, "2026-12-05T00:00:00Z").await;
    }
    let limited = post_enrollment(&router, &owner_a_cookie, &owner_a_csrf).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // A different account on the same address keeps its own full budget.
    let other = post_enrollment(&router, &owner_b_cookie, &owner_b_csrf).await;
    assert_eq!(other.status(), StatusCode::CREATED, "one account's budget must not limit another");
}

#[tokio::test]
async fn canonical_admin_reset_restores_only_the_target_accounts_budget() {

    let (router,shared) = router_over(migrated().await).await;
    let (owner_a_cookie,owner_a_csrf) = user_session(&shared,"owner-a").await;
    let (owner_b_cookie,owner_b_csrf) = user_session(&shared,"owner-b").await;
    let (admin_cookie,admin_csrf) = admin_session(&shared).await;
    for (cookie,csrf) in [(&owner_a_cookie,&owner_a_csrf),(&owner_b_cookie,&owner_b_csrf)] {
        for _ in 0..5 {
            assert_eq!(post_enrollment(&router,cookie,csrf).await.status(),StatusCode::CREATED);
            mark_all_tokens_consumed(&shared,"2026-12-05T00:00:00Z").await;
        }
        assert_eq!(post_enrollment(&router,cookie,csrf).await.status(),StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(token_count(&shared).await,10);
    assert_eq!(post_reset(&router,&owner_a_cookie,&owner_a_csrf).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(post_reset(&router,&admin_cookie,"invalid").await.status(),StatusCode::FORBIDDEN);
    assert_eq!(post_enrollment(&router,&owner_a_cookie,&owner_a_csrf).await.status(),StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(token_count(&shared).await,10);

    let reset = post_reset(&router,&admin_cookie,&admin_csrf).await;
    assert_eq!(reset.status(),StatusCode::SEE_OTHER);
    assert_eq!(reset.headers()[header::LOCATION],"/admin/users");
    assert_eq!(token_count(&shared).await,10,"reset does not issue or delete tokens");
    assert_eq!(post_enrollment(&router,&owner_a_cookie,&owner_a_csrf).await.status(),StatusCode::CREATED,"reset restores target quota");
    assert_eq!(post_enrollment(&router,&owner_b_cookie,&owner_b_csrf).await.status(),StatusCode::TOO_MANY_REQUESTS,"other account remains limited");
    assert_eq!(token_count(&shared).await,11);
}
