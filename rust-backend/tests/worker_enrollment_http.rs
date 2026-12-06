//! Disposable fixture coverage for the Worker enrollment and fleet status
//! HTTP actions. Every test uses an isolated in-memory migrated database and
//! explicit synthetic identities; no environment credentials are read.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use futures_util::poll;
use laravel::db::sqlx::{self, Connection, Row, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use ring::digest;
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::repositories::worker_repository::WorkerScope;
use app::services::worker_enrollment_http_service::{self, OnlineProbes};
use app::services::worker_lifecycle_service::{self, EnrollmentError, EnrollmentGrant, EnrollmentType};
use app::worker_controller::WorkerEndpoint;
use app::worker_enrollment_controller;

const OWNER_A_WORKER: &str = "11111111-1111-4111-8111-111111111111";
const OWNER_B_WORKER: &str = "22222222-2222-4222-8222-222222222222";
const ADMIN_WORKER: &str = "33333333-3333-4333-8333-333333333333";
const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const SIGNING_KEY: &str = "synthetic-enrollment-signing-key";

struct Setup {
    shared: Arc<FixtureConsentEndpoint>,
    worker: Arc<WorkerEndpoint>,
}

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
    sqlx::raw_sql(
        "INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
         VALUES ('11111111-1111-4111-8111-111111111111','Alpha','fixture-key-a','[\"workspace.exec\"]','owner-a','personal',1,'offline','2026-12-04','2026-12-04'),
                ('22222222-2222-4222-8222-222222222222','Bravo','fixture-key-b','[\"workspace.exec\"]','owner-b','personal',1,'offline','2026-12-04','2026-12-04'),
                ('33333333-3333-4333-8333-333333333333','Admin','fixture-key-x','[\"workspace.exec\"]',NULL,'legacy',1,'offline','2026-12-04','2026-12-04');",
    )
    .execute(&mut connection).await.expect("seed synthetic fleet");

    connection
}

async fn setup() -> Setup {

    let connection = migrated().await;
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

    Setup { shared, worker }
}

fn admin_identity() -> AdminIdentity {

    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("fixture bindings");
    AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("explicit fixture admin")
}

async fn user_session(context: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let record = {
        let mut connection = context.database.connection().expect("fixture database").lock().await;
        user_repository::find_by_id(&mut connection, user_id)
            .await.expect("read owner").expect("owner exists")
    };

    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms)
        .expect("establish synthetic user session");
    let payload = sessions.get(&session_id, now_ms).expect("read session");
    let csrf = payload["csrfToken"].as_str().expect("csrf token").to_owned();
    drop(sessions);

    let signed = context.signer.sign(&session_id).expect("sign session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    (cookie, csrf)
}

async fn admin_session(context: &FixtureConsentEndpoint) -> (String, String) {

    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let admin = admin_identity();
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("fixture admin proof");

    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish synthetic admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");
    let csrf = payload["csrfToken"].as_str().expect("csrf token").to_owned();
    drop(sessions);

    let signed = context.signer.sign(&session_id).expect("sign session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    (cookie, csrf)
}

async fn get(router: &Router, path: &str, cookie: Option<&str>) -> axum::response::Response {

    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::empty()).expect("build GET request");
    router.clone().oneshot(request).await.expect("invoke GET handler")
}

async fn post_form(
    router: &Router,
    path: &str,
    form: String,
    cookie: &str,
) -> axum::response::Response {

    let request = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .body(Body::from(form)).expect("build POST request");
    router.clone().oneshot(request).await.expect("invoke POST handler")
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.expect("read body");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

fn enrollment_form(csrf: &str, ttl_seconds: Option<i64>) -> String {

    let ttl = ttl_seconds.map(|seconds| seconds.to_string());
    let pairs: Vec<(&str, &str)> = match ttl.as_deref() {
        Some(ttl) => vec![("_csrf", csrf), ("ttl_seconds", ttl)],
        None => vec![("_csrf", csrf)],
    };
    serde_urlencoded::to_string(pairs).expect("encode enrollment form")
}

async fn token_rows(context: &FixtureConsentEndpoint) -> Vec<(String, Option<String>, String, String, String)> {

    let mut connection = context.database.connection().expect("fixture database").lock().await;
    let rows = sqlx::query(
        "SELECT token_hash, owner_user_id, enrollment_type, expires_at, created_at
         FROM worker_enrollment_tokens ORDER BY rowid",
    )
    .fetch_all(&mut *connection).await.expect("read enrollment tokens");

    let mut tokens = Vec::new();
    for row in rows {
        let token_hash: String = row.try_get("token_hash").expect("token hash");
        let owner_user_id: Option<String> = row.try_get("owner_user_id").expect("owner");
        let enrollment_type: String = row.try_get("enrollment_type").expect("type");
        let expires_at: String = row.try_get("expires_at").expect("expiry");
        let created_at: String = row.try_get("created_at").expect("creation");
        tokens.push((token_hash, owner_user_id, enrollment_type, expires_at, created_at));
    }

    tokens
}

fn sha256_hex(value: &str) -> String {

    hex::encode(digest::digest(&digest::SHA256, value.as_bytes()))
}

fn seconds_between(created_at: &str, expires_at: &str) -> i64 {

    let created = DateTime::parse_from_rfc3339(created_at).expect("created timestamp").to_utc();
    let expires = DateTime::parse_from_rfc3339(expires_at).expect("expires timestamp").to_utc();
    expires.signed_duration_since(created).num_seconds()
}

#[tokio::test]
async fn personal_enrollment_returns_raw_token_once_and_stores_only_its_hash() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;

    let response = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some(600)), &cookie).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = response_json(response).await;

    let token = body["enrollment"]["token"].as_str().expect("raw token").to_owned();
    assert!(token.starts_with("br_enroll_"));
    assert_eq!(token.len(), "br_enroll_".len() + 43);
    assert_eq!(body["enrollment"]["owner_user_id"], "owner-a");
    let expires_at = body["enrollment"]["expires_at"].as_str().expect("expiry").to_owned();

    let rows = token_rows(&fixture.shared).await;
    assert_eq!(rows.len(), 1);
    let (stored_hash, owner_user_id, enrollment_type, stored_expires_at, created_at) = &rows[0];
    assert_eq!(stored_hash, &sha256_hex(&token));
    assert_ne!(stored_hash, &token);
    assert_eq!(owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(enrollment_type, "personal");
    assert_eq!(stored_expires_at, &expires_at);
    assert_eq!(seconds_between(created_at, stored_expires_at), 600);

    // The raw token is never echoed again: the follow-up status response has
    // no token and the stored row contains only the hash.
    let status = get(&router, "/account/workers/connection-status", Some(&cookie)).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = response_json(status).await;
    assert!(!status_body.to_string().contains(&token));
}

#[tokio::test]
async fn disabled_policy_returns_forbidden_and_writes_nothing() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
    {
        let mut connection = fixture.shared.database.connection().expect("fixture database").lock().await;
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled','0','2026-12-04')")
            .execute(&mut *connection).await.expect("disable personal enrollment");
    }

    let response = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some(600)), &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response_json(response).await;
    assert_eq!(body["code"], "PERSONAL_ENROLLMENT_DISABLED");
    assert!(token_rows(&fixture.shared).await.is_empty());
}

#[tokio::test]
async fn ttl_is_clamped_between_sixty_and_three_thousand_six_hundred_seconds() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());

    for (submitted, expected) in [(Some(1_i64), 60_i64), (Some(999_999), 3600), (None, 600)] {
        let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
        let response = post_form(&router, "/account/workers/enrollment",
            enrollment_form(&csrf, submitted), &cookie).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response_json(response).await;
        let expires_at = body["enrollment"]["expires_at"].as_str().expect("expiry");
        let created_at = token_rows(&fixture.shared).await.last().expect("stored token").4.clone();
        assert_eq!(seconds_between(&created_at, expires_at), expected, "ttl {submitted:?}");
    }
}

#[tokio::test]
async fn fourth_unexpired_personal_token_is_rejected_without_a_fourth_row() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;

    for _ in 0..3 {
        let response = post_form(&router, "/account/workers/enrollment",
            enrollment_form(&csrf, Some(600)), &cookie).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let rejected = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some(600)), &cookie).await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = response_json(rejected).await;
    assert_eq!(body["code"], "WORKER_ENROLLMENT_LIMIT");
    assert_eq!(token_rows(&fixture.shared).await.len(), 3);
}

#[tokio::test]
async fn stale_session_version_and_bad_csrf_are_rejected_without_writes() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());
    let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;

    let wrong_csrf = "0".repeat(48);
    let rejected = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&wrong_csrf, Some(600)), &cookie).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert!(token_rows(&fixture.shared).await.is_empty());

    // Advance the stored session version so the database no longer matches.
    {
        let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        let encoded = cookie.split_once('=').expect("cookie pair").1;
        let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode");
        let session_id = fixture.shared.signer.verify(&decoded).expect("verify cookie");
        let mut sessions = fixture.shared.sessions.lock().await;
        let mut payload = sessions.get(session_id, now_ms).expect("session exists");
        payload.insert("sessionVersion".into(), serde_json::Value::from(999_i64));
        sessions.set(session_id, &payload, now_ms, None).expect("rewrite session");
    }

    let stale = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some(600)), &cookie).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    assert!(token_rows(&fixture.shared).await.is_empty());

    let anonymous = post_form(&router, "/account/workers/enrollment",
        enrollment_form(&csrf, Some(600)), "mcp_worker.sid=invalid").await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert!(token_rows(&fixture.shared).await.is_empty());
}

#[tokio::test]
async fn admin_enrollment_issues_an_unowned_legacy_token() {

    let fixture = setup().await;
    let admin = admin_identity();
    let router = worker_enrollment_controller::admin_router(
        fixture.shared.clone(), fixture.worker.clone(), admin,
    );
    let (cookie, csrf) = admin_session(&fixture.shared).await;

    let response = post_form(&router, "/admin/workers/enrollment",
        enrollment_form(&csrf, Some(120)), &cookie).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = response_json(response).await;
    let token = body["enrollment"]["token"].as_str().expect("raw token");
    assert!(token.starts_with("br_enroll_"));
    assert!(body["enrollment"]["owner_user_id"].is_null());

    let rows = token_rows(&fixture.shared).await;
    assert_eq!(rows.len(), 1);
    let (stored_hash, owner_user_id, enrollment_type, expires_at, created_at) = &rows[0];
    assert_eq!(stored_hash, &sha256_hex(token));
    assert!(owner_user_id.is_none());
    assert_eq!(enrollment_type, "legacy");
    assert_eq!(seconds_between(created_at, expires_at), 120);
}

#[tokio::test]
async fn enrollment_denies_session_expired_while_waiting_for_database() {

    for is_admin in [false, true] {
        let fixture = setup().await;
        let (router, path, cookie, csrf) = if is_admin {
            let router = worker_enrollment_controller::admin_router(
                fixture.shared.clone(), fixture.worker.clone(), admin_identity(),
            );
            let (cookie, csrf) = admin_session(&fixture.shared).await;
            (router, "/admin/workers/enrollment", cookie, csrf)
        } else {
            let router = worker_enrollment_controller::account_router(
                fixture.shared.clone(), fixture.worker.clone(),
            );
            let (cookie, csrf) = user_session(&fixture.shared, "owner-a").await;
            (router, "/account/workers/enrollment", cookie, csrf)
        };
        let encoded = cookie.split_once('=').expect("fixture cookie").1;
        let signed = percent_decode_str(encoded).decode_utf8().expect("decode cookie");
        let session_id = fixture.shared.signer.verify(&signed).expect("verify cookie");
        let expires_at = {
            const SHORT_TTL_MS: i64 = 250;
            let mut sessions = fixture.shared.sessions.lock().await;
            let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
            let payload = sessions.get(session_id, now).expect("live session");
            sessions.set(session_id, &payload, now, Some(SHORT_TTL_MS))
                .expect("set short TTL");

            now + SHORT_TTL_MS
        };
        let database_guard = fixture.shared.database.connection()
            .expect("fixture DB").lock().await;
        let mut handler = Box::pin(post_form(
            &router, path, enrollment_form(&csrf, Some(120)), &cookie,
        ));
        assert!(poll!(&mut handler).is_pending(), "handler waits for DB");
        assert!(fixture.shared.sessions.try_lock().is_err(), "handler holds sessions");
        tokio::time::timeout(Duration::from_secs(5), async {
            while DateTime::<Utc>::from(SystemTime::now()).timestamp_millis() < expires_at {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.expect("session expires");
        drop(database_guard);

        let response = tokio::time::timeout(Duration::from_secs(5), handler)
            .await.expect("handler completes");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = response_json(response).await;
        assert!(body.get("enrollment").is_none(), "no raw token");
        assert!(token_rows(&fixture.shared).await.is_empty(), "no enrollment row");
    }
}

#[tokio::test]
async fn owner_connection_status_shows_only_that_owner_and_tracks_a_real_socket() {

    let fixture = setup().await;
    let router = worker_enrollment_controller::account_router(fixture.shared.clone(), fixture.worker.clone());
    let (cookie, _) = user_session(&fixture.shared, "owner-a").await;

    let response = get(&router, "/account/workers/connection-status", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = response_json(response).await;
    let workers = body["workers"].as_array().expect("workers array");
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0]["id"], OWNER_A_WORKER);
    // The other owner's Worker is not visible in this scope at all.
    assert_ne!(workers[0]["id"], OWNER_B_WORKER);
    assert_eq!(workers[0]["enabled"], true);
    assert_eq!(workers[0]["connected"], false);
    assert!(body["probe"].is_null());

    let (mut socket, server) = open_signed_socket(&fixture.worker).await;
    let connected = get(&router, "/account/workers/connection-status", Some(&cookie)).await;
    let body = response_json(connected).await;
    assert_eq!(body["workers"][0]["connected"], true);

    // Read the server's actual ping, then respond with a different nonce.
    // The socket is deliberately not polled again (which would automatically
    // flush Tungstenite's queued correct pong). Only timeout is acceptable.
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let check_path=format!("/account/workers/connection-status?check={OWNER_A_WORKER}");
    let probe=get(&router,&check_path,Some(&cookie));
    let wrong_pong=async {
        let frame=tokio::time::timeout(Duration::from_secs(2),socket.next())
            .await.expect("ping deadline").expect("ping frame").expect("valid ping");
        let Message::Ping(nonce)=frame else {panic!("expected WebSocket Ping");};
        assert_eq!(nonce.len(),12);
        let mut wrong=nonce.to_vec();
        wrong[0]^=1;
        socket.send(Message::Pong(wrong.into())).await.expect("wrong nonce");
    };
    let (response,())=tokio::join!(probe,wrong_pong);
    let body=response_json(response).await;
    assert_eq!(body["probe"]["ok"],false);
    assert_eq!(body["probe"]["reason"],"probe_timeout");
    assert!(body["probe"]["latency_ms"].is_null());

    drop(socket);
    wait_until_offline(&router, &cookie).await;
    server.abort();
    let _ = server.await;

    let anonymous = get(&router, "/account/workers/connection-status", None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_connection_status_excludes_owned_workers_and_is_no_store() {

    let fixture = setup().await;
    let admin = admin_identity();
    let router = worker_enrollment_controller::admin_router(
        fixture.shared.clone(), fixture.worker.clone(), admin,
    );
    let (cookie, _) = admin_session(&fixture.shared).await;

    let response = get(&router, "/admin/workers/connection-status?check=33333333-3333-4333-8333-333333333333",
        Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = response_json(response).await;
    let workers = body["workers"].as_array().expect("workers array");
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0]["id"], ADMIN_WORKER);
    // A requested offline Worker must not be pinged.
    assert!(body["probe"].is_null());

    let (user_cookie, _) = user_session(&fixture.shared, "owner-a").await;
    let denied = get(&router, "/admin/workers/connection-status", Some(&user_cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let duplicate = get(&router, "/admin/workers/connection-status?check=a&check=b", Some(&cookie)).await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fleet_status_derives_connected_only_from_a_recent_transport_probe() {

    let mut connection = migrated().await;
    let now = DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z").expect("fixture time").to_utc();
    let admin_scope = WorkerScope::Admin;

    let no_probe = OnlineProbes::new(now);
    let views = worker_enrollment_http_service::fleet_status(&mut connection, &admin_scope, &no_probe, now)
        .await.expect("fleet status");
    assert_eq!(views.len(), 1);
    assert!(!views[0].connected);

    let mut current = OnlineProbes::new(now);
    current.record(ADMIN_WORKER);
    let views = worker_enrollment_http_service::fleet_status(&mut connection, &admin_scope, &current, now)
        .await.expect("fleet status");
    assert!(views[0].connected);

    // A disabled Worker is never connected even with a live probe.
    sqlx::query("UPDATE workers SET enabled=0 WHERE id=?").bind(ADMIN_WORKER)
        .execute(&mut connection).await.expect("disable worker");
    let views = worker_enrollment_http_service::fleet_status(&mut connection, &admin_scope, &current, now)
        .await.expect("fleet status");
    assert!(!views[0].connected);
    sqlx::query("UPDATE workers SET enabled=1 WHERE id=?").bind(ADMIN_WORKER)
        .execute(&mut connection).await.expect("enable worker");

    // A stale observation cannot keep reporting a disconnected Worker.
    let stale_time = now - chrono::TimeDelta::seconds(120);
    let mut stale = OnlineProbes::new(stale_time);
    stale.record(ADMIN_WORKER);
    let views = worker_enrollment_http_service::fleet_status(&mut connection, &admin_scope, &stale, now)
        .await.expect("fleet status");
    assert!(!views[0].connected);
}

#[tokio::test]
async fn policy_default_is_enabled_and_only_baseline_spellings_enable_it() {

    let mut connection = migrated().await;
    assert!(worker_enrollment_http_service::personal_enrollment_enabled(&mut connection)
        .await.expect("default policy"));

    for value in ["0", "false", ""] {
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled',?,'2026-12-04') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            .bind(value).execute(&mut connection).await.expect("set policy");
        assert!(!worker_enrollment_http_service::personal_enrollment_enabled(&mut connection)
            .await.expect("disabled policy"), "{value:?}");
    }

    for value in ["1", "true"] {
        sqlx::query("UPDATE system_settings SET value=? WHERE key='workers.personal_enrollment.enabled'")
            .bind(value).execute(&mut connection).await.expect("set policy");
        assert!(worker_enrollment_http_service::personal_enrollment_enabled(&mut connection)
            .await.expect("enabled policy"), "{value:?}");
    }
}

#[tokio::test]
async fn service_rejects_personal_issuance_for_a_disabled_policy_owner() {

    let mut connection = migrated().await;
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable owner");
    let now = DateTime::<Utc>::from(SystemTime::now());
    let result = worker_enrollment_http_service::issue_personal_enrollment(
        &mut connection, "owner-a", 600, now,
    ).await;
    assert!(matches!(result, Err(worker_enrollment_http_service::EnrollmentHttpError::OwnerDisabled)));

    // Match the error side explicitly: the Ok type carries a secret wrapper
    // that intentionally has no Debug implementation, so expect_err cannot be
    // used here.
    let issue_result = worker_lifecycle_service::issue_token(&mut connection, &EnrollmentGrant {
        owner_user_id: Some("owner-a"), enrollment_type: EnrollmentType::Personal, ttl_seconds: 600,
    }, now).await;
    match issue_result {
        Err(error) => assert!(matches!(error, EnrollmentError::OwnerDisabled)),
        Ok(_) => panic!("disabled owner must not receive a personal token"),
    }
}

// ---- real signed loopback socket helpers ----

use futures_util::StreamExt;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::Request as TungsteniteRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type FixtureSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const FIXTURE_KEY_SEED: [u8; 32] = [42_u8; 32];

async fn open_signed_socket(
    worker: &Arc<WorkerEndpoint>,
) -> (FixtureSocket, tokio::task::JoinHandle<()>) {

    seed_fixture_public_key(worker).await;

    let router = worker.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve loopback fixture");
    });
    let endpoint = format!("ws://{address}/worker/v1/connect");
    let request = signed_upgrade(&endpoint, OWNER_A_WORKER, "synthetic-enrollment-probe");

    let (mut socket, _) = connect_async(request).await.expect("signed fixture socket");
    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded receive").expect("message").expect("valid frame");
    let text = message.into_text().expect("text frame");
    let connected: serde_json::Value = serde_json::from_str(&text).expect("connected JSON");
    assert_eq!(connected["type"], "connected");
    assert_eq!(connected["worker_id"], OWNER_A_WORKER);

    (socket, server)
}

async fn seed_fixture_public_key(worker: &Arc<WorkerEndpoint>) {

    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let key = Ed25519KeyPair::from_seed_unchecked(&FIXTURE_KEY_SEED).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let public_key = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(spki));

    let mut connection = worker.database().connection().expect("fixture database").lock().await;
    sqlx::query("UPDATE workers SET public_key=? WHERE id=?")
        .bind(public_key).bind(OWNER_A_WORKER)
        .execute(&mut *connection).await.expect("seed fixture key");
}

fn signed_upgrade(endpoint: &str, worker_id: &str, nonce: &str) -> TungsteniteRequest<()> {

    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::Ed25519KeyPair;

    let key = Ed25519KeyPair::from_seed_unchecked(&FIXTURE_KEY_SEED).expect("fixture key");
    let timestamp = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis().to_string();
    let message = format!("{worker_id}\n{timestamp}\n{nonce}\n/worker/v1/connect");
    let signature = STANDARD.encode(key.sign(message.as_bytes()).as_ref());

    let mut request = endpoint.into_client_request().expect("upgrade request");
    for (name, value) in [
        ("x-br-worker-id", worker_id),
        ("x-br-worker-timestamp", timestamp.as_str()),
        ("x-br-worker-nonce", nonce),
        ("x-br-worker-signature", signature.as_str()),
    ] {
        request.headers_mut().insert(name, value.parse().expect("fixture header"));
    }

    request
}

async fn wait_until_offline(router: &Router, cookie: &str) {

    for _ in 0..40 {
        let response = get(router, "/account/workers/connection-status", Some(cookie)).await;
        let body = response_json(response).await;
        if body["workers"][0]["connected"] == serde_json::Value::Bool(false) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Worker remained connected after the socket closed");
}

#[tokio::test]
async fn session_identity_is_revalidated_against_the_database() {

    // The store is the canonical server-side record: no HTTP route writes
    // `userId`, and every handler re-checks it against the database. These
    // assertions pin the reachable guarantees:
    //   1. an id that does not exist (or is not an active role=user row) is
    //      refused, so a stale/deleted identity cannot read a fleet;
    //   2. a role that is not `user` is refused even when the id is real.
    // Altering the store's own payload for a still-active user is equivalent
    // to holding that user's session, which is outside the HTTP boundary.
    let setup = setup().await;
    let (cookie, _csrf) = user_session(&setup.shared, "owner-a").await;
    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode cookie").into_owned();
    let session_id = setup.shared.signer.verify(&decoded).expect("verified session").to_owned();
    let router = worker_enrollment_controller::account_router(setup.shared.clone(), setup.worker.clone());

    for (user_id, role) in [("missing-user", "user"), ("owner-a", "admin")] {
        {
            let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
            let mut sessions = setup.shared.sessions.lock().await;
            let mut payload = sessions.get(&session_id, now_ms).expect("session exists");
            payload.insert("userId".into(), serde_json::Value::String(user_id.into()));
            payload.insert("role".into(), serde_json::Value::String(role.into()));
            sessions.set(&session_id, &payload, now_ms, None).expect("rewrite payload");
        }
        let response = get(&router, "/account/workers/connection-status", Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "user_id={user_id} role={role}");
        let bytes = to_bytes(response.into_body(), 65536).await.expect("read body");
        let body = String::from_utf8_lossy(&bytes);
        assert!(!body.contains("Alpha"), "no owner fleet may be exposed: {body}");
    }
}
