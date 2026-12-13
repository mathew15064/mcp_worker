use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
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
use app::services::telegram_secret_service;
use app::admin_audit_controller;

const SIGNING_KEY: &str = "synthetic-audit-telegram-signing-key";
const BINDING_KEY: &str = "synthetic-audit-telegram-binding-key";
const APPLICATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const ISSUER: &str = "https://example.invalid";
const USER_A: &str = "usr_11111111-1111-4111-8111-111111111111";
const USER_B: &str = "usr_22222222-2222-4222-8222-222222222222";
const AUDIT_ID: &str = "audit-0001";
const CLIENT_ID: &str = "client-fixture";
const RAW_TOKEN: &str = "fixture-raw-bot-token";

const AUDIT_KEYS: [&str; 16] = [
    "id",
    "request_id",
    "client_id",
    "client_display_name",
    "principal_id",
    "actor_id",
    "mcp_method",
    "tool_name",
    "result",
    "http_status",
    "duration_ms",
    "created_at",
    "request_payload",
    "response_payload",
    "request_truncated",
    "response_truncated",
];

struct Fixture {
    shared: Arc<FixtureConsentEndpoint>,
    bindings: PasskeyBindings,
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn disposable_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    for user_id in [USER_A, USER_B] {
        let username = user_id.trim_start_matches("usr_");
        let principal = format!("principal:user:{user_id}");
        sqlx::query(
            "INSERT INTO users
                (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
             VALUES (?,?,'synthetic','user','active',?,1,'2026-12-04','2026-12-04')",
        )
        .bind(user_id)
        .bind(username)
        .bind(principal)
        .execute(&mut connection)
        .await
        .expect("seed synthetic user");
    }
    sqlx::query(
        "INSERT INTO mcp_oauth_clients
            (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
             redirect_uris_json,allowed_scopes_json,status,created_at,updated_at)
         VALUES ('record-fixture',?,'synthetic-hash',0,'Fixture Client','principal:fixture',?,
             '[]','[]','active','2026-12-04','2026-12-04')",
    )
    .bind(CLIENT_ID)
    .bind("legacy_profile")
    .execute(&mut connection)
    .await
    .expect("seed synthetic client");

    // The stored payloads already contain credentials on purpose: the admin
    // detail response must redact them on read even though capture-time
    // sanitization is the primary control.
    let request_payload = r#"{"password":"stored-password-value","note":"Bearer stored-bearer-token","safe":"visible"}"#;
    let response_payload = r#"{"token":"stored-response-token","status":"ok"}"#;
    sqlx::query(
        "INSERT INTO mcp_request_audit
            (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,
             http_status,duration_ms,request_payload,response_payload,
             request_truncated,response_truncated,created_at)
         VALUES (?,?,'client-fixture','principal:user:usr_11111111-1111-4111-8111-111111111111','actor-a',
             'tools/call','runtime_info','SUCCESS',200,12,?,?,0,1,'2026-12-04T12:00:00.000Z')",
    )
    .bind(AUDIT_ID)
    .bind("req_fixture")
    .bind(request_payload)
    .bind(response_payload)
    .execute(&mut connection)
    .await
    .expect("seed synthetic audit row");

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
    let bindings = PasskeyBindings::new(BINDING_KEY).expect("fixture bindings");

    Fixture { shared, bindings }
}

fn cookie_from_session(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    cookie
}

async fn user_cookie(shared: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let record = user_repository::find_by_id(&mut connection, user_id)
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

    (cookie, csrf)
}

fn admin_identity(fixture: &Fixture) -> AdminIdentity {

    AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &fixture.bindings)
        .expect("fixture admin")
}

async fn admin_cookie(fixture: &Fixture) -> (String, String) {

    let admin = admin_identity(fixture);
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("admin proof");
    let mut sessions = MemorySessionStore::new(None);
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms())
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms()).expect("admin payload");
    let csrf = payload["csrfToken"].as_str().expect("admin csrf").to_owned();
    let cookie = cookie_from_session(&fixture.shared, &session_id);

    let mut shared_sessions = fixture.shared.sessions.lock().await;
    shared_sessions.set(&session_id, &payload, now_ms(), None).expect("store admin session");

    (cookie, csrf)
}

async fn get(router: &Router, path: &str, cookie: Option<&str>) -> axum::response::Response {

    let mut request = Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).expect("build GET request");

    router.clone().oneshot(request).await.expect("invoke router")
}

async fn post_form(
    router: &Router,
    path: &str,
    cookie: Option<&str>,
    form: &str,
) -> axum::response::Response {

    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::from(form.to_owned())).expect("build POST request");

    router.clone().oneshot(request).await.expect("invoke router")
}

async fn body_json(response: axum::response::Response) -> Value {

    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.expect("read response body");
    serde_json::from_slice(&bytes).expect("parse JSON response")
}

fn audit_router(fixture: &Fixture) -> Router {

    let admin = admin_identity(fixture);
    admin_audit_controller::audit_router(fixture.shared.clone(), admin)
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

async fn stored_setting(fixture: &Fixture, key: &str) -> Option<String> {

    let mut connection = fixture.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *connection)
        .await
        .expect("read fixture setting")
}

fn telegram_keys(user_id: &str) -> (String, String, String) {

    let prefix = format!("user.{user_id}.telegram");
    let enabled = format!("{prefix}.enabled");
    let chat_id = format!("{prefix}.chat_id");
    let bot_token = format!("{prefix}.bot_token");

    (enabled, chat_id, bot_token)
}

#[tokio::test]
async fn audit_detail_returns_all_sixteen_keys_and_redacts_stored_secrets() {

    let fixture = fixture().await;
    let router = audit_router(&fixture);
    let (cookie, _csrf) = admin_cookie(&fixture).await;

    let response = get(&router, &format!("/admin/audit/{AUDIT_ID}"), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "no-store",
    );
    let body = body_json(response).await;

    let object = body.as_object().expect("audit detail object");
    assert_eq!(object.len(), AUDIT_KEYS.len());
    for key in AUDIT_KEYS {
        assert!(object.contains_key(key), "missing audit key {key}");
    }
    assert_eq!(body["id"], AUDIT_ID);
    assert_eq!(body["client_display_name"], "Fixture Client");
    assert_eq!(body["http_status"], 200);
    assert_eq!(body["request_truncated"], false);
    assert_eq!(body["response_truncated"], true);

    let request_payload = body["request_payload"].as_str().expect("request payload string");
    assert!(!request_payload.contains("stored-password-value"));
    assert!(!request_payload.contains("stored-bearer-token"));
    assert!(request_payload.contains("[REDACTED]"));
    assert!(request_payload.contains("visible"));
    let response_payload = body["response_payload"].as_str().expect("response payload string");
    assert!(!response_payload.contains("stored-response-token"));
    assert!(response_payload.contains("[REDACTED]"));
}

#[tokio::test]
async fn audit_detail_is_not_found_for_missing_and_over_long_unknown_ids() {

    let fixture = fixture().await;
    let router = audit_router(&fixture);
    let (cookie, _csrf) = admin_cookie(&fixture).await;

    let missing = get(&router, "/admin/audit/unknown-id", Some(&cookie)).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let body = body_json(missing).await;
    assert_eq!(body["error"], "Audit event not found.");
    assert_eq!(body["code"], "AUDIT_NOT_FOUND");

    let over_long = "a".repeat(200);
    let bounded = get(&router, &format!("/admin/audit/{over_long}"), Some(&cookie)).await;
    assert_eq!(bounded.status(), StatusCode::NOT_FOUND);
    let body = body_json(bounded).await;
    assert_eq!(body["code"], "AUDIT_NOT_FOUND");
}

#[tokio::test]
async fn audit_router_requires_admin_and_rejects_user_sessions() {

    let fixture = fixture().await;
    let router = audit_router(&fixture);

    let anonymous = get(&router, &format!("/admin/audit/{AUDIT_ID}"), None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let (user_cookie_value, _user_csrf) = user_cookie(&fixture.shared, USER_A).await;
    let rejected = get(&router, &format!("/admin/audit/{AUDIT_ID}"), Some(&user_cookie_value)).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn account_router_requires_user_and_rejects_admin_sessions() {

    let fixture = fixture().await;
    let router = account_router(&fixture);

    let anonymous = get(&router, "/account/telegram", None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let (admin_cookie_value, _admin_csrf) = admin_cookie(&fixture).await;
    let rejected = get(&router, "/account/telegram", Some(&admin_cookie_value)).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn telegram_get_reports_presence_without_exposing_the_token() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_cookie(&fixture.shared, USER_A).await;

    let empty = get(&router, "/account/telegram", Some(&cookie)).await;
    assert_eq!(empty.status(), StatusCode::OK);
    let body = body_json(empty).await;
    assert_eq!(body["enabled"], false);
    assert_eq!(body["chatId"], "");
    assert_eq!(body["hasToken"], false);
    let object = body.as_object().expect("telegram config object");
    assert_eq!(object.len(), 3);

    let form = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf={csrf}");
    let saved = post_form(&router, "/account/telegram", Some(&cookie), &form).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(saved.headers()[header::LOCATION], "/account/telegram");

    let populated = get(&router, "/account/telegram", Some(&cookie)).await;
    assert_eq!(populated.status(), StatusCode::OK);
    let body = body_json(populated).await;
    assert_eq!(body["enabled"], true);
    assert_eq!(body["chatId"], "12345");
    assert_eq!(body["hasToken"], true);
    let serialized = body.to_string();
    assert!(!serialized.contains(RAW_TOKEN));
    assert!(!serialized.contains("bot_token"));
}

#[tokio::test]
async fn telegram_post_encrypts_the_token_and_preserves_it_when_empty() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_cookie(&fixture.shared, USER_A).await;
    let (_enabled_key, _chat_key, token_key) = telegram_keys(USER_A);

    let form = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf={csrf}");
    let saved = post_form(&router, "/account/telegram", Some(&cookie), &form).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);

    let stored = stored_setting(&fixture, &token_key).await.expect("token stored");
    assert_ne!(stored, RAW_TOKEN);
    assert!(telegram_secret_service::is_encrypted(&stored));
    assert!(!telegram_secret_service::needs_migration(&stored));
    assert!(stored.starts_with("enc:v3:"));

    // Submitting no token must keep the previously stored ciphertext.
    let empty_form = format!("enabled=false&chat_id=67890&bot_token=&_csrf={csrf}");
    let saved_again = post_form(&router, "/account/telegram", Some(&cookie), &empty_form).await;
    assert_eq!(saved_again.status(), StatusCode::SEE_OTHER);
    let preserved = stored_setting(&fixture, &token_key).await.expect("token preserved");
    assert_eq!(preserved, stored);

    let (enabled_key, chat_key, _) = telegram_keys(USER_A);
    assert_eq!(stored_setting(&fixture, &enabled_key).await.as_deref(), Some("false"));
    assert_eq!(stored_setting(&fixture, &chat_key).await.as_deref(), Some("67890"));
}

#[tokio::test]
async fn telegram_post_rejects_control_character_chat_id_without_writing() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_cookie(&fixture.shared, USER_A).await;

    let form = format!("enabled=true&chat_id=abc%01def&bot_token={RAW_TOKEN}&_csrf={csrf}");
    let rejected = post_form(&router, "/account/telegram", Some(&cookie), &form).await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = body_json(rejected).await;
    assert_eq!(body["code"], "INVALID_CHAT_ID");

    let (enabled_key, chat_key, token_key) = telegram_keys(USER_A);
    assert_eq!(stored_setting(&fixture, &enabled_key).await, None);
    assert_eq!(stored_setting(&fixture, &chat_key).await, None);
    assert_eq!(stored_setting(&fixture, &token_key).await, None);
}

#[tokio::test]
async fn telegram_post_rejects_bad_csrf_without_writing() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, _csrf) = user_cookie(&fixture.shared, USER_A).await;

    let form = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf=wrong-token");
    let rejected = post_form(&router, "/account/telegram", Some(&cookie), &form).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    let (enabled_key, chat_key, token_key) = telegram_keys(USER_A);
    assert_eq!(stored_setting(&fixture, &enabled_key).await, None);
    assert_eq!(stored_setting(&fixture, &chat_key).await, None);
    assert_eq!(stored_setting(&fixture, &token_key).await, None);
}

#[tokio::test]
async fn telegram_test_reports_typed_delivery_unavailable_outcome() {

    let fixture = fixture().await;
    let router = account_router(&fixture);
    let (cookie, csrf) = user_cookie(&fixture.shared, USER_A).await;

    let unconfigured_form = format!("_csrf={csrf}");
    let unconfigured = post_form(&router, "/account/telegram/test", Some(&cookie), &unconfigured_form).await;
    assert_eq!(unconfigured.status(), StatusCode::BAD_REQUEST);
    let body = body_json(unconfigured).await;
    assert_eq!(body["code"], "TELEGRAM_NOT_CONFIGURED");

    let setup = format!("enabled=true&chat_id=12345&bot_token={RAW_TOKEN}&_csrf={csrf}");
    let saved = post_form(&router, "/account/telegram", Some(&cookie), &setup).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);

    let configured = post_form(&router, "/account/telegram/test", Some(&cookie), &unconfigured_form).await;
    assert_eq!(configured.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(configured).await;
    assert_eq!(body["code"], "TELEGRAM_DELIVERY_UNAVAILABLE");
    let serialized = body.to_string();
    assert!(!serialized.contains(RAW_TOKEN));
    assert!(!serialized.contains("delivered"));
}
