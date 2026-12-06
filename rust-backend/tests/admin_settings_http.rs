use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::Router;
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::admin_settings_controller;
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const SIGNING_KEY: &str = "synthetic-admin-settings-signing-key";
// 32-byte base64url key: synthetic only, never a real deployment secret.
const APPLICATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const RAW_TELEGRAM_TOKEN: &str = "1234567890:synthetic-telegram-token-value";
const RAW_TURNSTILE_SECRET: &str = "0x4AAAAAAAAsyntheticTurnstileSecretKey";

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

async fn fixture() -> (Router, Arc<FixtureConsentEndpoint>, String, String) {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");

    let bindings = PasskeyBindings::new("synthetic-admin-settings-binding-key")
        .expect("fixture passkey bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("fixture admin identity");

    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture session signer");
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

    let (cookie, csrf) = establish_admin_session(&shared, &admin).await;
    let router = admin_settings_controller::router_with_keys(
        shared.clone(),
        admin,
        Some(APPLICATION_KEY.to_owned()),
        None,
    );

    (router, shared, cookie, csrf)
}

async fn establish_admin_session(
    shared: &FixtureConsentEndpoint,
    admin: &AdminIdentity,
) -> (String, String) {

    let mut sessions = shared.sessions.lock().await;
    let now_ms = current_time().timestamp_millis();
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("fixture admin proof");
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");
    let csrf = payload.get("csrfToken")
        .and_then(|value| value.as_str())
        .expect("admin CSRF token")
        .to_owned();
    drop(sessions);

    let signed = shared.signer.sign(&session_id).expect("sign admin session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    (cookie, csrf)
}

async fn get(router: &Router, path: &str, cookie: Option<&str>) -> Response {

    let mut builder = axum::http::Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::empty()).expect("build GET request");
    router.clone().oneshot(request).await.expect("invoke GET handler")
}

async fn post(
    router: &Router,
    path: &str,
    body: &str,
    cookie: Option<&str>,
    content_type: &str,
) -> Response {

    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::from(body.to_owned())).expect("build POST request");
    router.clone().oneshot(request).await.expect("invoke POST handler")
}

async fn post_form(router: &Router, path: &str, form: &str, cookie: &str) -> Response {

    post(router, path, form, Some(cookie), "application/x-www-form-urlencoded").await
}

async fn read_json(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 256 * 1024).await.expect("read response body");
    serde_json::from_slice(&bytes).expect("parse response JSON")
}

async fn count_settings(shared: &FixtureConsentEndpoint, key: &str) -> i64 {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_one(&mut *connection)
        .await
        .expect("count settings rows");

    count
}

async fn read_setting(shared: &FixtureConsentEndpoint, key: &str) -> Option<String> {

    let mut connection = shared.database.connection().expect("fixture database").lock().await;
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *connection)
        .await
        .expect("read settings row");

    value
}

fn mcp_form(
    base_url: &str,
    access_ttl: &str,
    refresh_ttl: &str,
    code_ttl: &str,
    rate: &str,
    csrf: &str,
) -> String {

    serde_urlencoded::to_string([
        ("enabled", "true"),
        ("public_base_url", base_url),
        ("access_token_ttl_seconds", access_ttl),
        ("refresh_token_ttl_seconds", refresh_ttl),
        ("auth_code_ttl_seconds", code_ttl),
        ("rate_limit_per_minute", rate),
        ("_csrf", csrf),
    ]).expect("encode MCP form")
}

#[tokio::test]
async fn mcp_settings_persist_and_clamp_out_of_range_values() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = mcp_form("https://mcp.example.invalid///", "999999", "1", "0", "50000", &csrf);
    let response = post_form(&router, "/admin/settings/mcp", &form, &cookie).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/mcp");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    assert_eq!(read_setting(&shared, "mcp.enabled").await.as_deref(), Some("true"));
    let stored_base_url = read_setting(&shared, "mcp.public_base_url").await;
    assert_eq!(stored_base_url.as_deref(), Some("https://mcp.example.invalid"));
    // access TTL 999999 clamps down; refresh 1 clamps up; zero means default; rate clamps down.
    assert_eq!(read_setting(&shared, "mcp.access_token_ttl_seconds").await.as_deref(), Some("86400"));
    assert_eq!(read_setting(&shared, "mcp.refresh_token_ttl_seconds").await.as_deref(), Some("3600"));
    assert_eq!(read_setting(&shared, "mcp.auth_code_ttl_seconds").await.as_deref(), Some("300"));
    assert_eq!(read_setting(&shared, "mcp.rate_limit_per_minute").await.as_deref(), Some("10000"));

    let response = get(&router, "/admin/settings/mcp", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = read_json(response).await;
    assert_eq!(body["section"], "mcp");
    assert_eq!(body["mcp"]["public_base_url"], "https://mcp.example.invalid");
    assert_eq!(body["mcp"]["access_token_ttl_seconds"], 86400);
    assert_eq!(body["mcp"]["rate_limit_per_minute"], 10000);
    // Flash was set by the POST and consumed by this GET.
    assert_eq!(body["flash"]["success"], "MCP settings saved to database.");
}

#[tokio::test]
async fn invalid_base_url_is_rejected_and_nothing_is_persisted() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = mcp_form("ftp://mcp.example.invalid", "900", "2592000", "300", "120", &csrf);
    let response = post_form(&router, "/admin/settings/mcp", &form, &cookie).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/mcp");
    assert_eq!(count_settings(&shared, "mcp.public_base_url").await, 0);
    assert_eq!(count_settings(&shared, "mcp.enabled").await, 0);

    let response = get(&router, "/admin/settings/mcp", Some(&cookie)).await;
    let body = read_json(response).await;
    assert_eq!(body["flash"]["error"], "MCP Public Base URL must use HTTP or HTTPS.");
    assert_eq!(body["flash"]["success"], "");
}

#[tokio::test]
async fn missing_and_stale_admin_sessions_are_denied_without_mutation() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = mcp_form("https://mcp.example.invalid", "900", "2592000", "300", "120", &csrf);

    let anonymous = post(&router, "/admin/settings/mcp", &form, None, FORM_CONTENT_TYPE).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let unknown_cookie = post(
        &router,
        "/admin/settings/mcp",
        &form,
        Some("mcp_worker.sid=s%3Ainvalid.invalid-signature"),
        "application/x-www-form-urlencoded",
    ).await;
    assert_eq!(unknown_cookie.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(count_settings(&shared, "mcp.public_base_url").await, 0);

    // A session created with an identity whose credentials changed is stale.
    let bindings = PasskeyBindings::new("synthetic-admin-settings-binding-key").expect("bindings");
    let rotated = AdminIdentity::new(ADMIN_USERNAME, "rotated-admin-password", &bindings)
        .expect("rotated admin");
    let stale_router = admin_settings_controller::router(shared.clone(), rotated);
    let stale = post(&stale_router, "/admin/settings/mcp", &form, Some(&cookie), FORM_CONTENT_TYPE).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    assert_eq!(count_settings(&shared, "mcp.public_base_url").await, 0);

    let read = get(&router, "/admin/settings/mcp", None).await;
    assert_eq!(read.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn missing_and_wrong_csrf_are_forbidden_without_mutation() {

    let (router, shared, cookie, _csrf) = fixture().await;

    let missing = mcp_form("https://mcp.example.invalid", "900", "2592000", "300", "120", "");
    let response = post_form(&router, "/admin/settings/mcp", &missing, &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let wrong = mcp_form("https://mcp.example.invalid", "900", "2592000", "300", "120", &"a".repeat(48));
    let response = post_form(&router, "/admin/settings/mcp", &wrong, &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(count_settings(&shared, "mcp.public_base_url").await, 0);
}

#[tokio::test]
async fn wrong_content_type_is_rejected_without_mutation() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = mcp_form("https://mcp.example.invalid", "900", "2592000", "300", "120", &csrf);
    let response = post(&router, "/admin/settings/mcp", &form, Some(&cookie), "application/json").await;

    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(count_settings(&shared, "mcp.public_base_url").await, 0);
}

#[tokio::test]
async fn unknown_section_and_settings_root_redirect() {

    let (router, _shared, cookie, _csrf) = fixture().await;

    let response = get(&router, "/admin/settings/unknown", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let response = get(&router, "/admin/settings", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/database");

    let response = get(&router, "/admin/settings/runtime", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await;
    assert_eq!(body["section"], "runtime");
    assert_eq!(body["runtime"]["node_env"], "development");
    assert!(body["runtime"]["tool_count"].as_u64().expect("tool count") > 0);
}

#[tokio::test]
async fn telegram_control_character_chat_id_is_rejected_without_mutation() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("chat_id", "-100123\u{0007}456"),
        ("bot_token", RAW_TELEGRAM_TOKEN),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Telegram form");

    let response = post_form(&router, "/admin/settings/telegram", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram");

    assert_eq!(count_settings(&shared, "telegram.chat_id").await, 0);
    assert_eq!(count_settings(&shared, "telegram.bot_token").await, 0);

    let response = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    let body = read_json(response).await;
    assert_eq!(body["flash"]["error"], "Telegram Chat ID is invalid.");
}

#[tokio::test]
async fn telegram_token_is_stored_encrypted_and_never_returned() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("chat_id", "-100123456"),
        ("bot_token", RAW_TELEGRAM_TOKEN),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Telegram form");

    let response = post_form(&router, "/admin/settings/telegram", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let stored = read_setting(&shared, "telegram.bot_token").await.expect("stored token");
    assert!(stored.starts_with("enc:v3:"), "stored value must be an encrypted envelope");
    assert_ne!(stored, RAW_TELEGRAM_TOKEN);
    assert!(!stored.contains(RAW_TELEGRAM_TOKEN));
    assert_eq!(read_setting(&shared, "telegram.chat_id").await.as_deref(), Some("-100123456"));

    let response = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.expect("read Telegram page");
    let text = String::from_utf8(bytes.to_vec()).expect("UTF-8 page");
    assert!(!text.contains(RAW_TELEGRAM_TOKEN));
    assert!(!text.contains("enc:v3:"));
    let body: serde_json::Value = serde_json::from_str(&text).expect("parse Telegram page");
    assert_eq!(body["telegram"]["enabled"], true);
    assert_eq!(body["telegram"]["has_token"], true);
    assert_eq!(body["telegram"]["chat_id"], "-100123456");
}

#[tokio::test]
async fn turnstile_secret_is_never_returned_by_the_section_read() {

    let (router, shared, cookie, csrf) = fixture().await;
    let form = serde_urlencoded::to_string([
        ("site_key", "0x4AAAAAAAAsyntheticSiteKey"),
        ("secret_key", RAW_TURNSTILE_SECRET),
        ("enabled", "false"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Turnstile form");

    let response = post_form(&router, "/admin/settings/turnstile", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/turnstile");

    let stored = read_setting(&shared, "turnstile.secret_key").await.expect("stored secret");
    assert!(stored.starts_with("enc:v1:"));
    assert!(!stored.contains(RAW_TURNSTILE_SECRET));

    let response = get(&router, "/admin/settings/turnstile", Some(&cookie)).await;
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.expect("read Turnstile page");
    let text = String::from_utf8(bytes.to_vec()).expect("UTF-8 page");
    assert!(!text.contains(RAW_TURNSTILE_SECRET));
    assert!(!text.contains("enc:v1:"));
    let body: serde_json::Value = serde_json::from_str(&text).expect("parse Turnstile page");
    assert_eq!(body["turnstile"]["site_key"], "0x4AAAAAAAAsyntheticSiteKey");
    assert_eq!(body["turnstile"]["has_secret"], true);
    assert_eq!(body["turnstile"]["active"], false);
}

#[tokio::test]
async fn turnstile_test_reports_the_honest_unavailable_outcome() {

    let (router, _shared, cookie, csrf) = fixture().await;
    let form = serde_urlencoded::to_string([
        ("site_key", "0x4AAAAAAAAsyntheticSiteKey"),
        ("secret_key", RAW_TURNSTILE_SECRET),
        ("cf-turnstile-response", "synthetic-challenge-token"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Turnstile test form");

    let response = post_form(&router, "/admin/settings/turnstile/test", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/turnstile");

    // The fixture must never claim a verification pass it did not perform.
    let response = get(&router, "/admin/settings/turnstile", Some(&cookie)).await;
    let body = read_json(response).await;
    assert_eq!(body["flash"]["success"], "");
    assert_eq!(body["flash"]["error"], "Turnstile verification is unavailable in this fixture.");
}

#[tokio::test]
async fn telegram_test_reports_delivery_unavailable_after_configuration() {

    let (router, _shared, cookie, csrf) = fixture().await;

    // Without stored configuration the typed "not configured" outcome wins.
    // The route is a mutating admin POST, so it requires the session CSRF token
    // exactly like its siblings; an empty body is refused before the service.
    let response = post_form(&router, "/admin/settings/telegram/test", "", &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let not_configured = format!("_csrf={csrf}");
    let response = post_form(&router, "/admin/settings/telegram/test", &not_configured, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let page = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    let body = read_json(page).await;
    assert_eq!(
        body["flash"]["error"],
        "Telegram Bot Token and Chat ID must be configured first.",
    );

    let save = serde_urlencoded::to_string([
        ("enabled", "true"),
        ("chat_id", "-100123456"),
        ("bot_token", RAW_TELEGRAM_TOKEN),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Telegram save");
    let response = post_form(&router, "/admin/settings/telegram", &save, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let test_form = format!("_csrf={csrf}");
    let response = post_form(&router, "/admin/settings/telegram/test", &test_form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram");

    let page = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    let body = read_json(page).await;
    assert_eq!(body["flash"]["success"], "");
    assert_eq!(body["flash"]["error"], "Telegram test delivery is unavailable in this fixture.");
}

#[tokio::test]
async fn legacy_telegram_routes_redirect_with_baseline_status_codes() {

    let (router, _shared, cookie, csrf) = fixture().await;

    let response = get(&router, "/admin/telegram", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram");

    let form = format!("_csrf={csrf}");
    let response = post_form(&router, "/admin/telegram", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram");

    let response = post_form(&router, "/admin/telegram/test", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram/test");
}

#[tokio::test]
async fn telegram_routes_reject_anonymous_access() {

    let (router, _shared, _cookie, _csrf) = fixture().await;

    let response = get(&router, "/admin/telegram", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = post(&router, "/admin/telegram", "", None, "application/x-www-form-urlencoded").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn default_router_without_keys_reports_secret_unavailable() {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");
    let bindings = PasskeyBindings::new("synthetic-admin-settings-binding-key").expect("bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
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
    let (cookie, csrf) = establish_admin_session(&shared, &admin).await;
    let router = admin_settings_controller::router(shared.clone(), admin);

    let form = serde_urlencoded::to_string([
        ("enabled", "false"),
        ("chat_id", "-100123456"),
        ("bot_token", RAW_TELEGRAM_TOKEN),
        ("_csrf", csrf.as_str()),
    ]).expect("encode Telegram form");
    let response = post_form(&router, "/admin/settings/telegram", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    // No key material: the secret is neither encrypted nor written in plaintext.
    assert_eq!(count_settings(&shared, "telegram.bot_token").await, 0);
    let page = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    let body = read_json(page).await;
    assert_eq!(body["flash"]["error"], "Application encryption key is not configured.");
}

/// telegram_test_requires_csrf_for_the_mutating_admin_post
///
/// @description The Telegram test POST triggers an outbound delivery attempt,
/// so the session CSRF token is mandatory even though no settings are written.
/// A wrong or absent token is a 403 JSON error that reaches neither the service
/// nor the flash channel; only the session token redirects with the honest
/// "not configured" outcome.
#[tokio::test]
async fn telegram_test_requires_csrf_for_the_mutating_admin_post() {

    let (router, _shared, cookie, csrf) = fixture().await;

    let response = post_form(&router, "/admin/settings/telegram/test", "_csrf=wrong", &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());

    let response = post_form(&router, "/admin/settings/telegram/test", "", &cookie).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());

    let page = get(&router, "/admin/settings/telegram", Some(&cookie)).await;
    let body = read_json(page).await;
    assert_eq!(body["flash"]["success"], "");
    assert_eq!(body["flash"]["error"], "");

    let test_form = format!("_csrf={csrf}");
    let response = post_form(&router, "/admin/settings/telegram/test", &test_form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/telegram");
}
