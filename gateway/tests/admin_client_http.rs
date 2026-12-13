use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::oauth_resource_service::{self, AuthenticationError};
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::mcp_oauth_repository;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const SIGNING_KEY: &str = "synthetic-admin-client-signing-key";
const BINDING_KEY: &str = "synthetic-admin-binding-key";
const RESOURCE: &str = "https://example.invalid/mcp";
const CREATED_AT: &str = "2026-12-04T12:00:00.000Z";

struct AdminFixture {
    router: Router,
    context: Arc<FixtureConsentEndpoint>,
    cookie: String,
    csrf: String,
}

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339(CREATED_AT)
        .expect("fixture time").to_utc()
}

fn now_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    connection
}

async fn fixture_with_admin() -> AdminFixture {

    let connection = connection().await;
    let bindings = PasskeyBindings::new(BINDING_KEY).expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("verify fixture admin");

    let mut sessions = MemorySessionStore::new(None);
    let timestamp = now_ms();
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, timestamp)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, timestamp).expect("read admin session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("read CSRF").to_owned();

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    let context = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(sessions),
        signer,
        resource: RESOURCE.into(),
        issuer: "https://example.invalid".into(),
        code_ttl_seconds: 300,
    });

    let router = app::admin_client_controller::router(context.clone(), admin);

    AdminFixture { router, context, cookie, csrf }
}

fn create_form(display_name: &str, redirect_uris: &str, scopes: &[&str], csrf: &str) -> String {

    let mut pairs: Vec<(&str, &str)> = vec![
        ("display_name", display_name),
        ("redirect_uris", redirect_uris),
        ("_csrf", csrf),
    ];
    for scope in scopes {
        pairs.push(("scopes", scope));
    }
    serde_urlencoded::to_string(pairs).expect("encode create form")
}

async fn post_form(router: &Router, path: &str, form: String, cookie: Option<&str>) -> axum::response::Response {

    let mut request = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    router.clone().oneshot(request.body(Body::from(form)).expect("build POST"))
        .await.expect("invoke POST")
}

async fn get_clients(router: &Router, cookie: Option<&str>) -> axum::response::Response {

    let mut request = Request::builder().method("GET").uri("/admin/clients");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    router.clone().oneshot(request.body(Body::empty()).expect("build GET"))
        .await.expect("invoke GET")
}

async fn read_json(response: axum::response::Response) -> (StatusCode, serde_json::Value) {

    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("read body");
    let value = serde_json::from_slice(&bytes).expect("parse JSON");

    (status, value)
}

async fn create_client(fixture: &AdminFixture, display_name: &str, redirect_uris: &str, scopes: &[&str]) -> serde_json::Value {

    let form = create_form(display_name, redirect_uris, scopes, &fixture.csrf);
    let response = post_form(&fixture.router, "/admin/clients", form, Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "create fixture client");

    body
}

async fn seed_access_token(context: &FixtureConsentEndpoint, client_id: &str, raw_token: &str) {

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let client = mcp_oauth_repository::find_client_by_client_id(&mut connection, client_id)
        .await.expect("read client").expect("client exists");
    let token_hash = oauth_resource_service::hash_token(raw_token);
    let scopes_json = serde_json::to_string(&client.allowed_scopes).expect("scopes JSON");
    let expires_at = "2026-12-05T12:00:00.000Z";
    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id, token_hash, client_id, principal_id, resource, scopes_json, expires_at, created_at)
         VALUES (?,?,?,?,?,?,?,?)",
    )
    .bind("fixture-token-record")
    .bind(&token_hash)
    .bind(client_id)
    .bind(&client.principal_id)
    .bind(RESOURCE)
    .bind(&scopes_json)
    .bind(expires_at)
    .bind(CREATED_AT)
    .execute(&mut *connection)
    .await.expect("seed access token");
}

async fn seed_refresh_token(context: &FixtureConsentEndpoint, client_id: &str, raw_token: &str) {

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let client = mcp_oauth_repository::find_client_by_client_id(&mut connection, client_id)
        .await.expect("read client").expect("client exists");
    let token_hash = oauth_resource_service::hash_token(raw_token);
    let scopes_json = serde_json::to_string(&client.allowed_scopes).expect("scopes JSON");
    sqlx::query(
        "INSERT INTO mcp_oauth_refresh_tokens
         (id, token_hash, token_family_id, client_id, principal_id, resource, scopes_json, expires_at, created_at)
         VALUES (?,?,?,?,?,?,?,?,?)",
    )
    .bind("fixture-refresh-record")
    .bind(&token_hash)
    .bind("fixture-family")
    .bind(client_id)
    .bind(&client.principal_id)
    .bind(RESOURCE)
    .bind(&scopes_json)
    .bind("2027-12-05T12:00:00.000Z")
    .bind(CREATED_AT)
    .execute(&mut *connection)
    .await.expect("seed refresh token");
}

fn action_form(csrf: &str) -> String {

    serde_urlencoded::to_string([("_csrf", csrf)]).expect("encode action form")
}

#[tokio::test]
async fn create_returns_secret_once_and_stores_only_its_hash() {

    let fixture = fixture_with_admin().await;
    let body = create_client(
        &fixture, " Confidential ", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;

    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    let raw_secret = body["client_secret"].as_str().expect("client_secret").to_owned();
    assert!(client_id.starts_with("br_client_"), "{client_id}");
    assert!(raw_secret.starts_with("br_sec_"), "secret prefix");
    assert_eq!(body["client"]["display_name"], "Confidential");
    assert_eq!(body["client"]["principal_id"], format!("principal:client:{client_id}"));
    assert!(body["client"].get("client_secret_hash").is_none());
    assert!(body.to_string().find("client_secret_hash").is_none());

    let expected_hash = oauth_resource_service::hash_token(&raw_secret);
    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let stored_hash: String = sqlx::query_scalar(
        "SELECT client_secret_hash FROM mcp_oauth_clients WHERE client_id = ?",
    )
    .bind(&client_id).fetch_one(&mut *connection).await.expect("read stored hash");
    assert_ne!(stored_hash, raw_secret, "raw secret must not be stored");
    assert_eq!(stored_hash, expected_hash);
}

#[tokio::test]
async fn list_never_exposes_hash_or_secret() {

    let fixture = fixture_with_admin().await;
    let body = create_client(
        &fixture, "Listed", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let raw_secret = body["client_secret"].as_str().expect("secret").to_owned();

    let response = get_clients(&fixture.router, Some(&fixture.cookie)).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let (status, list) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    let clients = list["clients"].as_array().expect("clients");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["client_id"], body["client"]["client_id"]);
    let text = list.to_string();
    assert!(!text.contains(&raw_secret), "list must not leak the raw secret");
    assert!(!text.contains("client_secret_hash"), "list must not leak the hash");
}

#[tokio::test]
async fn invalid_redirects_are_rejected_400_and_write_nothing() {

    let fixture = fixture_with_admin().await;
    for redirect in [
        "https://user@example.invalid/callback",
        "https://@example.invalid/callback",
        "https://example.invalid/callback#",
        "javascript:alert(1)",
        "http://127.1/callback",
    ] {
        let form = create_form("Bad redirect", redirect, &[], &fixture.csrf);
        let response = post_form(&fixture.router, "/admin/clients", form, Some(&fixture.cookie)).await;
        let (status, body) = read_json(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{redirect}");
        assert_eq!(body["error"], "INVALID_REDIRECT_URI", "{redirect}");
    }

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection).await.expect("count clients");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn default_scope_is_applied_when_none_supported() {

    let fixture = fixture_with_admin().await;
    let body = create_client(
        &fixture, "Defaulted", "https://client.example.invalid/callback", &["unsupported.scope"],
    ).await;
    let scopes = body["client"]["allowed_scopes"].as_array().expect("scopes");
    assert_eq!(scopes, &vec![serde_json::Value::String("mcp_worker.read".into())]);
}

#[tokio::test]
async fn missing_or_non_admin_sessions_are_denied() {

    let fixture = fixture_with_admin().await;

    let anonymous = get_clients(&fixture.router, None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let tampered_cookie = format!("{}x", fixture.cookie);
    let tampered = get_clients(&fixture.router, Some(&tampered_cookie)).await;
    assert_eq!(tampered.status(), StatusCode::UNAUTHORIZED);

    // A current plain-user session is not an admin session: 403.
    let payload = seed_user_session(&fixture).await;
    let user_cookie = sign_session(&fixture, &payload.0);
    let denied = get_clients(&fixture.router, Some(&user_cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

// Helper: (session_id, csrf token) for a plain database user session.
async fn seed_user_session(fixture: &AdminFixture) -> (String, String) {

    let user = {
        let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
        sqlx::query(
            "INSERT INTO users (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
             VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a',1,'2026-12-04','2026-12-04')",
        )
        .execute(&mut *connection).await.expect("seed user");
        app::repositories::user_repository::find_by_id(&mut connection, "owner-a")
            .await.expect("read user").expect("user exists")
    };

    let mut sessions = fixture.context.sessions.lock().await;
    let timestamp = now_ms();
    let session_id = session_security::establish_user_session(&mut sessions, None, &user.user, timestamp)
        .expect("establish user session");
    let payload = sessions.get(&session_id, timestamp).expect("read user session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("user CSRF").to_owned();

    (session_id, csrf)
}

fn sign_session(fixture: &AdminFixture, session_id: &str) -> String {

    let signed = fixture.context.signer.sign(session_id).expect("sign session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    cookie
}

#[tokio::test]
async fn bad_csrf_is_forbidden_and_writes_nothing() {

    let fixture = fixture_with_admin().await;
    let form = create_form("CSRF check", "https://client.example.invalid/callback", &[], "wrong-token");
    let response = post_form(&fixture.router, "/admin/clients", form, Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "INVALID_CSRF");

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection).await.expect("count clients");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn rotate_changes_hash_keeps_tokens_valid_and_returns_secret_once() {

    let fixture = fixture_with_admin().await;
    let created = create_client(
        &fixture, "Rotating", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let client_id = created["client"]["client_id"].as_str().expect("client_id").to_owned();
    let original_secret = created["client_secret"].as_str().expect("secret").to_owned();
    let original_hash = oauth_resource_service::hash_token(&original_secret);

    seed_access_token(&fixture.context, &client_id, "fixture-access-token").await;

    let path = format!("/admin/clients/{record_id}/rotate");
    let response = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    let rotated_secret = body["client_secret"].as_str().expect("rotated secret").to_owned();
    assert_ne!(rotated_secret, original_secret);
    assert_ne!(body["client"]["client_id"], serde_json::Value::Null);

    let new_hash = oauth_resource_service::hash_token(&rotated_secret);
    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let stored_hash: String = sqlx::query_scalar(
        "SELECT client_secret_hash FROM mcp_oauth_clients WHERE id = ?",
    )
    .bind(&record_id).fetch_one(&mut *connection).await.expect("read hash");
    assert_ne!(stored_hash, original_hash, "hash must change");
    assert_eq!(stored_hash, new_hash);
    let old = oauth_resource_service::authenticate_client(
        &mut connection, &client_id, Some(&original_secret),
    ).await;
    assert!(matches!(old, Err(AuthenticationError::InvalidClient)));
    let new = oauth_resource_service::authenticate_client(
        &mut connection, &client_id, Some(&rotated_secret),
    ).await;
    assert!(new.is_ok());

    // Baseline rotate does NOT revoke issued tokens: the seeded grant stays valid.
    let principal = oauth_resource_service::verify_access_token(
        &mut connection, "fixture-access-token", RESOURCE, now(),
    ).await.expect("seeded token still valid after rotate");
    assert_eq!(principal.client_id, client_id);

    // The list read must not repeat the rotated raw secret.
    drop(connection);
    let response = get_clients(&fixture.router, Some(&fixture.cookie)).await;
    let (_, list) = read_json(response).await;
    assert!(!list.to_string().contains(&rotated_secret));
}

#[tokio::test]
async fn disable_sets_status_and_verification_denies() {

    let fixture = fixture_with_admin().await;
    let created = create_client(
        &fixture, "Disabling", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let client_id = created["client"]["client_id"].as_str().expect("client_id").to_owned();
    seed_access_token(&fixture.context, &client_id, "fixture-access-token").await;

    let path = format!("/admin/clients/{record_id}/disable");
    let response = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["client"]["status"], "disabled");

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let denied = oauth_resource_service::verify_access_token(
        &mut connection, "fixture-access-token", RESOURCE, now(),
    ).await;
    assert!(matches!(denied, Err(AuthenticationError::ClientDisabled)));
}

#[tokio::test]
async fn revoke_marks_status_and_revokes_all_tokens() {

    let fixture = fixture_with_admin().await;
    let created = create_client(
        &fixture, "Revoking", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let client_id = created["client"]["client_id"].as_str().expect("client_id").to_owned();
    seed_access_token(&fixture.context, &client_id, "fixture-access-token").await;
    seed_refresh_token(&fixture.context, &client_id, "fixture-refresh-token").await;

    let path = format!("/admin/clients/{record_id}/revoke");
    let response = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["client"]["status"], "revoked");
    assert_eq!(body["access_revoked"], 1);
    assert_eq!(body["refresh_revoked"], 1);

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let access_revoked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    )
    .bind(&client_id).fetch_one(&mut *connection).await.expect("count revoked access");
    let refresh_revoked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    )
    .bind(&client_id).fetch_one(&mut *connection).await.expect("count revoked refresh");
    assert_eq!(access_revoked, 1);
    assert_eq!(refresh_revoked, 1);
}

#[tokio::test]
async fn delete_removes_row_and_revokes_tokens_in_one_transaction() {

    let fixture = fixture_with_admin().await;
    let created = create_client(
        &fixture, "Deleting", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let client_id = created["client"]["client_id"].as_str().expect("client_id").to_owned();
    seed_access_token(&fixture.context, &client_id, "fixture-access-token").await;
    seed_refresh_token(&fixture.context, &client_id, "fixture-refresh-token").await;

    let path = format!("/admin/clients/{record_id}/delete");
    let response = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["client_id"], client_id);

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let client_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_clients WHERE id = ?",
    ).bind(&record_id).fetch_one(&mut *connection).await.expect("count clients");
    let access_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    ).bind(&client_id).fetch_one(&mut *connection).await.expect("count access");
    let refresh_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    ).bind(&client_id).fetch_one(&mut *connection).await.expect("count refresh");
    assert_eq!(client_rows, 0, "client row removed");
    assert_eq!(access_rows, 1, "access token revoked");
    assert_eq!(refresh_rows, 1, "refresh token revoked");
}

#[tokio::test]
async fn delete_rolls_back_when_the_row_delete_fails() {

    let fixture = fixture_with_admin().await;
    let created = create_client(
        &fixture, "Rollback", "https://client.example.invalid/callback", &["mcp_worker.read"],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let client_id = created["client"]["client_id"].as_str().expect("client_id").to_owned();
    seed_access_token(&fixture.context, &client_id, "fixture-access-token").await;

    // Force the DELETE to fail after token revocation has run inside the same
    // transaction. The rollback must restore the still-unrevoked token.
    {
        let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
        sqlx::raw_sql(
            "CREATE TRIGGER reject_client_delete BEFORE DELETE ON mcp_oauth_clients
             BEGIN SELECT RAISE(ABORT, 'synthetic delete failure'); END;",
        )
        .execute(&mut *connection).await.expect("install failure trigger");
    }

    let path = format!("/admin/clients/{record_id}/delete");
    let response = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    let (status, _body) = read_json(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let client_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_clients WHERE id = ?",
    ).bind(&record_id).fetch_one(&mut *connection).await.expect("count clients");
    let live_tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens WHERE client_id = ? AND revoked_at IS NULL",
    ).bind(&client_id).fetch_one(&mut *connection).await.expect("count live tokens");
    assert_eq!(client_rows, 1, "row preserved after rollback");
    assert_eq!(live_tokens, 1, "token revocation rolled back with the delete");
}

#[tokio::test]
async fn unknown_client_and_action_are_404() {

    let fixture = fixture_with_admin().await;

    let unknown_client = post_form(
        &fixture.router, "/admin/clients/does-not-exist/enable",
        action_form(&fixture.csrf), Some(&fixture.cookie),
    ).await;
    assert_eq!(unknown_client.status(), StatusCode::NOT_FOUND);

    let created = create_client(
        &fixture, "Existing", "https://client.example.invalid/callback", &[],
    ).await;
    let record_id = created["client"]["id"].as_str().expect("id").to_owned();
    let path = format!("/admin/clients/{record_id}/teleport");
    let unknown_action = post_form(&fixture.router, &path, action_form(&fixture.csrf), Some(&fixture.cookie)).await;
    let (status, body) = read_json(unknown_action).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "UNKNOWN_ACTION");
}

#[tokio::test]
async fn duplicate_redirect_uri_is_rejected_without_rows() {

    let fixture = fixture_with_admin().await;
    let duplicated = "https://client.example.invalid/callback\nhttps://client.example.invalid/callback";
    let form = create_form("Duplicate redirects", duplicated, &[], &fixture.csrf);
    let response = post_form(&fixture.router, "/admin/clients", form, Some(&fixture.cookie)).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "INVALID_REDIRECT_URI");

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection).await.expect("count clients");
    assert_eq!(count, 0);
}
