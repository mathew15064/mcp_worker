use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tower::ServiceExt;

use app::auth::memory_session_store::MemorySessionStore;
use app::auth::oauth_resource_service;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;

const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";
const SIGNING_KEY: &str = "synthetic-account-clients-signing-key";
const RESOURCE: &str = "https://example.invalid/mcp";
const ISSUER: &str = "https://example.invalid";
const CODE_TTL_SECONDS: i64 = 300;
const FIXTURE_TIME: &str = "2026-12-04T00:00:00.000Z";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const ACCOUNT_CLIENTS_PATH: &str = "/account/clients";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";
const FLASH_SUCCESS_KEY: &str = "flashSuccess";
const FLASH_ERROR_KEY: &str = "flashError";
// Fixed messages the controller must expose; these are the contracts asserted
// by the redirect/flash tests below.
const CREATE_SUCCESS_MESSAGE: &str = "OAuth client created.";
const ROTATE_SUCCESS_MESSAGE: &str = "Client secret rotated.";
const ENABLE_SUCCESS_MESSAGE: &str = "OAuth client enable completed.";
const DISABLE_SUCCESS_MESSAGE: &str = "OAuth client disable completed.";
const REVOKE_SUCCESS_MESSAGE: &str = "OAuth client revoke completed.";
const DELETE_SUCCESS_MESSAGE: &str = "OAuth client delete completed.";
const INVALID_REDIRECT_MESSAGE: &str =
    "At least one redirect URI is required; use HTTPS (or HTTP loopback) without userinfo or fragments.";
const UNKNOWN_ACTION_MESSAGE: &str = "Unknown client action.";
const CLIENT_NOT_FOUND_MESSAGE: &str = "OAuth client not found.";

struct Fixture {
    context: Arc<FixtureConsentEndpoint>,
}

impl Fixture {

    fn router(&self) -> Router {

        app::account_clients_controller::router(self.context.clone())
    }

    async fn connection(&self) -> tokio::sync::MutexGuard<'_, SqliteConnection> {

        let connection = self.context.database.connection().expect("fixture database");
        connection.lock().await
    }
}

/// fixture
///
/// @description Build one migrated in-memory database and the isolated
/// account-clients context. Only synthetic users are seeded; no network,
/// filesystem database or production state is touched.
async fn fixture() -> Fixture {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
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

    let fixture = Fixture { context };
    seed_user(&fixture, OWNER_A).await;
    seed_user(&fixture, OWNER_B).await;

    fixture
}

/// seed_user
///
/// @description Insert one active database user with the unique principal and
/// profile the create route copies from the re-validated session user.
async fn seed_user(fixture: &Fixture, user_id: &str) {

    let mut connection = fixture.connection().await;
    sqlx::query(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES (?,?,'synthetic-hash','user','active',?,?,1,?,?)",
    )
    .bind(user_id)
    .bind(user_id)
    .bind(format!("principal:user:{user_id}"))
    .bind(format!("profile:user:{user_id}"))
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed fixture user");
}

/// current_time_millis
///
/// @description Single clock read shared by session establishment and request
/// helpers; no test sleeps or advances time.
fn current_time_millis() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

/// sign_cookie
///
/// @description Build the baseline signed cookie value with the percent
/// encoding the controller's `signed_session_cookie` parser expects.
fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

/// establish_user
///
/// @description Create a real database-user session in the shared store and
/// return its signed cookie plus the session CSRF token.
async fn establish_user(context: &FixtureConsentEndpoint, user_id: &str) -> (String, String) {

    let user = {
        let mut connection = context.database.connection().expect("fixture database").lock().await;
        let record = user_repository::find_by_id(&mut connection, user_id)
            .await.expect("read fixture user")
            .expect("fixture user exists");
        record.user
    };
    let now_ms = current_time_millis();

    let mut sessions = context.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms)
        .expect("establish user session");
    let payload = sessions.get(&session_id, now_ms).expect("read user session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("user CSRF").to_owned();
    drop(sessions);

    let cookie = sign_cookie(context, &session_id);

    (cookie, csrf)
}

/// session_payload
///
/// @description Read the live session snapshot behind a signed cookie so tests
/// can inspect server-side one-time state the redirect body never carries.
async fn session_payload(context: &FixtureConsentEndpoint, cookie: &str) -> serde_json::Map<String, serde_json::Value> {

    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    let session_id = context.signer.verify(&decoded).expect("verify fixture cookie");
    let now_ms = current_time_millis();
    let mut sessions = context.sessions.lock().await;
    sessions.get(session_id, now_ms).expect("fixture session exists")
}

/// session_secret
///
/// @description Return the pending one-time secret object, if the session
/// still holds one. This proves persistence versus the consumed list render.
async fn session_secret(context: &FixtureConsentEndpoint, cookie: &str) -> Option<serde_json::Value> {

    let payload = session_payload(context, cookie).await;
    payload.get(ONE_TIME_SECRET_KEY).cloned()
}

/// session_flash
///
/// @description Read the persistent flash keys after a redirect POST. The
/// list GET consumes them, so this must run before a list read.
async fn session_flash(context: &FixtureConsentEndpoint, cookie: &str) -> serde_json::Map<String, serde_json::Value> {

    let payload = session_payload(context, cookie).await;
    let mut flash = serde_json::Map::new();
    if let Some(success) = payload.get(FLASH_SUCCESS_KEY) {
        flash.insert(FLASH_SUCCESS_KEY.into(), success.clone());
    }
    if let Some(error) = payload.get(FLASH_ERROR_KEY) {
        flash.insert(FLASH_ERROR_KEY.into(), error.clone());
    }

    flash
}

/// seed_client
///
/// @description Insert one confidential client row owned by the supplied
/// database user, using a caller-supplied secret hash.
async fn seed_client(
    fixture: &Fixture,
    record_id: &str,
    client_id: &str,
    owner_user_id: &str,
    status: &str,
    secret_hash: &str,
) {

    let mut connection = fixture.connection().await;
    sqlx::query(
        "INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,status,created_at,updated_at)
         VALUES (?,?,?,0,?,?,?,?,'[\"https://client.example.invalid/callback\"]',
                 '[\"mcp_worker.read\"]',?,?,?)",
    )
    .bind(record_id)
    .bind(client_id)
    .bind(secret_hash)
    .bind(format!("Client {client_id}"))
    .bind(format!("principal:user:{owner_user_id}"))
    .bind(format!("profile:user:{owner_user_id}"))
    .bind(owner_user_id)
    .bind(status)
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed fixture client");
}

/// seed_client_tokens
///
/// @description Insert one live access and one live refresh token for the
/// public OAuth client ID so revoke/delete can be checked against real rows.
async fn seed_client_tokens(fixture: &Fixture, client_id: &str, owner_user_id: &str) {

    let mut connection = fixture.connection().await;
    let access_token_hash = format!("access-hash:{client_id}");
    let refresh_token_hash = format!("refresh-hash:{client_id}");
    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id,owner_user_id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES (?,?,?,?,?,?,'[\"mcp_worker.read\"]','2099-01-01T00:00:00.000Z',?)",
    )
    .bind(format!("access:{client_id}"))
    .bind(owner_user_id)
    .bind(&access_token_hash)
    .bind(client_id)
    .bind(format!("principal:user:{owner_user_id}"))
    .bind(RESOURCE)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed access token");

    sqlx::query(
        "INSERT INTO mcp_oauth_refresh_tokens
         (id,owner_user_id,token_hash,token_family_id,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES (?,?,?,?,?,?,?,'[\"mcp_worker.read\"]','2099-01-01T00:00:00.000Z',?)",
    )
    .bind(format!("refresh:{client_id}"))
    .bind(owner_user_id)
    .bind(&refresh_token_hash)
    .bind(format!("family:{client_id}"))
    .bind(client_id)
    .bind(format!("principal:user:{owner_user_id}"))
    .bind(RESOURCE)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("seed refresh token");
}

/// client_count
///
/// @description Count client rows so a rejected request can prove it inserted
/// nothing.
async fn client_count(fixture: &Fixture) -> i64 {

    let mut connection = fixture.connection().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection)
        .await
        .expect("count fixture clients");

    count
}

/// client_row
///
/// @description Read the full stored identity/state of one client plus its
/// secret hash, which is never exposed over HTTP.
async fn client_row(
    fixture: &Fixture,
    record_id: &str,
) -> Option<(String, String, Option<String>, String, String, i64, String, String)> {

    let mut connection = fixture.connection().await;
    sqlx::query_as::<_, (String, String, Option<String>, String, String, i64, String, String)>(
        "SELECT client_id,display_name,owner_user_id,principal_id,profile_id,is_public,status,client_secret_hash
         FROM mcp_oauth_clients WHERE id = ?",
    )
    .bind(record_id)
    .fetch_optional(&mut *connection)
    .await
    .expect("read fixture client")
}

/// client_row_by_public_id
///
/// @description Resolve a row from the public OAuth client identifier, which
/// is what the one-time secret exposes instead of the record ID.
async fn client_row_by_public_id(
    fixture: &Fixture,
    client_id: &str,
) -> Option<(String, String, String, i64, String, String)> {

    let mut connection = fixture.connection().await;
    sqlx::query_as::<_, (String, String, String, i64, String, String)>(
        "SELECT id,display_name,principal_id,is_public,status,client_secret_hash
         FROM mcp_oauth_clients WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(&mut *connection)
    .await
    .expect("read fixture client by public ID")
}

/// client_scopes_json
///
/// @description Read the persisted scope allowlist for one client record.
async fn client_scopes_json(fixture: &Fixture, record_id: &str) -> Vec<String> {

    let mut connection = fixture.connection().await;
    let scopes_json: String = sqlx::query_scalar(
        "SELECT allowed_scopes_json FROM mcp_oauth_clients WHERE id = ?",
    )
    .bind(record_id)
    .fetch_one(&mut *connection)
    .await
    .expect("read fixture scopes");
    serde_json::from_str::<Vec<String>>(&scopes_json).expect("parse fixture scopes")
}

/// revoked_access_count
///
/// @description Count already-revoked access tokens for one client.
async fn revoked_access_count(fixture: &Fixture, client_id: &str) -> i64 {

    let mut connection = fixture.connection().await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    )
    .bind(client_id)
    .fetch_one(&mut *connection)
    .await
    .expect("count revoked access tokens");

    count
}

/// revoked_refresh_count
///
/// @description Count already-revoked refresh tokens for one client.
async fn revoked_refresh_count(fixture: &Fixture, client_id: &str) -> i64 {

    let mut connection = fixture.connection().await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE client_id = ? AND revoked_at IS NOT NULL",
    )
    .bind(client_id)
    .fetch_one(&mut *connection)
    .await
    .expect("count revoked refresh tokens");

    count
}

/// form
///
/// @description Encode an ordered pair list as a URL-encoded form body, which
/// also supports repeated keys such as `scopes`.
fn form(pairs: &[(&str, &str)]) -> String {

    serde_urlencoded::to_string(pairs).expect("encode fixture form")
}

/// create_form
///
/// @description Baseline create form: display name, newline-separated
/// redirect URIs, zero or more repeated scope values and the CSRF token.
fn create_form(display_name: &str, redirect_uris: &str, scopes: &[&str], csrf: &str) -> String {

    let mut pairs: Vec<(&str, &str)> = vec![
        ("display_name", display_name),
        ("redirect_uris", redirect_uris),
        ("_csrf", csrf),
    ];
    for scope in scopes {
        pairs.push(("scopes", scope));
    }
    form(&pairs)
}

/// action_form
///
/// @description Lifecycle action form carrying only the CSRF token.
fn action_form(csrf: &str) -> String {

    form(&[("_csrf", csrf)])
}

/// get
///
/// @description Invoke the real account-clients router with a GET request.
async fn get(router: &Router, path: &str, cookie: Option<&str>) -> Response {

    let mut request = Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::empty()).expect("build fixture GET");
    router.clone().oneshot(request).await.expect("invoke account-clients GET")
}

/// post_form
///
/// @description Invoke the real account-clients router with a bounded
/// URL-encoded form POST.
async fn post_form(router: &Router, path: &str, body: String, cookie: Option<&str>) -> Response {

    let mut request = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, FORM_CONTENT_TYPE);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::from(body)).expect("build fixture POST");
    router.clone().oneshot(request).await.expect("invoke account-clients POST")
}

/// read_json
///
/// @description Read a bounded JSON body from a real HTTP response.
async fn read_json(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read fixture body");
    serde_json::from_slice(&bytes).expect("parse fixture JSON")
}

#[tokio::test]
async fn list_requires_a_user_session_and_returns_only_the_owner_clients() {

    let fixture = fixture().await;
    let router = fixture.router();
    seed_client(&fixture, "client_owner_a", "br_client_owner_a", OWNER_A, "active", "hash-a").await;
    seed_client(&fixture, "client_owner_b", "br_client_owner_b", OWNER_B, "active", "hash-b").await;
    let (cookie_a, _csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let anonymous = get(&router, ACCOUNT_CLIENTS_PATH, None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let response = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let body = read_json(response).await;
    let clients = body["clients"].as_array().expect("clients array");
    assert_eq!(clients.len(), 1, "only the session owner's clients may be listed");
    assert_eq!(clients[0]["id"], "client_owner_a");
    let text = body.to_string();
    assert!(!text.contains("br_client_owner_b"), "foreign public client ID leaked");
    assert!(!text.contains("client_owner_b"), "foreign record ID leaked");
}

#[tokio::test]
async fn list_returns_null_secret_without_stored_hash_and_includes_session_csrf() {

    let fixture = fixture().await;
    let router = fixture.router();
    let stored_hash = oauth_resource_service::hash_token("fixture-secret-material");
    seed_client(&fixture, "client_listed", "br_client_listed", OWNER_A, "active", &stored_hash).await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let response = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = read_json(response).await;
    assert!(body.get("secret").is_some(), "list response must carry the secret key");
    assert!(body["secret"].is_null(), "no one-time secret was pending");
    assert_eq!(body["csrfToken"].as_str(), Some(csrf_a.as_str()));
    let text = body.to_string();
    assert!(!text.contains(&stored_hash), "stored secret hash must never be listed");
    assert!(!text.contains("client_secret_hash"), "hash field name must not appear");
    assert!(body["clients"][0].get("client_secret_hash").is_none());
}

#[tokio::test]
async fn create_persists_server_derived_owner_and_shows_the_secret_exactly_once() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;
    let redirect_uris = "https://client.example.invalid/callback\nhttp://127.0.0.1:8080/callback";

    let body = create_form(" Created Client ", redirect_uris, &["mcp_worker.terminal", "unsupported.scope"], &csrf_a);
    let response = post_form(&router, ACCOUNT_CLIENTS_PATH, body, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(client_count(&fixture).await, 1);

    let secret = session_secret(&fixture.context, &cookie_a).await.expect("one-time secret stored in session");
    let client_id = secret["clientId"].as_str().expect("session secret client ID").to_owned();
    let raw_secret = secret["clientSecret"].as_str().expect("session secret value").to_owned();
    assert!(raw_secret.starts_with("br_sec_"), "{raw_secret}");
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], CREATE_SUCCESS_MESSAGE);

    let row = client_row_by_public_id(&fixture, &client_id).await.expect("created client row");
    let record_id = row.0;
    assert_eq!(row.2, "principal:user:owner-a", "principal must come from the session user");
    assert_eq!(row.3, 0, "account clients are confidential, never public");
    assert_eq!(row.4, "active");
    assert_eq!(row.5, oauth_resource_service::hash_token(&raw_secret), "only the hash is stored");

    let stored = client_row(&fixture, &record_id).await.expect("created client identity row");
    assert_eq!(stored.1, "Created Client", "display name is trimmed");
    assert_eq!(stored.2.as_deref(), Some(OWNER_A));
    assert_eq!(stored.4, "profile:user:owner-a");
    let scopes = client_scopes_json(&fixture, &record_id).await;
    assert_eq!(scopes, vec!["mcp_worker.read", "mcp_worker.terminal"]);

    let first_list = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    assert_eq!(first_list.status(), StatusCode::OK);
    let first_body = read_json(first_list).await;
    assert_eq!(first_body["secret"]["clientId"], client_id);
    assert_eq!(first_body["secret"]["clientSecret"], raw_secret);
    assert!(session_secret(&fixture.context, &cookie_a).await.is_none(), "secret is consumed once");

    let second_list = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    assert_eq!(second_list.status(), StatusCode::OK);
    let second_body = read_json(second_list).await;
    assert!(second_body["secret"].is_null(), "secret must not be shown again");
}

#[tokio::test]
async fn missing_or_wrong_csrf_is_forbidden_and_inserts_no_client() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie_a, _csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let missing = create_form("No CSRF", "https://client.example.invalid/callback", &[], "");
    let response = post_form(&router, ACCOUNT_CLIENTS_PATH, missing, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(client_count(&fixture).await, 0);

    let wrong = create_form("Wrong CSRF", "https://client.example.invalid/callback", &[], "000000000000000000000000000000000000000000000000");
    let response = post_form(&router, ACCOUNT_CLIENTS_PATH, wrong, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = read_json(response).await;
    assert_eq!(body["error"], "Invalid or missing CSRF token. Reload the page and try again.");
    assert_eq!(client_count(&fixture).await, 0);
}

#[tokio::test]
async fn submitted_identity_fields_cannot_select_another_owner_or_principal() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    // Every identity-bearing field is submitted with a foreign or reserved
    // value; the controller reads only display/redirect/scope/CSRF from the
    // form and must derive owner, principal and profile from the session user.
    let body = form(&[
        ("display_name", "Injection Attempt"),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("scopes", "mcp_worker.read"),
        ("_csrf", csrf_a.as_str()),
        ("principal_id", "principal:owner"),
        ("owner_user_id", OWNER_B),
        ("profile_id", "profile:owner-b"),
    ]);
    let response = post_form(&router, ACCOUNT_CLIENTS_PATH, body, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    assert_eq!(client_count(&fixture).await, 1);

    let secret = session_secret(&fixture.context, &cookie_a).await.expect("created secret");
    let client_id = secret["clientId"].as_str().expect("client ID").to_owned();
    let row = client_row_by_public_id(&fixture, &client_id).await.expect("created row");
    let record_id = row.0;
    assert_eq!(row.2, "principal:user:owner-a");
    let stored = client_row(&fixture, &record_id).await.expect("created identity row");
    assert_eq!(stored.2.as_deref(), Some(OWNER_A));
    assert_eq!(stored.4, "profile:user:owner-a");

    let owner_b_clients: i64 = {
        let mut connection = fixture.connection().await;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_oauth_clients WHERE owner_user_id = ?",
        )
        .bind(OWNER_B)
        .fetch_one(&mut *connection)
        .await
        .expect("count owner-b clients");
        count
    };
    assert_eq!(owner_b_clients, 0, "no client may be attributed to the submitted owner");
}

#[tokio::test]
async fn unsafe_redirect_uris_are_rejected_with_an_error_flash_and_no_row() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    for redirect_uris in [
        "http://evil.example/x",
        "https://client.example.invalid/callback#fragment",
        "https://user@client.example.invalid/callback",
    ] {
        let body = create_form("Bad Redirect", redirect_uris, &[], &csrf_a);
        let response = post_form(&router, ACCOUNT_CLIENTS_PATH, body, Some(&cookie_a)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{redirect_uris}");
        assert_eq!(response.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
        let flash = session_flash(&fixture.context, &cookie_a).await;
        assert_eq!(flash[FLASH_ERROR_KEY], INVALID_REDIRECT_MESSAGE, "{redirect_uris}");
        assert_eq!(client_count(&fixture).await, 0, "{redirect_uris}");

        // Clear the consumed flash for the next case.
        let list = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
        assert_eq!(list.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn oversized_form_body_is_rejected_without_inserting() {

    let fixture = fixture().await;
    let router = fixture.router();
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let oversized_name = "a".repeat(70_000);
    let body = form(&[
        ("display_name", oversized_name.as_str()),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("_csrf", csrf_a.as_str()),
    ]);
    assert!(body.len() > 64 * 1024, "fixture body must exceed the form limit");

    let response = post_form(&router, ACCOUNT_CLIENTS_PATH, body, Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(client_count(&fixture).await, 0);
}

#[tokio::test]
async fn rotate_replaces_the_hash_shows_the_secret_once_and_is_owner_scoped() {

    let fixture = fixture().await;
    let router = fixture.router();
    let old_secret = "synthetic-old-secret";
    let old_hash = oauth_resource_service::hash_token(old_secret);
    seed_client(&fixture, "client_rotate", "br_client_rotate", OWNER_A, "active", &old_hash).await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let response = post_form(&router, "/account/clients/client_rotate/rotate", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], ROTATE_SUCCESS_MESSAGE);

    let stored_after_rotate = client_row(&fixture, "client_rotate").await.expect("rotated row").7;
    assert_ne!(stored_after_rotate, old_hash, "stored hash must change on rotate");
    let secret = session_secret(&fixture.context, &cookie_a).await.expect("rotated one-time secret");
    assert_eq!(secret["clientId"], "br_client_rotate");
    let new_secret = secret["clientSecret"].as_str().expect("rotated secret").to_owned();
    assert!(new_secret.starts_with("br_sec_"));
    assert_eq!(stored_after_rotate, oauth_resource_service::hash_token(&new_secret));

    let list = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    assert_eq!(list.headers()[header::CACHE_CONTROL], "no-store");
    let body = read_json(list).await;
    assert_eq!(body["secret"]["clientId"], "br_client_rotate");
    assert_eq!(body["secret"]["clientSecret"], new_secret);
    let list = get(&router, ACCOUNT_CLIENTS_PATH, Some(&cookie_a)).await;
    let body = read_json(list).await;
    assert!(body["secret"].is_null());
    assert!(!body.to_string().contains(&new_secret));
    {
        let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
        let old = oauth_resource_service::authenticate_client(
            &mut connection, "br_client_rotate", Some(old_secret),
        ).await;
        assert!(matches!(old, Err(oauth_resource_service::AuthenticationError::InvalidClient)));
        let new = oauth_resource_service::authenticate_client(
            &mut connection, "br_client_rotate", Some(&new_secret),
        ).await;
        assert!(new.is_ok());
    }

    // A foreign owner acting on the same record is a uniform 404 with no write.
    let (cookie_b, csrf_b) = establish_user(&fixture.context, OWNER_B).await;
    let hash_before_foreign = client_row(&fixture, "client_rotate").await.expect("row exists").7;
    let foreign = post_form(&router, "/account/clients/client_rotate/rotate", action_form(&csrf_b), Some(&cookie_b)).await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    let body = read_json(foreign).await;
    assert_eq!(body["error"], CLIENT_NOT_FOUND_MESSAGE);
    let hash_after_foreign = client_row(&fixture, "client_rotate").await.expect("row exists").7;
    assert_eq!(stored_after_rotate, hash_after_foreign, "foreign rotate must not change the hash");
    assert_eq!(hash_before_foreign, hash_after_foreign);
    assert_eq!(client_row(&fixture, "client_rotate").await.expect("row exists").6, "active");
}

#[tokio::test]
async fn disable_enable_and_revoke_change_status_and_revoke_tokens() {

    let fixture = fixture().await;
    let router = fixture.router();
    seed_client(&fixture, "client_cycle", "br_client_cycle", OWNER_A, "active", "hash-cycle").await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let disabled = post_form(&router, "/account/clients/client_cycle/disable", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(disabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(disabled.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    assert_eq!(client_row(&fixture, "client_cycle").await.expect("client").6, "disabled");
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], DISABLE_SUCCESS_MESSAGE);

    let enabled = post_form(&router, "/account/clients/client_cycle/enable", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(enabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(client_row(&fixture, "client_cycle").await.expect("client").6, "active");
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], ENABLE_SUCCESS_MESSAGE);

    seed_client_tokens(&fixture, "br_client_cycle", OWNER_A).await;
    assert_eq!(revoked_access_count(&fixture, "br_client_cycle").await, 0);
    assert_eq!(revoked_refresh_count(&fixture, "br_client_cycle").await, 0);

    let revoked = post_form(&router, "/account/clients/client_cycle/revoke", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(revoked.status(), StatusCode::SEE_OTHER);
    assert_eq!(revoked.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    assert_eq!(client_row(&fixture, "client_cycle").await.expect("client").6, "revoked");
    assert_eq!(revoked_access_count(&fixture, "br_client_cycle").await, 1);
    assert_eq!(revoked_refresh_count(&fixture, "br_client_cycle").await, 1);
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], REVOKE_SUCCESS_MESSAGE);
}

#[tokio::test]
async fn delete_removes_the_owner_row_and_revokes_tokens_but_rejects_foreign_owner() {

    let fixture = fixture().await;
    let router = fixture.router();
    seed_client(&fixture, "client_delete", "br_client_delete", OWNER_A, "active", "hash-delete").await;
    seed_client_tokens(&fixture, "br_client_delete", OWNER_A).await;
    seed_client(&fixture, "client_foreign", "br_client_foreign", OWNER_A, "active", "hash-foreign").await;
    seed_client_tokens(&fixture, "br_client_foreign", OWNER_A).await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;
    let (cookie_b, csrf_b) = establish_user(&fixture.context, OWNER_B).await;

    let deleted = post_form(&router, "/account/clients/client_delete/delete", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert_eq!(deleted.headers()[header::LOCATION], ACCOUNT_CLIENTS_PATH);
    let flash = session_flash(&fixture.context, &cookie_a).await;
    assert_eq!(flash[FLASH_SUCCESS_KEY], DELETE_SUCCESS_MESSAGE);
    assert!(client_row(&fixture, "client_delete").await.is_none(), "client row must be gone");
    assert_eq!(revoked_access_count(&fixture, "br_client_delete").await, 1);
    assert_eq!(revoked_refresh_count(&fixture, "br_client_delete").await, 1);

    let foreign = post_form(&router, "/account/clients/client_foreign/delete", action_form(&csrf_b), Some(&cookie_b)).await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert!(client_row(&fixture, "client_foreign").await.is_some(), "foreign row must remain");
    assert_eq!(revoked_access_count(&fixture, "br_client_foreign").await, 0);
    assert_eq!(revoked_refresh_count(&fixture, "br_client_foreign").await, 0);
}

#[tokio::test]
async fn unknown_action_is_not_found_and_leaves_the_client_unchanged() {

    let fixture = fixture().await;
    let router = fixture.router();
    seed_client(&fixture, "client_bogus", "br_client_bogus", OWNER_A, "active", "hash-bogus").await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    let response = post_form(&router, "/account/clients/client_bogus/bogus", action_form(&csrf_a), Some(&cookie_a)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = read_json(response).await;
    assert_eq!(body["error"], UNKNOWN_ACTION_MESSAGE);

    let row = client_row(&fixture, "client_bogus").await.expect("row still exists");
    assert_eq!(row.6, "active");
    assert_eq!(row.7, "hash-bogus");
}

#[tokio::test]
async fn every_action_is_not_found_for_a_foreign_owner_and_mutates_nothing() {

    let fixture = fixture().await;
    let router = fixture.router();
    seed_client(&fixture, "client_other", "br_client_other", OWNER_B, "active", "hash-other").await;
    seed_client_tokens(&fixture, "br_client_other", OWNER_B).await;
    let (cookie_a, csrf_a) = establish_user(&fixture.context, OWNER_A).await;

    for action in ["rotate", "enable", "disable", "revoke", "delete"] {
        let path = format!("/account/clients/client_other/{action}");
        let response = post_form(&router, &path, action_form(&csrf_a), Some(&cookie_a)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{action}");
        let body = read_json(response).await;
        assert_eq!(body["error"], CLIENT_NOT_FOUND_MESSAGE, "{action}");

        let row = client_row(&fixture, "client_other").await.expect("foreign row remains");
        assert_eq!(row.2.as_deref(), Some(OWNER_B), "{action}");
        assert_eq!(row.6, "active", "{action}");
        assert_eq!(row.7, "hash-other", "{action}");
        assert_eq!(revoked_access_count(&fixture, "br_client_other").await, 0, "{action}");
        assert_eq!(revoked_refresh_count(&fixture, "br_client_other").await, 0, "{action}");
    }
}
