//! Authenticated positive mutation flows through the one canonical fixture
//! entry (`app::gateway_router::canonical_fixture_router`).
//!
//! `canonical_gateway_integration.rs` proves the canonical router mounts every
//! slice and refuses anonymous callers. This suite is the complementary
//! evidence the independent review recorded as missing: a real authenticated
//! caller drives each mutating slice through that same shared composition, and
//! each case asserts the persisted database state rather than only the HTTP
//! status. Every request is a copy-built negative control where a write could
//! otherwise be inferred, so a passing 2xx alone cannot satisfy a case.
//!
//! Only synthetic in-memory rows, synthetic passwords, a disposable Worker
//! key pair and loopback transport are used. Nothing here is production
//! wiring, a real credential or a live Worker.

#[path = "fixtures/mcp_response.rs"]
mod mcp_response;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt, poll};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::oauth_resource_service;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::password_service;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::worker_controller::WorkerEndpoint;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const BINDING_SECRET: &str = "synthetic-mutation-binding-key";
const SIGNING_SECRET: &str = "synthetic-mutation-signing-key";
const ISSUER: &str = "https://example.invalid";
const RESOURCE: &str = "https://example.invalid/mcp";
const CODE_TTL_SECONDS: i64 = 300;
const OWNER_ID: &str = "owner-a";
const OWNER_USERNAME: &str = "fixture-owner";
const OWNER_LOGIN_PASSWORD: &str = "synthetic-owner-password";
const OTHER_OWNER_ID: &str = "owner-b";
const WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_WORKER_ID: &str = "22222222-2222-4222-8222-222222222222";
const ADMIN_WORKER_ID: &str = "33333333-3333-4333-8333-333333333333";
const OTHER_PROFILE_ID: &str = "55555555-5555-4555-8555-555555555555";
const REDIRECT_URI: &str = "https://client.example.invalid/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const NEW_PASSWORD: &str = "gateway-new-password-456";
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const JSON_MEDIA_TYPE: &str = "application/json";

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const LIST_TOOLS: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;

struct Gateway {
    router: Router,
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
    worker: Arc<WorkerEndpoint>,
}

/// fixture_worker_key
///
/// @description The disposable Ed25519 public key used to sign the loopback
/// Worker socket and seeded in the same database row. Synthetic seed only.
fn fixture_worker_key() -> (String, Ed25519KeyPair) {

    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8; 32]).expect("fixture key");
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(spki),
    );

    (pem, key)
}

/// gateway
///
/// @description Build one canonical gateway over a migrated disposable
/// in-memory database with two owners, one personal Worker per owner and one
/// unowned legacy Worker. Only synthetic rows and one synthetic password.
async fn gateway() -> Gateway {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    let owner_password_hash = password_service::hash_new_password(OWNER_LOGIN_PASSWORD)
        .await.expect("hash synthetic login password");
    for (user_id, username, password_hash) in [
        (OWNER_ID, OWNER_USERNAME, owner_password_hash.as_str()),
        (OTHER_OWNER_ID, "fixture-other", "synthetic"),
    ] {
        sqlx::query(
            "INSERT INTO users
             (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
             VALUES (?,?,?,'user','active',?,?,1,'2026-12-04','2026-12-04')",
        )
        .bind(user_id)
        .bind(username)
        .bind(password_hash)
        .bind(format!("principal:user:{user_id}"))
        .bind(format!("profile:user:{user_id}"))
        .execute(&mut connection).await.expect("seed fixture user");
    }

    let (public_key, _key) = fixture_worker_key();
    for (worker_id, name, owner, execution_mode) in [
        (WORKER_ID, "Owner Worker", Some(OWNER_ID), "personal"),
        (OTHER_WORKER_ID, "Other Worker", Some(OTHER_OWNER_ID), "personal"),
        (ADMIN_WORKER_ID, "Legacy Worker", None, "legacy"),
    ] {
        sqlx::query(
            "INSERT INTO workers
             (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
             VALUES (?,?,?,'[\"workspace.exec\"]',?,?,1,'offline','2026-12-04','2026-12-04')",
        )
        .bind(worker_id)
        .bind(name)
        .bind(&public_key)
        .bind(owner)
        .bind(execution_mode)
        .execute(&mut connection).await.expect("seed fixture worker");
    }

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let signer = SessionSigner::new(SIGNING_SECRET).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker,
        MemorySessionStore::new(None),
        signer,
        ISSUER.to_owned(),
        CODE_TTL_SECONDS,
    ));
    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let router = app::gateway_router::canonical_fixture_router(
        shared.clone(), admin.clone(), worker.clone(),
    ).expect("canonical gateway");

    Gateway { router, shared, admin, worker }
}

fn now_ms() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn send(
    router: &Router,
    method: Method,
    path: &str,
    headers: Vec<(&'static str, String)>,
    body: Option<(&'static str, String)>,
) -> Response {

    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    if let Some((content_type, _)) = body.as_ref() {
        builder = builder.header(header::CONTENT_TYPE, *content_type);
    }
    let payload = body.map(|(_, value)| Body::from(value)).unwrap_or_else(Body::empty);
    let request = builder.body(payload).expect("build fixture request");
    router.clone().oneshot(with_peer(request)).await.expect("invoke gateway")
}

async fn json_body(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.expect("read JSON body");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

fn form(pairs: &[(&str, &str)]) -> String {

    serde_urlencoded::to_string(pairs).expect("encode fixture form")
}

fn cookie_pair(set_cookie: &str) -> String {

    set_cookie.split(';').next().expect("cookie pair").to_owned()
}

fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

fn session_id_of(gateway: &Gateway, cookie: &str) -> String {

    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_encoding::percent_decode_str(encoded)
        .decode_utf8().expect("decode fixture cookie");
    gateway.shared.signer.verify(&decoded)
        .expect("verify fixture session").to_owned()
}

/// admin_cookie
///
/// @description Establish one real admin session through the same
/// `AdminIdentity` generation the gateway was built with.
async fn admin_cookie(gateway: &Gateway) -> (String, String) {

    let verified = gateway.admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("admin proof");
    let now_ms = now_ms();
    let mut sessions = gateway.shared.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms).expect("admin payload");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("admin csrf").to_owned();
    drop(sessions);
    let cookie = sign_cookie(&gateway.shared, &session_id);

    (cookie, csrf)
}

/// user_cookie
///
/// @description Establish the browser session fixture for one seeded owner.
async fn user_cookie(gateway: &Gateway, user_id: &str) -> (String, String) {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let user = user_repository::find_by_id(&mut connection, user_id)
        .await.expect("read fixture user")
        .expect("fixture user exists").user;
    drop(connection);
    let now_ms = now_ms();
    let mut sessions = gateway.shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms)
        .expect("establish user session");
    let payload = sessions.get(&session_id, now_ms).expect("user payload");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("user csrf").to_owned();
    drop(sessions);
    let cookie = sign_cookie(&gateway.shared, &session_id);

    (cookie, csrf)
}

/// login_owner
///
/// @description Drive the real `GET /login` -> `POST /login` password flow
/// through the canonical entry, returning the fresh signed session cookie and
/// its server-side CSRF token.
async fn login_owner(gateway: &Gateway) -> (String, String) {

    let response = send(&gateway.router, Method::GET, "/login", Vec::new(), None).await;
    assert_eq!(response.status(), StatusCode::OK, "GET /login must mint an anonymous session");
    let set_cookie = response.headers()[header::SET_COOKIE].to_str()
        .expect("anonymous session cookie").to_owned();
    let anonymous_cookie = cookie_pair(&set_cookie);
    let body = json_body(response).await;
    let anonymous_csrf = body["csrfToken"].as_str().expect("login csrf").to_owned();

    let body = form(&[
        ("username", OWNER_USERNAME),
        ("password", OWNER_LOGIN_PASSWORD),
        ("_csrf", &anonymous_csrf),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/login",
        vec![("cookie", anonymous_cookie)],
        Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FOUND, "real password login must redirect");
    let set_cookie = response.headers()[header::SET_COOKIE].to_str()
        .expect("fresh session cookie").to_owned();
    let fresh_cookie = cookie_pair(&set_cookie);
    let csrf = csrf_for(gateway, &fresh_cookie).await;

    (fresh_cookie, csrf)
}

async fn csrf_for(gateway: &Gateway, cookie: &str) -> String {

    let session_id = session_id_of(gateway, cookie);
    let mut sessions = gateway.shared.sessions.lock().await;
    let payload = sessions.get(&session_id, now_ms()).expect("fixture session exists");
    payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("fixture csrf").to_owned()
}

async fn session_flash(gateway: &Gateway, cookie: &str) -> serde_json::Map<String, serde_json::Value> {

    let session_id = session_id_of(gateway, cookie);
    let mut sessions = gateway.shared.sessions.lock().await;
    let payload = sessions.get(&session_id, now_ms()).expect("fixture session exists");
    let mut flash = serde_json::Map::new();
    if let Some(success) = payload.get("flashSuccess") {
        flash.insert("flashSuccess".into(), success.clone());
    }
    if let Some(error) = payload.get("flashError") {
        flash.insert("flashError".into(), error.clone());
    }

    flash
}

async fn session_exists(gateway: &Gateway, cookie: &str) -> bool {

    let session_id = session_id_of(gateway, cookie);
    let mut sessions = gateway.shared.sessions.lock().await;

    sessions.get(&session_id, now_ms()).is_some()
}

async fn worker_state(gateway: &Gateway, worker_id: &str) -> Option<(i64, String)> {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_as::<_, (i64, String)>("SELECT enabled,status FROM workers WHERE id=?")
        .bind(worker_id)
        .fetch_optional(&mut *connection).await.expect("read fixture worker")
}

async fn profile_count(gateway: &Gateway) -> i64 {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut *connection).await.expect("count fixture profiles");

    count
}

async fn profile_id_by_name(gateway: &Gateway, name: &str) -> Option<String> {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_scalar::<_, String>("SELECT id FROM worker_profiles WHERE name=?")
        .bind(name)
        .fetch_optional(&mut *connection).await.expect("read fixture profile")
}

async fn seed_profile(gateway: &Gateway, profile_id: &str, name: &str, worker_id: &str) {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query(
        "INSERT INTO worker_profiles
         (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
         VALUES (?,?,NULL,?,'',1,'2026-12-04','2026-12-04')",
    )
    .bind(profile_id)
    .bind(name)
    .bind(worker_id)
    .execute(&mut *connection).await.expect("seed fixture profile");
}

async fn user_state(gateway: &Gateway, user_id: &str) -> Option<(Option<String>, Option<String>, i64, String)> {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_as::<_, (Option<String>, Option<String>, i64, String)>(
        "SELECT display_name,email,session_version,password_hash FROM users WHERE id=?",
    )
    .bind(user_id)
    .fetch_optional(&mut *connection).await.expect("read fixture user")
}

async fn client_count(gateway: &Gateway) -> i64 {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection).await.expect("count fixture clients");

    count
}

async fn client_state(gateway: &Gateway, client_id: &str) -> Option<(String, i64, Option<String>)> {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_as::<_, (String, i64, Option<String>)>(
        "SELECT status,is_public,owner_user_id FROM mcp_oauth_clients WHERE client_id=?",
    )
    .bind(client_id)
    .fetch_optional(&mut *connection).await.expect("read fixture client")
}

async fn setting(gateway: &Gateway, key: &str) -> Option<String> {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key=?")
        .bind(key)
        .fetch_optional(&mut *connection).await.expect("read fixture setting")
}

async fn revoked_access_tokens(gateway: &Gateway, raw_token: &str) -> i64 {

    let token_hash = oauth_resource_service::hash_token(raw_token);
    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_oauth_access_tokens WHERE token_hash=? AND revoked_at IS NOT NULL",
    )
    .bind(token_hash)
    .fetch_one(&mut *connection).await.expect("count revoked tokens");

    count
}

async fn audit_count(gateway: &Gateway) -> i64 {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit")
        .fetch_one(&mut *connection).await.expect("count audit rows");

    count
}

/// serve
///
/// @description Serve the canonical router on a loopback socket so the real
/// Worker WebSocket upgrade can register a live generation in the same shared
/// transport state the oneshot HTTP requests use.
async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve canonical gateway socket");
    });
    let endpoint = format!("ws://{address}/worker/v1/connect");

    (endpoint, server)
}

fn signed_upgrade(endpoint: &str, worker_id: &str, nonce: &str) -> Request<()> {

    let (_, key) = fixture_worker_key();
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

async fn connect_socket(
    endpoint: &str,
    worker_id: &str,
    nonce: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {

    let (mut socket, _) = tokio_tungstenite::connect_async(signed_upgrade(endpoint, worker_id, nonce))
        .await.expect("signed fixture connection");
    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded connect").expect("connect frame").expect("valid frame");
    let text = message.into_text().expect("text frame");
    let value: serde_json::Value = serde_json::from_str(&text).expect("connect JSON");
    assert_eq!(value["type"], "connected");

    socket
}

async fn register_public_client(router: &Router, client_name: &str) -> String {

    let metadata = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": [REDIRECT_URI],
        "scope": "mcp_worker.read offline_access",
        "token_endpoint_auth_method": "none",
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
    }).to_string();
    let response = send(
        router, Method::POST, "/oauth/register", Vec::new(),
        Some((JSON_MEDIA_TYPE, metadata)),
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED, "public registration must succeed");
    let body = json_body(response).await;
    let client_id = body["client_id"].as_str().expect("registered client id").to_owned();
    assert!(client_id.starts_with("br_public_"), "public client id prefix");

    client_id
}

async fn authorize_code(router: &Router, cookie: &str, csrf: &str, client_id: &str) -> String {

    let body = form(&[
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("resource", RESOURCE),
        ("scope", "mcp_worker.read offline_access"),
        ("state", "mutation-state"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("action", "allow"),
        ("_csrf", csrf),
    ]);
    let response = send(
        router, Method::POST, "/oauth/authorize",
        vec![("cookie", cookie.to_owned())],
        Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FOUND, "consent must redirect with a code");
    let location = response.headers()[header::LOCATION].to_str().expect("consent location");
    let target = url::Url::parse(location).expect("parse consent redirect");
    let mut code = None;
    let mut state = None;
    let mut issuer = None;
    for (key, value) in target.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "iss" => issuer = Some(value.into_owned()),
            _ => {}
        }
    }
    assert_eq!(state.as_deref(), Some("mutation-state"), "state must be preserved");
    assert_eq!(issuer.as_deref(), Some(ISSUER), "issuer must be the canonical one");
    code.expect("consent redirect carries a code")
}

async fn exchange_code(router: &Router, client_id: &str, code: &str) -> String {

    let body = form(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", code),
        ("redirect_uri", REDIRECT_URI),
        ("resource", RESOURCE),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let response = send(
        router, Method::POST, "/oauth/token", Vec::new(),
        Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::OK, "code exchange must issue a token");
    let body = json_body(response).await;
    let access_token = body["access_token"].as_str().expect("issued access token").to_owned();
    assert!(access_token.starts_with("br_at_"), "real issuance prefix");

    access_token
}

async fn mcp_sse_body(response: Response) -> serde_json::Value {

    let media = response.headers()[header::CONTENT_TYPE].to_str().expect("content type").to_owned();
    assert!(media.starts_with("text/event-stream"));
    let bytes = to_bytes(response.into_body(),1024*1024).await.expect("bounded SSE");
    mcp_response::decode_response(&media,&bytes)
}

async fn send_mcp(router: &Router, token: Option<&str>, body: &str) -> Response {

    let mut headers = vec![
        ("host", "example.invalid".to_owned()),
        ("accept", "application/json, text/event-stream".to_owned()),
        ("mcp-protocol-version", "2025-03-26".to_owned()),
    ];
    if let Some(token) = token {
        headers.push(("authorization", format!("Bearer {token}")));
    }
    send(
        router, Method::POST, "/mcp", headers,
        Some((JSON_MEDIA_TYPE, body.to_owned())),
    ).await
}

#[tokio::test]
async fn account_worker_disable_persists_through_the_canonical_entry() {

    let gateway = gateway().await;

    // Negative control: a foreign owner's current session names this Worker.
    // The owner predicate lives in the write query, so this must not write.
    let (other_cookie, other_csrf) = user_cookie(&gateway, OTHER_OWNER_ID).await;
    let body = form(&[("_csrf", &other_csrf)]);
    let path = format!("/account/workers/{WORKER_ID}/disable");
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", other_cookie)], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(worker_state(&gateway, WORKER_ID).await, Some((1, "offline".to_owned())));

    // Real password login through the canonical entry, then the positive flow.
    let (cookie, _) = login_owner(&gateway).await;
    let csrf = csrf_for(&gateway, &cookie).await;

    // Negative control: the same authenticated request with the CSRF token
    // removed must be rejected before any write.
    let body = form(&[]);
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(worker_state(&gateway, WORKER_ID).await, Some((1, "offline".to_owned())));

    let body = form(&[("_csrf", &csrf)]);
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/workers");
    assert_eq!(worker_state(&gateway, WORKER_ID).await, Some((0, "offline".to_owned())));

    let flash = session_flash(&gateway, &cookie).await;
    assert_eq!(flash["flashSuccess"], "Worker disabled.");
}

#[tokio::test]
async fn admin_worker_disable_on_unowned_legacy_worker_persists() {

    let gateway = gateway().await;
    let (admin_cookie_value, admin_csrf) = admin_cookie(&gateway).await;
    let (user_cookie_value, user_csrf) = user_cookie(&gateway, OWNER_ID).await;
    let path = format!("/admin/workers/{ADMIN_WORKER_ID}/disable");

    // Negative control: a plain database-user session must not reach the admin
    // surface, and the unowned Worker must remain enabled.
    let body = form(&[("_csrf", &user_csrf)]);
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", user_cookie_value)], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(worker_state(&gateway, ADMIN_WORKER_ID).await, Some((1, "offline".to_owned())));

    // Negative control: a current admin request without CSRF must not write.
    let body = form(&[]);
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", admin_cookie_value.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(worker_state(&gateway, ADMIN_WORKER_ID).await, Some((1, "offline".to_owned())));

    let body = form(&[("_csrf", &admin_csrf)]);
    let response = send(
        &gateway.router, Method::POST, &path,
        vec![("cookie", admin_cookie_value.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/workers");
    assert_eq!(worker_state(&gateway, ADMIN_WORKER_ID).await, Some((0, "offline".to_owned())));

    let flash = session_flash(&gateway, &admin_cookie_value).await;
    assert_eq!(flash["flashSuccess"], "Worker disabled.");
}

#[tokio::test]
async fn profile_create_and_delete_persist_through_the_canonical_entry() {

    let gateway = gateway().await;
    let (endpoint, server) = serve(gateway.router.clone()).await;
    let mut socket = connect_socket(&endpoint, WORKER_ID, "mutation-profile-online").await;
    assert!(gateway.worker.worker_online(WORKER_ID).await, "live generation registered");

    // Seed a foreign profile so the delete negative control has a real row.
    seed_profile(&gateway, OTHER_PROFILE_ID, "Foreign Target", OTHER_WORKER_ID).await;
    assert_eq!(profile_count(&gateway).await, 1);

    let (cookie, _) = user_cookie(&gateway, OWNER_ID).await;
    let csrf = csrf_for(&gateway, &cookie).await;

    // Negative control: the bounded form with a wrong CSRF token must not
    // create a profile even though the Worker is online.
    let body = form(&[
        ("worker_id", WORKER_ID),
        ("name", "Gateway Target"),
        ("description", "synthetic"),
        ("enabled", "true"),
        ("_csrf", "wrong-csrf-token"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/workers/profiles",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(profile_count(&gateway).await, 1);

    let body = form(&[
        ("worker_id", WORKER_ID),
        ("name", "Gateway Target"),
        ("description", "synthetic"),
        ("enabled", "true"),
        ("_csrf", &csrf),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/workers/profiles",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/workers");
    assert_eq!(profile_count(&gateway).await, 2, "the created profile must persist once");
    let created_id = profile_id_by_name(&gateway, "Gateway Target").await
        .expect("created profile row");

    // Negative control: deleting another owner's profile must be a uniform 404
    // and must leave both rows intact.
    let foreign_path = format!("/account/workers/profiles/{OTHER_PROFILE_ID}/delete");
    let body = form(&[("_csrf", &csrf)]);
    let response = send(
        &gateway.router, Method::POST, &foreign_path,
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(profile_count(&gateway).await, 2);

    let own_path = format!("/account/workers/profiles/{created_id}/delete");
    let body = form(&[("_csrf", &csrf)]);
    let response = send(
        &gateway.router, Method::POST, &own_path,
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/workers");
    assert_eq!(profile_count(&gateway).await, 1, "only the foreign profile remains");
    assert!(profile_id_by_name(&gateway, "Gateway Target").await.is_none());

    let _ = socket.send(Message::Close(None)).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn admin_client_create_and_disable_persist_through_the_canonical_entry() {

    let gateway = gateway().await;
    let (admin_cookie_value, admin_csrf) = admin_cookie(&gateway).await;
    let (user_cookie_value, user_csrf) = user_cookie(&gateway, OWNER_ID).await;

    let create_body = |csrf: &str| form(&[
        ("_csrf", csrf),
        ("display_name", "Gateway Admin Client"),
        ("redirect_uris", "https://admin-client.example.invalid/callback"),
        ("scopes", "mcp_worker.read"),
    ]);
    // Negative control: a user session cannot create an admin client.
    let body = create_body(&user_csrf);
    let response = send(
        &gateway.router, Method::POST, "/admin/clients",
        vec![("cookie", user_cookie_value)], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(client_count(&gateway).await, 0);

    let body = create_body(&admin_csrf);
    let response = send(
        &gateway.router, Method::POST, "/admin/clients",
        vec![("cookie", admin_cookie_value.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = json_body(response).await;
    let client_secret = created["client_secret"].as_str().expect("one-time client secret");
    assert!(client_secret.starts_with("br_sec_"), "confidential secret prefix");
    let client_id = created["client"]["client_id"].as_str().expect("created client id").to_owned();
    let record_id = created["client"]["id"].as_str().expect("created record id").to_owned();
    assert_eq!(client_count(&gateway).await, 1);
    assert_eq!(
        client_state(&gateway, &client_id).await,
        Some(("active".to_owned(), 0, None)),
    );

    let action_path = format!("/admin/clients/{record_id}/disable");
    // Negative control: a mutated copy with a wrong CSRF token must not change
    // the stored status.
    let body = form(&[("_csrf", "wrong-csrf-token")]);
    let response = send(
        &gateway.router, Method::POST, &action_path,
        vec![("cookie", admin_cookie_value.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        client_state(&gateway, &client_id).await,
        Some(("active".to_owned(), 0, None)),
    );

    let body = form(&[("_csrf", &admin_csrf)]);
    let response = send(
        &gateway.router, Method::POST, &action_path,
        vec![("cookie", admin_cookie_value.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::OK);
    let outcome = json_body(response).await;
    assert_eq!(outcome["action"], "disable");
    assert_eq!(outcome["client"]["status"], "disabled");
    assert_eq!(
        client_state(&gateway, &client_id).await,
        Some(("disabled".to_owned(), 0, None)),
    );
}

#[tokio::test]
async fn mcp_settings_save_persists_through_the_canonical_entry() {

    let gateway = gateway().await;
    let (cookie, csrf) = admin_cookie(&gateway).await;

    let body = form(&[
        ("_csrf", &csrf),
        ("enabled", "false"),
        ("public_base_url", "https://gateway.example.invalid/"),
        ("access_token_ttl_seconds", "120"),
        ("refresh_token_ttl_seconds", "7200"),
        ("auth_code_ttl_seconds", "600"),
        ("rate_limit_per_minute", "45"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/admin/settings/mcp",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/admin/settings/mcp");
    assert_eq!(setting(&gateway, "mcp.enabled").await.as_deref(), Some("false"));
    assert_eq!(
        setting(&gateway, "mcp.public_base_url").await.as_deref(),
        Some("https://gateway.example.invalid"),
    );
    assert_eq!(setting(&gateway, "mcp.access_token_ttl_seconds").await.as_deref(), Some("120"));
    assert_eq!(setting(&gateway, "mcp.refresh_token_ttl_seconds").await.as_deref(), Some("7200"));
    assert_eq!(setting(&gateway, "mcp.auth_code_ttl_seconds").await.as_deref(), Some("600"));
    assert_eq!(setting(&gateway, "mcp.rate_limit_per_minute").await.as_deref(), Some("45"));

    // Negative control: the same save with a wrong CSRF token must not flip
    // the stored policy value.
    let body = form(&[
        ("_csrf", "wrong-csrf-token"),
        ("enabled", "true"),
        ("public_base_url", "https://gateway.example.invalid"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/admin/settings/mcp",
        vec![("cookie", cookie)], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(setting(&gateway, "mcp.enabled").await.as_deref(), Some("false"));
}

#[tokio::test]
async fn account_profile_and_password_changes_persist_through_the_canonical_entry() {

    let gateway = gateway().await;
    let (cookie, csrf) = user_cookie(&gateway, OWNER_ID).await;

    // Negative control: a mutated copy with a wrong CSRF token must not write.
    let body = form(&[
        ("display_name", "Hacked Name"),
        ("email", "hacked@example.invalid"),
        ("_csrf", "wrong-csrf-token"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/profile",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Negative control: no session cookie at all.
    let body = form(&[
        ("display_name", "Hacked Name"),
        ("email", "hacked@example.invalid"),
        ("_csrf", &csrf),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/profile",
        Vec::new(), Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let before = user_state(&gateway, OWNER_ID).await.expect("fixture user exists");
    assert_eq!(before.0, None, "seeded user has no display name");
    assert_eq!(before.1, None, "seeded user has no email");
    assert_eq!(before.2, 1);

    let body = form(&[
        ("display_name", "Gateway Owner"),
        ("email", "gateway-owner@example.invalid"),
        ("_csrf", &csrf),
        ("return_to", "/account/clients"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/profile",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");
    let updated = user_state(&gateway, OWNER_ID).await.expect("fixture user exists");
    assert_eq!(updated.0.as_deref(), Some("Gateway Owner"));
    assert_eq!(updated.1.as_deref(), Some("gateway-owner@example.invalid"));
    assert_eq!(updated.2, 1, "a profile update does not bump the session version");

    let body = form(&[
        ("password", NEW_PASSWORD),
        ("_csrf", &csrf),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/password",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/login");
    let set_cookie = response.headers()[header::SET_COOKIE].to_str().expect("clear cookie");
    assert!(set_cookie.starts_with("mcp_worker.sid=;"), "password change clears the cookie");
    assert!(set_cookie.contains("Max-Age=0"));

    let after = user_state(&gateway, OWNER_ID).await.expect("fixture user exists");
    assert_eq!(after.2, 2, "password change bumps the session version");
    assert_ne!(after.3, before.3, "stored password hash changed");
    let verified = password_service::verify_legacy_password(NEW_PASSWORD, &after.3)
        .await.expect("verify new password");
    assert!(verified);
    assert!(!session_exists(&gateway, &cookie).await, "old session destroyed");

    // The old cookie cannot replay the profile action after the change.
    let body = form(&[
        ("display_name", "Replay"),
        ("email", "replay@example.invalid"),
        ("_csrf", &csrf),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/profile",
        vec![("cookie", cookie)], Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oauth_consent_expiring_while_waiting_for_database_issues_no_code() {

    let gateway = gateway().await;
    let client_id = register_public_client(&gateway.router, "Expiry fixture").await;
    let (cookie, csrf) = user_cookie(&gateway, OWNER_ID).await;
    let session_id = session_id_of(&gateway, &cookie);
    let body = form(&[
        ("client_id", client_id.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("resource", RESOURCE),
        ("scope", "mcp_worker.read offline_access"),
        ("state", "mutation-state"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("action", "allow"),
        ("_csrf", csrf.as_str()),
    ]);
    let expires_at = {
        const SHORT_TTL_MS: i64 = 250;
        let mut sessions = gateway.shared.sessions.lock().await;
        let now = now_ms();
        let payload = sessions.get(&session_id, now).expect("live session");
        sessions.set(&session_id, &payload, now, Some(SHORT_TTL_MS))
            .expect("shorten fixture session");

        now + SHORT_TTL_MS
    };
    let database_guard = gateway.shared.database.connection().expect("fixture DB").lock().await;
    let mut handler = Box::pin(send(
        &gateway.router, Method::POST, "/oauth/authorize",
        vec![("cookie", cookie)], Some((FORM_MEDIA_TYPE, body)),
    ));
    assert!(poll!(&mut handler).is_pending(), "consent waits for DB");
    assert!(gateway.shared.sessions.try_lock().is_err(), "consent holds session lock");
    tokio::time::timeout(Duration::from_secs(5), async {
        while now_ms() < expires_at {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.expect("session expires");
    drop(database_guard);

    let response = tokio::time::timeout(Duration::from_secs(5), handler)
        .await.expect("consent completes");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::LOCATION).is_none(), "no code redirect");
    let mut connection = gateway.shared.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut *connection).await.expect("count codes");
    assert_eq!(count, 0, "expired session cannot issue a code");
}

#[tokio::test]
async fn admin_login_expiring_while_waiting_for_database_issues_no_session() {

    let gateway = gateway().await;
    let response = send(&gateway.router, Method::GET, "/login", Vec::new(), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_pair(response.headers()[header::SET_COOKIE].to_str().expect("login cookie"));
    let csrf = json_body(response).await["csrfToken"].as_str().expect("login csrf").to_owned();
    let body = form(&[
        ("username", ADMIN_USERNAME), ("password", ADMIN_PASSWORD), ("_csrf", &csrf),
    ]);
    let expires_at = shorten_browser_session(&gateway, &cookie, false).await;
    let database_guard = gateway.shared.database.connection().expect("fixture DB").lock().await;
    let mut handler = Box::pin(send(
        &gateway.router, Method::POST, "/login",
        vec![("cookie", cookie.clone())], Some((FORM_MEDIA_TYPE, body)),
    ));
    assert!(poll!(&mut handler).is_pending(), "login waits for DB");
    assert!(gateway.shared.sessions.try_lock().is_err(), "login holds session lock");
    wait_for_browser_expiry(expires_at).await;
    drop(database_guard);

    let response = tokio::time::timeout(Duration::from_secs(5), handler)
        .await.expect("login completes");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::SET_COOKIE).is_none(), "no authenticated cookie");
    assert!(!session_exists(&gateway, &cookie).await, "old session remains expired");
}

#[tokio::test]
async fn ui_state_expiring_while_waiting_for_database_returns_no_private_data_or_flash() {

    let gateway = gateway().await;
    let (cookie, _) = admin_cookie(&gateway).await;
    let expires_at = shorten_browser_session(&gateway, &cookie, true).await;
    let database_guard = gateway.shared.database.connection().expect("fixture DB").lock().await;
    let mut handler = Box::pin(send(
        &gateway.router, Method::GET, "/api/ui/state?view=%2Fadmin%2Fusers",
        vec![("cookie", cookie.clone())], None,
    ));
    assert!(poll!(&mut handler).is_pending(), "UI state waits for DB");
    assert!(gateway.shared.sessions.try_lock().is_err(), "UI state holds session lock");
    wait_for_browser_expiry(expires_at).await;
    drop(database_guard);

    let response = tokio::time::timeout(Duration::from_secs(5), handler)
        .await.expect("UI state completes");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let body = json_body(response).await;
    assert!(body.get("data").is_none());
    assert!(body.get("flash").is_none());
    assert!(!session_exists(&gateway, &cookie).await, "flash cannot revive expired session");
}

/// shorten_browser_session
///
/// @description Set a short wall-clock TTL for a synthetic browser session.
async fn shorten_browser_session(gateway: &Gateway, cookie: &str, flash: bool) -> i64 {

    const SHORT_TTL_MS: i64 = 250;
    let id = session_id_of(gateway, cookie);
    let mut sessions = gateway.shared.sessions.lock().await;
    let now = now_ms();
    let mut payload = sessions.get(&id, now).expect("live session");
    if flash {
        payload.insert("flashSuccess".into(), serde_json::json!("fixture flash"));
    }
    sessions.set(&id, &payload, now, Some(SHORT_TTL_MS)).expect("shorten fixture session");

    now + SHORT_TTL_MS
}

/// wait_for_browser_expiry
///
/// @description Wait for actual wall-clock expiry after observing the held lock.
async fn wait_for_browser_expiry(expires_at: i64) {

    tokio::time::timeout(Duration::from_secs(5), async {
        while now_ms() < expires_at {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.expect("session expires");
}

#[tokio::test]
async fn oauth_issue_mcp_and_revoke_work_through_the_canonical_entry() {

    let gateway = gateway().await;

    let client_id = register_public_client(&gateway.router, "Mutation Public Client").await;
    let (cookie, _) = user_cookie(&gateway, OWNER_ID).await;
    let csrf = csrf_for(&gateway, &cookie).await;
    let code = authorize_code(&gateway.router, &cookie, &csrf, &client_id).await;
    let access_token = exchange_code(&gateway.router, &client_id, &code).await;
    assert_eq!(revoked_access_tokens(&gateway, &access_token).await, 0);

    // Anonymous /mcp must be rejected before any audit or tool work.
    let response = send_mcp(&gateway.router, None, INITIALIZE).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["code"], "MISSING_AUTHORIZATION_HEADER");
    assert_eq!(audit_count(&gateway).await, 0, "anonymous rejection is not audited");

    let response = send_mcp(&gateway.router, Some(&access_token), INITIALIZE).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = mcp_sse_body(response).await;
    assert_eq!(body["result"]["protocolVersion"], "2025-03-26");

    let response = send_mcp(&gateway.router, Some(&access_token), LIST_TOOLS).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = mcp_sse_body(response).await;
    let tools = body["result"]["tools"].as_array().expect("tools catalog");
    assert_eq!(tools.len(), 15, "canonical entry exposes the implemented catalog");
    assert!(
        tools.iter().any(|tool| tool["name"] == "runtime_info"),
        "the implemented catalog must be present",
    );
    assert!(audit_count(&gateway).await >= 2, "authenticated calls are audited");

    // Negative control: a different, valid public client cannot revoke this
    // token. RFC 7009 answers 200 for an unknown token, so the database state
    // is the real assertion.
    let foreign_client = register_public_client(&gateway.router, "Mutation Foreign Client").await;
    let body = form(&[("client_id", &foreign_client), ("token", &access_token)]);
    let response = send(
        &gateway.router, Method::POST, "/oauth/revoke", Vec::new(),
        Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(revoked_access_tokens(&gateway, &access_token).await, 0);
    let response = send_mcp(&gateway.router, Some(&access_token), LIST_TOOLS).await;
    assert_eq!(response.status(), StatusCode::OK, "cross-client revoke must not revoke");

    let body = form(&[("client_id", &client_id), ("token", &access_token)]);
    let response = send(
        &gateway.router, Method::POST, "/oauth/revoke", Vec::new(),
        Some((FORM_MEDIA_TYPE, body)),
    ).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(revoked_access_tokens(&gateway, &access_token).await, 1);

    let response = send_mcp(&gateway.router, Some(&access_token), LIST_TOOLS).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["code"], "REVOKED_TOKEN");
}

#[tokio::test]
async fn ui_session_expiring_between_database_reads_returns_no_private_payload() {

    let gateway = gateway().await;
    let (cookie,_) = admin_cookie(&gateway).await;
    let expires_at = shorten_browser_session(&gateway,&cookie,true).await;
    let database = gateway.shared.database.connection().expect("fixture DB");
    let initial = database.lock().await;
    let mut handler = Box::pin(send(&gateway.router,Method::GET,"/api/ui/state?view=%2Fadmin%2Fusers",
        vec![("cookie",cookie.clone())],None));
    assert!(poll!(&mut handler).is_pending());
    assert!(gateway.shared.sessions.try_lock().is_err());
    let mut interleaver = Box::pin(database.lock());
    assert!(poll!(&mut interleaver).is_pending());
    drop(initial);
    let second_guard = tokio::time::timeout(Duration::from_secs(5),async {
        tokio::select! {
            biased;
            _ = &mut handler => panic!("handler completed before second database boundary"),
            guard = &mut interleaver => guard,
        }
    }).await.expect("second database lock");
    assert!(poll!(&mut handler).is_pending(),"handler blocked on second database read");
    wait_for_browser_expiry(expires_at).await;
    drop(second_guard);
    let response = tokio::time::timeout(Duration::from_secs(5),handler).await.expect("UI response");
    assert_eq!(response.status(),StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let body = json_body(response).await;
    assert!(body.get("data").is_none());
    assert!(body.get("flash").is_none());
    assert!(!session_exists(&gateway,&cookie).await);
}
