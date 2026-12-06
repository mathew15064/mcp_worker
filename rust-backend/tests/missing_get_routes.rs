//! Review item D (first half): missing browser GET routes and the fail-closed
//! Worker distribution gate.
//!
//! Every case drives the canonical fixture gateway
//! (`app::gateway_router::canonical_fixture_router`) so the mount is proven
//! through the real composition, not an isolated router. Coverage:
//!
//! * `GET /` redirects to `/admin`.
//! * `GET /admin/audit` refuses anonymous callers, then returns the typed JSON
//!   projection with the baseline filters, page-size whitelist and clamping.
//! * `GET /oauth/authorize` redirects anonymous browsers to `/login`, returns
//!   the consent projection with CSRF for an authenticated user, refuses an
//!   unknown client without a redirect loop, never follows an unregistered
//!   redirect URI", and sends a safe OAuth error back to the allowlisted URI.
//! * The distribution gate answers 503 for GET/HEAD/POST on owned paths and
//!   leaves unrelated `/worker/*` and unknown paths on the canonical 404.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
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
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const BINDING_SECRET: &str = "synthetic-gateway-binding-key";
const SIGNING_SECRET: &str = "synthetic-gateway-signing-key";
const ISSUER: &str = "https://example.invalid";
const CODE_TTL_SECONDS: i64 = 300;
const OWNER_ID: &str = "owner-a";
const CLIENT_ID: &str = "public-audit-client";
const CLIENT_REDIRECT: &str = "https://client.example.invalid/callback";
const UNREGISTERED_REDIRECT: &str = "https://evil.example.invalid/callback";
const RESOURCE: &str = "https://example.invalid/mcp";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const AUDIT_TOOL_NAME: &str = "runtime_info";
const AUDIT_CLIENT_ID: &str = "audit-client";
const AUDIT_SEEDED_ROWS: i64 = 25;

struct Gateway {
    router: Router,
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

/// gateway
///
/// @description Build the canonical gateway over one migrated in-memory
/// database seeded with one database user, one public OAuth client and a
/// bounded audit history. Only synthetic rows are used.
async fn gateway() -> Gateway {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES
         ('owner-a','fixture-owner','synthetic','user','active','principal:user:owner-a','profile:user:owner-a',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed users");
    sqlx::query(
        "INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,owner_user_id,
          redirect_uris_json,allowed_scopes_json,status,created_at,updated_at)
         VALUES (?,?,?,1,'Public Audit Client','principal:public:public-audit-client','profile:public:public-audit-client',
          NULL,?,?,'active','2026-12-04','2026-12-04')",
    )
    .bind(CLIENT_ID)
    .bind(CLIENT_ID)
    .bind("synthetic-secret-hash")
    .bind(serde_json::to_string(&[CLIENT_REDIRECT]).expect("redirect JSON"))
    .bind(r#"["mcp_worker.read","offline_access"]"#)
    .execute(&mut connection)
    .await.expect("seed public client");
    seed_audit_rows(&mut connection).await;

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
    let router = app::gateway_router::canonical_fixture_router(shared.clone(), admin.clone(), worker.clone())
        .expect("canonical gateway");

    Gateway { router, shared, admin }
}

/// seed_audit_rows
///
/// @description Insert 25 SUCCESS rows for one client/tool plus one DENIED and
/// one ERROR row for a different tool so the result filter has a real contrast.
async fn seed_audit_rows(connection: &mut SqliteConnection) {

    for index in 0..AUDIT_SEEDED_ROWS {
        let id = format!("audit-success-{index}");
        let request_id = format!("request-success-{index}");
        let created_at = format!("2026-12-05T00:00:{index:02}Z");
        sqlx::query(
            "INSERT INTO mcp_request_audit
             (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
             VALUES (?,?,?,?,?,'tools/call',?,'SUCCESS',200,3,?)",
        )
        .bind(&id)
        .bind(&request_id)
        .bind(AUDIT_CLIENT_ID)
        .bind("principal:user:owner-a")
        .bind(OWNER_ID)
        .bind(AUDIT_TOOL_NAME)
        .bind(&created_at)
        .execute(&mut *connection)
        .await.expect("seed success audit row");
    }
    for (id, result, tool_name) in [
        ("audit-denied", "DENIED", "workspace_exec"),
        ("audit-error", "ERROR", "workspace_exec"),
    ] {
        sqlx::query(
            "INSERT INTO mcp_request_audit
             (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
             VALUES (?,?,?,?,?,'tools/call',?,?,403,3,'2026-12-05T01:00:00Z')",
        )
        .bind(id)
        .bind(format!("request-{id}"))
        .bind(AUDIT_CLIENT_ID)
        .bind("principal:user:owner-a")
        .bind(OWNER_ID)
        .bind(tool_name)
        .bind(result)
        .execute(&mut *connection)
        .await.expect("seed contrast audit row");
    }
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
    cookie: Option<&str>,
) -> Response {

    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::empty()).expect("build fixture request");
    router.clone().oneshot(with_peer(request)).await.expect("invoke gateway")
}

async fn json_body(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 1_048_576).await.expect("read JSON body");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

async fn admin_cookie(gateway: &Gateway) -> String {

    let verified = gateway.admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD).expect("admin proof");
    let now_ms = now_ms();
    let mut sessions = gateway.shared.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    drop(sessions);

    sign_cookie(&gateway.shared, &session_id)
}

async fn user_cookie(gateway: &Gateway) -> String {

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let user = user_repository::find_by_id(&mut connection, OWNER_ID)
        .await.expect("read fixture user")
        .expect("fixture user exists").user;
    drop(connection);
    let now_ms = now_ms();
    let mut sessions = gateway.shared.sessions.lock().await;
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, now_ms)
        .expect("establish user session");
    drop(sessions);

    sign_cookie(&gateway.shared, &session_id)
}

fn consent_query(client_id: &str, redirect_uri: &str, response_type: &str, state: &str) -> String {

    serde_urlencoded::to_string([
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", response_type),
        ("scope", "mcp_worker.read"),
        ("state", state),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", RESOURCE),
    ]).expect("encode consent query")
}

fn location(response: &Response) -> Option<String> {

    response.headers().get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

#[tokio::test]
async fn root_redirects_to_admin() {

    let gateway = gateway().await;

    let response = send(&gateway.router, Method::GET, "/", None).await;
    assert_eq!(response.status(), StatusCode::FOUND, "GET / must redirect");
    assert_eq!(location(&response).as_deref(), Some("/admin"));
}

#[tokio::test]
async fn admin_audit_list_refuses_anonymous_callers() {

    let gateway = gateway().await;

    let response = send(&gateway.router, Method::GET, "/admin/audit", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["error"], "Authentication required");
}

#[tokio::test]
async fn admin_audit_list_rejects_a_database_user_session() {

    let gateway = gateway().await;
    let user_cookie = user_cookie(&gateway).await;

    let response = send(&gateway.router, Method::GET, "/admin/audit", Some(&user_cookie)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "a user session must not read admin audit");
    let body = json_body(response).await;
    assert_eq!(body["error"], "Admin session required");
}

#[tokio::test]
async fn admin_audit_list_applies_filters_page_size_and_clamping() {

    let gateway = gateway().await;
    let cookie = admin_cookie(&gateway).await;

    // A filtered second page with the 50-row page size whitelisted value. The
    // repository query clamps the requested page to the real last page.
    let path = format!(
        "/admin/audit?client_id={AUDIT_CLIENT_ID}&tool_name={AUDIT_TOOL_NAME}\
         &result=success&per_page=50&page=99",
    );
    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["filters"]["clientId"], AUDIT_CLIENT_ID);
    assert_eq!(body["filters"]["toolName"], AUDIT_TOOL_NAME);
    assert_eq!(body["filters"]["result"], "SUCCESS", "the result filter is uppercased");
    assert_eq!(body["perPage"], 50);
    assert_eq!(body["total"], AUDIT_SEEDED_ROWS);
    assert_eq!(body["totalPages"], 1, "25 rows at 50 per page is one page");
    assert_eq!(body["page"], 1, "a page past the end is clamped down to 1");
    assert_eq!(body["logs"].as_array().map(Vec::len), Some(AUDIT_SEEDED_ROWS as usize));
    assert!(body["csrfToken"].as_str().is_some_and(|token| token.len() == 48));
    assert!(body["clients"].as_array().is_some_and(|clients| !clients.is_empty()));
    assert!(body["toolNames"].as_array().is_some());

    // 20 per page, page 2 of 25 filtered rows yields 5 rows.
    let path = format!(
        "/admin/audit?client_id={AUDIT_CLIENT_ID}&tool_name={AUDIT_TOOL_NAME}&result=SUCCESS&page=2",
    );
    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["perPage"], 20, "default page size stays 20");
    assert_eq!(body["page"], 2);
    assert_eq!(body["totalPages"], 2);
    assert_eq!(body["logs"].as_array().map(Vec::len), Some(5));

    // An unrecognised result is normalised to empty rather than trusted.
    let response = send(&gateway.router, Method::GET, "/admin/audit?result=bogus", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["filters"]["result"], "");

    // A page size outside the whitelist falls back to 20.
    let response = send(&gateway.router, Method::GET, "/admin/audit?per_page=7", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["perPage"], 20, "only 20/50/100 are accepted");
}

#[tokio::test]
async fn anonymous_oauth_authorize_redirects_to_login() {

    let gateway = gateway().await;
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, CLIENT_REDIRECT, "code", "state-anon"),
    );

    let response = send(&gateway.router, Method::GET, &path, None).await;
    assert_eq!(response.status(), StatusCode::FOUND, "anonymous must be redirected");
    assert_eq!(location(&response).as_deref(), Some("/login"));
}

#[tokio::test]
async fn authenticated_oauth_authorize_returns_consent_projection_with_csrf() {

    let gateway = gateway().await;
    let cookie = user_cookie(&gateway).await;
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, CLIENT_REDIRECT, "code", "state-consent"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::LOCATION).is_none(), "consent must not redirect");
    let body = json_body(response).await;
    assert_eq!(body["client"]["client_id"], CLIENT_ID);
    assert_eq!(body["client"]["display_name"], "Public Audit Client");
    assert_eq!(body["redirectUri"], CLIENT_REDIRECT);
    assert_eq!(body["resource"], RESOURCE);
    assert_eq!(body["scopes"], serde_json::json!(["mcp_worker.read"]));
    assert_eq!(body["state"], "state-consent");
    assert_eq!(body["codeChallenge"], CHALLENGE);
    assert_eq!(body["codeChallengeMethod"], "S256");
    assert!(body["csrfToken"].as_str().is_some_and(|token| token.len() == 48));
}

#[tokio::test]
async fn oauth_authorize_unknown_client_is_a_bounded_error_without_redirect() {

    let gateway = gateway().await;
    let cookie = user_cookie(&gateway).await;
    let path = format!(
        "/oauth/authorize?{}",
        consent_query("missing-client", CLIENT_REDIRECT, "code", "state-unknown"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(location(&response).is_none(), "an unknown client must not be redirected");
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_client");
}

#[tokio::test]
async fn oauth_authorize_never_follows_an_unregistered_redirect_uri() {

    let gateway = gateway().await;
    let cookie = user_cookie(&gateway).await;
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, UNREGISTERED_REDIRECT, "code", "state-unsafe"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(location(&response).is_none(), "an unregistered redirect URI must not be followed");
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn oauth_authorize_safe_error_redirect_uses_the_allowlisted_uri() {

    let gateway = gateway().await;
    let cookie = user_cookie(&gateway).await;
    // A registered client, allowlisted redirect, but an unsupported response
    // type: the error must be sent back to the allowlisted URI with state/iss.
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, CLIENT_REDIRECT, "token", "state-error"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response).expect("safe error redirect location");
    assert!(target.starts_with(CLIENT_REDIRECT), "redirect must target the allowlisted URI: {target}");
    assert!(target.contains("error=unsupported_response_type"), "{target}");
    assert!(target.contains("state=state-error"), "{target}");
    assert!(target.contains("iss="), "{target}");
}

#[tokio::test]
async fn distribution_gate_refuses_every_method_on_owned_paths() {

    let gateway = gateway().await;

    for (method, path) in [
        (Method::GET, "/worker/install.sh"),
        (Method::HEAD, "/worker/install-linux.sh"),
        (Method::GET, "/worker/install-windows.ps1"),
        (Method::GET, "/worker/dist/SHA256SUMS"),
        (Method::GET, "/worker/dist/WORKER_RELEASE"),
        (Method::POST, "/worker/dist/SHA256SUMS"),
        (Method::POST, "/worker/install.sh"),
    ] {
        let response = send(&gateway.router, method.clone(), path, None).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
        if method != Method::HEAD {
            let body = json_body(response).await;
            assert_eq!(body["code"], "WORKER_SIGNED_RELEASE_PENDING", "{method} {path}");
            assert_eq!(
                body["error"], "Verified Worker installer requires a signed and approved release.",
                "{method} {path}",
            );
        }
    }
}

#[tokio::test]
async fn distribution_gate_leaves_unrelated_paths_on_the_canonical_not_found() {

    let gateway = gateway().await;

    // A near-miss filename still shares the installer prefix and is refused.
    let response = send(&gateway.router, Method::GET, "/worker/install.sh.bak", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // A `/worker/*` path the gate does not own and a random path keep the
    // gateway's canonical 404 body, not a Worker-specific one and not 503.
    for path in ["/worker/not-a-distribution-path", "/no-such-route"] {
        let response = send(&gateway.router, Method::GET, path, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let body = json_body(response).await;
        assert_eq!(body["code"], "NOT_FOUND", "{path}");
        assert_eq!(body["error"], "Endpoint not found", "{path}");
    }
}

#[tokio::test]
async fn authorize_query_does_not_recreate_a_destroyed_session() {

    // Independent review P1: a signed cookie proves only that the id was
    // issued. It must not be treated as proof that the server-side entry still
    // exists, because `MemorySessionStore::set` would recreate a destroyed
    // entry. Destroy the stored session, keep the still-valid signed cookie,
    // then drive a valid authorization query and prove the id stays absent.
    let gateway = gateway().await;
    let now_ms = now_ms();
    let anonymous = {
        let mut sessions = gateway.shared.sessions.lock().await;
        session_security::establish_anonymous_session(&mut sessions, now_ms)
            .expect("establish anonymous session")
    };
    let session_id = anonymous.id;
    let cookie = sign_cookie(&gateway.shared, &session_id);
    {
        let mut sessions = gateway.shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, CLIENT_REDIRECT, "code", "state-destroyed"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND, "an absent session is anonymous");

    let resurrected = {
        let mut sessions = gateway.shared.sessions.lock().await;
        let entry = sessions.get(&session_id, now_ms);
        entry.is_some()
    };
    assert!(!resurrected, "a destroyed session must never be recreated by a GET authorize");
}

#[tokio::test]
async fn authorize_query_records_return_to_only_for_a_live_anonymous_session() {

    // Positive control for the guard above: a genuinely live anonymous session
    // still receives the baseline `returnTo` hint, so the fix is not a blanket
    // refusal that would silently drop the login continuation.
    let gateway = gateway().await;
    let now_ms = now_ms();
    let anonymous = {
        let mut sessions = gateway.shared.sessions.lock().await;
        session_security::establish_anonymous_session(&mut sessions, now_ms)
            .expect("establish anonymous session")
    };
    let session_id = anonymous.id;
    let cookie = sign_cookie(&gateway.shared, &session_id);
    let path = format!(
        "/oauth/authorize?{}",
        consent_query(CLIENT_ID, CLIENT_REDIRECT, "code", "state-live"),
    );

    let response = send(&gateway.router, Method::GET, &path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);

    let return_to = {
        let mut sessions = gateway.shared.sessions.lock().await;
        let payload = sessions.get(&session_id, now_ms).expect("live session remains");
        payload.get("returnTo").and_then(|value| value.as_str()).map(str::to_owned)
    };
    assert!(
        return_to.as_deref().is_some_and(|value| value.starts_with("/oauth/authorize?")),
        "a live anonymous session still records the authorize continuation",
    );
}
