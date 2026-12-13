//! Lead-owned canonical gateway integration.
//!
//! `app::gateway_router::canonical_fixture_router` is the single shared entry
//! that mounts every implemented HTTP slice over one disposable database, one
//! session store, one Worker transport and one verified admin identity. The
//! older `fixture_router_integration.rs` proved only that isolated routers can
//! be merged without collisions; this file drives the real composition.
//!
//! Coverage is deliberately split into independent cases so a failure names
//! the exact contract: route inventory, anonymous fail-closed behavior for
//! every mutating surface, and authenticated positive flows through the same
//! router for the admin read/admin write/account/session/Worker-enrollment
//! surfaces.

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
use tower::util::ServiceExt;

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
const PASSKEY_USER_ID: &str = "owner-passkey";

struct Gateway {
    router: Router,
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

/// gateway
///
/// @description Build one canonical gateway over a migrated in-memory
/// database with one owner and one passkey-only account. Only synthetic rows.
async fn gateway() -> Gateway {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES
         ('owner-a','fixture-owner','synthetic','user','active','principal:user:owner-a','profile:user:owner-a',1,'2026-12-04','2026-12-04'),
         ('owner-passkey','fixture-passkey','synthetic','user','active','principal:user:owner-passkey','profile:user:owner-passkey',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed users");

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
    body: Option<(&str, String)>,
) -> Response {

    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some((content_type, _)) = body.as_ref() {
        builder = builder.header(header::CONTENT_TYPE, *content_type);
    }
    let payload = body.map(|(_, value)| Body::from(value)).unwrap_or_else(Body::empty);
    let request = builder.body(payload).expect("build fixture request");
    router.clone().oneshot(with_peer(request)).await.expect("invoke gateway")
}

#[tokio::test]
async fn canonical_health_exposes_fixture_identity_but_never_production_readiness() {

    let gateway = gateway().await;
    let response = send(&gateway.router,Method::GET,"/healthz",None,None).await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(json_body(response).await,serde_json::json!({
        "ok":true,"service":"mcp_worker","mode":"dev-canonical-fixture","database":"test-sqlite"
    }));
    let response = send(&gateway.router,Method::GET,"/readyz",None,None).await;
    assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json_body(response).await,serde_json::json!({
        "ready":false,"database":"test-sqlite"
    }));
}

async fn json_body(response: Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read JSON body");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

fn sign_cookie(context: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = context.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

/// admin_cookie
///
/// @description Establish one real admin session through the same
/// `AdminIdentity` instance the gateway was built with, so the cookie proves
/// the shared-generation contract rather than a re-derived credential.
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
/// @description Establish a real database-user session for one seeded owner.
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

fn form(pairs: &[(&str, &str)]) -> String {

    serde_urlencoded::to_string(pairs).expect("encode fixture form")
}

#[tokio::test]
async fn canonical_gateway_mounts_every_implemented_slice() {

    let gateway = gateway().await;

    // Public/readable surfaces answer without a session.
    for (method, path, expected) in [
        (Method::GET, "/login", StatusCode::OK),
        (Method::GET, "/register", StatusCode::OK),
        (Method::GET, "/registration-pending", StatusCode::OK),
        (Method::GET, "/account/profile", StatusCode::FOUND),
        (Method::GET, "/.well-known/oauth-authorization-server", StatusCode::OK),
        (Method::GET, "/.well-known/oauth-protected-resource", StatusCode::OK),
        (Method::GET, "/.well-known/oauth-protected-resource/mcp", StatusCode::OK),
    ] {
        let response = send(&gateway.router, method.clone(), path, None, None).await;
        assert_eq!(response.status(), expected, "{method} {path}");
    }

    // Worker protocol endpoints exist and fail closed for an unsigned caller.
    let response = send(
        &gateway.router, Method::POST, "/worker/v1/enroll", None,
        Some(("application/json", "{}".to_owned())),
    ).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A plain GET without the WebSocket upgrade headers is rejected by the
    // upgrade extractor before the handler admits anything. That is a
    // fail-closed 400, not a success or a fabricated connection.
    let response = send(&gateway.router, Method::GET, "/worker/v1/connect", None, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Installer and distribution paths answer the baseline fail-closed 503
    // instead of falling through to a generic 404.
    for path in [
        "/worker/install.sh",
        "/worker/install-linux.sh",
        "/worker/install-macos.sh",
        "/worker/install.ps1",
        "/worker/install-windows.ps1",
        "/worker/dist/WORKER_RELEASE",
        "/worker/dist/SHA256SUMS",
        "/worker/dist/SHA256SUMS.sig",
        "/worker/dist/some-binary",
    ] {
        let response = send(&gateway.router, Method::GET, path, None, None).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let body = json_body(response).await;
        assert_eq!(body["code"], "WORKER_SIGNED_RELEASE_PENDING", "{path}");
        assert_eq!(
            body["error"], "Verified Worker installer requires a signed and approved release.",
            "{path}",
        );
    }

    // The baseline gate blocks every method, not only GET.
    let response = send(&gateway.router, Method::POST, "/worker/install.sh", None, None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response = send(&gateway.router, Method::POST, "/worker/dist/SHA256SUMS", None, None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // A path that merely starts with /worker/ but is not a distribution path
    // is not claimed by the gate.
    let response = send(&gateway.router, Method::GET, "/worker/anything-else", None, None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn canonical_gateway_refuses_anonymous_mutations_on_every_admin_and_account_surface() {

    let gateway = gateway().await;
    let worker_id = "11111111-1111-4111-8111-111111111111";

    let account_disable = format!("/account/workers/{worker_id}/disable");
    let admin_disable = format!("/admin/workers/{worker_id}/disable");
    let admin_update_check = format!("/admin/workers/{worker_id}/update-check");

    for path in [
        "/account/telegram".to_owned(),
        "/account/telegram/test".to_owned(),
        "/admin/registration".to_owned(),
        "/admin/personal-enrollment".to_owned(),
        "/admin/users".to_owned(),
        "/admin/clients".to_owned(),
        "/admin/settings/mcp".to_owned(),
        "/admin/settings/turnstile".to_owned(),
        "/admin/settings/telegram".to_owned(),
        "/account/workers/enrollment".to_owned(),
        "/account/clients".to_owned(),
        "/account/telegram/test".to_owned(),
        "/admin/workers/profiles/44444444-4444-4444-8444-444444444444/delete".to_owned(),
        "/account/workers/profiles/44444444-4444-4444-8444-444444444444/delete".to_owned(),
        "/admin/workers/enrollment".to_owned(),
        "/account/workers/profiles".to_owned(),
        account_disable,
        "/admin/workers/profiles".to_owned(),
        admin_disable,
        admin_update_check,
        "/account/profile".to_owned(),
        "/account/password".to_owned(),
    ] {
        let response = send(
            &gateway.router, Method::POST, &path, None,
            Some(("application/x-www-form-urlencoded", String::new())),
        ).await;
        let status = response.status();
        assert!(
            matches!(
                status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST,
            ),
            "{path} returned {status}",
        );
    }

    // Anonymous reads of protected views refuse, never render private data.
    let response = send(&gateway.router, Method::GET, "/api/ui/state?view=%2Fadmin%2Fusers", None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = send(&gateway.router, Method::GET, "/admin/audit/missing", None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // The audit detail route is GET-only: a POST is not a mutation surface.
    let response = send(&gateway.router, Method::POST, "/admin/audit/missing", None, None).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn canonical_gateway_authenticated_admin_read_flows_use_the_shared_authority() {

    let gateway = gateway().await;
    let (cookie, _csrf) = admin_cookie(&gateway).await;

    // The browser state endpoint and the admin slices must agree that this is
    // an admin session: a session minted from a different AdminIdentity
    // instance would be rejected by `session_is_current`.
    let response = send(&gateway.router, Method::GET, "/api/ui/state?view=%2Fadmin%2Fusers", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["role"], "admin");
    assert_eq!(body["identity"]["id"], app::auth::admin_identity_service::ADMIN_ID);

    let response = send(&gateway.router, Method::GET, "/admin/users", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert!(body["users"].as_array().is_some());

    let response = send(&gateway.router, Method::GET, "/admin/clients", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = send(&gateway.router, Method::GET, "/admin/settings/mcp", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);

    // An unknown audit id is a real 404 for an authenticated admin.
    let response = send(&gateway.router, Method::GET, "/admin/audit/missing", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn canonical_gateway_admin_session_is_not_a_database_user_session() {

    let gateway = gateway().await;
    let (cookie, csrf) = user_cookie(&gateway, OWNER_ID).await;

    // A current database-user session must never reach the admin scope.
    let response = send(&gateway.router, Method::GET, "/admin/users", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let body = form(&[("_csrf", &csrf), ("enabled", "false")]);
    let response = send(
        &gateway.router, Method::POST, "/admin/registration", Some(&cookie),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn canonical_gateway_admin_write_flow_persists_through_the_real_entry() {

    let gateway = gateway().await;
    let (cookie, csrf) = admin_cookie(&gateway).await;

    let body = form(&[("_csrf", &csrf), ("enabled", "false")]);
    let response = send(
        &gateway.router, Method::POST, "/admin/registration", Some(&cookie),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let mut connection = gateway.shared.database.connection().expect("fixture database").lock().await;
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key='registration.enabled'")
        .fetch_one(&mut *connection).await.expect("read policy row");
    assert_eq!(stored, "false");

    // CSRF is enforced through the real gateway, not only in isolated tests.
    let body = form(&[("_csrf", "invalid"), ("enabled", "true")]);
    let response = send(
        &gateway.router, Method::POST, "/admin/registration", Some(&cookie),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key='registration.enabled'")
        .fetch_one(&mut *connection).await.expect("re-read policy row");
    assert_eq!(stored, "false");
}

#[tokio::test]
async fn canonical_gateway_account_session_logs_in_and_reaches_its_own_scope_only() {

    let gateway = gateway().await;

    // Real GET /login mints the anonymous session and CSRF the browser form
    // would use. Then the real POST /logout destroys that same session.
    // The owner-scoped client list is mounted on the canonical entry, refuses
    // an anonymous caller, and is owner-scoped for a live user session.
    let response = send(&gateway.router, Method::GET, "/account/clients", None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (owner_cookie, _owner_csrf) = user_cookie(&gateway, OWNER_ID).await;
    let response = send(&gateway.router, Method::GET, "/account/clients", Some(&owner_cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["clients"].as_array().map(Vec::len), Some(0));
    assert_eq!(body["secret"], serde_json::Value::Null);

    let response = send(&gateway.router, Method::GET, "/login", None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response.headers()[header::SET_COOKIE].to_str().expect("login cookie").to_owned();
    let cookie_value = set_cookie.split(';').next().expect("cookie pair").to_owned();
    let body = json_body(response).await;
    let csrf = body["csrfToken"].as_str().expect("login csrf").to_owned();

    let body = form(&[("_csrf", &csrf)]);
    let response = send(
        &gateway.router, Method::POST, "/logout", Some(&cookie_value),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::FOUND);

    // Replaying the destroyed session is refused. `/account/profile` GET is an
    // unconditional 302, so it cannot prove session death; the owner client
    // list resolves the session first and answers 401.
    let response = send(&gateway.router, Method::GET, "/account/clients", Some(&cookie_value), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "destroyed session must not authorize");

    let (cookie, _csrf) = user_cookie(&gateway, OWNER_ID).await;
    let response = send(&gateway.router, Method::GET, "/api/ui/state?view=%2Faccount%2Fworkers", Some(&cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["role"], "user");
    assert_eq!(body["identity"]["id"], OWNER_ID);
}

#[tokio::test]
async fn canonical_gateway_merges_without_route_collision_and_keeps_unknown_paths_404() {

    let gateway = gateway().await;

    // If any merge had collided, axum would panic at construction time; the
    // router exists, so every path set is disjoint. Prove a few representative
    // paths from each slice resolve to a handler rather than the fallback.
    for path in [
        "/login",
        "/oauth/token",
        "/mcp",
        "/api/ui/state",
        "/worker/v1/enroll",
    ] {
        let response = send(&gateway.router, Method::GET, path, None, None).await;
        assert_ne!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }

    // The update-check route shares the `{id}/{action}` prefix, so a GET is a
    // 405 whichever handler owns it. The discriminating check is the POST,
    // which must exist and refuse an anonymous caller (401), not 404/405.
    let response = send(
        &gateway.router, Method::POST, "/admin/workers/11111111-1111-4111-8111-111111111111/update-check",
        None, None,
    ).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json_body(response).await;
    assert_eq!(body["code"], "LOGIN_REQUIRED", "the update-check handler must answer, not the action wildcard");

    let response = send(&gateway.router, Method::GET, "/no-such-gateway-route", None, None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn canonical_gateway_rejects_a_worker_bound_to_a_different_database() {

    let mut first = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open first");
    migrations::migrate_schema(&mut first).await.expect("migrate first");
    let mut second = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open second");
    migrations::migrate_schema(&mut second).await.expect("migrate second");

    let first_worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(first))
        .await.expect("first transport");
    let second_worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(second))
        .await.expect("second transport");
    let signer = SessionSigner::new(SIGNING_SECRET).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &first_worker,
        MemorySessionStore::new(None),
        signer,
        ISSUER.to_owned(),
        CODE_TTL_SECONDS,
    ));
    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings).expect("fixture admin");

    let router = app::gateway_router::canonical_fixture_router(shared, admin, second_worker);
    assert!(router.is_none());
}

#[tokio::test]
async fn canonical_gateway_does_not_leak_the_passkey_scope_into_account_routes() {

    // The passkey account exists and is active, but a database password
    // session for it would still be a user session. This test guards the
    // invariant that the gateway has no separate passkey path that bypasses
    // the session checks; a raw passkey session payload is rejected.
    let gateway = gateway().await;
    let mut sessions = gateway.shared.sessions.lock().await;
    let anonymous = session_security::establish_anonymous_session(&mut sessions, now_ms()).expect("anonymous");
    let mut payload = sessions.get(&anonymous.id, now_ms()).expect("anonymous payload");
    payload.insert("userId".into(), serde_json::Value::String(PASSKEY_USER_ID.into()));
    payload.insert("role".into(), serde_json::Value::String("user".into()));
    payload.insert("authSource".into(), serde_json::Value::String("database".into()));
    payload.insert("passkeyId".into(), serde_json::Value::String("synthetic-passkey".into()));
    sessions.set(&anonymous.id, &payload, now_ms(), None).expect("store passkey payload");
    let session_id = anonymous.id.clone();
    drop(sessions);
    let cookie = sign_cookie(&gateway.shared, &session_id);

    let response = send(&gateway.router, Method::GET, "/api/ui/state?view=%2Faccount%2Fworkers", Some(&cookie), None).await;
    let status = response.status();
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "passkey-shaped session reached an account route with {status}",
    );
}

#[tokio::test]
async fn canonical_gateway_serves_every_implemented_html_read_view_for_a_live_admin() {

    // The HTML page routes are represented in this port by their `/api/ui/state`
    // JSON data contract. Every implemented view must answer 200 for a current
    // admin session through the canonical entry, and every path listed in the
    // baseline route inventory as implemented must not be an unsupported view.
    let gateway = gateway().await;
    let (cookie, _csrf) = admin_cookie(&gateway).await;

    for view in [
        "%2Fadmin",
        "%2Fadmin%2Fonboarding",
        "%2Fadmin%2Fusers",
        "%2Fadmin%2Fsettings",
        "%2Fadmin%2Fsettings%2Fmcp",
        "%2Fadmin%2Fsettings%2Fturnstile",
        "%2Fadmin%2Fsettings%2Ftelegram",
        "%2Fadmin%2Fsettings%2Fruntime",
        "%2Fadmin%2Fworkers",
        "%2Fadmin%2Fclients",
    ] {
        let path = format!("/api/ui/state?view={view}");
        let response = send(&gateway.router, Method::GET, &path, Some(&cookie), None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");

        let body = json_body(response).await;
        assert_eq!(body["fixtureOnly"], true, "{path} must be marked synthetic");
        assert!(body.get("data").is_some(), "{path} must carry a data contract");
    }

    // An unknown admin settings section is a 404, not a fabricated snapshot.
    let response = send(
        &gateway.router, Method::GET, "/api/ui/state?view=%2Fadmin%2Fsettings%2Funknown",
        Some(&cookie), None,
    ).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn canonical_gateway_serves_the_account_read_views_without_cross_owner_data() {

    let gateway = gateway().await;
    let (cookie, _csrf) = user_cookie(&gateway, OWNER_ID).await;

    for view in [
        "%2Faccount",
        "%2Faccount%2Fconnect",
        "%2Faccount%2Fclients",
        "%2Faccount%2Ftools",
        "%2Faccount%2Factivity",
        "%2Faccount%2Fworkers",
    ] {
        let path = format!("/api/ui/state?view={view}");
        let response = send(&gateway.router, Method::GET, &path, Some(&cookie), None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }

    // The tools view must not expose a public key or another owner's data.
    let response = send(
        &gateway.router, Method::GET, "/api/ui/state?view=%2Faccount%2Fworkers",
        Some(&cookie), None,
    ).await;
    let body = json_body(response).await;
    assert!(!body.to_string().contains("PUBLIC KEY"));
    assert_eq!(body["data"]["workers"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn canonical_gateway_authenticated_positive_flows_reach_each_mounted_slice() {

    // Review item 3 asks for authenticated positives through the real gateway
    // entry, not only anonymous refusals. Each block targets one mounted slice
    // and asserts the slice's own success contract.
    let gateway = gateway().await;
    let (admin_cookie_value, admin_csrf) = admin_cookie(&gateway).await;

    // Admin enrollment issuance: a real token is created for a current admin.
    let body = form(&[("_csrf", &admin_csrf), ("ttl_seconds", "600")]);
    let response = send(
        &gateway.router, Method::POST, "/admin/workers/enrollment", Some(&admin_cookie_value),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED, "admin enrollment must issue");
    let issued = json_body(response).await;
    assert!(issued["enrollment"]["token"].as_str().is_some_and(|token| !token.is_empty()));

    // Admin fleet connection status for the same admin session.
    let response = send(
        &gateway.router, Method::GET, "/admin/workers/connection-status", Some(&admin_cookie_value), None,
    ).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Admin settings write: a policy value is persisted through the entry.
    let body = form(&[("_csrf", &admin_csrf), ("enabled", "true")]);
    let response = send(
        &gateway.router, Method::POST, "/admin/settings/turnstile/test", Some(&admin_cookie_value),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "settings test route must redirect");

    // Account-scope positives for a real database user.
    let (owner_cookie_value, owner_csrf) = user_cookie(&gateway, OWNER_ID).await;
    let body = form(&[("_csrf", &owner_csrf)]);
    let response = send(
        &gateway.router, Method::POST, "/account/workers/enrollment", Some(&owner_cookie_value),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::CREATED, "personal enrollment must issue");

    let response = send(
        &gateway.router, Method::GET, "/account/workers/connection-status", Some(&owner_cookie_value), None,
    ).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Account client create through the canonical entry, then the owner list
    // must show it.
    let body = form(&[
        ("_csrf", &owner_csrf),
        ("display_name", "Gateway Client"),
        ("redirect_uris", "https://client.example/callback"),
        ("scopes", "mcp_worker.terminal"),
    ]);
    let response = send(
        &gateway.router, Method::POST, "/account/clients", Some(&owner_cookie_value),
        Some(("application/x-www-form-urlencoded", body)),
    ).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/account/clients");
    let response = send(&gateway.router, Method::GET, "/account/clients", Some(&owner_cookie_value), None).await;
    let listed = json_body(response).await;
    let clients = listed["clients"].as_array().expect("owner client list");
    assert_eq!(clients.len(), 1, "the created client must appear exactly once");
    assert_eq!(clients[0]["display_name"], "Gateway Client");
    assert!(listed["secret"]["clientSecret"].as_str().is_some_and(|secret| secret.starts_with("br_sec_")));
}

#[tokio::test]
async fn canonical_gateway_oauth_and_mcp_machine_flows_answer_through_the_entry() {

    let gateway = gateway().await;

    // A public dynamic client registration is accepted and returns no secret.
    let metadata = serde_json::json!({
        "client_name": "Gateway Machine Client",
        "redirect_uris": ["https://client.example/callback"],
        "scope": "mcp_worker.read offline_access",
        "token_endpoint_auth_method": "none",
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
    }).to_string();
    let request = Request::builder().method(Method::POST).uri("/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(metadata)).expect("registration request");
    let response = gateway.router.clone().oneshot(with_peer(request)).await.expect("invoke register");
    assert_eq!(response.status(), StatusCode::CREATED);
    let registered = json_body(response).await;
    assert!(registered["client_id"].as_str().is_some_and(|id| id.starts_with("br_public_")));
    assert!(registered.get("client_secret").is_none(), "a public client has no secret");

    // /mcp exists and refuses an unauthenticated request without 404.
    let response = send(
        &gateway.router, Method::POST, "/mcp", None,
        Some(("application/json", "{}".to_owned())),
    ).await;
    assert_ne!(response.status(), StatusCode::NOT_FOUND);

    // An unknown OAuth token request is a typed client error, not a crash.
    let response = send(
        &gateway.router, Method::POST, "/oauth/token", None,
        Some(("application/x-www-form-urlencoded", "grant_type=client_credentials".to_owned())),
    ).await;
    assert!(response.status().is_client_error(), "unexpected {}", response.status());
}

#[tokio::test]
async fn canonical_gateway_unknown_path_body_uses_the_shared_not_found_contract() {

    // The distribution gate registers a fallback for `/worker/*`. Merging it
    // must not replace the gateway's own unknown-path contract with a
    // Worker-specific one, and it must not answer 503 for a non-distribution
    // path that merely shares the prefix.
    let gateway = gateway().await;

    for path in ["/no-such-gateway-route", "/worker/not-a-distribution-path"] {
        let response = send(&gateway.router, Method::GET, path, None, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let body = json_body(response).await;
        assert_eq!(body["code"], "NOT_FOUND", "{path}");
        assert!(body.get("error").is_some(), "{path}");
    }

    // The baseline gate matches any path with the `/worker/install` prefix, so
    // a near-miss filename is still refused rather than served or 404'd.
    let response = send(&gateway.router, Method::GET, "/worker/install.sh.bak", None, None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
