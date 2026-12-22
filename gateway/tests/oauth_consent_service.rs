#[path = "fixtures/mcp_response.rs"]
mod mcp_response;

use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use url::Url;

use app::auth::{oauth_consent_service, oauth_resource_service, oauth_token_service};
use app::auth::oauth_consent_service::{
    AuthorizationRequest, ConsentDecision, ConsentError, ConsentPolicy, PublicRegistration, UserSession,
};
use app::auth::oauth_token_service::{CodeRequest, TokenPolicy};
use app::database::migrations;
use app::repositories::mcp_oauth_repository;

const RESOURCE: &str = "https://example.invalid/mcp";
const REDIRECT: &str = "https://client.example.invalid/callback?keep=1&code=old&error=old";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
        .expect("fixture time").to_utc()
}

fn registration() -> PublicRegistration {

    PublicRegistration {
        client_name: " Fixture Client ".into(),
        redirect_uris: vec![REDIRECT.into()],
        scope: Some("offline_access".into()),
        token_endpoint_auth_method: Some("none".into()),
        response_types: Some(vec!["code".into()]),
        grant_types: Some(vec!["authorization_code".into(), "refresh_token".into()]),
    }
}

fn request(client_id: &str) -> AuthorizationRequest<'_> {

    AuthorizationRequest {
        client_id,
        redirect_uri: REDIRECT,
        response_type: "code",
        scope: Some("mcp_worker.read offline_access mcp_worker.terminal"),
        state: Some("fixture state +&"),
        challenge: CHALLENGE,
        challenge_method: "S256",
        resource: RESOURCE,
    }
}

fn session() -> UserSession<'static> {

    UserSession { user_id: "owner-a", role: "user", session_version: 1 }
}

fn policy() -> ConsentPolicy<'static> {

    ConsentPolicy { resource: RESOURCE, issuer: "https://example.invalid", code_ttl_seconds: 300 }
}

async fn fixture() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a',1,'2026-12-04','2026-12-04'),
                ('owner-b','fixture-b','synthetic','user','active','principal:user:owner-b',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed synthetic users");

    connection
}

#[tokio::test]
async fn registration_preserves_public_metadata_without_exposing_secrets() {

    let mut connection = fixture().await;
    let response = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register synthetic client");

    assert!(response.client_id.starts_with("br_public_"));
    assert_eq!(response.client_name, "Fixture Client");
    assert_eq!(response.scope, "mcp_worker.read offline_access");
    assert_eq!(response.token_endpoint_auth_method, "none");
    let serialized = serde_json::to_value(&response).expect("serialize metadata");
    assert!(serialized.get("client_secret").is_none());
    assert!(serialized.get("client_secret_hash").is_none());

    let client = mcp_oauth_repository::find_client_by_client_id(&mut connection, &response.client_id)
        .await.expect("read registered client").expect("client exists");
    assert!(client.is_public);
    assert!(client.owner_user_id.is_none());
    assert_eq!(client.client_secret_hash.len(), 64);
    assert_eq!(client.redirect_uris, vec![REDIRECT]);
}

#[tokio::test]
async fn unsafe_and_duplicate_redirects_are_rejected_without_writes() {

    let mut connection = fixture().await;
    for redirect in [
        "http://example.invalid/callback",
        "https://user@example.invalid/callback",
        "https://@example.invalid/callback",
        "https://example.invalid/callback#",
        "https://example.invalid\\@other.invalid/callback",
        "http://127.1/callback",
        "javascript:alert(1)",
        " https://example.invalid/callback",
    ] {
        let mut input = registration();
        input.redirect_uris = vec![redirect.into()];
        let rejected = oauth_consent_service::register_public_client(&mut connection, &input, now()).await;
        assert!(matches!(rejected, Err(ConsentError::InvalidRedirect)), "{redirect}");
    }

    let mut duplicate = registration();
    duplicate.redirect_uris.push(REDIRECT.into());
    assert!(matches!(oauth_consent_service::register_public_client(&mut connection, &duplicate, now()).await,
        Err(ConsentError::InvalidRedirect)));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut connection).await.expect("count clients");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn public_registration_rejects_terminal_scope_and_confidential_metadata() {

    let mut connection = fixture().await;
    let mut input = registration();
    input.scope = Some("mcp_worker.terminal".into());
    assert!(matches!(oauth_consent_service::register_public_client(&mut connection, &input, now()).await,
        Err(ConsentError::InvalidScope)));

    input = registration();
    input.token_endpoint_auth_method = Some("client_secret_basic".into());
    assert!(matches!(oauth_consent_service::register_public_client(&mut connection, &input, now()).await,
        Err(ConsentError::InvalidMetadata)));

    input = registration();
    input.redirect_uris = vec!["http://localhost:3000/callback".into(), "http://127.0.0.1:3001/callback".into(), "http://[::1]:3002/callback".into()];
    oauth_consent_service::register_public_client(&mut connection, &input, now())
        .await.expect("explicit loopback redirect allowed");
}

#[tokio::test]
async fn consent_allow_issues_code_exchangeable_for_owner_bound_access() {

    let mut connection = fixture().await;
    let client = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register client");

    let location = oauth_consent_service::authorize_user(
        &mut connection, &session(), &request(&client.client_id), &policy(), ConsentDecision::Allow, now(),
    ).await.expect("allow verified session consent");

    let target = Url::parse(&location).expect("parse redirect");
    let pairs: std::collections::HashMap<_, _> = target.query_pairs().into_owned().collect();
    assert_eq!(pairs.get("keep").map(String::as_str), Some("1"));
    assert_eq!(pairs.get("state").map(String::as_str), Some("fixture state +&"));
    assert_eq!(pairs.get("iss").map(String::as_str), Some("https://example.invalid"));
    assert!(!pairs.contains_key("error"));

    let raw_code = pairs.get("code").expect("code returned");
    assert!(raw_code.starts_with("br_code_"));
    let stored = mcp_oauth_repository::find_auth_code_by_hash(
        &mut connection, &oauth_resource_service::hash_token(raw_code),
    ).await.expect("read hashed code").expect("grant exists");
    assert_eq!(stored.scopes, vec!["mcp_worker.read", "offline_access"]);
    assert_eq!(stored.user_id, "owner-a");
    assert_eq!(stored.expires_at, "2026-12-04T12:05:00.000Z");

    let exchange = CodeRequest {
        client_id: &client.client_id, client_secret: None, code: raw_code,
        redirect_uri: REDIRECT, resource: Some(RESOURCE), verifier: VERIFIER,
    };
    let token_policy = TokenPolicy { resource: RESOURCE, access_ttl_seconds: 900, refresh_ttl_seconds: 2592000 };
    let issued = oauth_token_service::exchange_code(&mut connection, &exchange, &token_policy, now())
        .await.expect("exchange actual generated code");
    let principal = oauth_resource_service::verify_access_token(&mut connection, &issued.access_token, RESOURCE, now())
        .await.expect("verify issued bearer");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(principal.principal_id, "principal:user:owner-a");
}

#[tokio::test]
async fn denial_redirect_never_creates_code_and_removes_stale_code() {

    let mut connection = fixture().await;
    let client = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register client");
    let location = oauth_consent_service::authorize_user(
        &mut connection, &session(), &request(&client.client_id), &policy(), ConsentDecision::Deny, now(),
    ).await.expect("deny consent");

    let target = Url::parse(&location).expect("parse redirect");
    assert!(target.query_pairs().any(|(key, value)| key == "error" && value == "access_denied"));
    assert!(!target.query_pairs().any(|(key, _)| key == "code"));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut connection).await.expect("count codes");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn stale_session_cross_owner_and_unowned_confidential_are_denied() {

    let mut connection = fixture().await;
    let client = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register client");
    let mut stale = session();
    stale.session_version = 0;
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &stale, &request(&client.client_id), &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::InvalidSession)));

    sqlx::query("UPDATE mcp_oauth_clients SET is_public=0,owner_user_id='owner-b',principal_id='principal:user:owner-b' WHERE client_id=?")
        .bind(&client.client_id).execute(&mut connection).await.expect("make other-owned fixture");
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &request(&client.client_id), &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::Forbidden)));

    sqlx::query("UPDATE mcp_oauth_clients SET owner_user_id=NULL WHERE client_id=?")
        .bind(&client.client_id).execute(&mut connection).await.expect("make unowned confidential fixture");
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &request(&client.client_id), &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::Forbidden)));
}

#[tokio::test]
async fn invalid_redirect_resource_pkce_and_disabled_client_are_denied() {

    let mut connection = fixture().await;
    let client = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register client");
    let mut invalid = request(&client.client_id);
    invalid.redirect_uri = "https://other.invalid/callback";
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &invalid, &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::InvalidRedirect)));

    invalid = request(&client.client_id);
    invalid.resource = "https://other.invalid/mcp";
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &invalid, &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::InvalidResource)));

    invalid = request(&client.client_id);
    invalid.challenge_method = "plain";
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &invalid, &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::InvalidPkce)));

    sqlx::query("UPDATE mcp_oauth_clients SET status='disabled' WHERE client_id=?")
        .bind(&client.client_id).execute(&mut connection).await.expect("disable fixture client");
    assert!(matches!(oauth_consent_service::authorize_user(
        &mut connection, &session(), &request(&client.client_id), &policy(), ConsentDecision::Allow, now(),
    ).await, Err(ConsentError::UnauthorizedClient)));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut connection).await.expect("count codes");
    assert_eq!(count, 0);
}

use std::sync::Arc;
use std::time::SystemTime;

use axum::{Router, body::{Body, to_bytes}, http::{Request, StatusCode, header}, routing::post};
use tower::ServiceExt;
use tokio::sync::Mutex;

use app::auth::{memory_session_store::MemorySessionStore, session_security};
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::{self, FixtureConsentEndpoint};
use app::repositories::user_repository;

async fn http_fixture() -> (Router, Arc<FixtureConsentEndpoint>, String, String, String) {

    let mut connection = fixture().await;
    let client = oauth_consent_service::register_public_client(&mut connection, &registration(), now())
        .await.expect("register fixture client");
    let record = user_repository::find_by_id(&mut connection, "owner-a")
        .await.expect("read user").expect("fixture user exists");
    let mut sessions = MemorySessionStore::new(None);
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();

    // Explicit test identity, not a route that accepts a user ID from callers.
    let session_id = session_security::establish_user_session(&mut sessions, None, &record.user, now_ms)
        .expect("establish synthetic authenticated session");
    let payload = sessions.get(&session_id, now_ms).expect("read synthetic session");
    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("read CSRF").to_owned();

    let signer = session_security::SessionSigner::new("synthetic-consent-signing-key")
        .expect("create fixture signer");
    let signed = signer.sign(&session_id).expect("sign fixture session");
    let encoded = percent_encoding::utf8_percent_encode(&signed, percent_encoding::NON_ALPHANUMERIC);
    let cookie = format!("mcp_worker.sid={encoded}");

    let context = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: Mutex::new(sessions),
        signer,
        resource: RESOURCE.to_owned(),
        issuer: "https://example.invalid".into(),
        code_ttl_seconds: 300,
    });

    let router = Router::new()
        .route("/oauth/register", post(oauth_consent_controller::register))
        .route("/oauth/authorize", post(oauth_consent_controller::authorize))
        .with_state(context.clone());

    (router, context, client.client_id, cookie, csrf)
}

fn consent_form(client_id: &str, action: &str, csrf: &str) -> String {

    serde_urlencoded::to_string([
        ("client_id", client_id), ("redirect_uri", REDIRECT), ("resource", RESOURCE),
        ("scope", "mcp_worker.read offline_access"), ("state", "fixture state"),
        ("code_challenge", CHALLENGE), ("code_challenge_method", "S256"),
        ("action", action), ("_csrf", csrf),
    ]).expect("encode consent form")
}

async fn post_consent(router: &Router, form: String, cookie: Option<&str>) -> axum::response::Response {

    let mut request = Request::builder().method("POST").uri("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");

    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    let request = request.body(Body::from(form)).expect("build fixture HTTP request");
    router.clone().oneshot(request).await.expect("invoke consent handler")
}

#[tokio::test]
async fn http_registration_returns_created_and_no_secret() {

    let (router, _, _, _, _) = http_fixture().await;

    let request = Request::builder().method("POST").uri("/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"client_name":"Fixture HTTP","redirect_uris":["https://example.invalid/callback"],"scope":"mcp_worker.read"}"#))
        .expect("build registration request");
    let response = router.clone().oneshot(request).await.expect("invoke registration");
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = to_bytes(response.into_body(), 65536).await.expect("read response");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("read JSON");
    assert_eq!(json["token_endpoint_auth_method"], "none");
    assert!(json["client_id"].as_str().expect("client ID").starts_with("br_public_"));
    assert!(json.get("client_secret").is_none());

    let request = Request::builder().method("POST").uri("/oauth/register")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("invalid")).expect("build invalid request");
    let response = router.oneshot(request).await.expect("invoke registration");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn http_consent_requires_signed_cookie_csrf_and_current_session() {

    let (router, context, client_id, cookie, csrf) = http_fixture().await;
    let form = consent_form(&client_id, "allow", &csrf);

    let missing = post_consent(&router, form.clone(), None).await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);

    let tampered_cookie = format!("{cookie}x");
    let tampered = post_consent(&router, form.clone(), Some(&tampered_cookie)).await;
    assert_eq!(tampered.status(), StatusCode::FORBIDDEN);

    let duplicate_cookie = format!("{cookie}; {cookie}");
    let duplicate = post_consent(&router, form.clone(), Some(&duplicate_cookie)).await;
    assert_eq!(duplicate.status(), StatusCode::FORBIDDEN);

    let bad_csrf = post_consent(&router, consent_form(&client_id, "allow", "wrong"), Some(&cookie)).await;
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    let bad_action = post_consent(&router, consent_form(&client_id, "unknown", &csrf), Some(&cookie)).await;
    assert_eq!(bad_action.status(), StatusCode::BAD_REQUEST);

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut *connection).await.expect("count codes");
    assert_eq!(count, 0);

    sqlx::query("UPDATE users SET session_version=2 WHERE id='owner-a'")
        .execute(&mut *connection).await.expect("invalidate fixture session");
    drop(connection);

    let stale = post_consent(&router, form, Some(&cookie)).await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_explicit_deny_and_allow_redirect_with_correct_state() {

    let (router, context, client_id, cookie, csrf) = http_fixture().await;

    let denied = post_consent(&router, consent_form(&client_id, "deny", &csrf), Some(&cookie)).await;
    assert_eq!(denied.status(), StatusCode::FOUND);
    let location = Url::parse(denied.headers()[header::LOCATION].to_str().expect("location"))
        .expect("parse denied redirect");
    assert!(location.query_pairs().any(|(key, value)| key == "error" && value == "access_denied"));
    assert!(!location.query_pairs().any(|(key, _)| key == "code"));

    let allowed = post_consent(&router, consent_form(&client_id, "allow", &csrf), Some(&cookie)).await;
    assert_eq!(allowed.status(), StatusCode::FOUND);
    assert_eq!(allowed.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(allowed.headers()[header::REFERRER_POLICY], "no-referrer");
    let location = Url::parse(allowed.headers()[header::LOCATION].to_str().expect("location"))
        .expect("parse allowed redirect");
    assert!(location.query_pairs().any(|(key, value)| key == "state" && value == "fixture state"));
    let raw_code = location.query_pairs().find(|(key, _)| key == "code").expect("issued code").1;
    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let stored = mcp_oauth_repository::find_auth_code_by_hash(
        &mut connection, &oauth_resource_service::hash_token(&raw_code),
    ).await.expect("lookup code").expect("grant exists");
    assert_eq!(stored.user_id, "owner-a");
}

#[tokio::test]
async fn rate_limited_registration_stops_before_database_insert() {

    use std::net::SocketAddr;
    use axum::{extract::ConnectInfo, middleware};
    use app::auth::rate_limiter::{self, RateLimiter};

    let (router, context, _, _, _) = http_fixture().await;
    let limiter = Arc::new(Mutex::new(RateLimiter::registration()));
    let router = router.layer(middleware::from_fn_with_state(limiter, rate_limiter::enforce));
    let peer: SocketAddr = "192.0.2.10:1234".parse().expect("fixture peer");

    for index in 0..11 {
        let mut request = Request::builder().method("POST").uri("/oauth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"client_name":"Rate fixture","redirect_uris":["https://example.invalid/callback"]}"#))
            .expect("build registration");
        request.extensions_mut().insert(ConnectInfo(peer));
        let response = router.clone().oneshot(request).await.expect("invoke registration");

        let expected = if index < 10 { StatusCode::CREATED } else { StatusCode::TOO_MANY_REQUESTS };
        assert_eq!(response.status(), expected);
    }

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection).await.expect("count fixture clients");
    assert_eq!(count, 11); // One initial fixture and ten successful requests.
}

async fn browser_fixture() -> (Router, Arc<FixtureConsentEndpoint>, String, String) {

    let (router, context, client_id, _, _) = http_fixture().await;
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/bcrypt.json"))
        .expect("read synthetic bcrypt fixture");
    let password = fixture["password"].as_str().expect("fixture password").to_owned();

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE users SET password_hash=? WHERE id='owner-a'")
        .bind(fixture["hash"].as_str().expect("fixture hash"))
        .execute(&mut *connection).await.expect("seed synthetic password");
    drop(connection);

    let browser = app::browser_auth_controller::fixture_router(context.clone())
        .expect("disposable browser router");
    let router = router.merge(browser);

    (router, context, client_id, password)
}

fn cookie_from_response(response: &axum::response::Response) -> String {

    let header = response.headers()[header::SET_COOKIE].to_str().expect("cookie");
    header.split(';').next().expect("cookie pair").to_owned()
}

async fn anonymous_login(router: &Router, path: &str) -> (String, String) {

    let request = Request::builder().method("GET").uri(path)
        .body(Body::empty()).expect("build login page request");
    let response = router.clone().oneshot(request).await.expect("invoke login page");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let cookie = cookie_from_response(&response);
    let cookie_flags = response.headers()[header::SET_COOKIE].to_str().expect("cookie flags");

    for flag in ["HttpOnly", "Secure", "SameSite=Lax", "Max-Age=86400", "Path=/"] {
        assert!(cookie_flags.contains(flag));
    }

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read login page JSON");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse login page JSON");
    let csrf = json["csrfToken"].as_str().expect("anonymous CSRF").to_owned();

    (cookie, csrf)
}

async fn browser_post(
    router: &Router,
    path: &str,
    form: String,
    cookie: &str,
) -> axum::response::Response {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;

    let mut request = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(form)).expect("build browser POST");
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));
    router.clone().oneshot(request).await.expect("invoke browser handler")
}

fn login_form(password: &str, csrf: &str, destination: &str) -> String {

    serde_urlencoded::to_string([
        ("username", "fixture-a"), ("password", password),
        ("_csrf", csrf), ("returnTo", destination),
    ]).expect("encode login form")
}

async fn session_csrf(context: &FixtureConsentEndpoint, cookie: &str) -> String {

    let (_, encoded) = cookie.split_once('=').expect("cookie value");
    let decoded = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    let session_id = context.signer.verify(&decoded).expect("verify cookie");
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = context.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms).expect("session exists");
    payload["csrfToken"].as_str().expect("csrf exists").to_owned()
}

#[tokio::test]
async fn actual_password_login_to_consent_to_logout_invalidates_both_old_sessions() {

    let (router, context, client_id, password) = browser_fixture().await;
    let (anonymous_cookie, anonymous_csrf) = anonymous_login(&router, "/login").await;

    let login = browser_post(&router, "/login",
        login_form(&password, &anonymous_csrf, "/oauth/authorize?fixture=1"),
        &anonymous_cookie,
    ).await;
    assert_eq!(login.status(), StatusCode::OK);
    let authenticated_cookie = cookie_from_response(&login);
    assert_ne!(authenticated_cookie, anonymous_cookie);
    let bytes = to_bytes(login.into_body(), 65536).await.expect("read login response");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse login response");
    assert_eq!(json["redirectTo"], "/oauth/authorize?fixture=1");

    let old_login = browser_post(&router, "/login",
        login_form(&password, &anonymous_csrf, "/account"), &anonymous_cookie,
    ).await;
    assert_eq!(old_login.status(), StatusCode::FORBIDDEN);

    let csrf = session_csrf(&context, &authenticated_cookie).await;
    assert_ne!(csrf, anonymous_csrf);

    let consent = post_consent(&router, consent_form(&client_id, "allow", &csrf), Some(&authenticated_cookie)).await;
    assert_eq!(consent.status(), StatusCode::FOUND);

    let wrong_logout = browser_post(&router, "/logout", "_csrf=wrong".into(), &authenticated_cookie).await;
    assert_eq!(wrong_logout.status(), StatusCode::FORBIDDEN);

    let logout = browser_post(&router, "/logout", format!("_csrf={csrf}"), &authenticated_cookie).await;
    assert_eq!(logout.status(), StatusCode::FOUND);
    assert_eq!(logout.headers()[header::LOCATION], "/login");
    assert!(logout.headers()[header::SET_COOKIE].to_str().expect("clearing cookie").contains("Max-Age=0"));

    let replay = post_consent(&router, consent_form(&client_id, "allow", &csrf), Some(&authenticated_cookie)).await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn password_login_rejects_wrong_password_csrf_and_external_redirect() {

    let (router, _, _, password) = browser_fixture().await;
    let (cookie, csrf) = anonymous_login(&router, "/login?returnTo=%2F%2Fother.invalid").await;

    let denied = browser_post(&router, "/login", login_form(&password, "bad", "/account"), &cookie).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key(header::SET_COOKIE));

    let denied = browser_post(&router, "/login", login_form("wrong-password", &csrf, "/account"), &cookie).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let allowed = browser_post(&router, "/login", login_form(&password, &csrf, "//other.invalid"), &cookie).await;
    assert_eq!(allowed.status(), StatusCode::OK);
    let bytes = to_bytes(allowed.into_body(), 65536).await.expect("read login response");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse response");
    assert_eq!(json["redirectTo"], "/account");
}

#[tokio::test]
async fn login_rate_limit_prevents_sixth_attempt() {

    let (router, _, _, password) = browser_fixture().await;
    let (cookie, csrf) = anonymous_login(&router, "/login").await;

    for _ in 0..5 {
        let denied = browser_post(&router, "/login", login_form(&password, "bad", "/account"), &cookie).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    let blocked = browser_post(&router, "/login", login_form(&password, &csrf, "/account"), &cookie).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn fixture_admin_password_login_regenerates_session_and_is_not_user_consent() {

    use app::auth::admin_identity_service::AdminIdentity;
    use app::auth::passkey_bindings::PasskeyBindings;

    let (router, context, client_id, _, _) = http_fixture().await;
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("fixture bindings");
    let admin = AdminIdentity::new("fixture-admin", "synthetic-admin-password", &bindings)
        .expect("fixture admin");
    let browser = app::browser_auth_controller::fixture_router_with_admin(context.clone(), Some(admin))
        .expect("isolated router");
    let router = router.merge(browser);
    let (cookie, csrf) = anonymous_login(&router, "/login?returnTo=%2Fadmin%2Fusers").await;

    let form = |password: &str, token: &str| serde_urlencoded::to_string([
        ("username", "fixture-admin"), ("password", password), ("_csrf", token),
        ("returnTo", "/admin/users"),
    ]).expect("encode form");

    let invalid = browser_post(&router, "/login", form("invalid-password", &csrf), &cookie).await;
    assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    let invalid = browser_post(&router, "/login", form("synthetic-admin-password", "invalid"), &cookie).await;
    assert_eq!(invalid.status(), StatusCode::FORBIDDEN);

    let response = browser_post(&router, "/login", form("synthetic-admin-password", &csrf), &cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    let fresh_cookie = cookie_from_response(&response);
    assert_ne!(fresh_cookie, cookie);

    let bytes = to_bytes(response.into_body(), 65536).await.expect("read login response");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse login response");
    assert_eq!(json["redirectTo"], "/admin/users");

    let fresh_csrf = session_csrf(&context, &fresh_cookie).await;
    let denied = post_consent(&router, consent_form(&client_id, "allow", &fresh_csrf), Some(&fresh_cookie)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let request = Request::builder().method("GET").uri("/login")
        .header(header::COOKIE, &fresh_cookie)
        .body(Body::empty()).expect("build login request");
    let response = router.clone().oneshot(request).await.expect("check current admin");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], "/admin");

    let logout = browser_post(&router, "/logout", format!("_csrf={fresh_csrf}"), &fresh_cookie).await;
    assert_eq!(logout.status(), StatusCode::FOUND);
    let replay = browser_post(&router, "/logout", format!("_csrf={fresh_csrf}"), &fresh_cookie).await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
}

async fn ui_state(router:&Router,view:&str,cookie:Option<&str>) -> (StatusCode,axum::http::HeaderMap,serde_json::Value) {

    let query = serde_urlencoded::to_string([("view",view)]).expect("view query");
    let mut request = Request::builder().method("GET").uri(format!("/api/ui/state?{query}"));
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE,cookie);
    }
    let response = router.clone().oneshot(request.body(Body::empty()).expect("UI request")).await.expect("invoke UI state");
    let status = response.status();
    let headers = response.headers().clone();
    assert_eq!(headers[header::CACHE_CONTROL],"no-store, private");
    assert_eq!(headers[header::VARY],"Cookie");
    let bytes = to_bytes(response.into_body(),65536).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status,headers,value)
}

async fn seed_owned_ui_clients(context:&FixtureConsentEndpoint) {

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::raw_sql("INSERT INTO mcp_oauth_clients
        (id,client_id,client_secret_hash,display_name,principal_id,profile_id,owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
        VALUES ('owned-a','ui-client-a','never-return-hash-a','Fixture A','principal:user:owner-a','profile-a','owner-a','[]','[\"mcp_worker.read\"]','2026-12-04','2026-12-04'),
        ('owned-b','ui-client-b','never-return-hash-b','Fixture B','principal:user:owner-b','profile-b','owner-b','[]','[]','2026-12-04','2026-12-04')")
        .execute(&mut *connection).await.expect("seed scoped public projections");
}

#[tokio::test]
async fn ui_state_creates_anonymous_csrf_session_and_scopes_authenticated_client_views() {

    let (router,context,_,password) = browser_fixture().await;
    seed_owned_ui_clients(&context).await;
    let (status,headers,login) = ui_state(&router,"/login",None).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(login["role"],serde_json::Value::Null);
    assert_eq!(login["identity"],serde_json::Value::Null);
    assert_eq!(login["fixtureOnly"],true);
    assert_eq!(login["endpoint"],RESOURCE);
    assert_eq!(login["runtime"]["toolCount"],0);
    let csrf = login["csrfToken"].as_str().expect("CSRF");
    assert_eq!(csrf.len(),48);
    let cookie = headers[header::SET_COOKIE].to_str().expect("cookie").split(';').next().expect("cookie pair");
    let (status,_,denied) = ui_state(&router,"/account/clients",Some(cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
    let response = browser_post(&router,"/login",login_form(&password,csrf,"/account/clients"),cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let fresh_cookie = cookie_from_response(&response);
    assert_ne!(fresh_cookie,cookie);

    let (status,_,state) = ui_state(&router,"/account/clients",Some(&fresh_cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(state["role"],"user");
    assert_eq!(state["identity"]["id"],"owner-a");
    assert_ne!(state["csrfToken"],csrf);
    assert_eq!(state["data"]["clients"].as_array().expect("clients").len(),1);
    assert_eq!(state["data"]["clients"][0]["client_id"],"ui-client-a");
    assert_eq!(state["secret"],serde_json::Value::Null);
    assert!(!state.to_string().contains("never-return-hash"));
    assert!(!state.to_string().contains("ui-client-b"));
    let (_,_,overview) = ui_state(&router,"/account/connect",Some(&fresh_cookie)).await;
    assert_eq!(overview["data"]["clientCount"],1);
    let (status,_,denied) = ui_state(&router,"/admin/clients",Some(&fresh_cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
    let (status,_,unsupported) = ui_state(&router,"/account/workers",Some(&fresh_cookie)).await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unsupported["code"],"UI_VIEW_UNAVAILABLE");

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE users SET session_version=session_version+1 WHERE id='owner-a'")
        .execute(&mut *connection).await.expect("invalidate session");
    drop(connection);
    let (status,_,denied) = ui_state(&router,"/account/clients",Some(&fresh_cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
}

#[tokio::test]
async fn ui_state_admin_reads_public_users_and_clients_without_user_role_fallback() {

    use app::auth::admin_identity_service::AdminIdentity;
    use app::auth::passkey_bindings::PasskeyBindings;
    let (_,context,_,_,_) = http_fixture().await;
    seed_owned_ui_clients(&context).await;
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("fixture bindings");
    let admin = AdminIdentity::new("fixture-admin","synthetic-admin-password",&bindings).expect("fixture admin");
    let router = app::browser_auth_controller::fixture_router_with_admin(context.clone(),Some(admin)).expect("admin fixture");
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let form = serde_urlencoded::to_string([
        ("username","fixture-admin"),("password","synthetic-admin-password"),("_csrf",&csrf),
        ("returnTo","/admin/users"),
    ]).expect("login form");
    let response = browser_post(&router,"/login",form,&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,state) = ui_state(&router,"/admin/users",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(state["identity"]["id"],"env-admin");
    assert_eq!(state["role"],"admin");
    assert_eq!(state["data"]["users"].as_array().expect("users").len(),2);
    assert!(!state.to_string().contains("password_hash"));
    let (status,_,clients) = ui_state(&router,"/admin/clients",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(clients["data"]["clients"].as_array().expect("clients").len(),3);
    assert!(!clients.to_string().contains("never-return-hash"));
    let (status,_,denied) = ui_state(&router,"/account/clients",Some(&cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
}

#[tokio::test]
async fn browser_ui_and_password_fixture_fail_closed_when_challenge_is_configured() {

    let (router,context,_,password) = browser_fixture().await;
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('turnstile.enabled','true','2026-12-04')")
        .execute(&mut *connection).await.expect("configure synthetic challenge");
    drop(connection);
    let (status,_,state) = ui_state(&router,"/login",Some(&cookie)).await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(state["code"],"TURNSTILE_UNAVAILABLE");
    let response = browser_post(&router,"/login",login_form(&password,&csrf,"/account"),&cookie).await;
    assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let (_,_,denied) = ui_state(&router,"/account",Some(&cookie)).await;
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
}

fn consent_view(client_id:&str,challenge:&str,resource:&str) -> String {

    let query = serde_urlencoded::to_string([
        ("client_id",client_id),("redirect_uri",REDIRECT),("response_type","code"),
        ("scope","mcp_worker.read offline_access mcp_worker.terminal"),("state","fixture state +&"),
        ("code_challenge",challenge),("code_challenge_method","S256"),("resource",resource),
    ]).expect("consent query");
    let view = format!("/oauth/authorize?{query}");

    view
}

#[tokio::test]
async fn ui_consent_preview_is_read_only_and_post_revalidates_current_client() {

    let (router,context,client_id,password) = browser_fixture().await;
    let view = consent_view(&client_id,CHALLENGE,RESOURCE);
    let (status,_,denied) = ui_state(&router,&view,None).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");

    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let response = browser_post(&router,"/login",login_form(&password,&csrf,"/account"),&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,state) = ui_state(&router,&view,Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let consent = &state["data"]["consent"];
    assert_eq!(consent["client_id"],client_id);
    assert_eq!(consent["redirect_uri"],REDIRECT);
    assert_eq!(consent["redirectUri"],REDIRECT);
    assert_eq!(consent["resource"],RESOURCE);
    assert_eq!(consent["state"],"fixture state +&");
    assert_eq!(consent["scopes"],serde_json::json!(["mcp_worker.read","offline_access"]));
    assert_eq!(consent["scope"],"mcp_worker.read offline_access");
    assert_eq!(consent["code_challenge"],CHALLENGE);
    assert_eq!(consent["code_challenge_method"],"S256");
    assert!(!state.to_string().contains("client_secret"));

    for (invalid_view,code) in [
        (consent_view(&client_id,"invalid",RESOURCE),"invalid_request"),
        (consent_view(&client_id,CHALLENGE,"https://other.invalid/mcp"),"invalid_target"),
        (format!("{view}&client_id=duplicate"),"invalid_request"),
    ] {
        let (status,_,denied) = ui_state(&router,&invalid_view,Some(&cookie)).await;
        assert_eq!(status,StatusCode::BAD_REQUEST);
        assert_eq!(denied["code"],code);
    }
    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_authorization_codes")
        .fetch_one(&mut *connection).await.expect("no code issued by preview");
    assert_eq!(count,0);
    let authorized:Option<String> = sqlx::query_scalar("SELECT last_authorized_at FROM mcp_oauth_clients WHERE client_id=?")
        .bind(&client_id).fetch_one(&mut *connection).await.expect("authorization timestamp");
    assert!(authorized.is_none());
    sqlx::query("UPDATE mcp_oauth_clients SET status='disabled' WHERE client_id=?")
        .bind(&client_id).execute(&mut *connection).await.expect("disable client after preview");
    drop(connection);
    let csrf = state["csrfToken"].as_str().expect("fresh CSRF");
    let response = post_consent(&router,consent_form(&client_id,"allow",csrf),Some(&cookie)).await;
    assert_eq!(response.status(),StatusCode::BAD_REQUEST);
    let (status,_,denied) = ui_state(&router,&view,Some(&cookie)).await;
    assert_eq!(status,StatusCode::BAD_REQUEST);
    assert_eq!(denied["code"],"unauthorized_client");
}

async fn seed_ui_audit(context:&FixtureConsentEndpoint) {

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    for index in 0..25 {
        let id = format!("fixture-audit-{index:02}");
        sqlx::query("INSERT INTO mcp_request_audit
            (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,request_payload,response_payload,created_at)
            VALUES (?,?,'ui-client-a','principal:user:owner-a','owner-a','tools/call','runtime_info','SUCCESS',200,10,'synthetic-private-request','synthetic-private-response','2026-12-04')")
            .bind(&id).bind(&id).execute(&mut *connection).await.expect("seed owner audit");
    }
    sqlx::raw_sql("INSERT INTO mcp_request_audit
        (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
        VALUES ('fixture-other-audit','other-request','ui-client-b','principal:user:owner-b','owner-b','tools/call','workspace_exec','DENIED',403,3,'2026-12-05')")
        .execute(&mut *connection).await.expect("seed other owner audit");
}

#[tokio::test]
async fn account_activity_uses_historical_principal_and_omits_payloads() {

    let (router,context,_,password) = browser_fixture().await;
    seed_owned_ui_clients(&context).await;
    seed_ui_audit(&context).await;
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let response = browser_post(&router,"/login",login_form(&password,&csrf,"/account/activity"),&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,state) = ui_state(&router,"/account/activity",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let logs = state["data"]["logs"].as_array().expect("owner history");
    assert_eq!(logs.len(),25);
    assert!(logs.iter().all(|log| log["tool_name"]=="runtime_info" && log.as_object().expect("summary").len()==5));
    assert!(!state.to_string().contains("synthetic-private"));
    assert!(!state.to_string().contains("other-request"));
    let (status,_,denied) = ui_state(&router,"/admin/audit",Some(&cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
}

#[tokio::test]
async fn admin_audit_filters_and_page_counts_use_bound_summary_queries() {

    use app::auth::admin_identity_service::AdminIdentity;
    use app::auth::passkey_bindings::PasskeyBindings;
    let (_,context,_,_,_) = http_fixture().await;
    seed_owned_ui_clients(&context).await;
    seed_ui_audit(&context).await;
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("bindings");
    let admin = AdminIdentity::new("fixture-admin","synthetic-admin-password",&bindings).expect("admin");
    let router = app::browser_auth_controller::fixture_router_with_admin(context,Some(admin)).expect("router");
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let form = serde_urlencoded::to_string([("username","fixture-admin"),("password","synthetic-admin-password"),
        ("_csrf",&csrf),("returnTo","/admin/audit")]).expect("form");
    let response = browser_post(&router,"/login",form,&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,state) = ui_state(&router,"/admin/audit?client_id=ui-client-a&tool_name=runtime_info&result=success&q=Fixture+A&page=2",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let data = &state["data"];
    assert_eq!(data["total"],25);
    assert_eq!(data["page"],2);
    assert_eq!(data["perPage"],20);
    assert_eq!(data["logs"].as_array().expect("second page").len(),5);
    assert_eq!(data["filters"]["result"],"SUCCESS");
    assert_eq!(data["toolNames"],serde_json::json!(["runtime_info","workspace_exec"]));
    assert_eq!(data["logs"][0]["client_display_name"],"Fixture A");
    assert!(data["logs"][0].get("request_payload").is_none());
    assert!(data["logs"][0].get("response_payload").is_none());
    assert!(!state.to_string().contains("synthetic-private"));
    let (status,_,state) = ui_state(&router,"/admin/audit?q=%27%20OR%201%3D1--&page=0",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(state["data"]["total"],0);
    assert_eq!(state["data"]["page"],1);
    let (status,_,denied) = ui_state(&router,"/account/activity",Some(&cookie)).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");
}

async fn fixture_json_response(response:axum::response::Response) -> serde_json::Value {

    let bytes = to_bytes(response.into_body(),65536).await.expect("bounded fixture response");
    serde_json::from_slice(&bytes).expect("fixture JSON")
}

async fn fixture_sse_response(response:axum::response::Response) -> serde_json::Value {

    let media = response.headers()[header::CONTENT_TYPE].to_str().expect("content type").to_owned();
    assert!(media.starts_with("text/event-stream"));
    let bytes = to_bytes(response.into_body(),65536).await.expect("bounded SSE");
    mcp_response::decode_response(&media,&bytes)
}

async fn combined_mcp_call(router:&Router,token:&str) -> axum::response::Response {

    let request = Request::builder().method("POST").uri("/mcp")
        .header(header::HOST,"example.invalid")
        .header(header::AUTHORIZATION,format!("Bearer {token}"))
        .header(header::CONTENT_TYPE,"application/json")
        .header(header::ACCEPT,"application/json, text/event-stream")
        .header("mcp-protocol-version","2025-03-26")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"runtime_info","arguments":{}}}"#))
        .expect("MCP request");
    router.clone().oneshot(request).await.expect("combined MCP")
}

#[tokio::test]
async fn combined_router_public_client_login_consent_exchange_refresh_revoke_and_mcp() {

    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    use app::worker_controller::WorkerEndpoint;

    let mut connection = fixture().await;
    let password_fixture:serde_json::Value = serde_json::from_str(include_str!("fixtures/bcrypt.json")).expect("synthetic password fixture");
    sqlx::query("UPDATE users SET password_hash=? WHERE id='owner-a'")
        .bind(password_fixture["hash"].as_str().expect("synthetic hash"))
        .execute(&mut connection).await.expect("seed fixture login");
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture broker");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(&worker,MemorySessionStore::new(None),
        session_security::SessionSigner::new("synthetic-integrated-oauth-key").expect("signer"),
        "https://example.invalid".to_owned(),300));
    let router = app::browser_auth_controller::fixture_router_with_worker(shared,None,worker.clone()).expect("combined router");

    let metadata = serde_json::json!({"client_name":"Combined OAuth fixture","redirect_uris":[REDIRECT],
        "scope":"mcp_worker.read offline_access","token_endpoint_auth_method":"none",
        "response_types":["code"],"grant_types":["authorization_code","refresh_token"]}).to_string();
    let registration_request = || Request::builder().method("POST").uri("/oauth/register")
        .header(header::CONTENT_TYPE,"application/json").body(Body::from(metadata.clone())).expect("registration");
    let missing_peer = router.clone().oneshot(registration_request()).await.expect("no trusted peer");
    assert_eq!(missing_peer.status(),StatusCode::SERVICE_UNAVAILABLE);
    let mut request = registration_request();
    request.extensions_mut().insert(ConnectInfo("192.0.2.11:1234".parse::<SocketAddr>().expect("fixture peer")));
    let response = router.clone().oneshot(request).await.expect("registration route");
    assert_eq!(response.status(),StatusCode::CREATED);
    assert_eq!(response.headers()["ratelimit-limit"],"10");
    let registered = fixture_json_response(response).await;
    let client_id = registered["client_id"].as_str().expect("client ID");
    assert!(registered.get("client_secret").is_none());

    let (status,headers,login) = ui_state(&router,"/login",None).await;
    assert_eq!(status,StatusCode::OK);
    let anonymous_cookie = headers[header::SET_COOKIE].to_str().expect("cookie").split(';').next().expect("cookie pair");
    let response = browser_post(&router,"/login",login_form(password_fixture["password"].as_str().expect("synthetic password"),
        login["csrfToken"].as_str().expect("CSRF"),"/account"),anonymous_cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,preview) = ui_state(&router,&consent_view(client_id,CHALLENGE,RESOURCE),Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let csrf = preview["csrfToken"].as_str().expect("authenticated CSRF");
    let consent = browser_post(&router,"/oauth/authorize",consent_form(client_id,"allow",csrf),&cookie).await;
    assert_eq!(consent.status(),StatusCode::FOUND);
    assert_eq!(consent.headers()["ratelimit-limit"],"120");
    let redirect = Url::parse(consent.headers()[header::LOCATION].to_str().expect("redirect")).expect("valid redirect");
    let code = redirect.query_pairs().find(|(key,_)| key=="code").expect("authorization code").1.into_owned();
    let form = serde_urlencoded::to_string([("grant_type","authorization_code"),("client_id",client_id),
        ("code",code.as_str()),("redirect_uri",REDIRECT),("resource",RESOURCE),("code_verifier",VERIFIER)]).expect("exchange form");
    let response = browser_post(&router,"/oauth/token",form.clone(),"").await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
    let tokens = fixture_json_response(response).await;
    assert_eq!(tokens["expires_in"],900);
    let access = tokens["access_token"].as_str().expect("access token");
    let refresh = tokens["refresh_token"].as_str().expect("refresh token");
    let replay = browser_post(&router,"/oauth/token",form,"").await;
    assert_eq!(replay.status(),StatusCode::BAD_REQUEST);
    let response = combined_mcp_call(&router,access).await;
    assert_eq!(response.status(),StatusCode::OK);
    let result = fixture_sse_response(response).await;
    assert_eq!(result["result"]["structuredContent"]["backend"],"rust");
    assert_eq!(result["result"]["structuredContent"]["tool_count"],16);

    let refresh_form = serde_urlencoded::to_string([("grant_type","refresh_token"),("client_id",client_id),
        ("refresh_token",refresh),("resource",RESOURCE)]).expect("refresh form");
    let response = browser_post(&router,"/oauth/token",refresh_form,"").await;
    assert_eq!(response.status(),StatusCode::OK);
    let rotated = fixture_json_response(response).await;
    let new_access = rotated["access_token"].as_str().expect("rotated access");
    assert_ne!(new_access,access);
    assert_ne!(rotated["refresh_token"],refresh);
    let response = combined_mcp_call(&router,new_access).await;
    assert_eq!(response.status(),StatusCode::OK);
    let result = fixture_sse_response(response).await;
    assert_eq!(result["result"]["structuredContent"]["backend"],"rust");
    let revoke_form = serde_urlencoded::to_string([("client_id",client_id),("token",new_access),("token_type_hint","access_token")])
        .expect("revoke form");
    let response = browser_post(&router,"/oauth/revoke",revoke_form,"").await;
    assert_eq!(response.status(),StatusCode::OK);
    let response = combined_mcp_call(&router,new_access).await;
    assert_eq!(response.status(),StatusCode::UNAUTHORIZED);
    let denied = fixture_json_response(response).await;
    assert_eq!(denied["code"],"REVOKED_TOKEN");
    let (status,_,activity) = ui_state(&router,"/account/activity",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(activity["data"]["logs"].as_array().expect("MCP audit history").len(),2);
    assert!(!activity.to_string().contains(new_access));
    assert_eq!(worker.shutdown().await,Ok(()));
}

#[tokio::test]
async fn combined_admin_consent_only_authorizes_unowned_confidential_clients() {

    use app::auth::admin_identity_service::AdminIdentity;
    use app::auth::passkey_bindings::PasskeyBindings;
    use app::worker_controller::WorkerEndpoint;
    const SECRET:&str = "synthetic-admin-client-secret";
    let mut connection = fixture().await;
    let public = oauth_consent_service::register_public_client(&mut connection,&registration(),now()).await.expect("public fixture");
    for (id,owner,principal) in [("admin-client",None,"principal:fixture-admin"),("personal-client",Some("owner-a"),"principal:user:owner-a")] {
        sqlx::query("INSERT INTO mcp_oauth_clients
            (id,client_id,client_secret_hash,display_name,principal_id,profile_id,owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
            VALUES (?,?,?,'Confidential fixture',?,'profile-fixture',?,?,'[\"mcp_worker.read\",\"offline_access\"]','2026-12-04','2026-12-04')")
            .bind(id).bind(id).bind(oauth_resource_service::hash_token(SECRET)).bind(principal).bind(owner)
            .bind(serde_json::to_string(&[REDIRECT]).expect("redirect JSON"))
            .execute(&mut connection).await.expect("seed confidential fixture");
    }
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("broker");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(&worker,MemorySessionStore::new(None),
        session_security::SessionSigner::new("synthetic-admin-oauth-session-key").expect("signer"),
        "https://example.invalid".to_owned(),300));
    let bindings = PasskeyBindings::new("synthetic-admin-binding-key").expect("bindings");
    let admin = AdminIdentity::new("fixture-admin","synthetic-admin-password",&bindings).expect("admin");
    let router = app::browser_auth_controller::fixture_router_with_worker(shared.clone(),Some(admin),worker.clone()).expect("combined");
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let form = serde_urlencoded::to_string([("username","fixture-admin"),("password","synthetic-admin-password"),
        ("_csrf",&csrf),("returnTo","/admin/clients")]).expect("login form");
    let response = browser_post(&router,"/login",form,&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,preview) = ui_state(&router,&consent_view("admin-client",CHALLENGE,RESOURCE),Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(preview["data"]["consent"]["client_id"],"admin-client");
    let csrf = preview["csrfToken"].as_str().expect("CSRF");
    for client_id in [public.client_id.as_str(),"personal-client"] {
        let (status,_,denied) = ui_state(&router,&consent_view(client_id,CHALLENGE,RESOURCE),Some(&cookie)).await;
        assert_eq!(status,StatusCode::FORBIDDEN);
        assert_eq!(denied["code"],"access_denied");
        let response = browser_post(&router,"/oauth/authorize",consent_form(client_id,"allow",csrf),&cookie).await;
        assert_eq!(response.status(),StatusCode::FORBIDDEN);
    }
    let response = browser_post(&router,"/oauth/authorize",consent_form("admin-client","allow","invalid-csrf"),&cookie).await;
    assert_eq!(response.status(),StatusCode::FORBIDDEN);
    let response = browser_post(&router,"/oauth/authorize",consent_form("admin-client","allow",csrf),&cookie).await;
    assert_eq!(response.status(),StatusCode::FOUND);
    let redirect = Url::parse(response.headers()[header::LOCATION].to_str().expect("redirect")).expect("safe redirect");
    let code = redirect.query_pairs().find(|(key,_)| key=="code").expect("issued code").1.into_owned();
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let grants:Vec<(String,String,String)> = sqlx::query_as("SELECT client_id,user_id,principal_id FROM mcp_oauth_authorization_codes")
        .fetch_all(&mut *connection).await.expect("authorized grant");
    assert_eq!(grants,vec![("admin-client".into(),"env-admin".into(),"principal:fixture-admin".into())]);
    drop(connection);
    let form = serde_urlencoded::to_string([("grant_type","authorization_code"),("client_id","admin-client"),("client_secret",SECRET),
        ("code",code.as_str()),("redirect_uri",REDIRECT),("resource",RESOURCE),("code_verifier",VERIFIER)]).expect("exchange form");
    let response = browser_post(&router,"/oauth/token",form,"").await;
    assert_eq!(response.status(),StatusCode::OK);
    let token = fixture_json_response(response).await;
    let response = combined_mcp_call(&router,token["access_token"].as_str().expect("bearer")).await;
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(fixture_sse_response(response).await["result"]["structuredContent"]["backend"],"rust");

    // Tamper the synthetic server-side generation, not the caller role.
    let (_,encoded) = cookie.split_once('=').expect("cookie value");
    let signed = percent_encoding::percent_decode_str(encoded).decode_utf8().expect("decoded cookie");
    let id = shared.signer.verify(&signed).expect("signed session");
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let mut sessions = shared.sessions.lock().await;
    let mut payload = sessions.get(id,now_ms).expect("admin session");
    payload.insert("adminGeneration".into(),serde_json::json!("stale-generation"));
    sessions.set(id,&payload,now_ms,None).expect("invalidate generation");
    drop(sessions);
    let response = browser_post(&router,"/oauth/authorize",consent_form("admin-client","allow",csrf),&cookie).await;
    assert_eq!(response.status(),StatusCode::FORBIDDEN);
    assert_eq!(worker.shutdown().await,Ok(()));
}

#[tokio::test]
async fn admin_consents_operator_public_client_and_reaches_admin_fleet() {

    use app::auth::admin_identity_service::AdminIdentity;
    use app::auth::passkey_bindings::PasskeyBindings;
    use app::worker_controller::WorkerEndpoint;
    let mut connection = fixture().await;
    sqlx::raw_sql(
        "INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
         VALUES ('w-admin','admin-bot','pk','[]',NULL,'legacy',1,'online','2026-12-04','2026-12-04'),
                ('w-owner','owner-bot','pk','[]','owner-a','legacy',1,'online','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed workers");
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("broker");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(&worker,MemorySessionStore::new(None),
        session_security::SessionSigner::new("synthetic-admin-public-session-key").expect("signer"),
        "https://example.invalid".to_owned(),300));
    let bindings = PasskeyBindings::new("synthetic-admin-public-binding-key").expect("bindings");
    let admin = AdminIdentity::new("fixture-admin","synthetic-admin-password",&bindings).expect("admin");
    let router = app::browser_auth_controller::fixture_router_with_worker(shared.clone(),Some(admin.clone()),worker.clone()).expect("combined");
    let admin_router = app::admin_client_controller::router(shared.clone(),admin);
    let (cookie,csrf) = anonymous_login(&router,"/login").await;
    let form = serde_urlencoded::to_string([("username","fixture-admin"),("password","synthetic-admin-password"),
        ("_csrf",&csrf),("returnTo","/admin/clients")]).expect("login form");
    let response = browser_post(&router,"/login",form,&cookie).await;
    assert_eq!(response.status(),StatusCode::OK);
    let cookie = cookie_from_response(&response);
    let (status,_,state) = ui_state(&router,"/admin/clients",Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let csrf = state["csrfToken"].as_str().expect("admin CSRF");
    let create = serde_urlencoded::to_string([("display_name","Operator Public"),("redirect_uris",REDIRECT),
        ("client_type","public"),("scopes","mcp_worker.read"),("scopes","mcp_worker.terminal"),
        ("scopes","offline_access"),("_csrf",csrf)]).expect("create form");
    let request = Request::builder().method("POST").uri("/admin/clients")
        .header(header::CONTENT_TYPE,"application/x-www-form-urlencoded").header(header::COOKIE,&cookie)
        .body(Body::from(create)).expect("create request");
    let response = admin_router.clone().oneshot(request).await.expect("create public");
    assert_eq!(response.status(),StatusCode::CREATED);
    let created = fixture_json_response(response).await;
    let client_id = created["client"]["client_id"].as_str().expect("client id").to_owned();
    assert!(created["client"]["is_public"].as_bool().expect("public flag"));
    assert!(created.get("client_secret").is_none());

    // Admin previews and consents to the operator public client.
    let view = consent_view(&client_id,CHALLENGE,RESOURCE);
    let (status,_,preview) = ui_state(&router,&view,Some(&cookie)).await;
    assert_eq!(status,StatusCode::OK);
    let csrf = preview["csrfToken"].as_str().expect("consent CSRF");
    let form = serde_urlencoded::to_string([("client_id",client_id.as_str()),("redirect_uri",REDIRECT),
        ("resource",RESOURCE),("scope","mcp_worker.read mcp_worker.terminal offline_access"),
        ("state","fixture state"),("code_challenge",CHALLENGE),("code_challenge_method","S256"),
        ("action","allow"),("_csrf",csrf)]).expect("consent form");
    let response = browser_post(&router,"/oauth/authorize",form,&cookie).await;
    assert_eq!(response.status(),StatusCode::FOUND);
    let redirect = Url::parse(response.headers()[header::LOCATION].to_str().expect("redirect")).expect("safe redirect");
    let code = redirect.query_pairs().find(|(key,_)| key=="code").expect("issued code").1.into_owned();

    let exchange = serde_urlencoded::to_string([("grant_type","authorization_code"),("client_id",client_id.as_str()),
        ("code",code.as_str()),("redirect_uri",REDIRECT),("resource",RESOURCE),("code_verifier",VERIFIER)])
        .expect("exchange form");
    let response = browser_post(&router,"/oauth/token",exchange,"").await;
    assert_eq!(response.status(),StatusCode::OK);
    let tokens = fixture_json_response(response).await;
    assert_eq!(tokens["scope"],"mcp_worker.read mcp_worker.terminal offline_access");
    let access = tokens["access_token"].as_str().expect("access token").to_owned();
    let refresh = tokens["refresh_token"].as_str().expect("refresh token").to_owned();

    // Admin fleet scope: terminal_list sees the unowned worker only.
    let request = Request::builder().method("POST").uri("/mcp")
        .header(header::HOST,"example.invalid")
        .header(header::AUTHORIZATION,format!("Bearer {access}"))
        .header(header::CONTENT_TYPE,"application/json")
        .header(header::ACCEPT,"application/json, text/event-stream")
        .header("mcp-protocol-version","2025-03-26")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"terminal_list","arguments":{}}}"#))
        .expect("MCP request");
    let response = router.clone().oneshot(request).await.expect("terminal_list");
    assert_eq!(response.status(),StatusCode::OK);
    let result = fixture_sse_response(response).await;
    let terminals = result["result"]["structuredContent"]["terminals"].as_array().expect("terminals");
    assert!(terminals.iter().any(|item| item["name"]=="admin-bot"), "{terminals:?}");
    assert!(!terminals.iter().any(|item| item["name"]=="owner-bot"), "{terminals:?}");

    let refresh_form = serde_urlencoded::to_string([("grant_type","refresh_token"),("client_id",client_id.as_str()),
        ("refresh_token",refresh.as_str()),("resource",RESOURCE)]).expect("refresh form");
    let response = browser_post(&router,"/oauth/token",refresh_form,"").await;
    assert_eq!(response.status(),StatusCode::OK);
    let rotated = fixture_json_response(response).await;
    assert_ne!(rotated["access_token"],serde_json::Value::String(access));
    let rotated_access = rotated["access_token"].as_str().expect("rotated access").to_owned();
    let principal = {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        oauth_resource_service::verify_access_token(&mut connection,&rotated_access,RESOURCE,DateTime::<Utc>::from(SystemTime::now()))
            .await.expect("operator public grant verifies")
    };
    assert_eq!(principal.owner_user_id,None);
    assert_eq!(principal.principal_id,format!("principal:public:{client_id}"));
    assert_eq!(principal.client_id,client_id);

    // Dynamic-registration public client (profile:public:<id>) still needs a user.
    let registered = oauth_consent_service::register_public_client(
        &mut *worker.database().connection().expect("fixture DB").lock().await,&registration(),now(),
    ).await.expect("register DCR public client");
    let (status,_,denied) = ui_state(&router,&consent_view(&registered.client_id,CHALLENGE,RESOURCE),Some(&cookie)).await;
    assert_eq!(status,StatusCode::FORBIDDEN);
    assert_eq!(denied["code"],"access_denied");
    assert_eq!(worker.shutdown().await,Ok(()));
}
