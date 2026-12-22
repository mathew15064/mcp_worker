//! Public OAuth client (token_endpoint_auth_method: none) with PKCE S256.
//!
//! Creates public and confidential clients through the admin OAuth client
//! router, then drives the real consent -> code -> token -> refresh -> MCP
//! bearer verification services. Synthetic in-memory fixtures only.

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
use app::auth::oauth_consent_service::{
    self, AuthorizationRequest, ConsentDecision, ConsentError, ConsentPolicy, UserSession,
};
use app::auth::oauth_resource_service::{self, AuthenticationError};
use app::auth::oauth_token_service::{
    self, CodeRequest, RefreshRequest, TokenError, TokenPolicy,
};
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::mcp_oauth_repository;

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const SIGNING_KEY: &str = "synthetic-public-pkce-signing-key";
const BINDING_KEY: &str = "synthetic-public-pkce-binding-key";
const ISSUER: &str = "https://example.invalid";
const RESOURCE: &str = "https://example.invalid/mcp";
const REDIRECT: &str = "https://chat.example.invalid/mcp/oauth/callback/abc123";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CREATED_AT: &str = "2026-12-04T12:00:00.000Z";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(CREATED_AT).expect("fixture time").to_utc()
}

fn now_ms() -> i64 {
    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

async fn connection() -> SqliteConnection {
    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await
        .expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES ('owner-a','fixture-owner','synthetic','user','active',
                 'principal:user:owner-a','profile:user:owner-a',1,'2026-12-04','2026-12-04');",
    )
    .execute(&mut connection)
    .await
    .expect("seed fixture owner");
    connection
}

struct AdminFixture {
    router: Router,
    context: Arc<FixtureConsentEndpoint>,
    cookie: String,
    csrf: String,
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
        application_key: None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(sessions),
        signer,
        resource: RESOURCE.into(),
        issuer: ISSUER.into(),
        code_ttl_seconds: 300,
    });

    let router = app::admin_client_controller::router(context.clone(), admin);
    AdminFixture { router, context, cookie, csrf }
}

fn create_form(display_name: &str, redirect_uris: &str, scopes: &[&str], client_type: Option<&str>, csrf: &str) -> String {
    let mut pairs: Vec<(&str, &str)> = vec![
        ("display_name", display_name),
        ("redirect_uris", redirect_uris),
        ("_csrf", csrf),
    ];
    if let Some(client_type) = client_type {
        pairs.push(("client_type", client_type));
    }
    for scope in scopes {
        pairs.push(("scopes", scope));
    }
    serde_urlencoded::to_string(pairs).expect("encode create form")
}

async fn post_admin_form(fixture: &AdminFixture, path: &str, form: String) -> axum::response::Response {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, &fixture.cookie)
        .body(Body::from(form))
        .expect("build POST");
    fixture.router.clone().oneshot(request).await.expect("invoke POST")
}

async fn read_json(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("read body");
    let value = serde_json::from_slice(&bytes).expect("parse JSON");
    (status, value)
}

async fn create_public_client(fixture: &AdminFixture, scopes: &[&str]) -> serde_json::Value {
    let form = create_form("DeepSeek Harness", REDIRECT, scopes, Some("public"), &fixture.csrf);
    let response = post_admin_form(fixture, "/admin/clients", form).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "create public client: {body}");
    body
}

async fn create_confidential_client(fixture: &AdminFixture) -> serde_json::Value {
    let form = create_form("Confidential", REDIRECT, &["mcp_worker.read"], Some("confidential"), &fixture.csrf);
    let response = post_admin_form(fixture, "/admin/clients", form).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "create confidential client: {body}");
    body
}

fn consent_policy() -> ConsentPolicy<'static> {
    ConsentPolicy { resource: RESOURCE, issuer: ISSUER, code_ttl_seconds: 300 }
}

fn token_policy() -> TokenPolicy<'static> {
    TokenPolicy { resource: RESOURCE, access_ttl_seconds: 900, refresh_ttl_seconds: 2592000 }
}

fn user_session() -> UserSession<'static> {
    UserSession { user_id: "owner-a", role: "user", session_version: 1 }
}

fn auth_request<'a>(client_id: &'a str, scope: &'a str) -> AuthorizationRequest<'a> {
    AuthorizationRequest {
        client_id,
        redirect_uri: REDIRECT,
        response_type: "code",
        scope: Some(scope),
        state: Some("fixture-state"),
        challenge: CHALLENGE,
        challenge_method: "S256",
        resource: RESOURCE,
    }
}

async fn allow_and_read_code(
    connection: &mut SqliteConnection,
    client_id: &str,
    scope: &str,
) -> String {
    let location = oauth_consent_service::authorize_user(
        connection, &user_session(), &auth_request(client_id, scope),
        &consent_policy(), ConsentDecision::Allow, now(),
    ).await.expect("allow consent");
    let target = url::Url::parse(&location).expect("parse redirect");
    target.query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("code returned")
}

#[tokio::test]
async fn admin_creates_public_client_without_secret_and_rotate_is_rejected() {
    let fixture = fixture_with_admin().await;
    let body = create_public_client(&fixture, &["mcp_worker.read", "mcp_worker.terminal", "offline_access"]).await;

    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    assert!(client_id.starts_with("br_public_"), "{client_id}");
    assert!(body.get("client_secret").is_none(), "public client must not return a secret");
    assert!(body.to_string().find("client_secret").is_none());
    assert_eq!(body["client"]["is_public"], true);
    assert_eq!(body["client"]["principal_id"], format!("principal:public:{client_id}"));
    assert!(body["client"]["allowed_scopes"].as_array().expect("scopes")
        .iter().any(|scope| scope == "mcp_worker.terminal"));

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    let stored: (String, i64) = sqlx::query_as(
        "SELECT client_secret_hash, is_public FROM mcp_oauth_clients WHERE client_id = ?",
    ).bind(&client_id).fetch_one(&mut *connection).await.expect("read stored row");
    assert_eq!(stored.1, 1);
    assert_eq!(stored.0.len(), 64, "placeholder hash is a SHA-256 hex digest");

    let record_id = body["client"]["id"].as_str().expect("record id").to_owned();
    drop(connection);
    let action = serde_urlencoded::to_string([("_csrf", fixture.csrf.as_str())]).expect("action form");
    let response = post_admin_form(&fixture, &format!("/admin/clients/{record_id}/rotate"), action).await;
    let (status, error) = read_json(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "UNSUPPORTED_CLIENT_ACTION");
}

#[tokio::test]
async fn invalid_client_type_is_rejected() {
    let fixture = fixture_with_admin().await;
    let form = create_form("Bogus", REDIRECT, &["mcp_worker.read"], Some("bogus"), &fixture.csrf);
    let response = post_admin_form(&fixture, "/admin/clients", form).await;
    let (status, body) = read_json(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "INVALID_CLIENT_TYPE");
}

#[tokio::test]
async fn public_pkce_flow_issues_owner_bound_terminal_token_and_rotates_refresh() {
    let fixture = fixture_with_admin().await;
    let body = create_public_client(&fixture, &["mcp_worker.read", "mcp_worker.terminal", "offline_access"]).await;
    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;

    let code = allow_and_read_code(
        &mut connection, &client_id, "mcp_worker.read mcp_worker.terminal offline_access",
    ).await;

    let request = CodeRequest {
        client_id: &client_id, client_secret: None, code: &code,
        redirect_uri: REDIRECT, resource: Some(RESOURCE), verifier: VERIFIER,
    };
    let issued = oauth_token_service::exchange_code(&mut connection, &request, &token_policy(), now())
        .await.expect("public exchange with PKCE succeeds");
    assert_eq!(issued.scope, "mcp_worker.read mcp_worker.terminal offline_access");
    let refresh = issued.refresh_token.clone().expect("offline_access refresh token");

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &issued.access_token, RESOURCE, now(),
    ).await.expect("verify public bearer");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(principal.principal_id, "principal:user:owner-a");
    principal.require_scope("mcp_worker.terminal").expect("terminal scope granted");

    let refresh_request = RefreshRequest {
        client_id: &client_id, client_secret: None, refresh_token: &refresh,
        resource: Some(RESOURCE), scope: None,
    };
    let rotated = oauth_token_service::exchange_refresh(&mut connection, &refresh_request, &token_policy(), now())
        .await.expect("public refresh rotates");
    assert!(rotated.refresh_token.as_deref() != Some(refresh.as_str()));

    let replay = oauth_token_service::exchange_refresh(&mut connection, &refresh_request, &token_policy(), now())
        .await;
    assert!(matches!(replay, Err(TokenError::RefreshReplay)), "reused refresh detected");
}

#[tokio::test]
async fn public_flow_rejects_missing_pkce_wrong_verifier_wrong_redirect_and_code_reuse() {
    let fixture = fixture_with_admin().await;
    let body = create_public_client(&fixture, &["mcp_worker.read"]).await;
    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;

    // Missing PKCE challenge is rejected at authorization.
    let mut no_pkce = auth_request(&client_id, "mcp_worker.read");
    no_pkce.challenge = "";
    let denied = oauth_consent_service::authorize_user(
        &mut connection, &user_session(), &no_pkce, &consent_policy(), ConsentDecision::Allow, now(),
    ).await;
    assert!(matches!(denied, Err(ConsentError::InvalidPkce)));

    let mut wrong_redirect = auth_request(&client_id, "mcp_worker.read");
    wrong_redirect.redirect_uri = "https://evil.example.invalid/callback";
    let denied = oauth_consent_service::authorize_user(
        &mut connection, &user_session(), &wrong_redirect, &consent_policy(), ConsentDecision::Allow, now(),
    ).await;
    assert!(matches!(denied, Err(ConsentError::InvalidRedirect)));

    let code = allow_and_read_code(&mut connection, &client_id, "mcp_worker.read").await;

    let wrong_verifier = CodeRequest {
        client_id: &client_id, client_secret: None, code: &code,
        redirect_uri: REDIRECT, resource: Some(RESOURCE),
        verifier: "wrong-verifier-value-000000000000000000000000000",
    };
    let denied = oauth_token_service::exchange_code(&mut connection, &wrong_verifier, &token_policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::Pkce(_))));
    let missing = CodeRequest { verifier: "", ..wrong_verifier };
    assert!(matches!(
        oauth_token_service::exchange_code(&mut connection, &missing, &token_policy(), now()).await,
        Err(TokenError::MissingVerifier)
    ));
    let bad_redirect = CodeRequest {
        client_id: &client_id, client_secret: None, code: &code,
        redirect_uri: "https://evil.example.invalid/callback", resource: Some(RESOURCE), verifier: VERIFIER,
    };
    assert!(matches!(
        oauth_token_service::exchange_code(&mut connection, &bad_redirect, &token_policy(), now()).await,
        Err(TokenError::InvalidGrant)
    ));

    let valid = CodeRequest {
        client_id: &client_id, client_secret: None, code: &code,
        redirect_uri: REDIRECT, resource: Some(RESOURCE), verifier: VERIFIER,
    };
    oauth_token_service::exchange_code(&mut connection, &valid, &token_policy(), now())
        .await.expect("valid exchange consumes code");
    let replay = oauth_token_service::exchange_code(&mut connection, &valid, &token_policy(), now()).await;
    assert!(matches!(replay, Err(TokenError::InvalidGrant)), "code reuse rejected");
}

#[tokio::test]
async fn public_client_scope_escalation_is_rejected_and_narrowed() {
    let fixture = fixture_with_admin().await;
    let body = create_public_client(&fixture, &["mcp_worker.read"]).await;
    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;

    // Only a disallowed scope requested: nothing left, authorization denied.
    let denied = oauth_consent_service::authorize_user(
        &mut connection, &user_session(),
        &auth_request(&client_id, "mcp_worker.terminal offline_access"),
        &consent_policy(), ConsentDecision::Allow, now(),
    ).await;
    assert!(matches!(denied, Err(ConsentError::InvalidScope)));

    // A mixed request keeps only the allowed read scope.
    let location = oauth_consent_service::authorize_user(
        &mut connection, &user_session(),
        &auth_request(&client_id, "mcp_worker.read mcp_worker.terminal"),
        &consent_policy(), ConsentDecision::Allow, now(),
    ).await.expect("allow with narrowing");
    let raw_code = url::Url::parse(&location).expect("parse")
        .query_pairs().find(|(key, _)| key == "code").map(|(_, value)| value.into_owned()).expect("code");
    let stored = mcp_oauth_repository::find_auth_code_by_hash(
        &mut connection, &oauth_resource_service::hash_token(&raw_code),
    ).await.expect("read code").expect("code exists");
    assert_eq!(stored.scopes, vec!["mcp_worker.read"]);

    // A code stored with an escalated scope is rejected at exchange.
    sqlx::query("UPDATE mcp_oauth_authorization_codes SET scopes_json='[\"mcp_worker.terminal\"]' WHERE code_hash=?")
        .bind(oauth_resource_service::hash_token(&raw_code))
        .execute(&mut *connection).await.expect("simulate escalated code");
    let request = CodeRequest {
        client_id: &client_id, client_secret: None, code: &raw_code,
        redirect_uri: REDIRECT, resource: Some(RESOURCE), verifier: VERIFIER,
    };
    let denied = oauth_token_service::exchange_code(&mut connection, &request, &token_policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidScope)));
}

#[tokio::test]
async fn confidential_client_cannot_bypass_secret_with_public_style_request() {
    let fixture = fixture_with_admin().await;
    let body = create_confidential_client(&fixture).await;
    let client_id = body["client"]["client_id"].as_str().expect("client_id").to_owned();
    let secret = body["client_secret"].as_str().expect("confidential secret").to_owned();
    assert!(client_id.starts_with("br_client_"));
    assert!(secret.starts_with("br_sec_"));

    let mut connection = fixture.context.database.connection().expect("fixture DB").lock().await;
    // Seed a valid code row bound to the confidential client and owner-a.
    sqlx::query(
        "INSERT INTO mcp_oauth_authorization_codes
         (id,code_hash,client_id,user_id,principal_id,redirect_uri,resource,scopes_json,
          code_challenge,code_challenge_method,expires_at,created_at)
         VALUES ('code-row',?,?,'owner-a',?,?,?,'[\"mcp_worker.read\"]',?,'S256','2026-12-05T12:00:00Z','2026-12-04')",
    )
    .bind(oauth_resource_service::hash_token("conf-code"))
    .bind(&client_id)
    .bind(format!("principal:client:{client_id}"))
    .bind(REDIRECT)
    .bind(RESOURCE)
    .bind(CHALLENGE)
    .execute(&mut *connection).await.expect("seed confidential code");

    for client_secret in [None, Some("wrong-secret")] {
        let request = CodeRequest {
            client_id: &client_id, client_secret, code: "conf-code",
            redirect_uri: REDIRECT, resource: Some(RESOURCE), verifier: VERIFIER,
        };
        let denied = oauth_token_service::exchange_code(&mut connection, &request, &token_policy(), now()).await;
        assert!(matches!(denied, Err(TokenError::Authentication(AuthenticationError::InvalidClient))),
            "confidential client must present its secret");
    }
    let authenticated = oauth_resource_service::authenticate_client(
        &mut connection, &client_id, Some(&secret),
    ).await.expect("correct secret authenticates");
    assert!(!authenticated.is_public);
}
