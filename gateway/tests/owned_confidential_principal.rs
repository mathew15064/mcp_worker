//! Regression pin for review item C (Run 7): the confidential access-token
//! verifier requires the owner user's CURRENT `users.principal_id`
//! to equal the grant principal, matching refresh. Owner-approved legacy
//! NULL policy is fail-closed and preserves rows without backfill.
//!
//! Evidence gathered from the shipped source before writing these tests:
//!
//! - Every user-creation path derives the column from the row id, so a user is
//!   born with `principal:user:<id>`: `services/registration_service.rs:165`,
//!   `services/admin_user_service.rs:104`, Node `services/userService.ts:103`.
//! - No shipped path can issue `UPDATE users SET principal_id = ...`. The full
//!   set of user updates is display_name/email, password_hash+session_version,
//!   status+session_version and last_login_at
//!   (`repositories/user_repository.rs:167,192,218,241,271`;
//!   Node `repositories/userRepository.ts:82,91,100,108`). A grep of the whole
//!   workspace for `SET principal_id`/`UPDATE users` finds no such writer.
//! - `users.principal_id` is nullable because it was added by an additive
//!   migration over pre-existing rows (`database/migrations.rs:33-34`), so
//!   `NULL` is genuine legacy data, not a product-produced state. That is why
//!   both NULL and present-but-different principals are now rejected.
//! - Owner-bound confidential issuance requires the code principal to equal the
//!   client principal (`auth/oauth_token_service.rs:244`), and the client
//!   principal is the owner's principal at creation
//!   (`services/admin_client_service.rs:274-276`; the account route derives it
//!   from the re-validated user). Refresh re-checks the owner principal
//!   (`auth/oauth_token_service.rs:413`), so access and refresh now agree on
//!   every state the product can actually reach.
//!
//! The tests below prove real issuance acceptance, the fail-closed owner
//! principal rebind, legacy NULL denial, the reassignment
//! denial, and a positive control showing the check is equality rather than
//! blanket denial.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::Router;
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tower::ServiceExt;
use url::Url;

use app::auth::memory_session_store::MemorySessionStore;
use app::auth::oauth_consent_service::{
    self, AuthorizationRequest, ConsentDecision, ConsentPolicy, UserSession,
};
use app::auth::oauth_resource_service::{self, AuthenticationError};
use app::auth::oauth_token_service::{self, CodeRequest, TokenPolicy};
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::repositories::user_repository;
use app::services::account_profile_service;

const OWNER: &str = "owner-a";
const OTHER_OWNER: &str = "owner-b";
const SIGNING_KEY: &str = "synthetic-owned-confidential-signing-key";
const RESOURCE: &str = "https://example.invalid/mcp";
const ISSUER: &str = "https://example.invalid";
const REDIRECT: &str = "https://client.example.invalid/callback";
const REQUESTED_SCOPE: &str = "mcp_worker.read offline_access";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CREATED_AT: &str = "2026-12-04T12:00:00Z";
const EXPECTED_USED_AT: &str = "2026-12-04T12:00:00.000Z";
const CODE_TTL_SECONDS: i64 = 300;
const ACCESS_TTL_SECONDS: i64 = 900;
const REFRESH_TTL_SECONDS: i64 = 2_592_000;
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const ACCOUNT_CLIENTS_PATH: &str = "/account/clients";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";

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

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339(CREATED_AT)
        .expect("fixture time").to_utc()
}

fn consent_policy() -> ConsentPolicy<'static> {

    ConsentPolicy {
        resource: RESOURCE,
        issuer: ISSUER,
        code_ttl_seconds: CODE_TTL_SECONDS,
    }
}

fn token_policy() -> TokenPolicy<'static> {

    TokenPolicy {
        resource: RESOURCE,
        access_ttl_seconds: ACCESS_TTL_SECONDS,
        refresh_ttl_seconds: REFRESH_TTL_SECONDS,
    }
}

fn current_time_millis() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

/// fixture
///
/// @description One disposable in-memory database plus the isolated
/// account-clients context. Only synthetic users are seeded; the client, code
/// and token rows are all produced by the shipped services.
async fn fixture() -> Fixture {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES
         ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile:user:owner-a',1,'2026-12-04','2026-12-04'),
         ('owner-b','fixture-b','synthetic','user','active','principal:user:owner-b','profile:user:owner-b',1,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed fixture users");

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture signer");
    let context = Arc::new(FixtureConsentEndpoint {
        application_key:None,
        personal_enrollment_limiter: Default::default(),
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        sessions: tokio::sync::Mutex::new(MemorySessionStore::new(None)),
        signer,
        resource: RESOURCE.to_owned(),
        issuer: ISSUER.to_owned(),
        code_ttl_seconds: CODE_TTL_SECONDS,
    });

    Fixture { context }
}

/// establish_user
///
/// @description Create a real database-user session and return its signed
/// cookie plus the session CSRF token, exactly as the account route expects.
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

    let signed = context.signer.sign(&session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    (cookie, csrf)
}

/// create_form
///
/// @description Encode the baseline account create form.
fn create_form(display_name: &str, redirect_uris: &str, scopes: &[&str], csrf: &str) -> String {

    let mut pairs: Vec<(&str, &str)> = vec![
        ("display_name", display_name),
        ("redirect_uris", redirect_uris),
        ("_csrf", csrf),
    ];
    for scope in scopes {
        pairs.push(("scopes", scope));
    }
    serde_urlencoded::to_string(&pairs).expect("encode create form")
}

/// create_owned_client
///
/// @description Drive the shipped `/account/clients` create route and return
/// the new client's public `client_id` and one-time secret taken from the
/// owner's live session. This is the real owner-bound confidential creation
/// path, not a hand-written row.
async fn create_owned_client(fixture: &Fixture, user_id: &str) -> (String, String) {

    let (cookie, csrf) = establish_user(&fixture.context, user_id).await;
    let body = create_form("Owned confidential pin", REDIRECT, &["offline_access"], &csrf);

    let request = Request::builder().method("POST").uri(ACCOUNT_CLIENTS_PATH)
        .header(header::CONTENT_TYPE, FORM_CONTENT_TYPE)
        .header(header::COOKIE, cookie.as_str())
        .body(Body::from(body)).expect("build create POST");
    let response = fixture.router().oneshot(request).await.expect("invoke create route");
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "real create redirects");

    let secret = session_secret(&fixture.context, &cookie).await.expect("session one-time secret");
    let client_id = secret["clientId"].as_str().expect("session client ID").to_owned();
    let raw_secret = secret["clientSecret"].as_str().expect("session secret").to_owned();

    (client_id, raw_secret)
}

/// session_secret
///
/// @description Read the pending one-time secret object from the live session.
async fn session_secret(
    context: &FixtureConsentEndpoint,
    cookie: &str,
) -> Option<serde_json::Value> {

    let (_, encoded) = cookie.split_once('=').expect("cookie pair");
    let decoded = percent_decode_str(encoded).decode_utf8().expect("decode cookie");
    let session_id = context.signer.verify(&decoded).expect("verify fixture cookie");
    let now_ms = current_time_millis();
    let mut sessions = context.sessions.lock().await;
    let payload = sessions.get(session_id, now_ms).expect("fixture session exists");
    payload.get(ONE_TIME_SECRET_KEY).cloned()
}

/// authorize_and_exchange
///
/// @description Run a real user consent for `user_id` against the created
/// client, then exchange the code through the real token service and return the
/// raw bearer. The only rows touched between issuance and verification are the
/// deterministic single-row updates the caller performs afterwards.
async fn authorize_and_exchange(
    connection: &mut SqliteConnection,
    client_id: &str,
    client_secret: &str,
    user_id: &str,
) -> String {

    let user_session = UserSession {
        user_id,
        role: "user",
        session_version: 1,
    };
    let request = AuthorizationRequest {
        client_id,
        redirect_uri: REDIRECT,
        response_type: "code",
        scope: Some(REQUESTED_SCOPE),
        state: None,
        challenge: CHALLENGE,
        challenge_method: "S256",
        resource: RESOURCE,
    };
    let location = oauth_consent_service::authorize_user(
        connection, &user_session, &request, &consent_policy(), ConsentDecision::Allow, now(),
    ).await.expect("owner consent issues a code");
    let raw_code = authorization_code_from_location(&location);

    let code_request = CodeRequest {
        client_id,
        client_secret: Some(client_secret),
        code: &raw_code,
        redirect_uri: REDIRECT,
        resource: Some(RESOURCE),
        verifier: VERIFIER,
    };
    let issued = oauth_token_service::exchange_code(connection, &code_request, &token_policy(), now())
        .await.expect("exchange the consent code");
    issued.access_token
}

fn authorization_code_from_location(location: &str) -> String {

    let target = Url::parse(location).expect("parse consent redirect");
    target.query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("consent redirect carries a code")
}

/// last_used_at
///
/// @description Read usage telemetry for a stored token so a denial can prove
/// it happened before the usage write.
async fn last_used_at(connection: &mut SqliteConnection, token: &str) -> Option<String> {

    let token_hash = oauth_resource_service::hash_token(token);
    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE token_hash=?",
    )
    .bind(token_hash)
    .fetch_one(connection).await.expect("read usage timestamp");

    used_at
}

#[tokio::test]
async fn real_owned_confidential_issuance_verifies_as_owner_principal() {

    let fixture = fixture().await;
    let (client_id, raw_secret) = create_owned_client(&fixture, OWNER).await;

    let mut connection = fixture.connection().await;
    let access_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("real owner-bound grant verifies");

    assert_eq!(principal.principal_id, "principal:user:owner-a");
    assert_eq!(principal.actor_id, "principal:user:owner-a");
    assert_eq!(principal.owner_user_id.as_deref(), Some(OWNER));
    assert_eq!(principal.client_id, client_id);
    assert_eq!(
        last_used_at(&mut connection, &access_token).await.as_deref(),
        Some(EXPECTED_USED_AT),
    );
}

#[tokio::test]
async fn owner_principal_changed_after_issuance_is_rejected() {

    // Mirror of the refresh path: a present owner principal that no longer
    // matches the grant principal is provably a post-issuance rebind or corrupt
    // row, so the verifier fails closed with InvalidPrincipal before any usage
    // write. No shipped path mutates users.principal_id, so this test exists to
    // pin the fail-closed rule, not to model a reachable product transition.
    let fixture = fixture().await;
    let (client_id, raw_secret) = create_owned_client(&fixture, OWNER).await;

    let mut connection = fixture.connection().await;
    let access_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    sqlx::query("UPDATE users SET principal_id='principal:user:changed' WHERE id='owner-a'")
        .execute(&mut *connection).await.expect("simulate unreachable legacy principal change");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;

    assert!(
        matches!(denied, Err(AuthenticationError::InvalidPrincipal)),
        "a present-but-different owner principal must fail closed with InvalidPrincipal",
    );
    assert_eq!(last_used_at(&mut connection, &access_token).await.as_deref(), None);
}

#[tokio::test]
async fn legacy_null_owner_principal_requires_reauthorization() {

    // NULL is preserved legacy data. Matching client/grant metadata does
    // not authorize an identity missing from the current owner row.
    let fixture = fixture().await;
    let (client_id, raw_secret) = create_owned_client(&fixture, OWNER).await;

    let mut connection = fixture.connection().await;
    let access_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    sqlx::query("UPDATE users SET principal_id=NULL WHERE id='owner-a'")
        .execute(&mut *connection).await.expect("simulate legacy NULL principal row");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await;
    assert!(matches!(denied,Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection,&access_token).await,None);
    let stored_principal:Option<String> = sqlx::query_scalar("SELECT principal_id FROM users WHERE id='owner-a'")
        .fetch_one(&mut *connection).await.expect("legacy row preserved");
    assert_eq!(stored_principal,None);
}

#[tokio::test]
async fn client_owner_reassigned_after_issuance_is_rejected() {

    let fixture = fixture().await;
    let (client_id, raw_secret) = create_owned_client(&fixture, OWNER).await;

    let mut connection = fixture.connection().await;
    let access_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    // Positive control: the untouched grant verifies before the reassignment.
    oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("binding-correct grant verifies before reassignment");

    // A second, still-unused grant lets the denial prove it happened before the
    // usage write instead of relying on the already-used positive-control row.
    let unused_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    sqlx::query("UPDATE mcp_oauth_clients SET owner_user_id='owner-b' WHERE client_id=?")
        .bind(&client_id).execute(&mut *connection).await.expect("reassign client owner");

    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &unused_token, RESOURCE, now(),
    ).await;
    assert!(
        matches!(denied, Err(AuthenticationError::InvalidPrincipal)),
        "reassigned owner must fail closed with InvalidPrincipal",
    );
    assert_eq!(last_used_at(&mut connection, &unused_token).await.as_deref(), None);
}

#[tokio::test]
async fn positive_control_two_owners_keep_their_own_grants() {

    // The verifier is not blanket-denying: each owner's own grant verifies and
    // resolves to that owner, while the callers' principals differ.
    let fixture = fixture().await;
    let (client_a, secret_a) = create_owned_client(&fixture, OWNER).await;
    let (client_b, secret_b) = create_owned_client(&fixture, OTHER_OWNER).await;
    assert_ne!(client_a, client_b);

    let mut connection = fixture.connection().await;
    let token_a = authorize_and_exchange(&mut connection, &client_a, &secret_a, OWNER).await;
    let token_b = authorize_and_exchange(&mut connection, &client_b, &secret_b, OTHER_OWNER).await;

    let principal_a = oauth_resource_service::verify_access_token(
        &mut connection, &token_a, RESOURCE, now(),
    ).await.expect("owner-a grant verifies");
    let principal_b = oauth_resource_service::verify_access_token(
        &mut connection, &token_b, RESOURCE, now(),
    ).await.expect("owner-b grant verifies");

    assert_eq!(principal_a.principal_id, "principal:user:owner-a");
    assert_eq!(principal_a.owner_user_id.as_deref(), Some(OWNER));
    assert_eq!(principal_b.principal_id, "principal:user:owner-b");
    assert_eq!(principal_b.owner_user_id.as_deref(), Some(OTHER_OWNER));
}

#[tokio::test]
async fn account_profile_update_does_not_change_the_owner_principal() {

    // Shipped user mutation paths update display name/email, password and
    // status, but never principal_id. Exercise the account profile path and
    // prove the grant keeps verifying under the same principal.
    let fixture = fixture().await;
    let (client_id, raw_secret) = create_owned_client(&fixture, OWNER).await;

    let mut connection = fixture.connection().await;
    let access_token = authorize_and_exchange(&mut connection, &client_id, &raw_secret, OWNER).await;

    account_profile_service::update_profile(
        &mut connection, OWNER, "Renamed Owner", "owner@example.invalid", now(),
    ).await.expect("account profile update");

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &access_token, RESOURCE, now(),
    ).await.expect("profile update must not disturb the grant");

    assert_eq!(principal.principal_id, "principal:user:owner-a");

    let stored_principal: Option<String> = sqlx::query_scalar(
        "SELECT principal_id FROM users WHERE id='owner-a'",
    ).fetch_one(&mut *connection).await.expect("read stored principal");
    assert_eq!(stored_principal.as_deref(), Some("principal:user:owner-a"));
}
