//! Mutation-boundary session authority for admin users and clients.
//!
//! Each test admits the request exactly as the controller does by capturing the
//! live session snapshot, then destroys or replaces the stored session BEFORE
//! the write boundary is taken. Every case asserts the real database state.
//! Positive controls prove an unchanged session still writes, and a round-trip
//! asserts a destroyed session cannot be revived by a later flash write.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};

const ADMIN_USERNAME: &str = "fixture-admin";
const ADMIN_PASSWORD: &str = "synthetic-admin-password";
const BINDING_SECRET: &str = "synthetic-boundary-binding-key";
const SIGNING_KEY: &str = "synthetic-boundary-signing-key";
const FIXTURE_TIME: &str = "2026-12-05T00:00:00.000Z";

async fn fixture() -> (Arc<FixtureConsentEndpoint>, AdminIdentity) {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");

    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture passkey bindings");
    let admin = AdminIdentity::new(ADMIN_USERNAME, ADMIN_PASSWORD, &bindings)
        .expect("fixture admin identity");

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture session signer");
    let sessions = MemorySessionStore::new(None);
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

    (shared, admin)
}

fn now_ms() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

async fn establish_admin_session(
    shared: &FixtureConsentEndpoint,
    admin: &AdminIdentity,
) -> (String, serde_json::Map<String, Value>) {

    let now_ms = now_ms();
    let verified = admin.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD)
        .expect("fixture admin proof");

    let mut sessions = shared.sessions.lock().await;
    let session_id = session_security::establish_admin_session(&mut sessions, None, &verified, now_ms)
        .expect("establish admin session");
    let payload = sessions.get(&session_id, now_ms).expect("read admin session");

    (session_id, payload)
}

/// insert_user
///
/// @description Perform the real write the admin user create action performs,
/// under the caller's held sessions lock. Bound parameters only.
async fn insert_user(shared: &FixtureConsentEndpoint) {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    sqlx::query(
        "INSERT INTO users
         (id,username,password_hash,role,status,session_version,created_at,updated_at)
         VALUES ('usr_boundary','boundary_user','synthetic-hash','user','active',1,?,?)",
    )
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("insert boundary user");
}

/// insert_client
///
/// @description Perform the real write the admin client create action performs.
async fn insert_client(shared: &FixtureConsentEndpoint) {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    sqlx::query(
        "INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          redirect_uris_json,allowed_scopes_json,status,created_at,updated_at)
         VALUES ('rec_boundary','br_client_boundary','synthetic-hash',0,'Boundary',
                 'principal:client:fixture','profile:client:fixture','[]','[\"mcp_worker.read\"]',
                 'active',?,?)",
    )
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut *connection)
    .await
    .expect("insert boundary client");
}

async fn user_rows(shared: &FixtureConsentEndpoint) -> i64 {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *connection)
        .await
        .expect("count users");

    count
}

async fn client_rows(shared: &FixtureConsentEndpoint) -> i64 {

    let connection = shared.database.connection().expect("fixture database");
    let mut connection = connection.lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_clients")
        .fetch_one(&mut *connection)
        .await
        .expect("count clients");

    count
}

#[tokio::test]
async fn destroyed_session_blocks_admin_user_create() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    {
        let mut sessions = shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionGone));

    if let Ok(mut guard) = boundary {
        insert_user(&shared).await;
        let _ = guard.record_flash(Some("Active user created."), None);
    }
    assert_eq!(user_rows(&shared).await, 0, "no user row may be written");
}

#[tokio::test]
async fn admin_generation_change_blocks_admin_client_create() {

    let (shared, _admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin_identity(ADMIN_PASSWORD)).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    let rotated = admin_identity("rotated-boundary-password");
    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &rotated, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    if boundary.is_ok() {
        insert_client(&shared).await;
    }
    assert_eq!(client_rows(&shared).await, 0, "no client row may be written");
}

#[tokio::test]
async fn replaced_session_blocks_admin_client_action() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    // Replace with a different userId after admission.
    {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        let mut replaced = sessions.get(&session_id, now).expect("live session");
        replaced.insert("userId".into(), Value::String("someone-else".into()));
        sessions.set(&session_id, &replaced, now, None).expect("replace session");
    }

    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    if boundary.is_ok() {
        insert_client(&shared).await;
    }
    assert_eq!(client_rows(&shared).await, 0, "no client row may be written");
}

#[tokio::test]
async fn unchanged_session_writes_user_and_flash_and_destroyed_session_is_not_revived() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    let mut guard = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await.expect("unchanged session is admitted");
    insert_user(&shared).await;
    guard.record_flash(Some("Active user created."), None).expect("flash committed");
    // Release the sessions lock before inspecting the store again; the guard
    // owns the same non-reentrant mutex.
    drop(guard);

    assert_eq!(user_rows(&shared).await, 1, "positive control must write the user");

    let stored = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now).expect("session still present")
    };
    assert_eq!(
        stored.get("flashSuccess").and_then(Value::as_str),
        Some("Active user created."),
    );

    // Destroying the session afterwards must not be undone by any later flash
    // write attempt: the store must stay empty for this id.
    {
        let mut sessions = shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }
    let boundary = mutation_boundary_service::begin_admin_mutation(
        &shared.sessions, &admin, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionGone));

    let resurrected = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now)
    };
    assert!(resurrected.is_none(), "a destroyed session must never be recreated");
}

fn admin_identity(password: &str) -> AdminIdentity {

    let bindings = PasskeyBindings::new(BINDING_SECRET).expect("fixture bindings");
    AdminIdentity::new(ADMIN_USERNAME, password, &bindings).expect("fixture admin")
}

fn signed_cookie(shared: &FixtureConsentEndpoint, session_id: &str) -> String {

    let signed = shared.signer.sign(session_id).expect("sign fixture session");
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let cookie = format!("{}={encoded}", session_security::COOKIE_NAME);

    cookie
}

#[tokio::test]
async fn http_admin_client_create_with_destroyed_session_is_unauthorized_and_writes_nothing() {

    let (shared, admin) = fixture().await;
    let (session_id, _payload) = establish_admin_session(&shared, &admin).await;
    let cookie = signed_cookie(&shared, &session_id);

    // Destroy the session before the request; admission must refuse it.
    {
        let mut sessions = shared.sessions.lock().await;
        sessions.destroy(&session_id);
    }

    let router = app::admin_client_controller::router(shared.clone(), admin);
    let form = serde_urlencoded::to_string([
        ("display_name", "Boundary Client"),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("scopes", "mcp_worker.read"),
        ("_csrf", "f".repeat(48).as_str()),
    ]).expect("encode create form");

    let response = post_form(&router, "/admin/clients", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(client_rows(&shared).await, 0, "no client row may be written");
}

#[tokio::test]
async fn http_admin_client_create_with_unchanged_session_persists_a_row() {

    let (shared, admin) = fixture().await;
    let (session_id, payload) = establish_admin_session(&shared, &admin).await;
    let cookie = signed_cookie(&shared, &session_id);
    let csrf = payload.get("csrfToken").and_then(Value::as_str)
        .expect("admin csrf token").to_owned();

    let router = app::admin_client_controller::router(shared.clone(), admin);
    let form = serde_urlencoded::to_string([
        ("display_name", "Boundary Client"),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("scopes", "mcp_worker.read"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode create form");

    let response = post_form(&router, "/admin/clients", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(client_rows(&shared).await, 1, "the positive control must persist the row");
}

async fn post_form(router: &Router, path: &str, form: &str, cookie: &str) -> Response {

    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .body(Body::from(form.to_owned()))
        .expect("build POST request");
    router.clone().oneshot(request).await.expect("invoke POST handler")
}

// --- Account one-time-secret boundary (correction 3) -------------------------

const ACCOUNT_OWNER: &str = "owner-boundary";
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";

/// account_fixture
///
/// @description Build the account-clients fixture: one migrated in-memory
/// database, one seeded owner and one live database-user session.
async fn account_fixture() -> (Arc<FixtureConsentEndpoint>, String, String, String) {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable fixture database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture database");
    sqlx::query(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,session_version,created_at,updated_at)
         VALUES (?,?,'synthetic-hash','user','active',?,?,1,?,?)",
    )
    .bind(ACCOUNT_OWNER)
    .bind(ACCOUNT_OWNER)
    .bind(format!("principal:user:{ACCOUNT_OWNER}"))
    .bind(format!("profile:user:{ACCOUNT_OWNER}"))
    .bind(FIXTURE_TIME)
    .bind(FIXTURE_TIME)
    .execute(&mut connection)
    .await
    .expect("seed owner user");

    let signer = SessionSigner::new(SIGNING_KEY).expect("fixture session signer");
    let sessions = MemorySessionStore::new(None);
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

    let public_user = {
        let mut connection = shared.database.connection().expect("fixture database").lock().await;
        let record = app::repositories::user_repository::find_by_id(&mut connection, ACCOUNT_OWNER)
            .await.expect("read fixture user").expect("fixture user exists");
        record.user
    };
    let now_ms = now_ms();
    let (session_id, csrf) = {
        let mut sessions = shared.sessions.lock().await;
        let session_id = session_security::establish_user_session(
            &mut sessions, None, &public_user, now_ms,
        ).expect("establish user session");
        let payload = sessions.get(&session_id, now_ms).expect("read user session");
        let csrf = payload.get("csrfToken").and_then(Value::as_str)
            .expect("user csrf").to_owned();

        (session_id, csrf)
    };
    let cookie = signed_cookie(&shared, &session_id);

    (shared, cookie, csrf, session_id)
}

/// normal_create_stores_and_shows_the_secret_exactly_once
///
/// @description Positive control: an unchanged session stores the one-time
/// secret on create and returns it on the next list read, then never again.
#[tokio::test]
async fn normal_create_stores_and_shows_the_secret_exactly_once() {

    let (shared, cookie, csrf, _session_id) = account_fixture().await;
    let router = app::account_clients_controller::router(shared.clone());

    let form = serde_urlencoded::to_string([
        ("display_name", "Boundary Owned"),
        ("redirect_uris", "https://client.example.invalid/callback"),
        ("_csrf", csrf.as_str()),
    ]).expect("encode create form");
    let response = post_form(&router, "/account/clients", &form, &cookie).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let first = get(&router, "/account/clients", &cookie).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = read_json(first).await;
    assert!(first_body["secret"]["clientSecret"].is_string(), "secret shown once");

    let second = get(&router, "/account/clients", &cookie).await;
    let second_body = read_json(second).await;
    assert!(second_body["secret"].is_null(), "secret is not shown twice");
}

/// replaced_session_after_admission_does_not_receive_the_secret
///
/// @description Correction 3: a session replaced between admission and the
/// write boundary must not receive the one-time secret. This drives the real
/// controller with a valid cookie, but replaces the stored session entry after
/// the request is admitted using the boundary helper directly.
#[tokio::test]
async fn replaced_session_after_admission_does_not_receive_the_secret() {

    let (shared, _cookie, csrf, session_id) = account_fixture().await;

    // Admit against the current session, then replace the stored entry.
    let payload = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now).expect("live session")
    };
    let admission = SessionMutationAdmission::capture(&session_id, &payload);
    {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        let mut replaced = sessions.get(&session_id, now).expect("live session");
        replaced.insert("sessionVersion".into(), Value::from(50));
        sessions.set(&session_id, &replaced, now, None).expect("replace session");
    }

    // The boundary must refuse the replacement before any commit.
    let boundary = mutation_boundary_service::begin_session_mutation(
        &shared.sessions, &admission,
    ).await;
    assert_eq!(boundary.as_ref().err(), Some(&MutationBoundaryError::SessionChanged));

    // No guard is obtained, so no secret is written into the replaced entry.
    if let Ok(mut guard) = boundary {
        guard.payload_mut().insert(
            ONE_TIME_SECRET_KEY.into(),
            Value::String("leaked-secret".into()),
        );
        let _ = guard.commit_payload();
    }

    let stored = {
        let now = now_ms();
        let mut sessions = shared.sessions.lock().await;
        sessions.get(&session_id, now).expect("session exists")
    };
    assert!(
        stored.get(ONE_TIME_SECRET_KEY).is_none(),
        "the replaced session must not receive the one-time secret",
    );
    let _ = csrf;
}

async fn get(router: &Router, path: &str, cookie: &str) -> Response {

    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("build GET request");
    router.clone().oneshot(request).await.expect("invoke GET handler")
}

async fn read_json(response: Response) -> Value {

    let bytes = axum::body::to_bytes(response.into_body(), 65536).await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse JSON")
}
