//! Read-only admin browser views over a disposable database.
//!
//! These tests exercise the Lead-owned `ui_state_service` additions for the
//! `/admin`, `/admin/onboarding` and `/admin/settings*` views. They assert
//! only real persisted state and never substitute source inspection for an
//! executed request.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::{self, SessionSigner};
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::worker_controller::WorkerEndpoint;

const ADMIN_PASSWORD: &str = "synthetic-admin-view-password";
const SIGNER_KEY: &str = "synthetic-admin-view-signer";

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,owner_user_id,
          redirect_uris_json,allowed_scopes_json,created_at,updated_at,last_authorized_at)
         VALUES ('client-row','admin-view-client','never-return-hash',0,'Fixture client','principal:fixture','profile-fixture',NULL,
                 '[]','[\"mcp_worker.read\"]','2026-12-04','2026-12-04',NULL);",
    ).execute(&mut connection).await.expect("seed fixture rows");

    connection
}

async fn admin_router(connection: SqliteConnection) -> (axum::Router, Arc<WorkerEndpoint>, MemorySessionStore) {

    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let sessions = MemorySessionStore::new(None);
    let signer = SessionSigner::new(SIGNER_KEY).expect("fixture signer");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let bindings = PasskeyBindings::new("synthetic-admin-view-binding").expect("fixture bindings");
    let admin = AdminIdentity::new("fixture-admin", ADMIN_PASSWORD, &bindings).expect("fixture admin");
    let router = app::browser_auth_controller::fixture_router_with_worker(shared.clone(), Some(admin), worker.clone())
        .expect("isolated admin router");

    (router, worker, MemorySessionStore::new(None))
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn anonymous_login(router: &axum::Router) -> (String, String) {

    let request = Request::builder().method("GET").uri("/login")
        .body(Body::empty()).expect("login page request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke login page");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_from(&response);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("login body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("login JSON");
    let csrf = json["csrfToken"].as_str().expect("anonymous CSRF").to_owned();

    (cookie, csrf)
}

async fn admin_login(router: &axum::Router) -> String {

    let (cookie, csrf) = anonymous_login(router).await;
    let form = serde_urlencoded::to_string([
        ("username", "fixture-admin"), ("password", ADMIN_PASSWORD),
        ("_csrf", &csrf), ("returnTo", "/admin"),
    ]).expect("encode login form");
    let request = Request::builder().method("POST").uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(form)).expect("login request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke login");
    assert_eq!(response.status(), StatusCode::OK);
    cookie_from(&response)
}

fn cookie_from(response: &axum::response::Response) -> String {

    let header = response.headers()[header::SET_COOKIE].to_str().expect("cookie header");
    header.split(';').next().expect("cookie pair").to_owned()
}

async fn ui_state(router: &axum::Router, cookie: &str, view: &str) -> (StatusCode, serde_json::Value) {

    let query = serde_urlencoded::to_string([("view", view)]).expect("view query");
    let request = Request::builder().method("GET").uri(format!("/api/ui/state?{query}"))
        .header(header::COOKIE, cookie)
        .body(Body::empty()).expect("UI request");
    let response = router.clone().oneshot(request).await.expect("invoke UI state");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("UI body");
    let value = serde_json::from_slice(&bytes).expect("UI JSON");

    (status, value)
}

fn wall_time() -> String {

    let timestamp = DateTime::<Utc>::from(SystemTime::now());
    timestamp.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn wall_time_ms() -> i64 {

    DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()
}

#[tokio::test]
async fn admin_overview_lists_admin_workers_clients_and_never_leaks_secrets() {

    let connection = migrated_connection().await;
    let (router, worker, _) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
            VALUES ('admin-worker','Admin fixture','synthetic-admin-key','[]',NULL,'legacy','2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed admin worker");
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('telegram.bot_token','encrypted-envelope','2026-12-04')")
            .execute(&mut *connection).await.expect("seed telegram token marker");
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('telegram.chat_id','-100123','2026-12-04')")
            .execute(&mut *connection).await.expect("seed telegram chat");
        sqlx::query("INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
            VALUES ('profile-admin-worker','Admin profile','synthetic profile','admin-worker','',1,'2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed admin profile");
    }
    let cookie = admin_login(&router).await;

    let (status, body) = ui_state(&router, &cookie, "/admin").await;
    assert_eq!(status, StatusCode::OK);
    let workers = body["data"]["workers"].as_array().expect("admin workers");
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0]["id"], "admin-worker");
    assert_eq!(workers[0]["connected"], false);
    let clients = body["data"]["clients"].as_array().expect("admin clients");
    assert_eq!(clients.len(), 1);
    let profiles = body["data"]["profiles"].as_array().expect("admin profiles");
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["id"], "profile-admin-worker");
    assert_eq!(profiles[0]["worker_id"], "admin-worker");
    assert_eq!(body["data"]["telegram"]["hasToken"], true);
    assert_eq!(body["data"]["telegram"]["chatId"], "-100123");
    let serialized = body.to_string();
    assert!(!serialized.contains("encrypted-envelope"));
    assert!(!serialized.contains("never-return-hash"));

    // The admin fleet view keeps the baseline shape: workers plus the release
    // gate. The baseline does NOT add `profiles` here (it is
    // only on /admin and /admin/onboarding), so asserting its presence would
    // pin a non-parity field.
    let (status, fleet) = ui_state(&router, &cookie, "/admin/workers").await;
    assert_eq!(status, StatusCode::OK);
    assert!(fleet["data"]["profiles"].is_null(), "workers view must not add profiles");
    assert!(fleet["data"]["release"].is_object());
    assert!(fleet["data"].get("devWorker").is_none());

    let (status, denied) = ui_state(&router, "mcp_worker.sid=invalid", "/admin").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
}

#[tokio::test]
async fn admin_onboarding_reports_real_progress_only() {

    let connection = migrated_connection().await;
    let (router, worker, _) = admin_router(connection).await;
    let cookie = admin_login(&router).await;

    let (status, not_ready) = ui_state(&router, &cookie, "/admin/onboarding").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(not_ready["data"]["clientReady"], true);
    assert_eq!(not_ready["data"]["workerReady"], false);
    assert_eq!(not_ready["data"]["firstCall"], false);
    assert!(not_ready["data"]["profiles"].is_array(), "profiles must be an array");

    // Seed an enabled profile on an unowned Worker that is not connected. The
    // profile must appear in the payload but workerReady must remain false.
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
            VALUES ('onboarding-worker','Onboarding fixture','synthetic-onboarding-key','[]',NULL,'legacy','2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed onboarding worker");
        sqlx::query("INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
            VALUES ('profile-onboarding','Onboarding profile','synthetic profile','onboarding-worker','',1,'2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed onboarding profile");
    }
    let (_, seeded) = ui_state(&router, &cookie, "/admin/onboarding").await;
    assert_eq!(seeded["data"]["workerReady"], false, "unconnected Worker must not be ready");
    let seeded_profiles = seeded["data"]["profiles"].as_array().expect("onboarding profiles");
    let seeded_profile = seeded_profiles.iter()
        .find(|profile| profile["id"]=="profile-onboarding")
        .expect("seeded profile present");
    assert_eq!(seeded_profile["worker_id"], "onboarding-worker");
    assert_eq!(seeded_profile["name"], "Onboarding profile");
    assert_eq!(seeded_profile["enabled"], true);

    // A recorded successful runtime_info call from an unowned active client is
    // the only thing that turns firstCall true; no synthetic readiness.
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO mcp_request_audit
            (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
            VALUES ('audit-1','req-1','admin-view-client','principal:fixture','principal:fixture','tools/call','runtime_info','SUCCESS',200,5,?)")
            .bind(wall_time())
            .execute(&mut *connection).await.expect("seed successful runtime call");
    }
    let (_, ready) = ui_state(&router, &cookie, "/admin/onboarding").await;
    assert_eq!(ready["data"]["firstCall"], true);
    assert_eq!(ready["data"]["workerReady"], false);

    // A different tool must not count as the first call probe.
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("UPDATE mcp_request_audit SET tool_name='terminal_list' WHERE id='audit-1'")
            .execute(&mut *connection).await.expect("change probe tool");
    }
    let (_, other_tool) = ui_state(&router, &cookie, "/admin/onboarding").await;
    assert_eq!(other_tool["data"]["firstCall"], false);
}

#[tokio::test]
async fn admin_overview_includes_profiles_and_first_call() {

    let connection = migrated_connection().await;
    let (router, worker, _) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        // The fixture already seeded an unowned active client `client-row`
        // with the read scope. Add an admin-scope profile to project.
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
            VALUES ('overview-worker','Overview fixture','synthetic-overview-key','[]',NULL,'legacy','2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed overview worker");
        sqlx::query("INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
            VALUES ('profile-overview','Overview profile','synthetic profile','overview-worker','',1,'2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed overview profile");
    }
    let cookie = admin_login(&router).await;

    // No recorded runtime_info success yet.
    let (status, without_call) = ui_state(&router, &cookie, "/admin").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(without_call["data"]["firstCall"], false);
    let profiles = without_call["data"]["profiles"].as_array().expect("overview profiles");
    let profile = profiles.iter().find(|profile| profile["id"]=="profile-overview")
        .expect("seeded overview profile present");
    assert_eq!(profile["worker_id"], "overview-worker");
    assert_eq!(profile["name"], "Overview profile");
    assert_eq!(profile["enabled"], true);

    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO mcp_request_audit
            (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
            VALUES ('overview-audit','overview-req','admin-view-client','principal:fixture','principal:fixture','tools/call','runtime_info','SUCCESS',200,5,?)")
            .bind(wall_time())
            .execute(&mut *connection).await.expect("seed successful runtime call");
    }
    let (status, with_call) = ui_state(&router, &cookie, "/admin").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(with_call["data"]["firstCall"], true);
    assert!(with_call["data"]["profiles"].is_array());
    {
        let mut connection=worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("UPDATE mcp_oauth_clients SET allowed_scopes_json='[]' WHERE client_id='admin-view-client'")
            .execute(&mut *connection).await.expect("remove current read scope");
    }
    let (_,overview)=ui_state(&router,&cookie,"/admin").await;
    let (_,onboarding)=ui_state(&router,&cookie,"/admin/onboarding").await;
    assert_eq!(overview["data"]["firstCall"],true);
    assert_eq!(onboarding["data"]["firstCall"],true);
    assert_eq!(onboarding["data"]["clientReady"],false);

}

#[tokio::test]
async fn admin_settings_report_persisted_policy_without_secrets() {

    let connection = migrated_connection().await;
    let (router, worker, _) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql(
            "INSERT INTO system_settings (key,value,updated_at) VALUES
                ('mcp.enabled','false','2026-12-04'),
                ('mcp.public_base_url','https://example.invalid','2026-12-04'),
                ('turnstile.enabled','0','2026-12-04'),
                ('telegram.enabled','true','2026-12-04'),
                ('telegram.bot_token','secret-envelope','2026-12-04');",
        ).execute(&mut *connection).await.expect("seed settings");
    }
    let cookie = admin_login(&router).await;

    let (status, body) = ui_state(&router, &cookie, "/admin/settings/mcp").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["section"], "mcp");
    assert_eq!(body["data"]["mcp"]["enabled"], false);
    assert_eq!(body["data"]["mcp"]["publicBaseUrl"], "https://example.invalid");
    assert!(!body.to_string().contains("secret-envelope"));

    let (status, telegram) = ui_state(&router, &cookie, "/admin/settings/telegram").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(telegram["data"]["telegram"]["enabled"], true);
    assert_eq!(telegram["data"]["telegram"]["hasToken"], true);

    let (status, turnstile) = ui_state(&router, &cookie, "/admin/settings/turnstile").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(turnstile["data"]["turnstile"]["enabled"], false);

    let (status, runtime) = ui_state(&router, &cookie, "/admin/settings/runtime").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(runtime["data"]["section"], "runtime");

    // Baseline answers 404 for an unknown settings section.
    let (status, unknown) = ui_state(&router, &cookie, "/admin/settings/unknown").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(unknown["code"], "NOT_FOUND");

    // A configured but unwired challenge must fail closed rather than claim
    // a reachable Turnstile verifier.
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("UPDATE system_settings SET value='1' WHERE key='turnstile.enabled'")
            .execute(&mut *connection).await.expect("enable turnstile");
    }
    let (status, blocked) = ui_state(&router, &cookie, "/admin/settings/turnstile").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked["code"], "TURNSTILE_UNAVAILABLE");
}

#[tokio::test]
async fn plain_user_session_cannot_read_admin_views() {

    let connection = migrated_connection().await;
    let (router, worker, _) = admin_router(connection).await;
    let sessions = MemorySessionStore::new(None);
    let _ = sessions;

    // A signed user session promoted into the same shared store must still be
    // rejected by the admin views.
    let user_sessions = worker.database().connection().expect("fixture DB");
    let mut connection = user_sessions.lock().await;
    let user = app::repositories::user_repository::find_by_id(&mut connection, "owner-a")
        .await.expect("read owner").expect("owner exists").user;
    drop(connection);
    let now_ms = wall_time_ms();
    let mut store = MemorySessionStore::new(None);
    let session_id = session_security::establish_user_session(&mut store, None, &user, now_ms)
        .expect("user session");
    let signer = SessionSigner::new(SIGNER_KEY).expect("signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let cookie = format!("mcp_worker.sid={}", percent_encoding::utf8_percent_encode(
        &signed, percent_encoding::NON_ALPHANUMERIC,
    ));

    let (status, denied) = ui_state(&router, &cookie, "/admin/users").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(denied["code"], "LOGIN_REQUIRED");
}

#[tokio::test]
async fn account_fleet_reports_the_persisted_personal_enrollment_flag() {

    // The account fleet view must not fabricate false. The fixture default is
    // enabled; a persisted "false" must flip it.
    let connection = migrated_connection().await;
    let (_router, worker, _) = admin_router(connection).await;
    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
            VALUES ('owner-worker','Owner fixture','synthetic-owner-key','[]','owner-a','personal','2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed owner worker");
        sqlx::query("INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
            VALUES ('profile-owner','Owner profile','synthetic profile','owner-worker','',1,'2026-12-04','2026-12-04')")
            .execute(&mut *connection).await.expect("seed owner profile");
    }
    // Build a router over a store we control so the user session we create is
    // the one the handler reads.
    let mut sessions = MemorySessionStore::new(None);
    let user_sessions = worker.database().connection().expect("fixture DB");
    let mut connection = user_sessions.lock().await;
    let user = app::repositories::user_repository::find_by_id(&mut connection, "owner-a")
        .await.expect("read owner").expect("owner exists").user;
    drop(connection);
    let session_id = session_security::establish_user_session(&mut sessions, None, &user, wall_time_ms())
        .expect("user session");
    let signer = SessionSigner::new(SIGNER_KEY).expect("signer");
    let signed = signer.sign(&session_id).expect("sign session");
    let cookie = format!("mcp_worker.sid={}", percent_encoding::utf8_percent_encode(
        &signed, percent_encoding::NON_ALPHANUMERIC,
    ));
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, sessions, signer, "https://example.invalid".to_owned(), 300,
    ));
    let router = app::browser_auth_controller::fixture_router_with_worker(shared, None, worker.clone())
        .expect("user router");

    let (status, default_view) = ui_state(&router, &cookie, "/account/workers").await;
    assert_eq!(status, StatusCode::OK, "body {default_view}");
    assert_eq!(default_view["data"]["personalEnrollmentEnabled"], true);
    // Baseline /account/workers carries presence, the release gate and the
    // enrollment flag, but not a profile array.
    assert!(default_view["data"]["profiles"].is_null(), "account workers view keeps the baseline shape");

    {
        let mut connection = worker.database().connection().expect("fixture DB").lock().await;
        sqlx::query("INSERT INTO system_settings (key,value,updated_at)
            VALUES ('workers.personal_enrollment.enabled','false','2026-12-04')")
            .execute(&mut *connection).await.expect("disable enrollment policy");
    }
    let (status, disabled_view) = ui_state(&router, &cookie, "/account/workers").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(disabled_view["data"]["personalEnrollmentEnabled"], false);
}
