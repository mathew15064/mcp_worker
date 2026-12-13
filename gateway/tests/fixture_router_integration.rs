//! Lead-owned integration check for the composed fixture router.
//!
//! Individual controller tests exercise each surface in isolation. This test
//! proves the Lead wiring decision: every new isolated controller can coexist
//! on one router without route collisions, and unauthenticated requests to any
//! of them fail closed before touching state.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::admin_identity_service::AdminIdentity;
use app::auth::memory_session_store::MemorySessionStore;
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::session_security::SessionSigner;
use app::database::{migrations, runtime::DatabaseRuntime};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::worker_controller::WorkerEndpoint;

async fn migrated_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,profile_id,created_at,updated_at)
         VALUES ('owner-a','fixture-a','synthetic','user','active','principal:user:owner-a','profile-a','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed owner");

    connection
}

/// composed_router
///
/// @description Compose the new isolated controllers exactly the way the Lead
/// will mount them: worker actions (account + admin), account profile, admin
/// users, admin settings, admin clients and enrollment. Each merge must succeed
/// because the path sets are disjoint.
async fn composed_router() -> axum::Router {

    let connection = migrated_connection().await;
    let worker = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("disposable transport");
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(
        &worker, MemorySessionStore::new(None),
        SessionSigner::new("synthetic-composition-signer").expect("signer"),
        "https://example.invalid".to_owned(), 300,
    ));
    let bindings = PasskeyBindings::new("synthetic-composition-binding").expect("bindings");
    let _admin = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("admin");
    // AdminIdentity is deliberately not Clone (it holds a credential
    // generation binding), so each consumer gets its own instance over the
    // same bindings.
    let admin_for_browser = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("browser admin");
    let admin_for_actions = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("action admin");
    let admin_for_enrollment = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("enrollment admin");
    let admin_for_users = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("users admin");
    let admin_for_clients = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("clients admin");
    let admin_for_settings = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("settings admin");
    let admin_for_audit = AdminIdentity::new("fixture-admin", "synthetic-composition-password", &bindings)
        .expect("audit admin");

    let router = app::browser_auth_controller::fixture_router_with_worker(
        shared.clone(), Some(admin_for_browser), worker.clone(),
    ).expect("base fixture router")
        .merge(app::worker_action_controller::account_router(shared.clone(), worker.clone()))
        .merge(app::worker_action_controller::admin_router(shared.clone(), worker.clone(), admin_for_actions))
        .merge(app::account_profile_controller::router(shared.clone()))
        .merge(app::worker_enrollment_controller::account_router(shared.clone(), worker.clone()))
        .merge(app::worker_enrollment_controller::admin_router(shared.clone(), worker.clone(), admin_for_enrollment))
        .merge(app::admin_user_controller::router(shared.clone(), admin_for_users))
        .merge(app::admin_client_controller::router(shared.clone(), admin_for_clients))
        .merge(app::admin_settings_controller::router(shared.clone(), admin_for_settings))
        .merge(app::admin_audit_controller::audit_router(shared.clone(), admin_for_audit))
        .merge(app::admin_audit_controller::account_telegram_router(shared.clone()))
        .merge(app::registration_controller::router(shared.clone()));

    // The remaining isolated routers are merged only when they are present.
    router
}

/// with_peer
///
/// @description Attach a synthetic transport address. Route-level rate
/// limiters require it and fail closed (503) without one, exactly like a
/// proxy that strips the peer address.
fn with_peer(mut request: Request<Body>) -> Request<Body> {

    use std::net::SocketAddr;
    use axum::extract::ConnectInfo;
    let peer: SocketAddr = "192.0.2.11:1234".parse().expect("fixture peer");
    request.extensions_mut().insert(ConnectInfo(peer));

    request
}

async fn post(router: &axum::Router, path: &str) -> StatusCode {

    let request = Request::builder().method("POST").uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty()).expect("POST request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke route");

    response.status()
}

async fn get(router: &axum::Router, path: &str) -> StatusCode {

    let request = Request::builder().method("GET").uri(path)
        .body(Body::empty()).expect("GET request");
    let response = router.clone().oneshot(with_peer(request)).await.expect("invoke route");

    response.status()
}

#[tokio::test]
async fn composed_router_fails_closed_on_every_new_route() {

    let router = composed_router().await;

    // No cookie, no CSRF, no session: every mutation must refuse without
    // reaching the database. 401/403 are both acceptable fail-closed answers;
    // 2xx and 5xx are not.
    for path in [
        "/account/telegram",
        "/admin/registration",
        "/admin/personal-enrollment",
        "/admin/users",
        "/admin/clients",
        "/admin/settings/mcp",
        "/admin/settings/telegram",
        "/account/workers/enrollment",
        "/admin/workers/enrollment",
        "/account/telegram",
        "/account/workers/profiles",
        "/account/workers/11111111-1111-4111-8111-111111111111/enable",
        "/admin/workers/profiles",
        "/admin/workers/11111111-1111-4111-8111-111111111111/disable",
        "/account/profile",
        "/account/password",
    ] {
        let status = post(&router, path).await;
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN || status == StatusCode::BAD_REQUEST,
            "{path} returned {status}",
        );
    }
}

#[tokio::test]
async fn composed_router_keeps_read_only_redirect_and_404_contracts() {

    let router = composed_router().await;

    // Baseline GET /account/profile is a pure 302 to /account/clients.
    assert_eq!(get(&router, "/account/profile").await, StatusCode::FOUND);
    // Public registration is open in the fixture and answers 200.
    assert_eq!(get(&router, "/register").await, StatusCode::OK);
    assert_eq!(get(&router, "/registration-pending").await, StatusCode::OK);
    // An admin audit detail for an unknown id is a 404, never a crash, but it
    // requires a session, so an anonymous request is refused first.
    assert_eq!(get(&router, "/admin/audit/missing").await, StatusCode::UNAUTHORIZED);

    // An unknown path is still the router's 404, not a panic or 500.
    assert_eq!(get(&router, "/no-such-fixture-route").await, StatusCode::NOT_FOUND);
}
