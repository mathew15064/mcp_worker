//! Canonical gateway composition shared by production and isolated tests.
//! Every slice shares one database, session store, Worker transport and verified
//! admin identity. Inconsistent context is rejected before any routes are mounted.

use std::sync::Arc;

use axum::{Json, Router, http::StatusCode, routing::get, extract::State};

use crate::auth::admin_identity_service::AdminIdentity;
use crate::database::runtime::DatabaseRuntime;
use crate::oauth_consent_controller::FixtureConsentEndpoint;
use crate::worker_controller::WorkerEndpoint;

/// canonical_fixture_router
///
/// @description Compose every implemented slice over one verified context.
/// The caller supplies the single admin identity; this function clones it into
/// the slices that require an owned value. A clone carries the same digests
/// and generation binding, so it cannot widen authority. Returns None when the
/// shared database, the Worker transport database or the canonical resource
/// disagree, matching the existing combined-router precondition.
pub fn canonical_fixture_router(
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
    worker: Arc<WorkerEndpoint>,
) -> Option<Router> {

    canonical_gateway_router(shared,admin,worker,None,None)
}

/// canonical_gateway_router
///
/// @description Compose the production or isolated gateway over a leased database.
/// The caller supplies the application encryption key and optional login policy.
pub(crate) fn canonical_gateway_router(
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
    worker: Arc<WorkerEndpoint>,
    application_key:Option<String>,
    login_policy:Option<(u32,std::time::Duration)>,
) -> Option<Router> {

    // The base entry validates the exact shared database/resource agreement
    // and mounts browser, MCP, Worker transport and OAuth actions.
    let router = crate::browser_auth_controller::gateway_router_with_worker(
        shared.clone(),
        Some(admin.clone()),
        worker.clone(),login_policy,
    )?;

    let router = router.merge(health_router(shared.database.clone()))
        .merge(crate::worker_action_controller::account_router(shared.clone(), worker.clone()))
        .merge(crate::worker_action_controller::admin_router(
            shared.clone(),
            worker.clone(),
            admin.clone(),
        ))
        .merge(crate::account_profile_controller::router(shared.clone()))
        .merge(crate::account_clients_controller::router(shared.clone()))
        .merge(crate::worker_distribution_gate::router())
        .merge(crate::worker_enrollment_controller::account_router(shared.clone(), worker.clone()))
        .merge(crate::worker_enrollment_controller::admin_router(
            shared.clone(),
            worker.clone(),
            admin.clone(),
        ))
        .merge(crate::worker_enrollment_protocol_controller::router(shared.database.clone()))
        .merge(crate::worker_update_check_controller::router(
            shared.clone(),
            worker,
            admin.clone(),
        ))
        .merge(crate::admin_user_controller::router(shared.clone(), admin.clone()))
        .merge(crate::admin_client_controller::router(shared.clone(), admin.clone()))
        .merge(crate::admin_settings_controller::router_with_keys(shared.clone(),admin.clone(),application_key.clone(),None))
        .merge(crate::admin_audit_controller::audit_router(shared.clone(), admin))
        .merge(crate::admin_audit_controller::account_telegram_router_with_keys(shared.clone(),application_key,None,None,None))
        .merge(crate::registration_controller::router(shared));

    Some(router)
}

/// health_router
///
/// @description Mount the same liveness/readiness endpoints in every gateway.
pub fn health_router(database:Arc<DatabaseRuntime>) -> Router {

    Router::new()
        .route("/healthz",get(fixture_health))
        .route("/readyz",get(fixture_readiness))
        .with_state(database)
}

/// fixture_health
///
/// @description Identify the canonical gateway without revealing
/// paths, credentials or internal database errors.
async fn fixture_health(State(database): State<Arc<DatabaseRuntime>>) -> Json<serde_json::Value> {

    if database.is_production() {
        Json(serde_json::json!({"ok":true,"service":"mcp_worker","mode":"mcp-admin","database":database.status_state()}))
    } else {
        Json(serde_json::json!({"ok":true,"service":"mcp_worker","mode":"dev-canonical-fixture","database":database.label()}))
    }
}

/// fixture_readiness
///
/// @description Integration fixtures are never production-ready. Activation
/// alone cannot satisfy the outstanding authentication and release gates.
async fn fixture_readiness(State(database): State<Arc<DatabaseRuntime>>) -> (StatusCode,Json<serde_json::Value>) {

    if database.is_production() {
        let ready = tokio::time::timeout(std::time::Duration::from_secs(2),async {
            let Some(connection) = database.connection() else { return false; };
            let mut connection = connection.lock().await;
            matches!(laravel::db::sqlx::query_scalar::<_,i64>("SELECT 1").fetch_one(&mut *connection).await,Ok(1))
        }).await.unwrap_or(false);
        let status = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
        let state = if ready { "READY" } else { "DEGRADED" };
        return (status,Json(serde_json::json!({"ready":ready,"database":state})));
    }
    (StatusCode::SERVICE_UNAVAILABLE,Json(serde_json::json!({
        "ready":false,"database":database.label()
    })))
}
