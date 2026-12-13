use std::sync::Arc;

use axum::{Router,body::{Body,to_bytes},http::{Request,StatusCode}};
use tower::ServiceExt;

use app::database::runtime::DatabaseRuntime;

async fn get(router:&Router,path:&str) -> (StatusCode,serde_json::Value) {

    let response = router.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(),4096).await.unwrap();
    (status,serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn development_health_is_explicit() {

    let router = app::gateway_router::health_router(Arc::new(DatabaseRuntime::Unconfigured));
    let (status,body) = get(&router,"/healthz").await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(body["mode"],"dev-canonical-fixture");
}

#[tokio::test]
async fn unfinished_server_is_not_ready() {

    let router = app::gateway_router::health_router(Arc::new(DatabaseRuntime::Unconfigured));
    let (status,body) = get(&router,"/readyz").await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["ready"],false);
}

#[tokio::test]
async fn fixture_database_status_is_visible_without_enabling_gateway_readiness() {

    use laravel::db::sqlx::{Connection,SqliteConnection};
    let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    app::database::migrations::migrate_schema(&mut connection).await.unwrap();
    let router = app::gateway_router::health_router(Arc::new(DatabaseRuntime::for_tests(connection)));
    let (status,body) = get(&router,"/healthz").await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(body["database"],"test-sqlite");
    let (status,body) = get(&router,"/readyz").await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["database"],"test-sqlite");
    assert_eq!(body["ready"],false);
}

#[tokio::test]
async fn degraded_fixture_reports_sanitized_status_and_stays_unready() {

    let database = DatabaseRuntime::Degraded(app::database::connection::ConnectionError::InvalidDatabaseFile);
    let router = app::gateway_router::health_router(Arc::new(database));
    let (status,body) = get(&router,"/healthz").await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(body["database"],"degraded");
    let (status,body) = get(&router,"/readyz").await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["database"],"degraded");
    assert_eq!(body["ready"],false);
}
