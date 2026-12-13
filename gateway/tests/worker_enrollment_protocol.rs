use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::body::Body;
use axum::body::to_bytes;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde_json::{Value, json};
use tower::ServiceExt;

use app::auth::enrollment_limiter::{EnrollmentLimiter, REQUESTS_PER_WINDOW};
use app::database::migrations;
use app::database::runtime::DatabaseRuntime;
use app::services::worker_lifecycle_service::{
    self as lifecycle, EnrollmentGrant, EnrollmentType,
};
use app::worker_enrollment_protocol_controller;

const OWNER_A: &str = "owner-a";
const ENROLL_URI: &str = "/worker/v1/enroll";
const PEER_A: &str = "192.0.2.10:4000";
const PEER_B: &str = "192.0.2.11:4000";

fn real_now() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn valid_public_key() -> String {

    let fixture: Value = serde_json::from_str(include_str!("fixtures/worker-connect.json"))
        .expect("public key fixture");
    fixture["public_key"].as_str().expect("fixture key").to_owned()
}

async fn database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate");
    for user_id in [OWNER_A, "owner-b"] {
        sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at)
            VALUES (?,?,'synthetic','user','active','2026-12-04','2026-12-04')")
            .bind(user_id).bind(user_id)
            .execute(&mut connection).await.expect("fixture user");
    }

    connection
}

async fn issue_token(
    connection: &mut SqliteConnection,
    owner_user_id: Option<&str>,
    enrollment_type: EnrollmentType,
) -> String {

    let grant = EnrollmentGrant {
        owner_user_id,
        enrollment_type,
        ttl_seconds: 600,
    };
    let issued = lifecycle::issue_token(connection, &grant, real_now()).await.expect("issue token");
    issued.token.as_str().to_owned()
}

async fn runtime_with(connection: SqliteConnection) -> Arc<DatabaseRuntime> {

    Arc::new(DatabaseRuntime::for_tests(connection))
}

fn router(runtime: Arc<DatabaseRuntime>) -> Router {

    worker_enrollment_protocol_controller::router(runtime)
}

fn enroll_request(peer: &str, body: &Value) -> Request<Body> {

    let payload = serde_json::to_vec(body).expect("serialize body");
    let address: std::net::SocketAddr = peer.parse().expect("fixture peer");
    let mut request = Request::builder()
        .method("POST")
        .uri(ENROLL_URI)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload))
        .expect("build request");
    request.extensions_mut().insert(ConnectInfo(address));

    request
}

async fn post(router: &Router, peer: &str, body: &Value) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {

    let request = enroll_request(peer, body);
    let response = router.clone().oneshot(request).await.expect("invoke enrollment");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.expect("read response");

    (status, headers, bytes.to_vec())
}

fn body_json(bytes: &[u8]) -> Value {

    let value: Value = serde_json::from_slice(bytes).expect("json body");

    value
}

async fn worker_count(runtime: &Arc<DatabaseRuntime>) -> i64 {

    let connection = runtime.connection().expect("fixture connection");
    let mut connection = connection.lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers")
        .fetch_one(&mut *connection).await.expect("worker count");

    count
}

#[tokio::test]
async fn successful_enrollment_returns_identity_and_null_profile() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({
        "token": token,
        "name": "Fixture Worker",
        "public_key": valid_public_key(),
        "capabilities": ["workspace.exec", "unknown", "workspace.exec"],
    });

    let (status, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::CREATED);
    let body = body_json(&bytes);
    assert!(body["worker_id"].as_str().is_some_and(|value| value.len() == 36));
    assert_eq!(body["name"], "Fixture Worker");
    assert_eq!(body["capabilities"], json!(["workspace.exec"]));
    assert_eq!(body["connect_path"], "/worker/v1/connect");
    assert_eq!(body["profile"], Value::Null);
    assert_eq!(worker_count(&runtime).await, 1);

    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(&token), "token must never be echoed");
}

#[tokio::test]
async fn opt_in_create_profile_adds_and_returns_profile() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({
        "token": token,
        "name": "Profile Worker",
        "public_key": valid_public_key(),
        "create_profile": true,
        "profile_name": "Fixture Alias",
    });

    let (status, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::CREATED);
    let body = body_json(&bytes);
    let profile = &body["profile"];
    assert!(profile["id"].as_str().is_some_and(|value| value.len() == 36));
    assert_eq!(profile["name"], "Fixture Alias");

    let connection = runtime.connection().expect("fixture connection");
    let mut connection = connection.lock().await;
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE name='Fixture Alias'")
        .fetch_one(&mut *connection).await.expect("profile count");
    assert_eq!(stored, 1);
}

#[tokio::test]
async fn enrollment_token_is_single_use_and_never_creates_second_worker() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({
        "token": token,
        "name": "One Shot Worker",
        "public_key": valid_public_key(),
    });

    let (first, _, _) = post(&router, PEER_A, &body).await;
    assert_eq!(first, StatusCode::CREATED);
    let (second, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(second, StatusCode::UNAUTHORIZED);
    let second_body = body_json(&bytes);
    assert_eq!(second_body["code"], "WORKER_ENROLLMENT_INVALID");
    assert_eq!(second_body["error"], "worker_enrollment_failed");
    assert_eq!(worker_count(&runtime).await, 1);
}

#[tokio::test]
async fn invalid_and_expired_tokens_are_rejected_without_creating_worker() {

    let mut connection = database().await;
    let expired = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    sqlx::query("UPDATE worker_enrollment_tokens SET expires_at='2000-01-01T00:00:00.000Z'")
        .execute(&mut connection).await.expect("expire token");
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let key = valid_public_key();
    let unknown_token = format!("br_enroll_{}", "A".repeat(43));

    let invalid_body = json!({"token": unknown_token, "name": "Invalid Worker", "public_key": &key});
    let (invalid, _, invalid_bytes) = post(&router, PEER_A, &invalid_body).await;
    assert_eq!(invalid, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&invalid_bytes)["code"], "WORKER_ENROLLMENT_INVALID");

    let expired_body = json!({"token": expired, "name": "Expired Worker", "public_key": &key});
    let (expired_status, _, expired_bytes) = post(&router, PEER_A, &expired_body).await;
    assert_eq!(expired_status, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&expired_bytes)["code"], "WORKER_ENROLLMENT_EXPIRED");

    // A malformed token is rejected before any database write.
    let malformed_body = json!({"token": "not-a-token", "name": "Malformed Worker", "public_key": &key});
    let (malformed, _, _) = post(&router, PEER_A, &malformed_body).await;
    assert_eq!(malformed, StatusCode::UNAUTHORIZED);
    assert_eq!(worker_count(&runtime).await, 0);
}

#[tokio::test]
async fn invalid_public_key_is_rejected_and_token_survives() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());

    let invalid_key = json!({"token": token, "name": "Key Worker", "public_key": "invalid"});
    let (status, _, bytes) = post(&router, PEER_A, &invalid_key).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body_json(&bytes)["code"], "WORKER_PUBLIC_KEY_INVALID");
    assert_eq!(worker_count(&runtime).await, 0);

    // Validation failure must not consume the token; a corrected retry works.
    let retry = json!({"token": token, "name": "Key Worker", "public_key": valid_public_key()});
    let (retry_status, _, _) = post(&router, PEER_A, &retry).await;
    assert_eq!(retry_status, StatusCode::CREATED);
}

#[tokio::test]
async fn invalid_name_is_rejected_without_creating_worker() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({"token": token, "name": "invalid\nname", "public_key": valid_public_key()});

    let (status, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body_json(&bytes)["code"], "WORKER_NAME_INVALID");
    assert_eq!(worker_count(&runtime).await, 0);
}

#[tokio::test]
async fn owner_bound_token_creates_owner_bound_worker() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, Some(OWNER_A), EnrollmentType::Personal).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({
        "token": token,
        "name": "Personal Worker",
        "public_key": valid_public_key(),
    });

    let (status, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::CREATED);
    let worker_id = body_json(&bytes)["worker_id"].as_str().expect("worker id").to_owned();

    let connection = runtime.connection().expect("fixture connection");
    let mut connection = connection.lock().await;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_user_id FROM workers WHERE id=?")
        .bind(&worker_id).fetch_one(&mut *connection).await.expect("owner lookup");
    assert_eq!(owner.as_deref(), Some(OWNER_A));
}

#[tokio::test]
async fn enrollment_rate_limit_admits_twenty_then_retries_after() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({"token": token, "name": "Rate Worker", "public_key": valid_public_key()});

    for index in 0..REQUESTS_PER_WINDOW {
        let (status, _, _) = post(&router, PEER_A, &body).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "request {index} must be admitted");
    }

    let (limited, headers, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(limited, StatusCode::TOO_MANY_REQUESTS);
    let retry_after = headers[header::RETRY_AFTER].to_str().expect("retry-after").to_owned();
    let retry_seconds: u64 = retry_after.parse().expect("numeric retry-after");
    assert!((1..=60).contains(&retry_seconds));
    assert_eq!(headers["ratelimit-limit"], "20");
    assert_eq!(headers["ratelimit-remaining"], "0");
    assert_eq!(body_json(&bytes)["error"], "slow_down");
}

#[tokio::test]
async fn separate_client_addresses_have_independent_budgets() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let body = json!({"token": token, "name": "Budget Worker", "public_key": valid_public_key()});

    for _ in 0..REQUESTS_PER_WINDOW {
        let (status, _, _) = post(&router, PEER_A, &body).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
    }
    let (exhausted, _, _) = post(&router, PEER_A, &body).await;
    assert_eq!(exhausted, StatusCode::TOO_MANY_REQUESTS);

    let (other, _, _) = post(&router, PEER_B, &body).await;
    assert_ne!(other, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn unmigrated_database_shape_is_service_unavailable() {

    let runtime = Arc::new(DatabaseRuntime::Unconfigured);
    let router = router(runtime);
    let body = json!({"token": "br_enroll_x", "name": "Worker", "public_key": valid_public_key()});

    let (status, _, bytes) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(&bytes);
    assert_eq!(body["error"], "temporarily_unavailable");
    assert_eq!(body["code"], "UNCONFIGURED");
    assert_eq!(body["message"], "SQLite must be ready before workers can enroll.");
}

#[tokio::test]
async fn oversized_body_is_rejected_before_enrollment() {

    let runtime = runtime_with(database().await).await;
    let router = router(runtime.clone());
    let oversized_name = "a".repeat(70 * 1024);
    let body = json!({
        "token": "br_enroll_x",
        "name": oversized_name,
        "public_key": valid_public_key(),
    });

    let (status, _, _) = post(&router, PEER_A, &body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(worker_count(&runtime).await, 0);
}

#[tokio::test]
async fn missing_client_address_fails_closed_without_sharing_budget() {

    let mut connection = database().await;
    let token = issue_token(&mut connection, None, EnrollmentType::Legacy).await;
    let runtime = runtime_with(connection).await;
    let router = router(runtime.clone());
    let payload = serde_json::to_vec(&json!({
        "token": token,
        "name": "No Peer Worker",
        "public_key": valid_public_key(),
    })).expect("serialize body");
    let request = Request::builder()
        .method("POST")
        .uri(ENROLL_URI)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload))
        .expect("build request");

    let response = router.oneshot(request).await.expect("invoke enrollment");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(worker_count(&runtime).await, 0);
}

#[test]
fn limiter_enforces_twenty_per_minute_per_address() {

    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    let mut limiter = EnrollmentLimiter::new();
    let address: IpAddr = "192.0.2.20".parse().expect("fixture IP");
    let mapped: IpAddr = "::ffff:192.0.2.20".parse().expect("fixture IP");
    let now = Instant::now();

    for _ in 0..REQUESTS_PER_WINDOW {
        assert!(limiter.check(address, now).allowed);
    }
    assert!(!limiter.check(mapped, now).allowed);
    assert!(limiter.check(address, now + Duration::from_secs(60)).allowed);
}
