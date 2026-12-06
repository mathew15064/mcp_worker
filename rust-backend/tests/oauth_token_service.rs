use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::auth::{oauth_resource_service, oauth_token_service};
use app::auth::oauth_token_service::{CodeRequest, RefreshRequest, RevokeRequest, TokenError, TokenPolicy};
use app::database::migrations;

const RESOURCE: &str = "https://example.invalid/mcp";
const REDIRECT: &str = "https://example.invalid/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const RAW_CODE: &str = "synthetic-code-only";
const SECRET: &str = "synthetic-secret-only";

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
        .expect("fixture time").to_utc()
}

fn policy() -> TokenPolicy<'static> {

    TokenPolicy {
        resource: RESOURCE,
        access_ttl_seconds: 900,
        refresh_ttl_seconds: 2592000,
    }
}

fn code_request() -> CodeRequest<'static> {

    CodeRequest {
        client_id: "public-client",
        client_secret: None,
        code: RAW_CODE,
        redirect_uri: REDIRECT,
        resource: Some(RESOURCE),
        verifier: VERIFIER,
    }
}

fn refresh_request(token: &str) -> RefreshRequest<'_> {

    RefreshRequest {
        client_id: "public-client",
        client_secret: None,
        refresh_token: token,
        resource: Some(RESOURCE),
        scope: None,
    }
}

async fn fixture() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,status,principal_id,created_at,updated_at)
         VALUES ('owner-a','fixture-user','synthetic','active','principal:user:owner-a','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-row','public-client','unused',1,'Fixture','principal:public:fixture','profile:public:fixture',
                 '[\"https://example.invalid/callback\"]','[\"mcp_worker.read\",\"offline_access\"]','2026-12-04','2026-12-04'),
                ('other-row','other-client','unused',1,'Other','principal:public:other','profile:public:other',
                 '[\"https://example.invalid/callback\"]','[\"mcp_worker.read\",\"offline_access\"]','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed client and owner fixtures");

    sqlx::query(
        "INSERT INTO mcp_oauth_authorization_codes
         (id,code_hash,client_id,user_id,principal_id,redirect_uri,resource,scopes_json,
          code_challenge,code_challenge_method,expires_at,created_at)
         VALUES ('code-row',?,'public-client','owner-a','principal:user:owner-a',?,?,
          '[\"mcp_worker.read\",\"offline_access\"]',?,'S256','2026-12-05T12:00:00Z','2026-12-04')",
    ).bind(oauth_resource_service::hash_token(RAW_CODE))
    .bind(REDIRECT).bind(RESOURCE).bind(CHALLENGE)
    .execute(&mut connection).await.expect("seed code");

    connection
}

async fn assert_unconsumed(connection: &mut SqliteConnection) {

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT used_at FROM mcp_oauth_authorization_codes WHERE id='code-row'",
    ).fetch_one(&mut *connection).await.expect("read code");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_access_tokens")
        .fetch_one(connection).await.expect("count access");
    assert!(used_at.is_none());
    assert_eq!(count, 0);
}

#[tokio::test]
async fn code_exchange_issues_hashed_tokens_and_bearer_resolves_owner() {

    let mut connection = fixture().await;
    let response = oauth_token_service::exchange_code(
        &mut connection, &code_request(), &policy(), now(),
    ).await.expect("exchange verified code");

    assert_eq!(response.token_type, "Bearer");
    assert_eq!(response.expires_in, 900);
    assert_eq!(response.scope, "mcp_worker.read offline_access");
    assert!(response.access_token.starts_with("br_at_"));
    assert!(response.refresh_token.as_ref().expect("refresh issued").starts_with("br_rt_"));

    let stored_hash: String = sqlx::query_scalar("SELECT token_hash FROM mcp_oauth_access_tokens")
        .fetch_one(&mut connection).await.expect("read hash");
    assert_eq!(stored_hash, oauth_resource_service::hash_token(&response.access_token));

    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &response.access_token, RESOURCE, now(),
    ).await.expect("verify issued token");
    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-a"));
    assert_eq!(principal.principal_id, "principal:user:owner-a");

    let replay = oauth_token_service::exchange_code(
        &mut connection, &code_request(), &policy(), now(),
    ).await;
    assert!(matches!(replay, Err(TokenError::InvalidGrant)));
}

#[tokio::test]
async fn wrong_pkce_client_redirect_resource_and_disabled_owner_do_not_consume_code() {

    let mut connection = fixture().await;
    let mut request = code_request();
    request.verifier = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let wrong = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(wrong, Err(TokenError::Pkce(_))));

    request = code_request();
    request.client_id = "other-client";
    let wrong = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(wrong, Err(TokenError::InvalidGrant)));

    request = code_request();
    request.redirect_uri = "https://other.invalid/callback";
    let wrong = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(wrong, Err(TokenError::InvalidGrant)));

    request = code_request();
    request.resource = Some("https://other.invalid/mcp");
    let wrong = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(wrong, Err(TokenError::InvalidTarget)));

    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable fixture owner");
    let denied = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidOwner)));
    assert_unconsumed(&mut connection).await;
}

#[tokio::test]
async fn access_only_grant_omits_refresh_and_expired_code_is_denied() {

    let mut connection = fixture().await;
    sqlx::query("UPDATE mcp_oauth_authorization_codes SET expires_at='2026-12-04T12:00:00Z'")
        .execute(&mut connection).await.expect("expire fixture");
    let expired = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now()).await;
    assert!(matches!(expired, Err(TokenError::ExpiredGrant)));
    assert_unconsumed(&mut connection).await;

    sqlx::query("UPDATE mcp_oauth_authorization_codes SET expires_at='2026-12-05T12:00:00Z', scopes_json='[\"mcp_worker.read\"]'")
        .execute(&mut connection).await.expect("set access-only fixture");
    let response = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now())
        .await.expect("exchange access-only grant");
    assert!(response.refresh_token.is_none());
    let body = serde_json::to_value(response).expect("serialize response");
    assert!(body.get("refresh_token").is_none());
}

#[tokio::test]
async fn confidential_client_requires_correct_secret_before_code_lookup() {

    let mut connection = fixture().await;
    sqlx::query("UPDATE mcp_oauth_clients SET is_public=0,client_secret_hash=? WHERE client_id='public-client'")
        .bind(oauth_resource_service::hash_token(SECRET))
        .execute(&mut connection).await.expect("set confidential fixture");
    sqlx::query("UPDATE mcp_oauth_authorization_codes SET user_id='env-admin',principal_id='principal:public:fixture'")
        .execute(&mut connection).await.expect("seed valid admin-issued confidential code");

    let mut request = code_request();
    request.code = "";
    let denied = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::Authentication(_))));

    request = code_request();
    request.client_secret = Some(SECRET);
    let response = oauth_token_service::exchange_code(&mut connection, &request, &policy(), now())
        .await.expect("exchange confidential fixture");
    let principal = oauth_resource_service::verify_access_token(
        &mut connection, &response.access_token, RESOURCE, now(),
    ).await.expect("verify confidential grant");
    assert_eq!(principal.principal_id, "principal:public:fixture");
    assert!(principal.owner_user_id.is_none());
}

#[tokio::test]
async fn refresh_rotates_and_narrows_scope_then_replay_revokes_family() {

    let mut connection = fixture().await;
    let issued = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now())
        .await.expect("exchange fixture");
    let original = issued.refresh_token.expect("refresh issued");
    let mut request = refresh_request(&original);
    request.scope = Some("mcp_worker.terminal");
    let expansion = oauth_token_service::exchange_refresh(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(expansion, Err(TokenError::InvalidScope)));

    request.scope = Some("mcp_worker.read");
    let rotated = oauth_token_service::exchange_refresh(&mut connection, &request, &policy(), now())
        .await.expect("rotate refresh");
    assert_eq!(rotated.scope, "mcp_worker.read");
    let replacement = rotated.refresh_token.expect("replacement");
    assert_ne!(replacement, original);

    let replay = oauth_token_service::exchange_refresh(&mut connection, &refresh_request(&original), &policy(), now()).await;
    assert!(matches!(replay, Err(TokenError::RefreshReplay)));

    let replacement_hash = oauth_resource_service::hash_token(&replacement);
    let revoked_at: Option<String> = sqlx::query_scalar(
        "SELECT revoked_at FROM mcp_oauth_refresh_tokens WHERE token_hash=?",
    ).bind(replacement_hash).fetch_one(&mut connection).await.expect("read replacement");
    assert!(revoked_at.is_some());
    let denied = oauth_token_service::exchange_refresh(&mut connection, &refresh_request(&replacement), &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::RefreshReplay)));
}

#[tokio::test]
async fn refresh_wrong_client_and_changed_owner_do_not_rotate() {

    let mut connection = fixture().await;
    let issued = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now())
        .await.expect("exchange fixture");
    let original = issued.refresh_token.expect("refresh issued");
    let mut request = refresh_request(&original);
    request.client_id = "other-client";
    let denied = oauth_token_service::exchange_refresh(&mut connection, &request, &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidGrant)));

    sqlx::query("UPDATE users SET principal_id='principal:user:changed' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("change fixture owner identity");
    let denied = oauth_token_service::exchange_refresh(&mut connection, &refresh_request(&original), &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidOwner)));

    let active_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE revoked_at IS NULL")
        .fetch_one(&mut connection).await.expect("count original grant");
    assert_eq!(active_count, 1);
}

#[tokio::test]
async fn failed_insert_rolls_back_code_and_access_token() {

    let mut connection = fixture().await;
    sqlx::raw_sql(
        "CREATE TRIGGER fixture_reject_refresh BEFORE INSERT ON mcp_oauth_refresh_tokens
         BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;",
    ).execute(&mut connection).await.expect("create rollback fixture");

    let failed = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now()).await;
    assert!(matches!(failed, Err(TokenError::Exchange(_))));
    assert_unconsumed(&mut connection).await;
}

#[tokio::test]
async fn current_client_scope_and_canonical_resource_are_rechecked() {

    let mut connection = fixture().await;
    sqlx::query("UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"mcp_worker.read\"]' WHERE client_id='public-client'")
        .execute(&mut connection).await.expect("narrow current client");
    let denied = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidScope)));

    let mut changed_policy = policy();
    changed_policy.resource = "https://new.invalid/mcp";
    let denied = oauth_token_service::exchange_code(&mut connection, &code_request(), &changed_policy, now()).await;
    assert!(matches!(denied, Err(TokenError::InvalidTarget)));
    assert_unconsumed(&mut connection).await;
}

use std::sync::Arc;

use axum::{Router, body::{Body, to_bytes}, http::{Request, StatusCode, header}, routing::post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tower::ServiceExt;

use app::database::runtime::DatabaseRuntime;
use app::oauth_token_controller::{self, FixtureTokenEndpoint};

async fn http_fixture() -> Router {

    let mut connection = fixture().await;
    sqlx::query("UPDATE mcp_oauth_authorization_codes SET expires_at='2099-12-31T00:00:00Z'")
        .execute(&mut connection).await.expect("set durable test expiry");

    let context = FixtureTokenEndpoint {
        database: Arc::new(DatabaseRuntime::for_tests(connection)),
        resource: RESOURCE.to_owned(),
        access_ttl_seconds: 900,
        refresh_ttl_seconds: 2592000,
    };

    Router::new()
        .route("/oauth/token", post(oauth_token_controller::token))
        .route("/oauth/revoke", post(oauth_token_controller::revoke))
        .with_state(Arc::new(context))
}

async fn post_token(
    router: &Router,
    content_type: &str,
    payload: String,
    authorization: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {

    let mut builder = Request::builder().method("POST").uri("/oauth/token")
        .header(header::CONTENT_TYPE, content_type);

    if let Some(authorization) = authorization {
        builder = builder.header(header::AUTHORIZATION, authorization);
    }

    let request = builder.body(Body::from(payload)).expect("construct HTTP request");
    let response = router.clone().oneshot(request).await.expect("invoke token handler");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 64 * 1024).await.expect("read response");
    let json = serde_json::from_slice(&bytes).expect("parse response");

    (parts.status, parts.headers, json)
}

fn form_code() -> String {

    let form = format!(
        "client_id=public-client&grant_type=authorization_code&code={RAW_CODE}&redirect_uri=https%3A%2F%2Fexample.invalid%2Fcallback&resource=https%3A%2F%2Fexample.invalid%2Fmcp&code_verifier={VERIFIER}"
    );

    form
}

#[tokio::test]
async fn http_code_exchange_and_replay_return_noncacheable_json() {

    let router = http_fixture().await;
    let (status, headers, json) = post_token(
        &router, "application/x-www-form-urlencoded", form_code(), None,
    ).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::PRAGMA], "no-cache");
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(json["expires_in"], 900);
    assert!(json["access_token"].as_str().expect("access token").starts_with("br_at_"));

    let (status, headers, json) = post_token(
        &router, "application/x-www-form-urlencoded", form_code(), None,
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(json["error"], "invalid_grant");
}

#[tokio::test]
async fn http_missing_client_and_wrong_secret_are_unauthorized() {

    let router = http_fixture().await;
    for body in [
        "grant_type=authorization_code",
        "grant_type=authorization_code&client_id=public-client&client_secret=synthetic",
    ] {
        let (status, headers, json) = post_token(
            &router, "application/x-www-form-urlencoded", body.to_owned(), None,
        ).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[header::WWW_AUTHENTICATE], "Basic realm=\"mcp_worker Gateway\"");
        assert_eq!(json["error"], "invalid_client");
    }
}

#[tokio::test]
async fn http_basic_public_client_and_json_refresh_work() {

    let router = http_fixture().await;
    let encoded = STANDARD.encode("public-client:");
    let authorization = format!("Basic {encoded}");
    let form = form_code().replace("client_id=public-client&", "");

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", form, Some(&authorization),
    ).await;
    assert_eq!(status, StatusCode::OK);

    let refresh_token = json["refresh_token"].as_str().expect("refresh token");
    let request = serde_json::json!({
        "client_id": "public-client",
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": "mcp_worker.read",
    });

    let (status, _, json) = post_token(
        &router, "application/json", request.to_string(), None,
    ).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["scope"], "mcp_worker.read");
    assert_ne!(json["refresh_token"], refresh_token);
}

#[tokio::test]
async fn http_rejects_duplicate_credentials_malformed_fields_and_oversized_body() {

    let router = http_fixture().await;
    let encoded = STANDARD.encode("public-client:");
    let authorization = format!("Basic {encoded}");

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", form_code(), Some(&authorization),
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");

    let (status, _, json) = post_token(
        &router, "application/json", r#"{"client_id":"public-client","grant_type":"authorization_code","code":["bad"]}"#.to_owned(), None,
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", "x".repeat(65_537), None,
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", form_code(), None,
    ).await;
    assert_eq!(status, StatusCode::OK);
    assert!(json["access_token"].is_string());
}

#[tokio::test]
async fn http_unsupported_grant_and_unconfigured_database_fail_closed() {

    let router = http_fixture().await;

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", "client_id=public-client&grant_type=password".to_owned(), None,
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "unsupported_grant_type");

    let context = FixtureTokenEndpoint {
        database: Arc::new(DatabaseRuntime::Unconfigured),
        resource: RESOURCE.to_owned(),
        access_ttl_seconds: 900,
        refresh_ttl_seconds: 2592000,
    };

    let router = Router::new()
        .route("/oauth/token", post(oauth_token_controller::token))
        .route("/oauth/revoke", post(oauth_token_controller::revoke))
        .with_state(Arc::new(context));

    let (status, _, json) = post_token(
        &router, "application/x-www-form-urlencoded", form_code(), None,
    ).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["error"], "temporarily_unavailable");
}

#[tokio::test]
async fn revoke_service_does_not_disclose_or_modify_other_client_tokens() {

    let mut connection = fixture().await;
    let issued = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now())
        .await.expect("issue fixture token");

    let mut request = RevokeRequest {
        client_id: "other-client",
        client_secret: None,
        token: &issued.access_token,
        token_type_hint: None,
    };

    oauth_token_service::revoke(&mut connection, &request, now()).await
        .expect("idempotent revocation for unknown client-owned grant");

    oauth_resource_service::verify_access_token(&mut connection, &issued.access_token, RESOURCE, now())
        .await.expect("other client cannot revoke");

    request.client_id = "public-client";
    request.token_type_hint = Some("unknown");
    oauth_token_service::revoke(&mut connection, &request, now()).await.expect("revoke owned token");
    oauth_token_service::revoke(&mut connection, &request, now()).await.expect("repeat revocation");

    let rejected = oauth_resource_service::verify_access_token(
        &mut connection, &issued.access_token, RESOURCE, now(),
    ).await;
    assert!(matches!(rejected, Err(oauth_resource_service::AuthenticationError::RevokedToken)));

    request.token = issued.refresh_token.as_deref().expect("refresh issued");
    request.token_type_hint = Some("refresh_token");
    oauth_token_service::revoke(&mut connection, &request, now()).await.expect("revoke refresh");
    let denied = oauth_token_service::exchange_refresh(
        &mut connection, &refresh_request(request.token), &policy(), now(),
    ).await;
    assert!(matches!(denied, Err(TokenError::RefreshReplay)));
}

#[tokio::test]
async fn http_revocation_has_empty_success_for_unknown_tokens_and_requires_client_auth() {

    let router = http_fixture().await;

    for (payload, expected_status) in [
        ("client_id=public-client&token=unknown-token", StatusCode::OK),
        ("client_id=public-client&token=unknown-token&token_type_hint=unknown", StatusCode::OK),
        ("token=unknown-token", StatusCode::UNAUTHORIZED),
        ("client_id=public-client", StatusCode::BAD_REQUEST),
    ] {
        let request = Request::builder().method("POST").uri("/oauth/revoke")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(payload)).expect("construct revocation request");
        let response = router.clone().oneshot(request).await.expect("invoke revocation handler");
        assert_eq!(response.status(), expected_status);
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.expect("read response");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse response");

        if expected_status == StatusCode::OK {
            assert_eq!(json, serde_json::json!({}));
        } else {
            assert!(json["error"].is_string());
        }
    }
}

#[tokio::test]
async fn public_bearer_requires_current_owner_principal_and_public_scope_policy() {

    let mut connection = fixture().await;
    let response = oauth_token_service::exchange_code(&mut connection, &code_request(), &policy(), now())
        .await.expect("issue fixture access");

    sqlx::query("UPDATE mcp_oauth_access_tokens SET scopes_json='[\"mcp_worker.terminal\"]'")
        .execute(&mut connection).await.expect("simulate historical overbroad grant");
    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &response.access_token, RESOURCE, now(),
    ).await;
    assert!(matches!(denied, Err(oauth_resource_service::AuthenticationError::InsufficientScope)));

    sqlx::query("UPDATE mcp_oauth_access_tokens SET scopes_json='[\"mcp_worker.read\"]', owner_user_id=NULL")
        .execute(&mut connection).await.expect("simulate missing owner");
    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &response.access_token, RESOURCE, now(),
    ).await;
    assert!(matches!(denied, Err(oauth_resource_service::AuthenticationError::InvalidPrincipal)));

    sqlx::raw_sql(
        "UPDATE mcp_oauth_access_tokens SET owner_user_id='owner-a';
         UPDATE users SET principal_id='principal:user:changed' WHERE id='owner-a';",
    ).execute(&mut connection).await.expect("simulate changed principal");
    let denied = oauth_resource_service::verify_access_token(
        &mut connection, &response.access_token, RESOURCE, now(),
    ).await;
    assert!(matches!(denied, Err(oauth_resource_service::AuthenticationError::InvalidPrincipal)));
}

#[tokio::test]
async fn code_and_refresh_cannot_be_rebound_to_changed_confidential_client() {

    let mut connection = fixture().await;
    sqlx::query("UPDATE mcp_oauth_clients SET is_public=0,client_secret_hash=? WHERE client_id='public-client'")
        .bind(oauth_resource_service::hash_token(SECRET))
        .execute(&mut connection).await.expect("change fixture client class");
    let mut request = code_request();
    request.client_secret = Some(SECRET);
    let denied = oauth_token_service::exchange_code(&mut connection,&request,&policy(),now()).await;
    assert!(matches!(denied,Err(TokenError::InvalidGrant)));
    assert_unconsumed(&mut connection).await;

    sqlx::query("UPDATE mcp_oauth_authorization_codes SET user_id='env-admin',principal_id='principal:public:fixture'")
        .execute(&mut connection).await.expect("valid confidential grant fixture");
    let issued = oauth_token_service::exchange_code(&mut connection,&request,&policy(),now()).await.expect("valid confidential exchange");
    let refresh = issued.refresh_token.expect("refresh token");
    let mut request = refresh_request(&refresh);
    request.client_secret = Some(SECRET);
    sqlx::query("UPDATE mcp_oauth_clients SET principal_id='principal:changed' WHERE client_id='public-client'")
        .execute(&mut connection).await.expect("change client principal");
    let denied = oauth_token_service::exchange_refresh(&mut connection,&request,&policy(),now()).await;
    assert!(matches!(denied,Err(TokenError::InvalidGrant)));

    sqlx::query("UPDATE mcp_oauth_clients SET principal_id='principal:public:fixture',owner_user_id='owner-a' WHERE client_id='public-client'")
        .execute(&mut connection).await.expect("change client owner");
    let denied = oauth_token_service::exchange_refresh(&mut connection,&request,&policy(),now()).await;
    assert!(matches!(denied,Err(TokenError::InvalidGrant)));
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE revoked_at IS NULL")
        .fetch_one(&mut connection).await.expect("original grant remains");
    assert_eq!(count,1);
}
