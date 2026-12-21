use std::sync::Arc;
use std::time::{Duration,Instant,SystemTime};

use axum::{Extension, Json, Router};
use axum::body::{Body,BodyDataStream,Bytes,to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt,stream};
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit,Semaphore};
use url::Url;

use crate::auth::oauth_resource_service::{self, AuthenticationError};
use crate::database::runtime::DatabaseRuntime;
use crate::services::mcp_audit_service::{self,RequestAudit,RESPONSE_AUDIT_LIMIT};

const MCP_REQUEST_LIMIT: usize = 1024*1024;
const MCP_JSON_RESPONSE_LIMIT: usize = 8*1024*1024;
const MCP_IN_FLIGHT_LIMIT: usize = 16;
const MCP_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MCP_RESPONSE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MCP_STREAM_TIMEOUT: Duration = Duration::from_secs(310);

const SUPPORTED_SCOPES: [&str; 3] = ["mcp_worker.read", "mcp_worker.terminal", "offline_access"];

/// McpEndpoint
///
/// @description Canonical MCP transport with database-backed bearer validation.
/// Worker dispatch must share the exact database; missing runtime fails closed.
pub struct McpEndpoint {
    pub database: Arc<DatabaseRuntime>,
    pub worker: Option<Arc<crate::worker_controller::WorkerEndpoint>>,
    pub public_base_url: String,
    pub enabled: bool,
}

impl McpEndpoint {

    pub fn with_worker(worker: Arc<crate::worker_controller::WorkerEndpoint>,public_base_url: String) -> Self {

        Self {database:worker.shared_database(),worker:Some(worker),public_base_url,enabled:true}
    }
}

#[derive(Serialize)]
struct Failure {
    error: &'static str,
    code: &'static str,
    message: &'static str,
}

/// fixture_router
///
/// @description Expose only the protected transport and discovery endpoints.
/// A missing or inconsistent runtime cannot dispatch a tool.
pub fn fixture_router(context: Arc<McpEndpoint>) -> Option<Router> {

    if let Some(worker) = &context.worker
        && !Arc::ptr_eq(&context.database,&worker.shared_database())
    {
        return None;
    }

    let base = Url::parse(&context.public_base_url).ok()?;
    if !matches!(base.scheme(), "https" | "http")
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
        || context.public_base_url.ends_with('/')
    {
        return None;
    }

    if context.worker.is_some() {
        crate::services::runtime_info_service::initialize();
    }

    let router = Router::new()
        .route("/mcp", get(transport).post(transport))
        .route_layer(Extension(Arc::new(Semaphore::new(MCP_IN_FLIGHT_LIMIT))))
        .route_layer(Extension(Arc::new(tokio::sync::Mutex::new(crate::auth::rate_limiter::SubcallRateLimiter::default()))))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource))
        .route("/.well-known/oauth-protected-resource", get(protected_resource))
        .route("/.well-known/oauth-authorization-server", get(authorization_server))
        .with_state(context);

    Some(router)
}

async fn transport(
    State(context): State<Arc<McpEndpoint>>,
    Extension(slots): Extension<Arc<Semaphore>>,
    Extension(subcall_rate): Extension<Arc<tokio::sync::Mutex<crate::auth::rate_limiter::SubcallRateLimiter>>>,
    mut request: Request,
) -> Response {

    if let Some(response) = unavailable(&context) {
        return response;
    }

    let base = match current_public_base(&context).await {
        Ok(base) => base,
        Err(response) => return response,
    };
    let token = match bearer_token(request.headers()) {
        Ok(token) => token,
        Err(error) => return authentication_failure(&base, error),
    };

    // Bound handler work before queuing for the database or reading a body.
    // Invalid bearer syntax still follows the authentication contract. A full
    // gate refuses immediately; no unverified principal is used for audit.
    let Ok(slot) = slots.try_acquire_owned() else {
        return status_failure(StatusCode::TOO_MANY_REQUESTS,"Too many MCP requests","MCP_BUSY");
    };

    let resource = format!("{base}/mcp");
    let Some(connection) = context.database.connection() else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable", "UNCONFIGURED");
    };
    let mut connection = connection.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let principal = match oauth_resource_service::verify_access_token(
        &mut connection, token, &resource, now,
    ).await {
        Ok(principal) => principal,
        Err(error) => return authentication_failure(&base, error),
    };

    let started = Instant::now();
    let token = zeroize::Zeroizing::new(token.to_owned());
    let auth = Arc::new(crate::services::mcp_tool_service::McpToolAuth {
        token:token.clone(),resource:resource.clone(),strict_worker:false,
    });
    drop(connection);
    request.headers_mut().remove(header::AUTHORIZATION);
    let (parts,body) = request.into_parts();
    let method = parts.method.as_str().to_owned();
    let bytes = match tokio::time::timeout(MCP_BODY_READ_TIMEOUT,to_bytes(body,MCP_REQUEST_LIMIT)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            let mut audit = RequestAudit::capture(&method,None,0,&token,started);
            audit.mark_request_truncated();
            let response = status_failure(StatusCode::PAYLOAD_TOO_LARGE,"Request body unavailable or too large","MCP_REQUEST_LIMIT");
            return finish_response(context,principal,audit,token,response,slot).await;
        }
        Err(_) => {
            let mut audit = RequestAudit::capture(&method,None,0,&token,started);
            audit.mark_request_truncated();
            let response = status_failure(StatusCode::REQUEST_TIMEOUT,"MCP request body timed out","MCP_REQUEST_TIMEOUT");
            return finish_response(context,principal,audit,token,response,slot).await;
        }
    };
    // GET audit metadata follows the baseline method/query projection.
    // Query values are deliberately never copied into the audit payload.
    let parsed = if method=="GET" {
        Some(serde_json::json!({"method":"GET","query":{}}))
    } else {
        serde_json::from_slice::<serde_json::Value>(&bytes).ok()
    };
    let audit = RequestAudit::capture(&method,parsed.as_ref(),bytes.len(),&token,started);
    let legacy_task = parsed.as_ref().is_some_and(|value| {
        value.get("method").and_then(serde_json::Value::as_str)==Some("tools/call")
            && value.get("params").is_some_and(|params| params.get("task").is_some())
    });

    // Active-active cluster: a tool call that targets a Worker whose socket is
    // registered on a sibling gateway is replayed there, because only the
    // owning gateway can reach the live socket. The peer re-verifies the same
    // bearer token against the shared database and records the audit row, so
    // the request is audited exactly once. A forwarded request is never
    // forwarded again, so a stale ownership row cannot ping-pong forever.
    let already_forwarded = parts.headers.contains_key("x-cluster-hop");
    let peer = if already_forwarded || method!="POST" {
        None
    } else {
        cluster_peer_for(&context,&principal,parsed.as_ref()).await
    };
    drop(parsed);
    if let Some(peer_base) = peer {
        // The owner gateway verifies the same bearer token and records the
        // audit row. Drop the local capture so the call is audited once.
        drop(audit);
        drop(principal);
        return forward_to_peer(&context,slot,&parts.headers,&bytes,&token,&peer_base).await;
    }
    let request = Request::from_parts(parts,Body::from(bytes));

    let Ok(base) = Url::parse(&base) else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE, "Invalid MCP configuration", "MCP_DISABLED");
    };
    let Some(host) = base.host_str() else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE, "Invalid MCP configuration", "MCP_DISABLED");
    };
    let authority = match base.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let response = match &context.worker {
        Some(worker) => crate::mcp_tools::handle_request(request,worker.clone(),auth,authority,legacy_task,subcall_rate).await,
        None => status_failure(StatusCode::SERVICE_UNAVAILABLE,"MCP runtime unavailable","UNCONFIGURED"),
    };

    finish_response(context,principal,audit,token,response,slot).await
}

/// cluster_peer_for
///
/// @description Decide whether this request must be replayed on a sibling
/// gateway because the target Worker's live socket is registered there. Only
/// the owner of the socket can dispatch a job, so a mismatch is routed rather
/// than answered WORKER_OFFLINE. Unknown targets and non-cluster deployments
/// return None and keep the existing local behaviour.
async fn cluster_peer_for(
    context:&McpEndpoint,
    principal:&oauth_resource_service::AuthenticatedPrincipal,
    parsed:Option<&serde_json::Value>,
) -> Option<String> {

    let worker = context.worker.as_ref()?;
    let cluster = worker.cluster()?;
    let parsed = parsed?;
    if parsed.get("method").and_then(serde_json::Value::as_str)!=Some("tools/call") {
        return None;
    }
    let arguments = parsed.pointer("/params/arguments")?.as_object()?;
    let worker_field = arguments.get("worker").and_then(serde_json::Value::as_str);
    let profile_field = arguments.get("profile").and_then(serde_json::Value::as_str);
    if worker_field.is_none() && profile_field.is_none() {
        return None;
    }
    let target = worker_field.or(profile_field)?;
    let database = context.database.connection()?;
    let resolved = {
        let mut connection = database.lock().await;
        let scope = crate::services::mcp_tool_service::fleet_scope(principal).ok()?;
        let auth = crate::services::mcp_tool_service::McpToolAuth {
            token:zeroize::Zeroizing::new(String::new()),
            resource:context.public_base_url.clone(),
            strict_worker:false,
        };
        crate::services::mcp_tool_service::resolve_mcp_target(&mut connection,&scope,target,&auth).await.ok()?
    };
    let owner = cluster.owner_of(&context.database,&resolved.worker_id).await?;
    if owner==cluster.gateway_id {
        return None;
    }
    cluster.peer_base(&owner).map(str::to_owned)
}

/// forward_to_peer
///
/// @description Replay one authenticated MCP POST on the gateway that owns the
/// Worker socket. The peer re-validates the same bearer token and writes the
/// audit row; the response is streamed back unchanged and the local admission
/// permit is held for the lifetime of that stream.
async fn forward_to_peer(
    context:&McpEndpoint,
    slot:OwnedSemaphorePermit,
    headers:&HeaderMap,
    body:&[u8],
    token:&str,
    peer_base:&str,
) -> Response {

    let Ok(base) = current_public_base(context).await else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE,"MCP configuration unavailable","MCP_DISABLED");
    };
    let Ok(url) = Url::parse(&base) else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE,"Invalid MCP configuration","MCP_DISABLED");
    };
    let Some(host) = url.host_str() else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE,"Invalid MCP configuration","MCP_DISABLED");
    };
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let Some(cluster) = context.worker.as_ref().and_then(|worker| worker.cluster().cloned()) else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE,"Cluster routing unavailable","CLUSTER_UNAVAILABLE");
    };
    let Ok(upstream) = crate::services::cluster_service::forward_mcp(&cluster,peer_base,headers,&authority,token,body).await else {
        return status_failure(StatusCode::SERVICE_UNAVAILABLE,"Worker gateway unavailable","CLUSTER_PEER_UNAVAILABLE");
    };
    let status = upstream.status();
    let content_type = upstream.headers().get(header::CONTENT_TYPE).cloned();
    let body = Body::from_stream(stream::unfold((upstream,slot), |(mut upstream,slot)| async move {
        match upstream.chunk().await {
            Ok(Some(chunk)) => Some((Ok::<Bytes,std::io::Error>(chunk),(upstream,slot))),
            Ok(None) => None,
            Err(_) => Some((Err(std::io::Error::other("peer stream failed")),(upstream,slot))),
        }
    }));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    if let Some(content_type) = content_type {
        response.headers_mut().insert(header::CONTENT_TYPE,content_type);
    }
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));

    response
}

/// finish_response
///
/// @description Keep the admission permit for the lifetime of the response
/// body. SSE is streamed, with bounded audit capture and no raw partial text.
async fn finish_response(
    context: Arc<McpEndpoint>,
    principal: oauth_resource_service::AuthenticatedPrincipal,
    audit: RequestAudit,
    token: zeroize::Zeroizing<String>,
    response: Response,
    slot: OwnedSemaphorePermit,
) -> Response {

    let response = if has_content_type(&response,"text/event-stream") {
        let (parts,body) = response.into_parts();
        let capture = StreamAudit {
            body:body.into_data_stream(),
            database:context.database.clone(),
            principal,audit,token,
            status:parts.status.as_u16(),
            captured:Vec::new(),total:0,truncated:false,
            deadline:tokio::time::Instant::now()+MCP_STREAM_TIMEOUT,
        };
        let body = Body::from_stream(stream::unfold(Some(capture),stream_next));
        Response::from_parts(parts,body)
    } else {
        finish_audit(&context,&principal,audit,&token,response).await
    };
    let (parts,body) = response.into_parts();
    let body = Body::from_stream(stream::unfold((body.into_data_stream(),slot), |(mut body,slot)| async move {
        body.next().await.map(|chunk| (chunk,(body,slot)))
    }));
    Response::from_parts(parts,body)
}

struct StreamAudit {
    body: BodyDataStream,
    database: Arc<DatabaseRuntime>,
    principal: oauth_resource_service::AuthenticatedPrincipal,
    audit: RequestAudit,
    token: zeroize::Zeroizing<String>,
    status: u16,
    captured: Vec<u8>,
    total: usize,
    truncated: bool,
    deadline: tokio::time::Instant,
}

/// stream_next
///
/// @description Forward each response chunk unchanged. Bound total streamed
/// bytes and lifetime, and record one audit when the stream ends or errors.
/// A dropped body releases the permit without inventing a completed audit.
async fn stream_next(state: Option<StreamAudit>) -> Option<(Result<Bytes,std::io::Error>,Option<StreamAudit>)> {

    let mut state = state?;
    match tokio::time::timeout_at(state.deadline,state.body.next()).await {
        Ok(Some(Ok(bytes))) if bytes.len()<=MCP_JSON_RESPONSE_LIMIT-state.total => {
            state.total += bytes.len();
            if !state.truncated && bytes.len()<=RESPONSE_AUDIT_LIMIT-state.captured.len() {
                state.captured.extend_from_slice(&bytes);
            } else {
                state.truncated = true;
                state.captured.clear();
            }
            Some((Ok(bytes),Some(state)))
        }
        Ok(None) => {
            finish_stream_audit(state,false).await;
            None
        }
        _ => {
            state.truncated = true;
            finish_stream_audit(state,true).await;
            let error = std::io::Error::other("MCP stream unavailable or exceeded its limit");
            Some((Err(error),None))
        }
    }
}

/// finish_stream_audit
///
/// @description Audit the actual status once; after headers no second HTTP
/// response can be sent, even when the stream is truncated.
async fn finish_stream_audit(state: StreamAudit,failed: bool) {

    let payload = mcp_audit_service::capture_sse_payload(&state.captured,state.truncated,&state.token);
    if let Some(database) = state.database.connection() {
        let mut connection = database.lock().await;
        state.audit.finish(&mut connection,&state.principal,state.status,payload,failed).await;
    }
}

fn has_content_type(response: &Response, expected: &str) -> bool {

    response.headers().get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next()).is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

async fn finish_audit(
    context:&McpEndpoint,
    principal:&oauth_resource_service::AuthenticatedPrincipal,
    audit:RequestAudit,
    token:&str,
    response:Response,
) -> Response {

    let is_json = has_content_type(&response,"application/json");
    let (response,payload) = if is_json {
        let (parts,body) = response.into_parts();
        match tokio::time::timeout(MCP_RESPONSE_READ_TIMEOUT,to_bytes(body,MCP_JSON_RESPONSE_LIMIT)).await {
            Ok(Ok(bytes)) => {
                let capture = if bytes.len()>RESPONSE_AUDIT_LIMIT {
                    mcp_audit_service::omitted_payload(true)
                } else {
                    match serde_json::from_slice::<serde_json::Value>(&bytes) {
                        Ok(value) => mcp_audit_service::capture_payload(&value,RESPONSE_AUDIT_LIMIT,token),
                        Err(_) => mcp_audit_service::omitted_payload(!bytes.is_empty()),
                    }
                };
                (Response::from_parts(parts,Body::from(bytes)),capture)
            }
            Ok(Err(_)) => {
                let response = status_failure(StatusCode::BAD_GATEWAY,"MCP response unavailable or too large","MCP_RESPONSE_LIMIT");
                (response,mcp_audit_service::omitted_payload(true))
            }
            Err(_) => {
                let response = status_failure(StatusCode::BAD_GATEWAY,"MCP response timed out","MCP_RESPONSE_TIMEOUT");
                (response,mcp_audit_service::omitted_payload(true))
            }
        }
    } else {
        // Non-JSON, non-SSE protocol responses retain status only.
        (response,mcp_audit_service::omitted_payload(false))
    };

    if let Some(database) = context.database.connection() {
        let mut connection = database.lock().await;
        audit.finish(&mut connection,principal,response.status().as_u16(),payload,false).await;
    }

    response
}


async fn protected_resource(State(context): State<Arc<McpEndpoint>>) -> Response {

    if let Some(response) = unavailable(&context) {
        return response;
    }

    let base = match current_public_base(&context).await { Ok(base) => base, Err(response) => return response };
    let body = serde_json::json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "scopes_supported": SUPPORTED_SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "mcp_worker Gateway",
    });
    discovery_response(body)
}

async fn authorization_server(State(context): State<Arc<McpEndpoint>>) -> Response {

    if let Some(response) = unavailable(&context) {
        return response;
    }

    let base = match current_public_base(&context).await { Ok(base) => base, Err(response) => return response };
    let body = serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "client_id_metadata_document_supported": false,
        "scopes_supported": SUPPORTED_SCOPES,
        "authorization_response_iss_parameter_supported": true,
    });
    discovery_response(body)
}

async fn current_public_base(context:&McpEndpoint) -> Result<String,Response> {

    if !matches!(context.database.as_ref(),DatabaseRuntime::DevGateway(_)) {
        return Ok(context.public_base_url.clone());
    }
    let Some(database) = context.database.connection() else {
        return Err(status_failure(StatusCode::SERVICE_UNAVAILABLE,"Database unavailable","UNCONFIGURED"));
    };
    let mut connection = database.lock().await;
    let base = crate::services::admin_settings_service::runtime_public_base(&mut connection,&context.public_base_url).await
        .map_err(|_| status_failure(StatusCode::SERVICE_UNAVAILABLE,"Invalid MCP configuration","MCP_DISABLED"))?;

    Ok(base)
}

fn unavailable(context: &McpEndpoint) -> Option<Response> {

    let code = match context.database.as_ref() {
        DatabaseRuntime::Unconfigured => Some("UNCONFIGURED"),
        DatabaseRuntime::Degraded(_) => Some("DEGRADED"),
        DatabaseRuntime::FixtureReady(_) => Some("UNCONFIGURED"),
        DatabaseRuntime::TestSqlite(_) | DatabaseRuntime::DevGateway(_) => None,
    };

    if let Some(code) = code {
        let response = status_failure(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable", code);
        return Some(response);
    }

    if !context.enabled {
        let response = status_failure(StatusCode::SERVICE_UNAVAILABLE, "MCP disabled", "MCP_DISABLED");
        return Some(response);
    }

    if context.worker.is_none() {
        return Some(status_failure(StatusCode::SERVICE_UNAVAILABLE,"MCP runtime unavailable","UNCONFIGURED"));
    }

    None
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, AuthenticationError> {

    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let header = values.next();

    if values.next().is_some() {
        return Err(AuthenticationError::InvalidTokenFormat);
    }

    let value = match header {
        Some(value) => Some(value.to_str().map_err(|_| AuthenticationError::InvalidTokenFormat)?),
        None => None,
    };
    let token = oauth_resource_service::extract_bearer_token(value)?;

    Ok(token)
}

fn authentication_failure(base: &str, error: AuthenticationError) -> Response {

    let (code, message) = match error {
        AuthenticationError::MissingAuthorizationHeader => ("MISSING_AUTHORIZATION_HEADER", "Missing Authorization header"),
        AuthenticationError::InvalidTokenFormat => ("INVALID_TOKEN_FORMAT", "Malformed Authorization header. Expected: Bearer <token>"),
        AuthenticationError::RevokedToken => ("REVOKED_TOKEN", "Access token has been revoked"),
        AuthenticationError::TokenExpired => ("TOKEN_EXPIRED", "Access token has expired"),
        AuthenticationError::ClientDisabled => ("CLIENT_DISABLED", "OAuth client is disabled or revoked"),
        AuthenticationError::UserDisabled => ("USER_DISABLED", "OAuth client owner is disabled"),
        AuthenticationError::InvalidResource => ("INVALID_RESOURCE", "Access token is not valid for this MCP resource"),
        AuthenticationError::Database(_) => {
            let response = status_failure(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable", "DEGRADED");
            return response;
        }
        _ => ("INVALID_TOKEN", "Invalid access token"),
    };

    let mut challenge = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
        base,
    );
    if code != "MISSING_AUTHORIZATION_HEADER" {
        challenge.push_str(", error=\"invalid_token\"");
    }

    let body = Failure { error: "Unauthorized", code, message };
    let mut response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, value);
    }
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn status_failure(status: StatusCode, error: &'static str, code: &'static str) -> Response {

    let mut response = (status, Json(serde_json::json!({"error": error, "code": code}))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn discovery_response(body: serde_json::Value) -> Response {

    let mut response = Json(body).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// stream_fixture
    ///
    /// @description Synthetic authenticated stream audit context and permit.
    async fn stream_fixture() -> (Arc<McpEndpoint>,oauth_resource_service::AuthenticatedPrincipal,Arc<Semaphore>) {

        use laravel::db::sqlx::{Connection,SqliteConnection};
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture DB");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("schema");
        let context = Arc::new(McpEndpoint {
            database:Arc::new(DatabaseRuntime::for_tests(connection)),worker:None,
            public_base_url:"https://example.invalid".to_owned(),enabled:true,
        });
        let principal = oauth_resource_service::AuthenticatedPrincipal {
            principal_id:"fixture-principal".to_owned(),actor_id:"fixture-actor".to_owned(),
            scopes:Vec::new(),client_id:"fixture-client".to_owned(),profile_id:"fixture-profile".to_owned(),
            owner_user_id:None,client_name:"Fixture".to_owned(),
        };
        let slots = Arc::new(Semaphore::new(1));

        (context,principal,slots)
    }

    #[tokio::test]
    async fn sse_response_preserves_chunks_and_audits_once_at_end() {

        let (context,principal,slots) = stream_fixture().await;
        let chunks = [Bytes::from_static(b"data: {\"result\":{\"content\":\"private "),Bytes::from_static(b"fixture\",\"isError\":false}}\n\n")];
        let original = chunks.concat();
        let response = Response::builder().header(header::CONTENT_TYPE,"text/event-stream; charset=utf-8")
            .body(Body::from_stream(stream::iter(chunks.into_iter().map(Ok::<_,std::io::Error>)))).expect("stream");
        let slot = slots.clone().try_acquire_owned().expect("admit");
        let audit = RequestAudit::capture("POST",None,0,"",Instant::now());
        let response = finish_response(context.clone(),principal,audit,zeroize::Zeroizing::new(String::new()),response,slot).await;
        assert_eq!(slots.available_permits(),0);
        let mut connection = context.database.connection().expect("DB").lock().await;
        let count:i64 = laravel::db::sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit")
            .fetch_one(&mut *connection).await.expect("count");
        assert_eq!(count,0,"no completed stream audit before drain");
        drop(connection);

        let bytes = to_bytes(response.into_body(),1024).await.expect("stream completes");
        assert_eq!(bytes.as_ref(),original.as_slice());
        assert_eq!(slots.available_permits(),1);
        let mut connection = context.database.connection().expect("DB").lock().await;
        let rows:Vec<(i64,String,i64,String)> = laravel::db::sqlx::query_as("SELECT http_status,response_payload,response_truncated,result FROM mcp_request_audit")
            .fetch_all(&mut *connection).await.expect("audit");
        assert_eq!(rows.len(),1);
        assert_eq!((rows[0].0,rows[0].2,rows[0].3.as_str()),(200,0,"SUCCESS"));
        let value:serde_json::Value = serde_json::from_str(&rows[0].1).expect("audit JSON");
        assert_eq!(value["result"]["content"],"[REDACTED]");
        assert!(!rows[0].1.contains("private fixture"));
    }

    #[tokio::test]
    async fn sse_response_over_limit_is_terminated_without_raw_audit_and_drop_releases_permit() {

        let (context,principal,slots) = stream_fixture().await;
        let body = Body::from_stream(stream::iter([Ok::<_,std::io::Error>(Bytes::from(vec![b'x';MCP_JSON_RESPONSE_LIMIT+1]))]));
        let response = Response::builder().header(header::CONTENT_TYPE,"text/event-stream").body(body).expect("stream");
        let slot = slots.clone().try_acquire_owned().expect("admit");
        let audit = RequestAudit::capture("POST",None,0,"",Instant::now());
        let response = finish_response(context.clone(),principal,audit,zeroize::Zeroizing::new(String::new()),response,slot).await;
        assert!(to_bytes(response.into_body(),MCP_JSON_RESPONSE_LIMIT+1024).await.is_err());
        assert_eq!(slots.available_permits(),1);
        let mut connection = context.database.connection().expect("DB").lock().await;
        let rows:Vec<(i64,String,i64,String)> = laravel::db::sqlx::query_as("SELECT http_status,response_payload,response_truncated,result FROM mcp_request_audit")
            .fetch_all(&mut *connection).await.expect("audit");
        assert_eq!(rows,vec![(200,"{\"_audit_truncated\":true}".to_owned(),1,"ERROR".to_owned())]);
        drop(connection);

        let response = Response::builder().header(header::CONTENT_TYPE,"text/event-stream")
            .body(Body::from_stream(stream::pending::<Result<Bytes,std::io::Error>>())).expect("pending");
        let slot = slots.clone().try_acquire_owned().expect("admit again");
        let audit = RequestAudit::capture("POST",None,0,"",Instant::now());
        let (_,principal,_) = stream_fixture().await;
        let response = finish_response(context.clone(),principal,audit,zeroize::Zeroizing::new(String::new()),response,slot).await;
        assert_eq!(slots.available_permits(),0);
        drop(response);
        assert_eq!(slots.available_permits(),1);
        let mut connection = context.database.connection().expect("DB").lock().await;
        let count:i64 = laravel::db::sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit")
            .fetch_one(&mut *connection).await.expect("count");
        assert_eq!(count,1,"drop is not a completed stream");
    }

    #[tokio::test]
    async fn oversized_json_response_is_replaced_with_bounded_error() {

        let context = McpEndpoint {
            database:Arc::new(DatabaseRuntime::Unconfigured),worker:None,
            public_base_url:"https://example.invalid".to_owned(),enabled:true,
        };
        let principal = oauth_resource_service::AuthenticatedPrincipal {
            principal_id:"fixture-principal".to_owned(),actor_id:"fixture-actor".to_owned(),
            scopes:Vec::new(),client_id:"fixture-client".to_owned(),profile_id:"fixture-profile".to_owned(),
            owner_user_id:None,client_name:"Fixture".to_owned(),
        };
        let audit = RequestAudit::capture("POST",None,0,"",Instant::now());
        let response = Json(serde_json::json!({"output":"x".repeat(MCP_JSON_RESPONSE_LIMIT)})).into_response();
        let response = finish_audit(&context,&principal,audit,"",response).await;
        assert_eq!(response.status(),StatusCode::BAD_GATEWAY);
        let bytes = to_bytes(response.into_body(),1024).await.expect("bounded error");
        let value:serde_json::Value = serde_json::from_slice(&bytes).expect("error JSON");
        assert_eq!(value["code"],"MCP_RESPONSE_LIMIT");
    }
}
