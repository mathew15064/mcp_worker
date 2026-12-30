#[path = "fixtures/mcp_response.rs"]
mod mcp_response;

use std::sync::Arc;
use std::time::Duration;

use axum::{Router, body::{Body, to_bytes}, http::{Request, StatusCode, header}};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use tower::ServiceExt;

use app::auth::oauth_resource_service;
use app::database::{migrations, runtime::DatabaseRuntime};
use app::mcp_controller::{self, McpEndpoint};

const BASE: &str = "https://example.invalid";
const RESOURCE: &str = "https://example.invalid/mcp";
const TOKEN: &str = "synthetic-read-fixture";
const TERMINAL_TOKEN: &str = "synthetic-terminal-fixture";

async fn seed_database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open disposable database");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,principal_id,created_at,updated_at)
         VALUES ('owner-a','fixture-user','synthetic','user','active','principal-a','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,owner_user_id,
          redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-row','fixture-client','synthetic','Fixture','principal-a','profile-a','owner-a',
          '[]','[\"mcp_worker.read\",\"mcp_worker.terminal\"]','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed fixtures");

    for (id, token, scope) in [("read",TOKEN,"mcp_worker.read"),("terminal",TERMINAL_TOKEN,"mcp_worker.terminal")] {
        let scopes = serde_json::to_string(&[scope]).expect("serialize scope");
        sqlx::query(
            "INSERT INTO mcp_oauth_access_tokens
             (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
             VALUES (?,?,'fixture-client','principal-a','owner-a',?,?,'2099-12-31T00:00:00Z','2026-12-04')",
        ).bind(id).bind(oauth_resource_service::hash_token(token)).bind(RESOURCE).bind(scopes)
        .execute(&mut connection).await.expect("insert hashed token");
    }

    connection
}

async fn fixture(enabled: bool) -> (Router, Arc<McpEndpoint>) {

    let connection = seed_database().await;
    let worker = app::worker_controller::WorkerEndpoint::new(DatabaseRuntime::for_tests(connection))
        .await.expect("fixture worker");
    let mut endpoint = McpEndpoint::with_worker(worker,BASE.into());
    endpoint.enabled = enabled;
    let context = Arc::new(endpoint);
    let router = mcp_controller::fixture_router(context.clone()).expect("build fixture router");

    (router, context)
}

async fn invoke(router: &Router, method: &str, path: &str, authorization: Option<&str>, body: &str)
    -> (StatusCode, axum::http::HeaderMap, serde_json::Value)
{

    let mut request = Request::builder().method(method).uri(path)
        .header(header::HOST, "example.invalid")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26");
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }

    let response = router.clone().oneshot(request.body(Body::from(body.to_owned())).expect("build request"))
        .await.expect("invoke router");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 1024 * 1024).await.expect("bounded response");
    let media = parts.headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("");
    let json = mcp_response::decode_response(media,&bytes);

    (parts.status, parts.headers, json)
}

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
const CALL: &str = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"runtime_info","arguments":{}}}"#;

#[tokio::test]
async fn bearer_missing_malformed_and_unknown_follow_http_contract() {

    let (router, _) = fixture(true).await;

    for (authorization, code) in [
        (None,"MISSING_AUTHORIZATION_HEADER"),
        (Some("Basic invalid"),"INVALID_TOKEN_FORMAT"),
        (Some("Bearer unknown"),"INVALID_TOKEN"),
    ] {
        let (status, headers, json) = invoke(&router,"POST","/mcp",authorization,INITIALIZE).await;
        assert_eq!(status,StatusCode::UNAUTHORIZED);
        assert_eq!(json["code"],code);
        assert_eq!(json["error"],"Unauthorized");
        assert_eq!(headers[header::CACHE_CONTROL],"no-store");
        let challenge = headers[header::WWW_AUTHENTICATE].to_str().expect("challenge");
        assert!(challenge.starts_with("Bearer resource_metadata=\"https://example.invalid/.well-known/oauth-protected-resource/mcp\""));
        assert_eq!(challenge.contains("invalid_token"), authorization.is_some());
    }

    let (status, _, json) = invoke(&router,"GET","/mcp",None,"").await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(json["code"],"MISSING_AUTHORIZATION_HEADER");
}

#[tokio::test]
async fn authenticated_sdk_initialize_list_and_call_are_request_scoped() {

    let (router, _) = fixture(true).await;
    let read = format!("Bearer {TOKEN}");
    let terminal = format!("Bearer {TERMINAL_TOKEN}");

    let (status, _, json) = invoke(&router,"POST","/mcp",Some(&read),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(json["result"]["protocolVersion"],"2025-03-26");

    let (status, _, json) = invoke(&router,"POST","/mcp",Some(&terminal),LIST).await;
    assert_eq!(status,StatusCode::OK);
    let tools = json["result"]["tools"].as_array().expect("catalog");
    assert_eq!(tools.len(),27);
    assert!(tools.iter().any(|tool| tool["name"]=="runtime_info"));
    assert!(tools.iter().any(|tool| tool["name"]=="workspace_exec"));

    let (_, _, denied) = invoke(&router,"POST","/mcp",Some(&terminal),CALL).await;
    assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE");

    let (status, _, allowed) = invoke(&router,"POST","/mcp",Some(&read),CALL).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(allowed["result"]["structuredContent"]["backend"],"rust");
    assert_eq!(allowed["result"]["structuredContent"]["tool_count"],27);
    assert_eq!(allowed["result"]["structuredContent"]["pid"],std::process::id());

    let (_, _, denied_again) = invoke(&router,"POST","/mcp",Some(&terminal),CALL).await;
    assert_eq!(tool_error_code(&denied_again),"INSUFFICIENT_SCOPE");
}

#[tokio::test]
async fn disabled_mcp_and_unconfigured_database_precede_authentication() {

    let (router, _) = fixture(false).await;
    let (status, _, json) = invoke(&router,"POST","/mcp",None,INITIALIZE).await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["code"],"MCP_DISABLED");

    let context = Arc::new(McpEndpoint {
        database: Arc::new(DatabaseRuntime::Unconfigured),
        worker: None,
        public_base_url: BASE.into(),
        enabled: false,
    });
    let router = mcp_controller::fixture_router(context).expect("fixture");
    let (status, _, json) = invoke(&router,"POST","/mcp",None,INITIALIZE).await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["code"],"UNCONFIGURED");
}

#[tokio::test]
async fn missing_worker_runtime_cannot_return_synthetic_identity_or_catalog() {

    let context = Arc::new(McpEndpoint {
        database:Arc::new(DatabaseRuntime::for_tests(seed_database().await)),
        worker:None,public_base_url:BASE.into(),enabled:true,
    });
    let router = mcp_controller::fixture_router(context).expect("router");
    let authorization = format!("Bearer {TOKEN}");
    for body in [INITIALIZE,LIST,CALL] {
        let (status,headers,json) = invoke(&router,"POST","/mcp",Some(&authorization),body).await;
        assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(headers[header::CACHE_CONTROL],"no-store");
        assert_eq!(json["code"],"UNCONFIGURED");
        assert!(json.get("result").is_none());
    }
    let (status,_,_) = invoke(&router,"GET","/.well-known/oauth-authorization-server",None,"").await;
    assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn owner_disable_and_revocation_are_rechecked_on_next_request() {

    let (router, context) = fixture(true).await;
    let authorization = format!("Bearer {TOKEN}");
    let (status, _, _) = invoke(&router,"POST","/mcp",Some(&authorization),CALL).await;
    assert_eq!(status,StatusCode::OK);

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut *connection).await.expect("disable fixture owner");
    drop(connection);

    let (status, _, json) = invoke(&router,"POST","/mcp",Some(&authorization),CALL).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(json["code"],"USER_DISABLED");

    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='read'")
        .execute(&mut *connection).await.expect("revoke fixture token");
    drop(connection);

    let (status, _, json) = invoke(&router,"POST","/mcp",Some(&authorization),CALL).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED);
    assert_eq!(json["code"],"REVOKED_TOKEN");
}

#[tokio::test]
async fn discovery_metadata_matches_canonical_resource_and_baseline_keys() {

    let (router, _) = fixture(true).await;
    let (status, headers, metadata) = invoke(&router,"GET","/.well-known/oauth-protected-resource/mcp",None,"").await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL],"public, max-age=3600");
    assert_eq!(metadata,serde_json::json!({
        "resource": RESOURCE,
        "authorization_servers": [BASE],
        "scopes_supported": ["mcp_worker.read","mcp_worker.terminal","offline_access"],
        "bearer_methods_supported": ["header"],
        "resource_name": "mcp_worker Gateway",
    }));

    let (_, _, root) = invoke(&router,"GET","/.well-known/oauth-protected-resource",None,"").await;
    assert_eq!(root,metadata);
    let (status, _, issuer) = invoke(&router,"GET","/.well-known/oauth-authorization-server",None,"").await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(issuer["issuer"],BASE);
    assert_eq!(issuer["token_endpoint"],"https://example.invalid/oauth/token");
    assert_eq!(issuer["code_challenge_methods_supported"],serde_json::json!(["S256"]));
    assert_eq!(issuer.as_object().expect("issuer fields").len(),12);
}

#[tokio::test]
async fn sdk_rejects_missing_host_wrong_host_and_untrusted_origin() {

    let (router, _) = fixture(true).await;
    for (host, origin, expected) in [
        (None, None, StatusCode::BAD_REQUEST),
        (Some("other.invalid"), None, StatusCode::FORBIDDEN),
        (Some("example.invalid"), Some("https://other.invalid"), StatusCode::FORBIDDEN),
    ] {
        let mut request = Request::builder().method("POST").uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(host) = host {
            request = request.header(header::HOST, host);
        }
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }

        let response = router.clone().oneshot(request.body(Body::from(INITIALIZE)).expect("fixture request"))
            .await.expect("invoke protected SDK");
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn duplicate_authorization_header_is_rejected() {

    let (router, _) = fixture(true).await;
    let request = Request::builder().method("POST").uri("/mcp")
        .header(header::HOST, "example.invalid")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::AUTHORIZATION, format!("Bearer {TERMINAL_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(INITIALIZE)).expect("build duplicate header request");

    let response = router.oneshot(request).await.expect("invoke protected SDK");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = to_bytes(response.into_body(), 65536).await.expect("read error");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("parse JSON");
    assert_eq!(body["code"], "INVALID_TOKEN_FORMAT");
}

const OWNER_WORKER: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_WORKER: &str = "22222222-2222-4222-8222-222222222222";

async fn integrated_fixture() -> (Router,Arc<app::worker_controller::WorkerEndpoint>) {

    let mut connection = seed_database().await;
    sqlx::raw_sql(
        "INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at)
        VALUES ('owner-b','other','synthetic','user','active','2026-12-04','2026-12-04');
        INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
        VALUES ('11111111-1111-4111-8111-111111111111','Owner fixture','synthetic','[\"workspace.exec\"]','owner-a','personal','2026-12-04','2026-12-04'),
        ('22222222-2222-4222-8222-222222222222','Other fixture','synthetic','[]','owner-b','personal','2026-12-04','2026-12-04'),
        ('33333333-3333-4333-8333-333333333333','Admin fixture','synthetic','[]',NULL,'legacy','2026-12-04','2026-12-04');"
    ).execute(&mut connection).await.expect("seed scoped workers");
    let worker = app::worker_controller::WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("fixture worker");
    let context = Arc::new(McpEndpoint::with_worker(worker.clone(),BASE.into()));
    let router = mcp_controller::fixture_router(context).expect("integrated protected router");

    (router,worker)
}

fn tool_call(name: &str,arguments: serde_json::Value) -> String {

    serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":arguments}}).to_string()
}

/// tool_error_code
///
/// @description Assert the baseline text-only tool error shape and retain
/// exact named-failure checks for every security regression.
fn tool_error_code(response: &serde_json::Value) -> &str {

    let result = &response["result"];
    assert_eq!(result["isError"],true,"tool failure: {response}");
    assert!(result.get("structuredContent").is_none(),"no structured error: {response}");
    let content = result["content"].as_array().expect("tool error content");
    assert_eq!(content.len(),1);
    assert_eq!(content[0]["type"],"text");
    let text = content[0]["text"].as_str().expect("tool error text");
    let (code,message) = text.split_once(": ").expect("coded tool error");
    assert!(!message.is_empty());

    code
}

#[tokio::test]
async fn integrated_initialize_reports_application_identity_and_available_workflow() {

    let (router,_) = integrated_fixture().await;
    let auth = format!("Bearer {TOKEN}");
    let (status,headers,response) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK);
    assert!(headers[header::CONTENT_TYPE].to_str().expect("content type").starts_with("text/event-stream"));
    let result = &response["result"];
    assert_eq!(result["serverInfo"]["name"],"mcp_worker");
    assert_eq!(result["serverInfo"]["version"],env!("CARGO_PKG_VERSION"));
    assert!(result["capabilities"].get("tasks").is_none());
    let instructions = result["instructions"].as_str().expect("workflow instructions");
    assert!(instructions.contains("runtime_info"));
    assert!(instructions.contains("self-hosted MCP gateway"));
    assert!(instructions.contains("enrollment does not confer unrestricted authorization"));
    assert!(instructions.contains("advisory read/check/write guard, not atomic compare-and-swap"));
    assert!(instructions.contains("never retry blindly"));
}

#[tokio::test]
async fn integrated_task_augmented_calls_are_refused_before_dispatch() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    for task in [serde_json::json!({"ttl":1000}),serde_json::Value::Null] {
        let body = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{
            "name":"workspace_exec","arguments":{"worker":OWNER_WORKER,"command":"fixture-only"},"task":task
        }}).to_string();
        let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(response["id"],7);
        assert_eq!(response["error"]["code"],-32602);
        assert!(response["error"]["message"].as_str().expect("error").contains("Task execution"));
        assert!(response.get("result").is_none());
    }
    let body = serde_json::json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{
        "name":"workspace_exec","arguments":{"worker":OWNER_WORKER,"command":"fixture-only"},"requestState":"unsupported"
    }}).to_string();
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(response["error"]["code"],-32602);
    for method in ["tasks/get","tasks/cancel"] {
        let body = serde_json::json!({"jsonrpc":"2.0","id":9,"method":method,"params":{"taskId":"unavailable"}}).to_string();
        let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(response["error"]["code"],-32601,"{method}");
        assert!(response.get("result").is_none());
    }
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("no dispatch");
    assert_eq!(count,0);
    drop(connection);
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&tool_call("terminal_list",serde_json::json!({}))).await;
    assert_eq!(status,StatusCode::OK);
    assert!(response["result"]["structuredContent"]["terminals"].is_array());
}

#[tokio::test]
async fn integrated_catalog_preserves_implemented_baseline_schemas_and_owner_list() {

    let (router,_) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let (status,_,list) = invoke(&router,"POST","/mcp",Some(&auth),LIST).await;
    assert_eq!(status,StatusCode::OK);
    let actual = list["result"]["tools"].as_array().expect("catalog");
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/baseline-contracts.json")).expect("baseline");
    assert_eq!(actual.len(),27);
    for (index,name) in ["runtime_info","terminal_list","workspace_exec","artifact_collect","file_read","file_write","file_patch","process_start","process_status","process_stop","process_logs","repo_snapshot","git_diff","code_search","check_run"].into_iter().enumerate() {
        let mut expected = fixture["tools"].as_array().expect("baseline").iter().find(|tool| tool["name"]==name).expect("baseline tool").clone();
        if ["file_read","file_write","file_patch","process_start","repo_snapshot","git_diff","code_search","check_run"].contains(&name) {
            assert!(expected["inputSchema"]["properties"]["run_as"].is_object());
            expected["inputSchema"]["properties"]["run_as"]["description"] = serde_json::json!("Deprecated legacy field. Omit it; Go Worker account switching is not supported.");
            expected["inputSchema"]["properties"]["run_as"]["deprecated"] = serde_json::json!(true);
        }
        match name {
            "runtime_info" => expected["description"] = serde_json::json!("Return sanitized Gateway runtime/build identity, tool catalog hash, and compiled Rust source fingerprint. Use to verify the running Gateway after a deploy, rebuild, or MCP refresh."),
            "workspace_exec" => expected["description"] = serde_json::json!("Execute a one-shot shell command on an enrolled Worker over outbound WSS as its existing local OS account. Commands may modify files, services, or external systems. Prefer specialized tools when applicable; run_as is not supported."),
            "process_start" => expected["description"] = serde_json::json!("Start a long-running command on an enrolled Worker as its existing local OS account. The Go Worker uses managed tmux sessions; the Rust Worker uses its process supervisor. Commands may change system state. Use check_run or workspace_exec for finite commands."),
            "process_stop" => expected["description"] = serde_json::json!("Stop a process created by process_start on the selected Worker, allowing a grace period before forced termination when requested. Use only for the intended managed process."),
            "check_run" => {
                expected["description"] = serde_json::json!("Execute a finite shell command on an enrolled Worker for tests, lint, typecheck, formatting checks, or builds; return compact pass/fail and output evidence. Like workspace_exec, the command runs as the existing local Worker OS account and may modify files or other system state.");
                expected["annotations"]["destructiveHint"] = serde_json::json!(true);
            }
            _ => {}
        }
        let mut actual_tool = actual[index].clone();
        if matches!(name,"workspace_exec"|"check_run") {
            let props = actual_tool["inputSchema"]["properties"].as_object_mut().expect("props");
            assert!(props.remove("async_after_ms").is_some(),"{name} async_after_ms");
        }
        if name=="code_search" {
            let props = actual_tool["inputSchema"]["properties"].as_object_mut().expect("props");
            assert!(props.remove("context_lines").is_some(),"code_search context_lines");
        }
        for field in ["name","description","inputSchema","annotations"] {
            assert_eq!(actual_tool[field],expected[field],"{name} {field}");
        }
    }

    for (offset,name) in ["batch_patch","patch_undo","patch_history","diagnostics","repo_profile","image_read","file_glob","code_outline","process_wait","code_intel","file_read_multi"].into_iter().enumerate() {
        assert_eq!(actual[15 + offset]["name"],name);
    }
    let code_mode = &actual[26];
    assert_eq!(code_mode["name"],"code_mode");
    assert_eq!(code_mode["inputSchema"],serde_json::json!({"type":"object","properties":{"worker":{"type":"string","format":"uuid"},"code":{"type":"string","minLength":1,"maxLength":32768},"timeout_ms":{"type":"integer","minimum":100,"maximum":120000,"default":30000},"cross_update":{"type":"string","format":"uuid","description":"One preprovisioned DEV transaction UUID; no code or timeout"}},"required":["worker"],"oneOf":[{"required":["code"],"not":{"required":["cross_update"]}},{"required":["cross_update"],"not":{"anyOf":[{"required":["code"]},{"required":["timeout_ms"]}]}}],"additionalProperties":false}));
    assert_eq!(code_mode["annotations"],serde_json::json!({"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true}));
    assert!(code_mode["description"].as_str().expect("description").contains("same operation-specific authorization and may have side effects"));

    let call = tool_call("terminal_list",serde_json::json!({}));
    let (status,_,json) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(json["result"]["structuredContent"],serde_json::json!({"terminals":[
        {"id":OWNER_WORKER,"worker_id":OWNER_WORKER,"name":"Owner fixture","enabled":true,"status":"offline"}
    ]}));

    let read = format!("Bearer {TOKEN}");
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&read),&call).await;
    assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE");
    assert!(denied["result"]["isError"].as_bool().expect("error flag"));
}

#[tokio::test]
async fn integrated_run_as_rejected_before_dispatch_and_never_ignored() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let cases = [
        ("workspace_exec",serde_json::json!({"command":"printf fixture"})),
        ("check_run",serde_json::json!({"command":"printf fixture"})),
        ("repo_snapshot",serde_json::json!({"repo":"/fixture"})),
        ("git_diff",serde_json::json!({"repo":"/fixture"})),
        ("code_search",serde_json::json!({"cwd":"/fixture","query":"fixture"})),
        ("file_read",serde_json::json!({"path":"/fixture/file.txt"})),
        ("file_write",serde_json::json!({"path":"/fixture/file.txt","content":"fixture"})),
        ("file_patch",serde_json::json!({"path":"/fixture/file.txt","old_text":"old","new_text":"new"})),
        ("process_start",serde_json::json!({"command":"printf fixture"})),
    ];
    for (name,mut args) in cases {
        args["worker"] = serde_json::json!(OWNER_WORKER);
        let (_,_,ordinary) = invoke(&router,"POST","/mcp",Some(&auth),&tool_call(name,args.clone())).await;
        assert_eq!(tool_error_code(&ordinary),"WORKER_OFFLINE","{name} without run_as");
        for (value,code) in [
            (serde_json::json!("fixture-user"),"WORKER_RUN_AS_UNSUPPORTED"),
            (serde_json::json!("invalid user"),"INVALID_RUN_AS"),
            (serde_json::json!(null),"INVALID_ARGUMENTS"),
        ] {
            args["run_as"] = value;
            let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&tool_call(name,args.clone())).await;
            assert_eq!(tool_error_code(&denied),code,"{name}");
            if code=="WORKER_RUN_AS_UNSUPPORTED" {
                let message = denied["result"]["content"][0]["text"].as_str().expect("error text");
                assert!(message.contains("No operation was dispatched."));
            }
        }
    }
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("no dispatch");
    assert_eq!(count,0);
}

#[tokio::test]
async fn integrated_workspace_rejects_cross_owner_missing_target_and_hosted_mode() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let call = tool_call("workspace_exec",serde_json::json!({"worker":OTHER_WORKER,"command":"printf fixture"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"PROFILE_NOT_FOUND");

    let call = tool_call("workspace_exec",serde_json::json!({"worker":OWNER_WORKER,"profile":"other","command":"printf fixture"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"INVALID_EXECUTION_TARGET");

    let call = tool_call("workspace_exec",serde_json::json!({"worker":OWNER_WORKER,"command":"printf fixture"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"WORKER_OFFLINE");
    let mut connection = worker.database().connection().expect("fixture").lock().await;
    sqlx::query("UPDATE workers SET execution_mode='hosted' WHERE id=?")
        .bind(OWNER_WORKER).execute(&mut *connection).await.expect("hosted fixture");
    drop(connection);
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"HOSTED_EXECUTION_DISABLED");
}

#[tokio::test]
async fn integrated_user_shaped_principal_without_matching_owner_never_gets_admin_fleet() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let mut connection = worker.database().connection().expect("fixture").lock().await;
    sqlx::query("UPDATE mcp_oauth_clients SET owner_user_id=NULL,principal_id='principal:user:owner-a'")
        .execute(&mut *connection).await.expect("synthetic unowned client");
    sqlx::query("UPDATE mcp_oauth_access_tokens SET owner_user_id=NULL,principal_id='principal:user:owner-a'")
        .execute(&mut *connection).await.expect("synthetic user-shaped grant");
    drop(connection);
    let call = tool_call("terminal_list",serde_json::json!({}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"INVALID_PRINCIPAL");
    assert!(!denied.to_string().contains("Admin fixture"));
}

#[tokio::test]
async fn integrated_legacy_profile_resolves_only_within_own_fleet() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let mut connection = worker.database().connection().expect("fixture").lock().await;
    sqlx::query("INSERT INTO worker_profiles (id,name,worker_id,tmux_session,created_at,updated_at) VALUES ('profile-owner','Fixture alias',?,'fixture','2026-12-04','2026-12-04'),('profile-other','Other alias',?,'fixture-other','2026-12-04','2026-12-04')")
        .bind(OWNER_WORKER).bind(OTHER_WORKER).execute(&mut *connection).await.expect("fixture aliases");
    drop(connection);
    let call = tool_call("workspace_exec",serde_json::json!({"profile":"fixture ALIAS","command":"fixture-only"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"WORKER_OFFLINE");
    let call = tool_call("workspace_exec",serde_json::json!({"profile":"Other alias","command":"fixture-only"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
    assert_eq!(tool_error_code(&denied),"PROFILE_NOT_FOUND");
}

#[tokio::test]
async fn direct_tool_argument_validation_and_scope_fail_closed() {

    let (router,_) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    for (name,args) in [
        ("artifact_collect",serde_json::json!({"worker":OWNER_WORKER,"path":"a\nfile"})),
        ("process_start",serde_json::json!({"worker":OWNER_WORKER,"command":"  "})),
        ("process_status",serde_json::json!({"worker":OWNER_WORKER,"process_id":"invalid"})),
        ("process_stop",serde_json::json!({"worker":OWNER_WORKER,"process_id":"brproc-0123456789abcdef","grace_ms":5001})),
        ("process_logs",serde_json::json!({"worker":OWNER_WORKER,"process_id":"brproc-0123456789abcdef","max_bytes":1023})),
    ] {
        let call = tool_call(name,args);
        let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
        let code = denied.get("result").map(|_| tool_error_code(&denied));
        assert!(matches!(code,Some("INVALID_ARGUMENTS"|"INVALID_COMMAND")) || denied.get("error").is_some(),"{name}: {denied}");
    }
    let read = format!("Bearer {TOKEN}");
    let call = tool_call("process_status",serde_json::json!({"worker":OWNER_WORKER,"process_id":"brproc-0123456789abcdef"}));
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&read),&call).await;
    assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE");
}

#[tokio::test]
async fn integrated_runtime_info_identifies_compiled_fixture_and_requires_read_scope() {

    let (router,_) = integrated_fixture().await;
    let read = format!("Bearer {TOKEN}");
    let terminal = format!("Bearer {TERMINAL_TOKEN}");
    let (status,_,first) = invoke(&router,"POST","/mcp",Some(&read),CALL).await;
    assert_eq!(status,StatusCode::OK);
    let identity = &first["result"]["structuredContent"];
    assert_eq!(identity["app_name"],"mcp_worker");
    assert_eq!(identity["app_version"],env!("CARGO_PKG_VERSION"));
    assert_eq!(identity["backend"],"rust");
    assert_eq!(identity["pid"],std::process::id());
    assert_eq!(identity["tool_count"],27);
    assert_eq!(identity["source_fingerprint"],env!("MCP_V4_SOURCE_FINGERPRINT"));
    assert_eq!(identity["source_fingerprint"].as_str().expect("fingerprint").len(),64);
    assert_eq!(identity["git_sha"],serde_json::Value::Null);
    assert_eq!(identity["build_time"],serde_json::Value::Null);
    assert_eq!(identity["node_version"],serde_json::Value::Null);
    assert_eq!(identity["identity_scope"],"fixture-router-initialization");
    assert!(chrono::DateTime::parse_from_rfc3339(identity["started_at"].as_str().expect("timestamp")).is_ok());

    let (_,_,list) = invoke(&router,"POST","/mcp",Some(&read),LIST).await;
    let catalog: Vec<rmcp::model::Tool> = serde_json::from_value(list["result"]["tools"].clone()).expect("catalog");
    let schema = serde_json::to_vec(&catalog).expect("serialize");
    let hash = ring::digest::digest(&ring::digest::SHA256,&schema);
    assert_eq!(identity["tool_schema_hash"],hex::encode(hash.as_ref()));

    let (_,_,second) = invoke(&router,"POST","/mcp",Some(&read),CALL).await;
    assert_eq!(identity,&second["result"]["structuredContent"]);
    let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&terminal),CALL).await;
    assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE");
}

#[tokio::test]
async fn coding_tool_validation_does_not_widen_scope_or_accept_invalid_bounds() {

    let (router,_) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let read = format!("Bearer {TOKEN}");
    for (name,args,code) in [
        ("repo_snapshot",serde_json::json!({"worker":OWNER_WORKER,"repo":"/fixture","base":"--invalid"}),"INVALID_GIT_REF"),
        ("git_diff",serde_json::json!({"worker":OWNER_WORKER,"repo":"/fixture","paths":["bad\npath"]}),"INVALID_PATH_FILTER"),
        ("code_search",serde_json::json!({"worker":OWNER_WORKER,"cwd":"/fixture","query":"bad\0query"}),"INVALID_SEARCH_QUERY"),
        ("code_search",serde_json::json!({"worker":OWNER_WORKER,"cwd":"/fixture","query":"needle","glob":"bad\npath"}),"INVALID_SEARCH_GLOB"),
        ("check_run",serde_json::json!({"worker":OWNER_WORKER,"command":"  "}),"INVALID_COMMAND"),
    ] {
        let call = tool_call(name,args);
        let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
        assert_eq!(tool_error_code(&denied),code,"{name}: {denied}");
    }

    for (name,args) in [
        ("repo_snapshot",serde_json::json!({"worker":OWNER_WORKER,"repo":"/fixture"})),
        ("git_diff",serde_json::json!({"worker":OWNER_WORKER,"repo":"/fixture"})),
        ("code_search",serde_json::json!({"worker":OWNER_WORKER,"cwd":"/fixture","query":"needle"})),
        ("check_run",serde_json::json!({"worker":OWNER_WORKER,"command":"fixture-check"})),
    ] {
        let call = tool_call(name,args);
        let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&read),&call).await;
        assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE","{name}");
    }
}

#[tokio::test]
async fn authenticated_mcp_audit_records_http_result_without_freeform_secrets() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let body = serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
        "name":"workspace_exec","arguments":{"worker":OWNER_WORKER,"command":"synthetic private text"},
    },"fixture_note":format!("Bearer {TERMINAL_TOKEN} password=synthetic-password")}).to_string();
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(tool_error_code(&response),"WORKER_OFFLINE");

    let mut connection = worker.database().connection().expect("fixture").lock().await;
    let row:(String,String,String,String,i64,String,String,i64,i64) = sqlx::query_as(
        "SELECT client_id,principal_id,mcp_method,tool_name,http_status,request_payload,response_payload,request_truncated,response_truncated
         FROM mcp_request_audit"
    ).fetch_one(&mut *connection).await.expect("audit row");
    assert_eq!((&*row.0,&*row.1,&*row.2,&*row.3,row.4),("fixture-client","principal-a","tools/call","workspace_exec",200));
    assert!(!row.5.contains("synthetic private text"));
    assert!(!row.5.contains(TERMINAL_TOKEN));
    assert!(!row.5.contains("synthetic-password"));
    assert!(!row.6.contains("synthetic private text"));
    let request:serde_json::Value = serde_json::from_str(&row.5).expect("request audit JSON");
    assert_eq!(request["params"]["arguments"],"[REDACTED]");
    let response:serde_json::Value = serde_json::from_str(&row.6).expect("response audit JSON");
    assert!(response["result"].get("structuredContent").is_none());
    assert_eq!(response["result"]["content"],"[REDACTED]");
    assert_eq!(response["result"]["isError"],true);
    assert_eq!((row.7,row.8),(0,0));
    // An MCP tool-level error in an HTTP 200 response is audited as ERROR.
    let result:String = sqlx::query_scalar("SELECT result FROM mcp_request_audit")
        .fetch_one(&mut *connection).await.expect("audit result");
    assert_eq!(result,"ERROR");
}

#[tokio::test]
async fn mcp_audit_large_valid_request_keeps_metadata_without_retaining_payload() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TOKEN}");
    let body = serde_json::json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"runtime_info","arguments":{}},
        "content":"private fixture".repeat(4096)
    }).to_string();
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(response["result"]["structuredContent"]["backend"],"rust");
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let row:(String,String,String,String,i64,String,i64) = sqlx::query_as(
        "SELECT id,request_id,mcp_method,tool_name,http_status,request_payload,request_truncated FROM mcp_request_audit"
    ).fetch_one(&mut *connection).await.expect("audit row");
    assert!(row.0.strip_prefix("aud_").is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()));
    assert!(row.1.strip_prefix("req_").is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()));
    assert_eq!((&*row.2,&*row.3,row.4),("tools/call","runtime_info",200));
    assert_eq!(row.5,"{\"_audit_truncated\":true}");
    assert_eq!(row.6,1);
}

#[tokio::test]
async fn mcp_get_audit_uses_method_and_redacts_query_without_tool_attribution() {

    let (router,worker) = integrated_fixture().await;
    let request = Request::builder().method("GET")
        .uri("/mcp?note=private-fixture")
        .header(header::HOST,"example.invalid")
        .header(header::ACCEPT,"application/json, text/event-stream")
        .header(header::AUTHORIZATION,format!("Bearer {TOKEN}"))
        .body(Body::empty()).expect("GET request");
    let response = router.oneshot(request).await.expect("router response");
    let status = response.status();
    let _ = to_bytes(response.into_body(),1024*1024).await.expect("read response");
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let row:(String,Option<String>,i64,String,i64) = sqlx::query_as(
        "SELECT mcp_method,tool_name,http_status,request_payload,request_truncated FROM mcp_request_audit"
    ).fetch_one(&mut *connection).await.expect("GET audit row");
    assert_eq!(row.0,"GET");
    assert!(row.1.is_none());
    assert_eq!(row.2,i64::from(status.as_u16()));
    assert_eq!(serde_json::from_str::<serde_json::Value>(&row.3).expect("JSON"),
        serde_json::json!({"method":"GET","query":"[REDACTED]"}));
    assert_eq!(row.4,0);
}

#[tokio::test]
async fn mcp_request_body_limit_is_enforced_before_dispatch_and_audited() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"workspace_exec","arguments":{"worker":OWNER_WORKER,"command":"x".repeat(1024*1024)},
    }}).to_string();
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
    assert_eq!(status,StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response["code"],"MCP_REQUEST_LIMIT");
    let mut connection = worker.database().connection().expect("fixture").lock().await;
    let row:(String,i64,String,i64) = sqlx::query_as("SELECT result,http_status,request_payload,request_truncated FROM mcp_request_audit")
        .fetch_one(&mut *connection).await.expect("audit rejection");
    assert_eq!(row.0,"ERROR");
    assert_eq!(row.1,413);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&row.2).expect("truncation marker"),serde_json::json!({"_audit_truncated":true}));
    assert_eq!(row.3,1);
    let terminal_count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("no terminal execution");
    assert_eq!(terminal_count,0);
}

/// parked_body_request
///
/// @description Build a real authenticated request whose body signals when
/// polling starts and then waits for the test to release it.
fn parked_body_request(
    ready: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
) -> Request<Body> {

    let stream = futures_util::stream::once(async move {
        let _ = ready.send(());
        let _ = release.await;
        Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(INITIALIZE.as_bytes()))
    });
    Request::builder().method("POST").uri("/mcp")
        .header(header::HOST,"example.invalid")
        .header(header::CONTENT_TYPE,"application/json")
        .header(header::ACCEPT,"application/json, text/event-stream")
        .header(header::AUTHORIZATION,format!("Bearer {TOKEN}"))
        .header("mcp-protocol-version","2025-03-26")
        .body(Body::from_stream(stream)).expect("parked request")
}

#[tokio::test]
async fn mcp_admission_refuses_overload_and_releases_slots_after_completion_or_cancel() {

    let (router, _) = fixture(true).await;
    let auth = format!("Bearer {TOKEN}");
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let request = parked_body_request(ready_tx, release_rx);
        let task = tokio::spawn(router.clone().oneshot(request));
        tokio::time::timeout(Duration::from_secs(3),ready_rx).await
            .expect("body is polled").expect("ready signal");
        tasks.push((task,release_tx));
    }

    let (status,_,response) = tokio::time::timeout(Duration::from_secs(3),
        invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE)).await
        .expect("overload refused immediately");
    assert_eq!(status,StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response["code"],"MCP_BUSY");
    let (status,_,_) = invoke(&router,"POST","/mcp",None,INITIALIZE).await;
    assert_eq!(status,StatusCode::UNAUTHORIZED,"missing bearer remains unauthorized");

    let (task,release) = tasks.pop().expect("parked request");
    release.send(()).expect("release body");
    let response = tokio::time::timeout(Duration::from_secs(3),task).await
        .expect("request completes").expect("task joins").expect("router responds");
    assert_eq!(response.status(),StatusCode::OK);
    let _ = to_bytes(response.into_body(),1024*1024).await.expect("drain completed response");
    let (status,_,_) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK,"completed response releases permit");

    // Refill the sixteenth slot, then cancel it while the body is pending.
    let (ready_tx,ready_rx) = tokio::sync::oneshot::channel();
    let (_release_tx,release_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(router.clone().oneshot(parked_body_request(ready_tx,release_rx)));
    tokio::time::timeout(Duration::from_secs(3),ready_rx).await
        .expect("replacement body polled").expect("ready signal");
    task.abort();
    assert!(task.await.expect_err("cancelled task").is_cancelled());
    let (status,_,_) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK,"cancelled request releases permit");

    for (task,_) in tasks {
        task.abort();
        assert!(task.await.expect_err("cancelled task").is_cancelled());
    }
}

#[tokio::test]
async fn mcp_admission_retains_permits_until_response_bodies_are_drained_or_dropped() {

    let (router, _) = fixture(true).await;
    let auth = format!("Bearer {TOKEN}");
    let mut responses = Vec::new();
    for _ in 0..16 {
        let (ready_tx,ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx,release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(router.clone().oneshot(parked_body_request(ready_tx,release_rx)));
        tokio::time::timeout(Duration::from_secs(3),ready_rx).await.expect("body polled").expect("ready");
        release_tx.send(()).expect("release request");
        let response = tokio::time::timeout(Duration::from_secs(3),task).await
            .expect("response deadline").expect("task joins").expect("router responds");
        assert_eq!(response.status(),StatusCode::OK);
        responses.push(response);
    }
    let (status,_,body) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["code"],"MCP_BUSY");

    let response = responses.pop().expect("held response");
    let _ = to_bytes(response.into_body(),1024*1024).await.expect("drain response");
    let (status,_,_) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK);
    drop(responses);
    let (status,_,_) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK);
}

#[tokio::test]
async fn mcp_body_read_timeout_is_audited_and_never_dispatches() {

    let (router, context) = fixture(true).await;
    let (ready_tx,ready_rx) = tokio::sync::oneshot::channel();
    let (_release_tx,release_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(router.clone().oneshot(parked_body_request(ready_tx,release_rx)));
    tokio::time::timeout(Duration::from_secs(3),ready_rx).await
        .expect("body polled").expect("ready signal");
    let response = tokio::time::timeout(Duration::from_secs(12),task).await
        .expect("body deadline completes").expect("task joins").expect("router responds");
    assert_eq!(response.status(),StatusCode::REQUEST_TIMEOUT);
    let bytes = to_bytes(response.into_body(),1024).await.expect("bounded error");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON error");
    assert_eq!(body["code"],"MCP_REQUEST_TIMEOUT");
    let mut connection = context.database.connection().expect("fixture DB").lock().await;
    let row:(String,i64,i64) = sqlx::query_as("SELECT result,http_status,request_truncated FROM mcp_request_audit")
        .fetch_one(&mut *connection).await.expect("audit timeout");
    assert_eq!(row,("ERROR".to_owned(),408,1));
    drop(connection);
    let auth = format!("Bearer {TOKEN}");
    let (status,_,_) = invoke(&router,"POST","/mcp",Some(&auth),INITIALIZE).await;
    assert_eq!(status,StatusCode::OK,"timeout releases permit");
}

#[tokio::test]
async fn mcp_audit_failure_never_retries_or_changes_authenticated_response() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TOKEN}");
    let mut connection = worker.database().connection().expect("fixture").lock().await;
    sqlx::raw_sql("CREATE TRIGGER fixture_audit_failure BEFORE INSERT ON mcp_request_audit BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;")
        .execute(&mut *connection).await.expect("inject audit failure");
    drop(connection);
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),CALL).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(response["result"]["structuredContent"]["backend"],"rust");
}

#[tokio::test]
async fn file_mutation_scope_target_and_validation_fail_closed() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let read = format!("Bearer {TOKEN}");
    for (name,args,code) in [
        ("file_write",serde_json::json!({"worker":OWNER_WORKER,"path":"a","content":"x","expected_sha256":"bad"}),"INVALID_SHA256"),
        ("file_write",serde_json::json!({"worker":OWNER_WORKER,"path":"a\nfile","content":"x"}),"INVALID_ARTIFACT_PATH"),
        ("file_patch",serde_json::json!({"worker":OWNER_WORKER,"path":"a","old_text":"","new_text":"x"}),"INVALID_PATCH"),
        ("file_patch",serde_json::json!({"worker":OWNER_WORKER,"path":"a","old_text":"a","new_text":"x","expected_count":1001}),"INVALID_PATCH"),
        ("file_write",serde_json::json!({"worker":OTHER_WORKER,"path":"a","content":"x"}),"PROFILE_NOT_FOUND"),
        ("file_patch",serde_json::json!({"worker":OTHER_WORKER,"path":"a","old_text":"a","new_text":"x"}),"PROFILE_NOT_FOUND"),
    ] {
        let call = tool_call(name,args);
        let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&auth),&call).await;
        assert_eq!(tool_error_code(&denied),code);
    }
    for (name,args) in [
        ("file_write",serde_json::json!({"worker":OWNER_WORKER,"path":"a","content":"x"})),
        ("file_patch",serde_json::json!({"worker":OWNER_WORKER,"path":"a","old_text":"a","new_text":"x"})),
    ] {
        let (_,_,denied) = invoke(&router,"POST","/mcp",Some(&read),&tool_call(name,args)).await;
        assert_eq!(tool_error_code(&denied),"INSUFFICIENT_SCOPE");
    }
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("no dispatch");
    assert_eq!(count,0);
}

#[tokio::test]
async fn file_write_preserves_baseline_json_body_limit() {

    let (router,worker) = integrated_fixture().await;
    let auth = format!("Bearer {TERMINAL_TOKEN}");
    let body = tool_call("file_write",serde_json::json!({"worker":OWNER_WORKER,"path":"fixture","content":"x".repeat(1024*1024)}));
    let (status,_,response) = invoke(&router,"POST","/mcp",Some(&auth),&body).await;
    assert_eq!(status,StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response["code"],"MCP_REQUEST_LIMIT");
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("no dispatch");
    assert_eq!(count,0);
}
