use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use rmcp::{ErrorData,RoleServer,ServerHandler};
use rmcp::model::{CallToolRequestParams,CallToolResponse,CallToolResult,ContentBlock,Implementation,ListToolsResult,PaginatedRequestParams,ServerCapabilities,ServerConfig,Tool};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig,StreamableHttpService,session::local::LocalSessionManager,
};
use serde::Deserialize;
use tower::ServiceExt;

use crate::services::mcp_tool_service::{self,McpToolAuth,ToolFailure};
use crate::worker_controller::WorkerEndpoint;

const SERVER_INSTRUCTIONS: &str = "mcp_worker is a deterministic MCP-only local development execution harness.\n\nUse runtime_info to verify runtime identity, repo_snapshot near the start of a repository task, git_diff for bounded review, code_search before broad file reads, and file_read for bounded source inspection. Use check_run for finite checks, managed process tools for long-running tasks, artifact_collect for evidence, terminal_list for enrolled Worker targets, and workspace_exec only as the generic fallback.\n\nUse file_write for intentional full replacements and file_patch for exact localized edits. expected_sha256 is an advisory read/check/write guard, not atomic compare-and-swap. If a mutation result is uncertain, read back the file; never retry blindly. Review actual changes and run relevant checks before claiming task completion. Keep execution deterministic and bounded. Do not invent file references, credentials, deployment state, or test results.";

pub(crate) const IMPLEMENTED_TOOLS: [&str;15] = ["runtime_info","terminal_list","workspace_exec","artifact_collect","file_read","file_write","file_patch","process_start","process_status","process_stop","process_logs","repo_snapshot","git_diff","code_search","check_run"];

#[derive(Deserialize)]
struct BaselineCatalog {
    tools: Vec<Tool>,
}

#[derive(Clone)]
struct McpTools {
    worker: Arc<WorkerEndpoint>,
    auth: Arc<McpToolAuth>,
    catalog: Arc<Vec<Tool>>,
    legacy_task: bool,
}

impl ServerHandler for McpTools {

    fn get_info(&self) -> ServerConfig {

        let capabilities = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("mcp_worker",env!("CARGO_PKG_VERSION")))
            .with_instructions(SERVER_INSTRUCTIONS)
    }

    async fn list_tools(&self,_request: Option<PaginatedRequestParams>,_context: RequestContext<RoleServer>) -> Result<ListToolsResult,ErrorData> {

        let result = ListToolsResult::with_all_items(self.catalog.as_ref().clone());

        Ok(result)
    }

    fn get_tool(&self,name: &str) -> Option<Tool> {

        self.catalog.iter().find(|tool| tool.name==name).cloned()
    }

    async fn call_tool(&self,request: CallToolRequestParams,_context: RequestContext<RoleServer>) -> Result<CallToolResponse,ErrorData> {

        // The captured baseline marks every tool taskSupport: forbidden.
        // rmcp's typed request drops the legacy task field. Reject it before
        // any operation, and refuse unsupported multi-round-trip retries.
        if self.legacy_task || request.input_responses.is_some() || request.request_state.is_some() {
            return Err(ErrorData::invalid_params("Task execution and request resumption are not supported",None));
        }

        let result = match request.name.as_ref() {
            "runtime_info" => {
                let Some(database) = self.worker.database().connection() else {
                    return Ok(tool_error(ToolFailure("DATABASE_UNAVAILABLE")).into());
                };
                let mut connection = database.lock().await;
                crate::services::runtime_info_service::runtime_info(&mut connection,&self.auth,&self.catalog).await
            }
            "terminal_list" => {
                let Some(database) = self.worker.database().connection() else {
                    return Ok(tool_error(ToolFailure("DATABASE_UNAVAILABLE")).into());
                };
                let mut connection = database.lock().await;
                mcp_tool_service::list_terminals(&mut connection,&self.auth).await
            }
            "workspace_exec" => {
                match mcp_tool_service::validate_workspace(request.arguments.unwrap_or_default()) {
                    Ok(arguments) => self.worker.execute_mcp_job(self.auth.clone(),arguments).await,
                    Err(error) => Err(error),
                }
            }
            name @ ("file_write"|"file_patch") => {
                match mcp_tool_service::validate_file_mutation(name,request.arguments.unwrap_or_default()) {
                    Ok(mutation) => self.worker.execute_file_mutation(self.auth.clone(),mutation).await,
                    Err(error) => Err(error),
                }
            }
            name if IMPLEMENTED_TOOLS.contains(&name) => {
                match mcp_tool_service::validate_direct_job(name,request.arguments.unwrap_or_default()) {
                    Ok(arguments) => self.worker.execute_mcp_job(self.auth.clone(),arguments).await,
                    Err(error) => Err(error),
                }
            }
            _ => return Err(ErrorData::invalid_params("Unknown or unavailable tool",None)),
        };

        let response = match result {
            Ok(value) => {
                let mut response = CallToolResult::structured(value.clone());
                let text = serde_json::to_string_pretty(&value).map_err(|_| ErrorData::internal_error("Serialization failed",None))?;
                response.content = vec![ContentBlock::text(text)];
                response
            }
            Err(error) => tool_error(error),
        };

        Ok(response.into())
    }
}

fn tool_error(error: ToolFailure) -> CallToolResult {

    // The baseline SDK represents thrown tool failures as text content with
    // isError, not a structured success payload. Retain a stable code without
    // forwarding arbitrary Worker errors or principal identifiers.
    let message = match error.0 {
        "WORKER_OFFLINE" => "Worker is not connected.",
        "PROFILE_NOT_FOUND" => "Worker or legacy profile not found or ambiguous.",
        "HOSTED_EXECUTION_DISABLED" => "Per-user isolated execution is not enabled or verified.",
        "INVALID_EXECUTION_TARGET" => "Specify exactly one Worker ID or legacy profile.",
        "INSUFFICIENT_SCOPE" => "Required MCP scope is missing.",
        "UNAUTHORIZED" => "Authorization is no longer valid.",
        "WORKER_DISABLED" => "Worker identity is disabled.",
        "PROFILE_DISABLED" => "This Execution Profile is disabled.",
        "WORKER_BACKPRESSURE" => "Worker transport buffer is saturated.",
        "WORKER_BUSY" => "Worker request capacity is exhausted.",
        "WORKER_DISCONNECTED" => "Worker disconnected while a job was running.",
        "INVALID_RUN_AS" => "run_as must be a valid local username.",
        "INVALID_GIT_REF" => "Git ref is invalid.",
        "INVALID_LINE_RANGE" => "Invalid file line range.",
        "INVALID_FILE_CONTENT" => "File content must be text.",
        "FILE_TOO_LARGE" => "File content exceeds the file or transport size limit.",
        "INVALID_SHA256" => "expected_sha256 must be a 64-character SHA-256 hex string.",
        "FILE_CHANGED" => "File SHA-256 does not match expected_sha256.",
        "INVALID_PATCH" => "Invalid exact-text patch arguments.",
        "PATCH_CONTEXT_MISMATCH" => "Exact replacement count does not match expected_count.",
        "BINARY_FILE_UNSUPPORTED" => "file_patch supports text files only.",
        "FILE_MUTATION_OUTCOME_UNKNOWN" => "Write may have committed. Read the file before deciding whether to retry.",
        "FILE_MUTATION_READBACK_MISMATCH" => "Write was acknowledged but readback did not match. Do not retry blindly.",
        _ => "MCP tool request failed.",
    };
    CallToolResult::error(vec![ContentBlock::text(format!("{}: {message}",error.0))])
}

/// handle_request
///
/// @description Expose only implemented tools from the captured baseline
/// through the official SDK and the explicit isolated Worker endpoint.
pub(crate) async fn handle_request(request: Request,worker: Arc<WorkerEndpoint>,auth: Arc<McpToolAuth>,host: String,legacy_task: bool) -> Response {

    let Some(catalog) = implemented_catalog() else {
        let response = axum::http::Response::builder().status(503).body(Body::from("Tool catalog unavailable"));
        return response.unwrap_or_else(|_| Response::new(Body::empty()));
    };
    let catalog = Arc::new(catalog);
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(false)
        .with_allowed_hosts([host]).enforce_origin_validation();
    let service = StreamableHttpService::new(
        move || Ok(McpTools {worker:worker.clone(),auth:auth.clone(),catalog:catalog.clone(),legacy_task}),
        LocalSessionManager::default().into(),config,
    );
    match service.oneshot(request).await {
        Ok(response) => response.map(Body::new),
        Err(error) => match error {},
    }
}

/// implemented_catalog
///
/// @description Return only actual fixture tool handlers from the captured
/// baseline; shared with the read-only browser catalog.
pub(crate) fn implemented_catalog() -> Option<Vec<Tool>> {

    let baseline:BaselineCatalog = serde_json::from_str(include_str!("../tests/fixtures/baseline-contracts.json")).ok()?;
    let catalog:Vec<Tool> = baseline.tools.into_iter()
        .filter(|tool| IMPLEMENTED_TOOLS.contains(&tool.name.as_ref())).collect();
    if catalog.len()!=IMPLEMENTED_TOOLS.len() {
        return None;
    }

    Some(catalog)
}
