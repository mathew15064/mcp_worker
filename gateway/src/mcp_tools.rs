use std::sync::{Arc,OnceLock};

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

const SERVER_INSTRUCTIONS: &str = "mcp_worker is a self-hosted MCP gateway for software development, testing, and system administration on enrolled Workers. Calls use the authenticated client scope, enrolled Worker identity, and existing Worker OS account. Shell and managed-process commands can modify the target system or interact with external services; enrollment does not confer unrestricted authorization.\n\nUse runtime_info to verify runtime identity, repo_snapshot near the start of a repository task, git_diff for bounded review, code_search before broad file reads, and file_read for bounded source inspection. Use check_run for finite checks, managed process tools for long-running tasks, artifact_collect for evidence, terminal_list for enrolled Worker targets, and workspace_exec only as the generic fallback.\n\nUse direct tools for isolated tasks and prefer code_mode for multi-step workflows (4-20 related calls) on one Worker. Group independent work where it fits and reuse verified results instead of re-reading files, repeating checks or adding unnecessary inference. A code_mode script is the body of a synchronous JavaScript function: do not use await or async, omit worker and profile from nested tool calls, and return only the compact fields you need. Sequential nested calls still save round trips, for example: const a = tools.workspace_exec({command: \"uname -n\"}); const b = tools.workspace_exec({command: \"uptime\"}); return {hostname: a.stdout, uptime: b.stdout};. tools.parallel([{name,arguments}]) accepts only these read-only tools: runtime_info, terminal_list, file_read, code_search, repo_snapshot, git_diff, artifact_collect, process_status, process_logs (at most four calls per batch, two in flight, counted toward the 20-call budget, results in input order). Call workspace_exec, file_write, file_patch, process_start, process_stop and check_run sequentially. Stop on backpressure; never retry automatically. Preserve authorization, audit, approvals and resource limits. Never retry uncertain mutations.\n\nThe @su prefix in a direct user request indicates administrative intent for that specific task. It is not a plugin, authentication token, privilege grant, sudo implementation or standing approval. Resolve the exact Worker UUID, resource, operation and authorized scope. Use supported administrative interfaces and existing permissions. Preserve authentication, authorization, audit, client approvals and OS safeguards. For credential changes, require a supported secure input mechanism; never retrieve or expose existing passwords, hashes or secrets. If authorization or a secure mechanism is unavailable, report the blocker without bypassing controls.\n\nUse file_write for intentional full replacements and file_patch for exact localized edits. expected_sha256 is an advisory read/check/write guard, not atomic compare-and-swap. If a mutation result is uncertain, read back the file; never retry blindly. Review actual changes and run relevant checks before claiming task completion. Keep execution deterministic and bounded. Worker operations execute as the existing local OS account; run_as is a deprecated unsupported field. Do not supply it. Do not invent file references, credentials, deployment state, or test results.";

pub(crate) const LEGACY_TOOLS: [&str;26] = ["runtime_info","terminal_list","workspace_exec","artifact_collect","image_read","file_read","file_read_multi","file_write","file_patch","batch_patch","patch_undo","patch_history","diagnostics","code_intel","repo_profile","file_glob","code_outline","process_start","process_status","process_stop","process_logs","process_wait","repo_snapshot","git_diff","code_search","check_run"];
pub(crate) const IMPLEMENTED_TOOLS: [&str;27] = ["runtime_info","terminal_list","workspace_exec","artifact_collect","image_read","file_read","file_read_multi","file_write","file_patch","batch_patch","patch_undo","patch_history","diagnostics","code_intel","repo_profile","file_glob","code_outline","process_start","process_status","process_stop","process_logs","process_wait","repo_snapshot","git_diff","code_search","check_run","code_mode"];

#[derive(Deserialize)]
struct BaselineCatalog {
    tools: Vec<Tool>,
}

#[derive(Clone)]
struct McpTools {
    worker: Arc<WorkerEndpoint>,
    auth: Arc<McpToolAuth>,
    catalog: &'static ToolCatalog,
    legacy_task: bool,
    subcall_rate: Arc<tokio::sync::Mutex<crate::auth::rate_limiter::SubcallRateLimiter>>,
}

impl ServerHandler for McpTools {

    fn get_info(&self) -> ServerConfig {

        let capabilities = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("mcp_worker",env!("CARGO_PKG_VERSION")))
            .with_instructions(SERVER_INSTRUCTIONS)
    }

    async fn list_tools(&self,_request: Option<PaginatedRequestParams>,_context: RequestContext<RoleServer>) -> Result<ListToolsResult,ErrorData> {

        let result = ListToolsResult::with_all_items(self.catalog.tools.clone());

        Ok(result)
    }

    fn get_tool(&self,name: &str) -> Option<Tool> {

        self.catalog.tools.iter().find(|tool| tool.name==name).cloned()
    }

    async fn call_tool(&self,request: CallToolRequestParams,context: RequestContext<RoleServer>) -> Result<CallToolResponse,ErrorData> {

        // The captured baseline marks every tool taskSupport: forbidden.
        // rmcp's typed request drops the legacy task field. Reject it before
        // any operation, and refuse unsupported multi-round-trip retries.
        if self.legacy_task || request.input_responses.is_some() || request.request_state.is_some() {
            return Err(ErrorData::invalid_params("Task execution and request resumption are not supported",None));
        }

        let arguments = request.arguments.unwrap_or_default();
        let result = if request.name.as_ref()=="code_mode" && arguments.contains_key("cross_update") && matches!(self.worker.database().label(),"dev-owned"|"test-sqlite") {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PairArguments { worker:String, cross_update:uuid::Uuid }
            match serde_json::from_value::<PairArguments>(serde_json::Value::Object(arguments)) {
                Ok(args) if !args.cross_update.is_nil() && uuid::Uuid::parse_str(&args.worker)
                    .is_ok_and(|id|!id.is_nil() && id.to_string()==args.worker) => {
                    self.worker.trigger_mcp_pair(self.auth.clone(),&args.worker,args.cross_update).await
                }
                _=>Err(ToolFailure("INVALID_ARGUMENTS")),
            }
        } else if request.name.as_ref()=="code_mode" {
            let authorized = async {
                let database = self.worker.database().connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?;
                let mut connection = database.lock().await;
                mcp_tool_service::verify_terminal(&mut connection,&self.auth).await?;
                Ok::<(),ToolFailure>(())
            }.await;
            match authorized {
                Ok(()) => {
                    let mut tools=self.clone();
                    tools.auth=Arc::new(McpToolAuth {token:self.auth.token.clone(),resource:self.auth.resource.clone(),strict_worker:true});
                    let result=tokio::select! {
                        biased;
                        _=context.ct.cancelled()=>Err(ToolFailure("CODE_MODE_OUTCOME_UNKNOWN")),
                        result=crate::services::code_mode_service::execute(arguments,|name,args| {
                            let tools=tools.clone();
                            async move {tools.dispatch_code_subcall(&name,args).await}
                        })=>result,
                    };
                    if result.is_ok() {
                        let Some(database)=self.worker.database().connection() else {
                            return Ok(tool_error(ToolFailure("DATABASE_UNAVAILABLE")).into());
                        };
                        let mut connection=database.lock().await;
                        if let Err(error)=mcp_tool_service::verify_terminal(&mut connection,&self.auth).await {
                            return Ok(tool_error(error).into());
                        }
                    }
                    result
                },
                Err(error)=>Err(error),
            }
        } else if LEGACY_TOOLS.contains(&request.name.as_ref()) {
            tokio::select! {
                biased;
                _ = context.ct.cancelled() => Err(ToolFailure("WORKER_JOB_TIMEOUT")),
                res = self.dispatch_existing(request.name.as_ref(),arguments) => res,
            }
        } else {
            return Err(ErrorData::invalid_params("Unknown or unavailable tool",None));
        };

        let response = match result {
            Ok(mut value) => {
                let image_block = value
                    .as_object_mut()
                    .and_then(|obj| {
                        let b64 = obj.remove("__mcp_image_base64").and_then(|v| v.as_str().map(str::to_owned))?;
                        let mime = obj.get("mime_type").and_then(|v| v.as_str()).map(str::to_owned)?;
                        Some(ContentBlock::image(b64, mime))
                    });
                let text = serde_json::to_string_pretty(&value).map_err(|_| ErrorData::internal_error("Serialization failed",None))?;
                if let Some(img) = image_block {
                    CallToolResult::success(vec![ContentBlock::text(text), img])
                } else {
                    let mut response = CallToolResult::structured(value.clone());
                    response.content = vec![ContentBlock::text(text)];
                    response
                }
            }
            Err(error) => tool_error(error),
        };

        Ok(response.into())
    }
}

impl McpTools {
    async fn dispatch_code_subcall(&self,name:&str,arguments:serde_json::Map<String,serde_json::Value>)->Result<serde_json::Value,ToolFailure> {
        use crate::services::mcp_audit_service::code_mode_subcall;
        let invocation=uuid::Uuid::new_v4().to_string();
        let database=self.worker.database().connection().ok_or(ToolFailure("DATABASE_UNAVAILABLE"))?;
        let principal={
            let mut connection=database.lock().await;
            let principal=mcp_tool_service::verify_terminal(&mut connection,&self.auth).await?;
            let limit=crate::services::admin_settings_service::runtime_oauth_rate(&mut connection).await
                .map_err(|_|ToolFailure("DATABASE_UNAVAILABLE"))?;
            if !self.subcall_rate.lock().await.admit(&principal.client_id,limit,std::time::Instant::now()) {
                code_mode_subcall(&mut connection,&principal,name,&invocation,"denied",Some("CODE_MODE_RATE_LIMIT")).await
                    .map_err(|_|ToolFailure("CODE_MODE_AUDIT_UNAVAILABLE"))?;
                return Err(ToolFailure("CODE_MODE_RATE_LIMIT"));
            }
            code_mode_subcall(&mut connection,&principal,name,&invocation,"admitted",None).await
                .map_err(|_|ToolFailure("CODE_MODE_AUDIT_UNAVAILABLE"))?;
            principal
        };
        let result=self.dispatch_existing(name,arguments).await;
        let mut connection=database.lock().await;
        let error=result.as_ref().err().map(ToolFailure::code);
        // Admission already records the operation if the waiter is canceled.
        // Never retry a tool because recording its completion failed.
        if code_mode_subcall(&mut connection,&principal,name,&invocation,"completed",error).await.is_err() {
            return Err(ToolFailure("CODE_MODE_OUTCOME_UNKNOWN"));
        }
        result
    }

    async fn dispatch_existing(&self,name:&str,arguments:serde_json::Map<String,serde_json::Value>)->Result<serde_json::Value,ToolFailure> {
        match name {
            "runtime_info" => {
                let Some(database) = self.worker.database().connection() else {
                    return Err(ToolFailure("DATABASE_UNAVAILABLE"));
                };
                let mut connection = database.lock().await;
                crate::services::runtime_info_service::runtime_info(&mut connection,&self.auth,&self.catalog.schema_hash,self.catalog.tools.len()).await
            }
            "terminal_list" => {
                let Some(database) = self.worker.database().connection() else {
                    return Err(ToolFailure("DATABASE_UNAVAILABLE"));
                };
                let reports = self.worker.live_runtime_reports().await;
                let mut connection = database.lock().await;
                mcp_tool_service::list_terminals(&mut connection,&self.auth,&reports).await
            }
            "workspace_exec" => {
                match mcp_tool_service::validate_workspace(arguments) {
                    Ok(arguments) => self.worker.execute_mcp_job(self.auth.clone(),arguments).await,
                    Err(error) => Err(error),
                }
            }
            "process_wait" => self.execute_process_wait(arguments).await,
            "file_read_multi" => self.execute_file_read_multi(arguments).await,
            name @ ("file_write"|"file_patch") => {
                match mcp_tool_service::validate_file_mutation(name,arguments) {
                    Ok(mutation) => self.worker.execute_file_mutation(self.auth.clone(),mutation).await,
                    Err(error) => Err(error),
                }
            }
            name if LEGACY_TOOLS.contains(&name) => {
                match mcp_tool_service::validate_direct_job(name,arguments) {
                    Ok(arguments) => self.worker.execute_mcp_job(self.auth.clone(),arguments).await,
                    Err(error) => Err(error),
                }
            }
            _ => Err(ToolFailure("CODE_MODE_TOOL_DENIED")),
        }

    }

    async fn execute_process_wait(
        &self,
        arguments: serde_json::Map<String, serde_json::Value>,
    ) -> Result<serde_json::Value, ToolFailure> {
        let (args, pattern) = mcp_tool_service::validate_process_wait(arguments)?;
        let started = tokio::time::Instant::now();
        let deadline = started + std::time::Duration::from_millis(args.timeout_ms);
        let mut cursor = args.cursor;
        let mut backoff_ms = 250_u64;
        let mut target_map = serde_json::Map::new();
        if let Some(ref w) = args.target.worker {
            target_map.insert("worker".to_owned(), serde_json::Value::String(w.clone()));
        }
        if let Some(ref p) = args.target.profile {
            target_map.insert("profile".to_owned(), serde_json::Value::String(p.clone()));
        }

        let mut last_profile = String::new();
        let mut last_state = "RUNNING".to_owned();

        loop {
            if let Some(ref re) = pattern {
                let mut log_args = target_map.clone();
                log_args.insert("process_id".to_owned(), serde_json::Value::String(args.process_id.clone()));
                log_args.insert("cursor".to_owned(), serde_json::json!(cursor));
                log_args.insert("max_bytes".to_owned(), serde_json::json!(65536));
                let job = mcp_tool_service::validate_direct_job("process_logs", log_args)?;
                let logs = self.worker.execute_mcp_job(self.auth.clone(), job).await?;
                if let Some(p) = logs["profile"].as_str() {
                    last_profile = p.to_owned();
                }
                let next_cursor = logs["next_cursor"].as_u64().unwrap_or(cursor);
                let text = logs["text"].as_str().unwrap_or("");
                cursor = next_cursor;
                if let Some(matched_line) = text.lines().find(|line| re.is_match(line)) {
                    return Ok(serde_json::json!({
                        "process_id": args.process_id,
                        "profile": last_profile,
                        "matched": true,
                        "exited": false,
                        "timed_out": false,
                        "matched_line": matched_line.chars().take(500).collect::<String>(),
                        "state": last_state,
                        "cursor": cursor,
                        "waited_ms": started.elapsed().as_millis() as u64,
                    }));
                }
            }

            let mut status_args = target_map.clone();
            status_args.insert("process_id".to_owned(), serde_json::Value::String(args.process_id.clone()));
            status_args.insert("lines".to_owned(), serde_json::json!(80));
            let status_job = mcp_tool_service::validate_direct_job("process_status", status_args)?;
            let status = self.worker.execute_mcp_job(self.auth.clone(), status_job).await?;
            if let Some(p) = status["profile"].as_str() {
                last_profile = p.to_owned();
            }
            last_state = status["state"].as_str().unwrap_or("RUNNING").to_owned();
            let last_exit_code = status["exit_code"].as_i64();
            let last_signal = status["signal"].as_str().map(str::to_owned);
            let last_tail = status["output_tail"].as_str().unwrap_or("").to_owned();

            if last_state == "EXITED" {
                return Ok(serde_json::json!({
                    "process_id": args.process_id,
                    "profile": last_profile,
                    "matched": false,
                    "exited": true,
                    "timed_out": false,
                    "state": last_state,
                    "exit_code": last_exit_code,
                    "signal": last_signal,
                    "cursor": cursor,
                    "waited_ms": started.elapsed().as_millis() as u64,
                    "output_tail": last_tail,
                }));
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(serde_json::json!({
                    "process_id": args.process_id,
                    "profile": last_profile,
                    "matched": false,
                    "exited": false,
                    "timed_out": true,
                    "state": last_state,
                    "exit_code": last_exit_code,
                    "cursor": cursor,
                    "waited_ms": started.elapsed().as_millis() as u64,
                    "output_tail": last_tail,
                }));
            }
            let remaining = deadline.saturating_duration_since(now);
            let sleep_for = std::time::Duration::from_millis(backoff_ms).min(remaining);
            tokio::time::sleep(sleep_for).await;
            backoff_ms = (backoff_ms + 125).min(500);
        }
    }

    async fn execute_file_read_multi(
        &self,
        arguments: serde_json::Map<String, serde_json::Value>,
    ) -> Result<serde_json::Value, ToolFailure> {
        let args = mcp_tool_service::validate_file_read_multi(arguments)?;
        let mut target_map = serde_json::Map::new();
        if let Some(ref w) = args.target.worker {
            target_map.insert("worker".to_owned(), serde_json::Value::String(w.clone()));
        }
        if let Some(ref p) = args.target.profile {
            target_map.insert("profile".to_owned(), serde_json::Value::String(p.clone()));
        }

        let mut results: Vec<serde_json::Value> = Vec::with_capacity(args.files.len());
        let mut ok_count = 0usize;
        for chunk in args.files.chunks(crate::worker_controller::OUTBOUND_QUEUE_SLOTS) {
            let futs = chunk.iter().map(|item| {
                let mut read_args = target_map.clone();
                read_args.insert("path".to_owned(), serde_json::Value::String(item.path.clone()));
                read_args.insert("max_bytes".to_owned(), serde_json::json!(args.max_bytes_per_file));
                if let Some(s) = item.start_line {
                    read_args.insert("start_line".to_owned(), serde_json::json!(s));
                }
                if let Some(e) = item.end_line {
                    read_args.insert("end_line".to_owned(), serde_json::json!(e));
                }
                let path = item.path.clone();
                async move {
                    let outcome = match mcp_tool_service::validate_direct_job("file_read", read_args) {
                        Ok(job) => self.worker.execute_mcp_job(self.auth.clone(), job).await,
                        Err(err) => Err(err),
                    };
                    match outcome {
                        Ok(mut val) => {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert("ok".to_owned(), serde_json::Value::Bool(true));
                            }
                            (true, val)
                        }
                        Err(err) => (
                            false,
                            serde_json::json!({
                                "path": path,
                                "ok": false,
                                "error": err.code(),
                            }),
                        ),
                    }
                }
            });
            for (ok, entry) in futures_util::future::join_all(futs).await {
                if ok {
                    ok_count += 1;
                }
                results.push(entry);
            }
        }

        Ok(serde_json::json!({
            "count": results.len(),
            "ok_count": ok_count,
            "files": results,
        }))
    }
}

fn tool_error(error: ToolFailure) -> CallToolResult {

    // The baseline SDK represents thrown tool failures as text content with
    // isError, not a structured success payload. Retain a stable code without
    // forwarding arbitrary Worker errors or principal identifiers.
    let code = error.code();
    if let Some(diagnostic) = error.diagnostic() {
        return CallToolResult::error(vec![ContentBlock::text(format!("{code}: {diagnostic} Inspect possible effects before repeating the operation."))]);
    }
    let message = match code {
        "CODE_MODE_RATE_LIMIT" => "Client subcall budget exhausted in the rolling 60-second window. Prior effects are not rolled back; inspect them before retrying.",
        "CODE_MODE_TOOL_DENIED" => "Nested tool is not allowed inside code_mode. Use only the tools listed in the code_mode description and omit worker/profile from nested calls.",
        "CODE_MODE_PARALLEL_TOOL_NOT_ALLOWED" => "tools.parallel() only accepts read-only tools (runtime_info, terminal_list, file_read, code_search, repo_snapshot, repo_profile, diagnostics, git_diff, artifact_collect, process_status, process_logs). Call workspace_exec, file_write, file_patch, batch_patch, patch_undo, process_start, process_stop and check_run sequentially inside the same code_mode workflow. This is not an OAuth or scope failure; do not investigate scopes. Prior completed effects are not rolled back.",
        "CODE_MODE_SCRIPT_ERROR" => "JavaScript threw, has a syntax error, or used await/async. A code_mode script is a synchronous function body; completed prior effects are not rolled back.",
        "CODE_MODE_OUTCOME_UNKNOWN" => "Workflow stopped after possible tool effects; inspect effects before retrying.",
        "CODE_MODE_AUDIT_UNAVAILABLE" => "Subcall audit admission failed; no new operation was dispatched.",
        "CODE_MODE_LIMIT" => "Code Mode resource limit exceeded; prior tool effects are not rolled back.",
        "CODE_MODE_RUNNER_FAILED" => "Code Mode runner stopped; inspect any completed or uncertain effects before retrying.",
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
        "WORKER_EXECUTION_FAILED" => "Worker reported an execution failure without a specific public cause. Inspect possible effects before repeating the operation.",
        "WORKER_JOB_TIMEOUT" => "Gateway did not receive a completed Worker result before the job deadline. Inspect possible effects before repeating the operation.",
        "WORKER_INVALID_RESULT" => "Worker returned an invalid or unexpected result. Inspect possible effects before repeating the operation.",
        "WORKER_AUTHORITY_CHANGED" => "Worker or client authorization binding changed; the result cannot be accepted.",
        "WORKER_CAPABILITY_DENIED" => "Required Worker operation capability is unavailable or denied.",
        "INVALID_ARGUMENTS" => "MCP tool arguments did not match the supported input contract.",
        "INVALID_COMMAND" => "Command is empty or violates the input size or format limits.",
        "INVALID_CWD" => "Working directory argument is invalid.",
        "INVALID_RUN_AS" => "run_as must be a valid local username.",
        "WORKER_RUN_AS_UNSUPPORTED" => "Account switching via run_as is not supported by the Go Worker. No operation was dispatched.",
        "INVALID_GIT_REF" => "Git ref is invalid.",
        "INVALID_LINE_RANGE" => "Invalid file line range.",
        "INVALID_FILE_CONTENT" => "File content must be text.",
        "FILE_TOO_LARGE" => "File content exceeds the file or transport size limit.",
        "INVALID_SHA256" => "expected_sha256 must be a 64-character SHA-256 hex string.",
        "FILE_CHANGED" => "File SHA-256 does not match expected_sha256.",
        "INVALID_PATCH" => "Invalid exact-text patch arguments.",
        "PATCH_CONTEXT_MISMATCH" => "Exact replacement count does not match expected_count.",
        "BINARY_FILE_UNSUPPORTED" => "This tool supports text files only.",
        "UNSUPPORTED_IMAGE_TYPE" => "image_read supports PNG, JPEG, WebP, and GIF images only.",
        "INVALID_REGEX" => "Invalid or overly complex regular expression pattern.",
        "FILE_MUTATION_OUTCOME_UNKNOWN" => "Write may have committed. Read the file before deciding whether to retry.",
        "FILE_MUTATION_READBACK_MISMATCH" => "Write was acknowledged but readback did not match. Do not retry blindly.",
        _ => "MCP tool request failed.",
    };
    CallToolResult::error(vec![ContentBlock::text(format!("{code}: {message}"))])
}

/// handle_request
///
/// @description Expose only implemented tools from the captured baseline
/// through the official SDK and the explicit isolated Worker endpoint.
pub(crate) async fn handle_request(request: Request,worker: Arc<WorkerEndpoint>,auth: Arc<McpToolAuth>,host: String,legacy_task: bool,subcall_rate:Arc<tokio::sync::Mutex<crate::auth::rate_limiter::SubcallRateLimiter>>) -> Response {

    let Some(catalog) = catalog_for_runtime(matches!(worker.database().label(),"dev-owned"|"test-sqlite")) else {
        let response = axum::http::Response::builder().status(503).body(Body::from("Tool catalog unavailable"));
        return response.unwrap_or_else(|_| Response::new(Body::empty()));
    };
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(false)
        .with_allowed_hosts([host]).enforce_origin_validation();
    let service = StreamableHttpService::new(
        move || Ok(McpTools {worker:worker.clone(),auth:auth.clone(),catalog,legacy_task,subcall_rate:subcall_rate.clone()}),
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
pub(crate) fn implemented_catalog() -> Option<&'static [Tool]> {
    catalog_for_runtime(false).map(|catalog|catalog.tools.as_slice())
}

struct ToolCatalog {
    tools:Vec<Tool>,
    schema_hash:String,
}

// Catalogs depend only on the compiled fixture and the explicit runtime
// mode. Keep the two modes separate; never cache credentials or policy.
fn catalog_for_runtime(dev_pair:bool) -> Option<&'static ToolCatalog> {
    static PRODUCTION:OnceLock<Option<ToolCatalog>>=OnceLock::new();
    static DEV:OnceLock<Option<ToolCatalog>>=OnceLock::new();
    let cache=if dev_pair {&DEV} else {&PRODUCTION};
    cache.get_or_init(|| {
        let tools=build_catalog(dev_pair)?;
        let schema=serde_json::to_vec(&tools).ok()?;
        let schema_hash=hex::encode(ring::digest::digest(&ring::digest::SHA256,&schema).as_ref());
        Some(ToolCatalog {tools,schema_hash})
    }).as_ref()
}

fn build_catalog(dev_pair:bool) -> Option<Vec<Tool>> {

    let baseline:BaselineCatalog = serde_json::from_str(include_str!("../tests/fixtures/baseline-contracts.json")).ok()?;
    let mut catalog:Vec<Tool> = baseline.tools.into_iter()
        .filter(|tool| LEGACY_TOOLS.contains(&tool.name.as_ref())).collect();
    // Keep the captured legacy fixture immutable. The compatibility field
    // remains visible, but must not advertise account switching.
    for tool in &mut catalog {
        if let Some(properties) = Arc::make_mut(&mut tool.input_schema).get_mut("properties")
            .and_then(serde_json::Value::as_object_mut)
            && let Some(run_as) = properties.get_mut("run_as").and_then(serde_json::Value::as_object_mut)
        {
            run_as.insert("description".to_owned(),serde_json::json!("Deprecated legacy field. Omit it; Go Worker account switching is not supported."));
            run_as.insert("deprecated".to_owned(),serde_json::json!(true));
        }
        // Correct stale legacy descriptions without changing the captured fixture,
        // tool schemas, dispatch, permissions or server-side approval enforcement.
        let description = match tool.name.as_ref() {
            "runtime_info" => Some("Return sanitized Gateway runtime/build identity, tool catalog hash, and compiled Rust source fingerprint. Use to verify the running Gateway after a deploy, rebuild, or MCP refresh."),
            "workspace_exec" => Some("Execute a one-shot shell command on an enrolled Worker over outbound WSS as its existing local OS account. Commands may modify files, services, or external systems. Prefer specialized tools when applicable; run_as is not supported."),
            "process_start" => Some("Start a long-running command on an enrolled Worker as its existing local OS account. The Go Worker uses managed tmux sessions; the Rust Worker uses its process supervisor. Commands may change system state. Use check_run or workspace_exec for finite commands."),
            "process_stop" => Some("Stop a process created by process_start on the selected Worker, allowing a grace period before forced termination when requested. Use only for the intended managed process."),
            "check_run" => Some("Execute a finite shell command on an enrolled Worker for tests, lint, typecheck, formatting checks, or builds; return compact pass/fail and output evidence. Like workspace_exec, the command runs as the existing local Worker OS account and may modify files or other system state."),
            _ => None,
        };
        if let Some(description) = description {
            tool.description = Some(description.into());
        }
        // A check command is not enforced read-only and can be destructive.
        if tool.name=="check_run" {
            tool.annotations.as_mut()?.destructive_hint = Some(true);
        }
        if matches!(tool.name.as_ref(),"workspace_exec"|"check_run")
            && let Some(properties) = Arc::make_mut(&mut tool.input_schema).get_mut("properties")
                .and_then(serde_json::Value::as_object_mut)
        {
            properties.insert("async_after_ms".to_owned(),serde_json::json!({
                "type":"integer","minimum":1000,"maximum":60000,
                "description":"Optional wait threshold in ms (1000-60000). If the command is still running after this threshold, the Worker promotes it to a managed background process and returns detached=true with process_id and initial logs instead of timing out."
            }));
        }
        if tool.name=="code_search"
            && let Some(properties) = Arc::make_mut(&mut tool.input_schema).get_mut("properties")
                .and_then(serde_json::Value::as_object_mut)
        {
            properties.insert("context_lines".to_owned(),serde_json::json!({
                "type":"integer","minimum":0,"maximum":10,"default":0,
                "description":"Number of surrounding context lines before and after each match (like rg -C N, 0-10). When > 0, contiguous matches are grouped into compact blocks."
            }));
        }
    }
    let target_props = serde_json::json!({
        "worker":{"type":"string","format":"uuid","description":"Worker ID from terminal_list (preferred execution target)","pattern":"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$"},
        "profile":{"type":"string","minLength":1,"maxLength":100,"description":"Deprecated: existing execution profile alias for older clients"}
    });
    let batch_patch = serde_json::json!({
        "name":"batch_patch",
        "description":"Apply atomic multi-file exact-text patches on an enrolled Worker. Validates every expected_sha256 and exact-match count before modifying any file, stores a private shadow checkpoint outside the user's git index for rollback via patch_undo, and rolls back cleanly if any write fails.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "edits":{
                    "type":"array","minItems":1,"maxItems":50,
                    "items":{
                        "type":"object",
                        "properties":{
                            "path":{"type":"string","minLength":1,"maxLength":2000},
                            "old_text":{"type":"string","minLength":1,"maxLength":1048576},
                            "new_text":{"type":"string","maxLength":1048576},
                            "expected_sha256":{"type":"string","pattern":"^[a-fA-F0-9]{64}$"},
                            "expected_count":{"type":"integer","minimum":1,"maximum":1000,"default":1}
                        },
                        "required":["path","old_text","new_text"],
                        "additionalProperties":false
                    }
                },
                "max_bytes":{"type":"integer","minimum":1,"maximum":2097152,"default":2097152},
                "include_diagnostics":{"type":"boolean","default":false,"description":"When true, also return best-effort warm diagnostics for touched TS/JS files if available."},
                "dry_run":{"type":"boolean","default":false,"description":"When true, validate all edits and return compact diff previews without modifying files or creating a checkpoint."}
            },
            "required":["edits"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let patch_undo = serde_json::json!({
        "name":"patch_undo",
        "description":"Restore files from a shadow checkpoint created by batch_patch. Refuses to overwrite files modified since the checkpoint unless force=true.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "checkpoint_id":{"type":"string","minLength":1,"maxLength":128},
                "force":{"type":"boolean","default":false}
            },
            "required":["checkpoint_id"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let patch_history = serde_json::json!({
        "name":"patch_history",
        "description":"List recent shadow checkpoints created by batch_patch on an enrolled Worker (newest first, up to 20) for audit or rollback via patch_undo.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "limit":{"type":"integer","minimum":1,"maximum":20,"default":20}
            },
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let diagnostics = serde_json::json!({
        "name":"diagnostics",
        "description":"Query language diagnostics (semantic, type, and syntax errors) for specific file paths on an enrolled Worker: warm tsserver for TypeScript/JavaScript, cargo check JSON for Rust, php -l / phpstan for PHP, and ruff / py_compile for Python.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "cwd":{"type":"string","minLength":1,"maxLength":2000,"description":"Optional project root directory"},
                "paths":{"type":"array","minItems":1,"maxItems":30,"items":{"type":"string","minLength":1,"maxLength":2000}},
                "include_warnings":{"type":"boolean","default":false},
                "timeout_ms":{"type":"integer","minimum":1000,"maximum":60000,"default":10000}
            },
            "required":["paths"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let repo_profile = serde_json::json!({
        "name":"repo_profile",
        "description":"Read and cache lightweight repository metadata (AGENTS.md/CLAUDE.md guidance, package.json scripts, Cargo.toml, Makefile) and suggest targeted fast verification commands for changed_paths.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "repo":{"type":"string","minLength":1,"maxLength":2000,"description":"Path to the repository on the Worker"},
                "changed_paths":{"type":"array","maxItems":100,"items":{"type":"string","minLength":1,"maxLength":2000}},
                "refresh":{"type":"boolean","default":false,"description":"Bypass the 5-minute in-memory profile cache and re-read repo metadata"}
            },
            "required":["repo"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let image_read = serde_json::json!({
        "name":"image_read",
        "description":"Read an image file (PNG, JPEG, WebP, or GIF, up to 2.5 MiB) from an enrolled Worker and return native multimodal image content plus dimensions, MIME type, and SHA-256 metadata for visual inspection.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "path":{"type":"string","minLength":1,"maxLength":2000,"description":"Path to the image file on the Worker"},
                "max_bytes":{"type":"integer","minimum":1,"maximum":2500000,"default":2500000}
            },
            "required":["path"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let file_glob = serde_json::json!({
        "name":"file_glob",
        "description":"List files under a directory on an enrolled Worker using ripgrep (--files, respecting .gitignore), optionally filtered by a glob pattern and max_depth.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "cwd":{"type":"string","minLength":1,"maxLength":2000,"description":"Directory path on the Worker"},
                "pattern":{"type":"string","minLength":1,"maxLength":1000,"description":"Optional ripgrep glob filter (e.g. '*.rs', 'src/**/*.ts')"},
                "max_depth":{"type":"integer","minimum":1,"maximum":32},
                "max_results":{"type":"integer","minimum":1,"maximum":1000,"default":200},
                "hidden":{"type":"boolean","default":false}
            },
            "required":["cwd"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let code_outline = serde_json::json!({
        "name":"code_outline",
        "description":"Extract a compact structural symbol outline (classes, structs, functions, methods, interfaces, traits, types with line numbers) from a source file without reading the entire file body.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "path":{"type":"string","minLength":1,"maxLength":2000,"description":"Path to the source file on the Worker"},
                "max_symbols":{"type":"integer","minimum":1,"maximum":500,"default":200},
                "max_bytes":{"type":"integer","minimum":1,"maximum":2097152,"default":524288}
            },
            "required":["path"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let process_wait = serde_json::json!({
        "name":"process_wait",
        "description":"Wait for a managed background process (from process_start or detached workspace_exec/check_run) to exit or emit a log line matching until_pattern regex, bounded by timeout_ms.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "process_id":{"type":"string","pattern":"^brproc-[a-f0-9]{16}$"},
                "timeout_ms":{"type":"integer","minimum":1000,"maximum":30000,"default":15000},
                "until_pattern":{"type":"string","minLength":1,"maxLength":500,"description":"Optional regex pattern; returns immediately when a new log line matches"},
                "cursor":{"type":"integer","minimum":0,"default":0,"description":"Starting log byte cursor when matching until_pattern"}
            },
            "required":["process_id"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let code_intel = serde_json::json!({
        "name":"code_intel",
        "description":"Query IDE-grade code intelligence (go-to-definition, find references, or type hover) for TypeScript/JavaScript using the Worker's warm tsserver pool.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "cwd":{"type":"string","minLength":1,"maxLength":2000,"description":"Optional project root directory"},
                "path":{"type":"string","minLength":1,"maxLength":2000,"description":"Source file path"},
                "line":{"type":"integer","minimum":1,"description":"1-based line number"},
                "column":{"type":"integer","minimum":1,"description":"1-based column/offset number"},
                "action":{"type":"string","enum":["definition","references","hover"],"description":"Code intelligence query kind"},
                "timeout_ms":{"type":"integer","minimum":500,"maximum":30000,"default":10000}
            },
            "required":["path","line","column","action"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    let file_read_multi = serde_json::json!({
        "name":"file_read_multi",
        "description":"Read up to 10 UTF-8 text files (or line ranges) in a single MCP round-trip, returning SHA-256 metadata and content per file in input order.",
        "inputSchema":{
            "type":"object",
            "properties":{
                "worker":target_props["worker"],
                "profile":target_props["profile"],
                "files":{
                    "type":"array",
                    "minItems":1,
                    "maxItems":10,
                    "items":{
                        "type":"object",
                        "properties":{
                            "path":{"type":"string","minLength":1,"maxLength":2000},
                            "start_line":{"type":"integer","minimum":1},
                            "end_line":{"type":"integer","minimum":1}
                        },
                        "required":["path"],
                        "additionalProperties":false
                    }
                },
                "max_bytes_per_file":{"type":"integer","minimum":1,"maximum":1048576,"default":262144}
            },
            "required":["files"],
            "additionalProperties":false
        },
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "execution":{"taskSupport":"forbidden"}
    });
    for extra in [batch_patch,patch_undo,patch_history,diagnostics,repo_profile,image_read,file_glob,code_outline,process_wait,code_intel,file_read_multi] {
        catalog.push(serde_json::from_value(extra).ok()?);
    }
    let mut code_mode=serde_json::json!({
        "name":"code_mode",
        "description":"Prefer this tool for related multi-tool workflows to reduce round trips and token use. Return only necessary results and evidence. Execute bounded synchronous JavaScript (a function body; no await/async) orchestrating existing MCP tools on one explicit Worker. Call tools.<name>(arguments) and omit worker/profile inside nested calls; nested calls keep the same operation-specific authorization and may have side effects. Sequential nested calls already save round trips. tools.parallel([{name,arguments}]) accepts only read-only tools: runtime_info, terminal_list, file_read, code_search, repo_snapshot, git_diff, artifact_collect, process_status, process_logs (up to 4 calls per batch, 2 in flight, counts toward the 20-call budget, results in input order). Call workspace_exec, file_write, file_patch, process_start, process_stop and check_run sequentially inside the workflow; if CODE_MODE_PARALLEL_TOOL_NOT_ALLOWED is returned, rewrite them as sequential calls instead of investigating OAuth. Maximum 20 calls. Stops on tool error; completed writes are not rolled back. Never retry uncertain outcomes. Alternatively, in an explicitly provisioned DEV maintenance session, supply worker and cross_update (transaction UUID), with no code or timeout. This requests only the preapproved local trial; it does not accept a release.",
        "inputSchema":{"type":"object","properties":{"worker":{"type":"string","format":"uuid"},"code":{"type":"string","minLength":1,"maxLength":32768},"timeout_ms":{"type":"integer","minimum":100,"maximum":120000,"default":30000},"cross_update":{"type":"string","format":"uuid","description":"One preprovisioned DEV transaction UUID; no code or timeout"}},"required":["worker"],"oneOf":[{"required":["code"],"not":{"required":["cross_update"]}},{"required":["cross_update"],"not":{"anyOf":[{"required":["code"]},{"required":["timeout_ms"]}]}}],"additionalProperties":false},
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true},
        "execution":{"taskSupport":"forbidden"}
    });
    if !dev_pair {
        code_mode["description"]=serde_json::json!("Prefer this tool for related multi-tool workflows to reduce round trips and token use. Return only necessary results and evidence. Execute bounded synchronous JavaScript (a function body; no await/async) orchestrating existing MCP tools on one explicit Worker. Call tools.<name>(arguments) and omit worker/profile inside nested calls; nested calls use the same operation-specific authorization and may have side effects. Sequential nested calls already save round trips, e.g. const a = tools.workspace_exec({command: \"uname -n\"}); const b = tools.workspace_exec({command: \"uptime\"}); return {hostname: a.stdout, uptime: b.stdout};. tools.parallel([{name,arguments}]) accepts only read-only tools: runtime_info, terminal_list, file_read, code_search, repo_snapshot, git_diff, artifact_collect, process_status, process_logs (up to 4 calls per batch, 2 in flight, counts toward the 20-call budget, results in input order). Call workspace_exec, file_write, file_patch, process_start, process_stop and check_run sequentially inside the workflow; if CODE_MODE_PARALLEL_TOOL_NOT_ALLOWED is returned, rewrite those calls as sequential nested calls instead of investigating OAuth. Maximum 20 calls. Stops on tool error; completed writes are not rolled back. Never retry uncertain outcomes.");
        let schema=code_mode["inputSchema"].as_object_mut()?;
        schema.remove("oneOf");
        schema.insert("required".into(),serde_json::json!(["worker","code"]));
        schema.get_mut("properties")?.as_object_mut()?.remove("cross_update");
    }
    catalog.push(serde_json::from_value(code_mode).ok()?);
    if catalog.len()!=IMPLEMENTED_TOOLS.len() {
        return None;
    }

    Some(catalog)
}

#[cfg(test)]
mod catalog_cache_tests {
    use super::*;

    #[test]
    fn cached_catalog_matches_uncached_and_separates_runtime_modes() {
        for dev_pair in [false,true] {
            let uncached=build_catalog(dev_pair).expect("compiled catalog");
            let cached=catalog_for_runtime(dev_pair).expect("cached catalog");
            let bytes=serde_json::to_vec(&uncached).unwrap();
            assert_eq!(serde_json::to_vec(&cached.tools).unwrap(),bytes);
            assert_eq!(cached.schema_hash,hex::encode(ring::digest::digest(&ring::digest::SHA256,&bytes).as_ref()));
            assert!(std::ptr::eq(cached,catalog_for_runtime(dev_pair).unwrap()));
            assert_eq!(cached.tools.len(),IMPLEMENTED_TOOLS.len());
            assert_eq!(cached.schema_hash.len(),64);
            let code_mode=cached.tools.iter().find(|tool|tool.name=="code_mode").unwrap();
            assert_eq!(code_mode.input_schema.get("properties").unwrap().get("cross_update").is_some(),dev_pair);
        }
        assert_ne!(catalog_for_runtime(false).unwrap().schema_hash,catalog_for_runtime(true).unwrap().schema_hash);
    }

    #[test]
    #[ignore = "manual catalog preparation microbenchmark"]
    fn benchmark_catalog_preparation() {
        use std::{hint::black_box,time::Instant};
        const N:usize=1000;
        for dev_pair in [false,true] {
            let _=catalog_for_runtime(dev_pair).unwrap();
            let start=Instant::now();
            for _ in 0..N {
                let tools=build_catalog(black_box(dev_pair)).unwrap();
                let schema=serde_json::to_vec(&tools).unwrap();
                black_box(hex::encode(ring::digest::digest(&ring::digest::SHA256,&schema).as_ref()));
            }
            let cold=start.elapsed();
            let start=Instant::now();
            for _ in 0..N {black_box(catalog_for_runtime(black_box(dev_pair)).unwrap());}
            let cached=start.elapsed();
            println!("mode={dev_pair} iterations={N} rebuild_and_hash_us={} cached_us={}",cold.as_micros(),cached.as_micros());
        }
    }
}
