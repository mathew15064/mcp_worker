use chrono::{DateTime,Utc};
use laravel::db::sqlx::SqliteConnection;
use serde::{Deserialize,Serialize};
use serde_json::{Map,Value,json};
use zeroize::Zeroizing;

use crate::auth::oauth_resource_service::{self,AuthenticatedPrincipal,TERMINAL_SCOPE};
use crate::repositories::worker_repository::{self,WorkerScope};

pub(crate) struct McpToolAuth {
    pub token: Zeroizing<String>,
    pub resource: String,
    pub strict_worker: bool,
}

#[derive(Debug)]
pub(crate) struct ToolFailure {
    raw: std::borrow::Cow<'static, str>,
}

#[allow(non_snake_case)]
pub(crate) fn ToolFailure(raw: &'static str) -> ToolFailure {
    ToolFailure { raw: std::borrow::Cow::Borrowed(raw) }
}

impl ToolFailure {

    /// Preserve the public code and audit contract; only locally authored
    /// static diagnostics or bounded safe hints may follow the code after ": ".
    pub(crate) fn code(&self) -> &str {

        self.raw.split_once(": ").map_or(self.raw.as_ref(),|(code,_)| code)
    }

    pub(crate) fn diagnostic(&self) -> Option<&str> {

        self.raw.split_once(": ").map(|(_,message)| message)
    }

    /// Classify known Go/Rust protocol codes without forwarding arbitrary Worker
    /// messages or unknown codes. For PATCH_CONTEXT_MISMATCH, forward a bounded,
    /// single-line closest-line hint so callers can fix exact-text edits without
    /// an extra blind file_read.
    pub(crate) fn worker_reported(code: Option<&str>, message: Option<&str>) -> Self {

        if code == Some("PATCH_CONTEXT_MISMATCH") {
            let hint = message
                .map(|m| {
                    m.chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .collect::<String>()
                })
                .map(|m| m.trim().chars().take(320).collect::<String>())
                .filter(|m| !m.is_empty());
            return match hint {
                Some(detail) => Self {
                    raw: std::borrow::Cow::Owned(format!("PATCH_CONTEXT_MISMATCH: {detail}")),
                },
                None => ToolFailure("PATCH_CONTEXT_MISMATCH"),
            };
        }

        let diagnostic = match code {
            Some("INVALID_PAYLOAD") => "WORKER_EXECUTION_FAILED: Worker reported INVALID_PAYLOAD: invalid operation payload.",
            Some("INVALID_INPUT") => "WORKER_EXECUTION_FAILED: Worker reported INVALID_INPUT: invalid operation input.",
            Some("INVALID_COMMAND") => "WORKER_EXECUTION_FAILED: Worker reported INVALID_COMMAND: invalid command.",
            Some("WORKER_PATH_INVALID") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_PATH_INVALID: invalid path.",
            Some("WORKER_PATH_DENIED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_PATH_DENIED: path access denied.",
            Some("WORKER_CAPABILITY_DENIED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_CAPABILITY_DENIED: operation capability denied.",
            Some("WORKER_SHELL_DISABLED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_SHELL_DISABLED: shell execution disabled.",
            Some("WORKER_RUN_AS_UNSUPPORTED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_RUN_AS_UNSUPPORTED: account switching unsupported.",
            Some("WORKER_OPERATION_UNSUPPORTED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_OPERATION_UNSUPPORTED: operation unsupported.",
            Some("WORKER_BUSY") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_BUSY: request capacity exhausted.",
            Some("WORKER_MEMORY_EMERGENCY") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_MEMORY_EMERGENCY: memory pressure.",
            Some("WORKER_SHUTTING_DOWN") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_SHUTTING_DOWN: shutdown in progress.",
            Some("WORKER_JOB_TIMEOUT"|"WORKER_COMMAND_TIMEOUT") => "WORKER_EXECUTION_FAILED: Worker reported an operation timeout.",
            Some("FILE_TOO_LARGE") => "WORKER_EXECUTION_FAILED: Worker reported FILE_TOO_LARGE: file size limit exceeded.",
            Some("FILE_CHANGED") => "FILE_CHANGED",
            Some("CHECKPOINT_NOT_FOUND") => "WORKER_EXECUTION_FAILED: Worker reported CHECKPOINT_NOT_FOUND: checkpoint not found.",
            Some("PROCESS_NOT_FOUND") => "WORKER_EXECUTION_FAILED: Worker reported PROCESS_NOT_FOUND: managed process not found.",
            Some("TMUX_NOT_AVAILABLE") => "WORKER_EXECUTION_FAILED: Worker reported TMUX_NOT_AVAILABLE: tmux unavailable.",
            Some("WORKER_JOB_FAILED") => "WORKER_EXECUTION_FAILED: Worker reported WORKER_JOB_FAILED: execution failed without a specific cause.",
            _ => "WORKER_EXECUTION_FAILED",
        };

        ToolFailure(diagnostic)
    }
}

#[derive(Serialize)]
struct TerminalSummary {
    id: String,
    worker_id: String,
    name: String,
    enabled: bool,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspaces: Option<Vec<crate::services::worker_protocol::WorkspaceHint>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

#[derive(Deserialize)]
struct WorkspaceArguments {
    worker: Option<String>,
    profile: Option<String>,
    command: String,
    cwd: Option<String>,
    #[serde(default="default_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    async_after_ms: Option<u64>,
}

pub(crate) struct McpJobRequest {
    pub target: String,
    pub kind: McpJobKind,
    pub payload: Map<String,Value>,
    pub timeout_ms: u64,
}

pub(crate) enum McpJobKind {
    Workspace { cwd: Option<String> },
    CheckRun { cwd:Option<String>,tail_lines:usize },
    CodeSearch { cwd:String,query:String,limit:usize,context_lines:usize },
    RepoSnapshot { repo:String,base:Option<String> },
    RepoProfile { repo:String,changed_paths:Vec<String>,refresh:bool },
    FileGlob { cwd:String,pattern:Option<String>,max_results:usize },
    GitDiff { repo:String,base:String,max_diff_bytes:usize },
    Artifact { max_bytes:u64 },
    ImageRead { path:String,max_bytes:u64 },
    FileRead { path:String,max_bytes:u64,start_line:Option<u64>,end_line:Option<u64> },
    CodeOutline { path:String,max_bytes:u64,max_symbols:usize },
    FileMutation { path:String,patch:bool },
    BatchPatch { _edit_count:usize },
    PatchUndo { _checkpoint_id:String },
    PatchHistory,
    Diagnostics { _cwd:Option<String> },
    CodeIntel { _cwd:Option<String> },
    ProcessStart { cwd:Option<String> },
    ProcessStatus { process_id:String },
    ProcessStop { process_id:String },
    ProcessLogs { process_id:String,max_bytes:u64 },
}

impl McpJobKind {

    pub(crate) fn operation(&self) -> &'static str {

        (match self {
            Self::Workspace {..}|Self::CheckRun {..}|Self::CodeSearch {..}|Self::FileGlob {..}|Self::RepoSnapshot {..}|Self::RepoProfile {..}|Self::GitDiff {..} => "workspace.exec",
            Self::Artifact {..}|Self::ImageRead {..}|Self::FileRead {..}|Self::CodeOutline {..} => "artifact.collect",
            Self::FileMutation {..} => "file.write",
            Self::BatchPatch {..} => "file.batch_patch",
            Self::PatchUndo {..} => "file.undo",
            Self::PatchHistory => "file.history",
            Self::Diagnostics {..} => "diagnostics.check",
            Self::CodeIntel {..} => "code_intel.query",
            Self::ProcessStart {..} => "process.start",
            Self::ProcessStatus {..} => "process.status",
            Self::ProcessStop {..} => "process.stop",
            Self::ProcessLogs {..} => "process.logs",
        }) as _
    }

    fn event_type(&self) -> &'static str {

        (match self {
            Self::Workspace {..} => "MCP_WORKSPACE_EXEC",
            Self::CheckRun {..} => "MCP_CHECK_RUN",
            Self::CodeSearch {..} => "MCP_CODE_SEARCH",
            Self::RepoSnapshot {..} => "MCP_REPO_SNAPSHOT",
            Self::RepoProfile {..} => "MCP_REPO_PROFILE",
            Self::FileGlob {..} => "MCP_FILE_GLOB",
            Self::GitDiff {..} => "MCP_GIT_DIFF",
            Self::Artifact {..} => "MCP_ARTIFACT_COLLECT",
            Self::ImageRead {..} => "MCP_IMAGE_READ",
            Self::FileRead {..} => "MCP_FILE_READ",
            Self::CodeOutline {..} => "MCP_CODE_OUTLINE",
            Self::FileMutation {patch:false,..} => "MCP_FILE_WRITE",
            Self::FileMutation {patch:true,..} => "MCP_FILE_PATCH",
            Self::BatchPatch {..} => "MCP_BATCH_PATCH",
            Self::PatchUndo {..} => "MCP_PATCH_UNDO",
            Self::PatchHistory => "MCP_PATCH_HISTORY",
            Self::Diagnostics {..} => "MCP_DIAGNOSTICS",
            Self::CodeIntel {..} => "MCP_CODE_INTEL",
            Self::ProcessStart {..} => "MCP_PROCESS_START",
            Self::ProcessStatus {..} => "MCP_PROCESS_STATUS",
            Self::ProcessStop {..} => "MCP_PROCESS_STOP",
            Self::ProcessLogs {..} => "MCP_PROCESS_LOGS",
        }) as _
    }
}

pub(crate) struct ResolvedTarget {
    pub worker_id: String,
    pub name: String,
    pub profile_id: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct WorkspaceResult {
    pub(crate) exit_code: i64,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration_ms: u64,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
}

pub(crate) async fn verify_terminal(connection: &mut SqliteConnection,auth: &McpToolAuth) -> Result<AuthenticatedPrincipal,ToolFailure> {

    let principal = oauth_resource_service::verify_access_token(
        connection,&auth.token,&auth.resource,DateTime::<Utc>::from(std::time::SystemTime::now()),
    ).await.map_err(|_| ToolFailure("UNAUTHORIZED"))?;
    principal.require_scope(TERMINAL_SCOPE).map_err(|_| ToolFailure("INSUFFICIENT_SCOPE"))?;

    Ok(principal)
}

pub(crate) fn fleet_scope(principal: &AuthenticatedPrincipal) -> Result<WorkerScope<'_>,ToolFailure> {

    // A user-shaped identity without its matching effective owner must not
    // fall back to the unowned admin fleet. Other owned confidential clients
    // remain restricted to their verified effective owner.
    if let Some(user_id) = principal.actor_id.strip_prefix("principal:user:")
        && (principal.owner_user_id.as_deref()!=Some(user_id) || user_id.is_empty()
            || user_id.len()>96 || !user_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)))
    {
        return Err(ToolFailure("INVALID_PRINCIPAL"));
    }

    let scope = match principal.owner_user_id.as_deref() {
        Some(owner) => WorkerScope::Owner(owner),
        None => WorkerScope::Admin,
    };

    Ok(scope)
}

pub(crate) async fn list_terminals(
    connection: &mut SqliteConnection,
    auth: &McpToolAuth,
    reports: &std::collections::HashMap<String,crate::services::worker_protocol::RuntimeReport>,
) -> Result<Value,ToolFailure> {

    let principal = verify_terminal(connection,auth).await?;
    let scope = fleet_scope(&principal)?;
    let workers = worker_repository::list_workers(connection,&scope).await.map_err(|_| ToolFailure("DATABASE_UNAVAILABLE"))?;
    let terminals: Vec<TerminalSummary> = workers.into_iter().map(|worker| {
        let report = reports.get(&worker.id);
        let workspaces = report.and_then(|r| r.workspaces.clone());
        let default_cwd = workspaces.as_ref().and_then(|list| {
            list.iter().find(|w| w.default).or_else(|| list.first()).map(|w| w.path.clone())
        });
        TerminalSummary {
            worker_id:worker.id.clone(),id:worker.id,name:worker.name,enabled:worker.enabled,status:worker.status,
            default_cwd,
            workspaces,
            platform:report.and_then(|r| r.platform.clone()),
            version:report.and_then(|r| r.version.clone()),
        }
    }).collect();
    let result = json!({"terminals":terminals});

    Ok(result)
}

pub(crate) fn validate_workspace(arguments: Map<String,Value>) -> Result<McpJobRequest,ToolFailure> {

    validate_run_as_argument(arguments.get("run_as"))?;
    for field in ["worker","profile","cwd","timeout_ms","async_after_ms"] {
        if arguments.get(field).is_some_and(Value::is_null) {
            return Err(ToolFailure("INVALID_ARGUMENTS"));
        }
    }
    let args: WorkspaceArguments = serde_json::from_value(Value::Object(arguments)).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
    let target = validate_target(args.worker.as_deref(),args.profile.as_deref())?;
    if args.command.trim().is_empty() || args.command.encode_utf16().count()>32000 || args.command.contains('\0') {
        return Err(ToolFailure("INVALID_COMMAND"));
    }

    if !(100..=300000).contains(&args.timeout_ms) {
        return Err(ToolFailure("INVALID_ARGUMENTS"));
    }
    if args.async_after_ms.is_some_and(|ms| ms != 0 && !(1000..=60000).contains(&ms)) {
        return Err(ToolFailure("INVALID_ARGUMENTS"));
    }

    let cwd = match args.cwd {
        Some(cwd) => {
            if cwd.encode_utf16().count()>1000 || cwd.chars().any(|character| character<'\u{20}' || character=='\u{7f}') {
                return Err(ToolFailure("INVALID_CWD"));
            }
            normalize_cwd(cwd.trim())
        }
        None => None,
    };
    let mut payload = json!({"command":args.command,"cwd":cwd,"run_as":null,"timeout_ms":args.timeout_ms,"max_output_bytes":1024*1024});
    if let Some(ms) = args.async_after_ms.filter(|ms| *ms > 0) {
        payload["async_after_ms"] = json!(ms);
    }
    let payload = payload.as_object().ok_or(ToolFailure("INVALID_ARGUMENTS"))?.clone();
    let request = McpJobRequest {target,kind:McpJobKind::Workspace {cwd},payload,timeout_ms:args.timeout_ms};

    Ok(request)
}

#[derive(Deserialize)]
pub(crate) struct TargetArguments {
    pub(crate) worker: Option<String>,
    pub(crate) profile: Option<String>,
}

impl TargetArguments {

    fn validate(&self) -> Result<String,ToolFailure> {

        let target = validate_target(self.worker.as_deref(),self.profile.as_deref())?;

        Ok(target)
    }
}

#[derive(Deserialize)]
struct CheckArguments {
    #[serde(flatten)]
    target: TargetArguments,
    command: String,
    cwd: Option<String>,
    run_as: Option<String>,
    #[serde(default="default_check_timeout")]
    timeout_ms: u64,
    #[serde(default="default_lines")]
    tail_lines: u64,
    #[serde(default)]
    async_after_ms: Option<u64>,
}

#[derive(Deserialize)]
struct RepoProfileArguments {
    #[serde(flatten)]
    target: TargetArguments,
    repo: String,
    #[serde(default)]
    changed_paths: Vec<String>,
    #[serde(default)]
    refresh: bool,
}

#[derive(Deserialize)]
struct BatchEditInput {
    path: String,
    old_text: String,
    new_text: String,
    expected_sha256: Option<String>,
    #[serde(default="default_patch_count")]
    expected_count: usize,
}

#[derive(Deserialize)]
struct BatchPatchArguments {
    #[serde(flatten)]
    target: TargetArguments,
    edits: Vec<BatchEditInput>,
    #[serde(default="default_batch_max_bytes")]
    max_bytes: u64,
    #[serde(default)]
    include_diagnostics: bool,
    #[serde(default)]
    dry_run: bool,
}

fn default_batch_max_bytes() -> u64 {
    MAX_FILE_MUTATION_BYTES
}

#[derive(Deserialize)]
struct PatchUndoArguments {
    #[serde(flatten)]
    target: TargetArguments,
    checkpoint_id: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
struct PatchHistoryArguments {
    #[serde(flatten)]
    target: TargetArguments,
    #[serde(default="default_history_limit")]
    limit: u64,
}

fn default_history_limit() -> u64 {
    20
}

#[derive(Deserialize)]
struct ImageReadArguments {
    #[serde(flatten)]
    target: TargetArguments,
    path: String,
    #[serde(default="default_image_max_bytes")]
    max_bytes: u64,
}

fn default_image_max_bytes() -> u64 {
    2_500_000
}

#[derive(Deserialize)]
struct FileGlobArguments {
    #[serde(flatten)]
    target: TargetArguments,
    cwd: String,
    pattern: Option<String>,
    max_depth: Option<u64>,
    #[serde(default="default_glob_max_results")]
    max_results: u64,
    #[serde(default)]
    hidden: bool,
}

fn default_glob_max_results() -> u64 {
    200
}

#[derive(Deserialize)]
struct CodeOutlineArguments {
    #[serde(flatten)]
    target: TargetArguments,
    path: String,
    #[serde(default="default_outline_max_symbols")]
    max_symbols: u64,
    #[serde(default="default_read_bytes")]
    max_bytes: u64,
}

fn default_outline_max_symbols() -> u64 {
    200
}

#[derive(Deserialize)]
pub(crate) struct ProcessWaitArguments {
    #[serde(flatten)]
    pub(crate) target: TargetArguments,
    pub(crate) process_id: String,
    #[serde(default="default_wait_timeout")]
    pub(crate) timeout_ms: u64,
    pub(crate) until_pattern: Option<String>,
    #[serde(default)]
    pub(crate) cursor: u64,
}

fn default_wait_timeout() -> u64 {
    15000
}

pub(crate) fn validate_process_wait(
    arguments: Map<String, Value>,
) -> Result<(ProcessWaitArguments, Option<regex::Regex>), ToolFailure> {
    let args: ProcessWaitArguments = serde_json::from_value(Value::Object(arguments))
        .map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
    let _ = args.target.validate()?;
    if !valid_process_id(&args.process_id) || !(1000..=30000).contains(&args.timeout_ms) {
        return Err(ToolFailure("INVALID_ARGUMENTS"));
    }
    let regex = if let Some(ref pat) = args.until_pattern {
        if pat.is_empty() || pat.len() > 500 {
            return Err(ToolFailure("INVALID_REGEX"));
        }
        let re = regex::RegexBuilder::new(pat)
            .size_limit(64 * 1024)
            .build()
            .map_err(|_| ToolFailure("INVALID_REGEX"))?;
        Some(re)
    } else {
        None
    };
    Ok((args, regex))
}

#[derive(Deserialize)]
struct DiagnosticsArguments {
    #[serde(flatten)]
    target: TargetArguments,
    cwd: Option<String>,
    paths: Vec<String>,
    #[serde(default)]
    include_warnings: bool,
    #[serde(default="default_diagnostics_timeout")]
    timeout_ms: u64,
}

fn default_diagnostics_timeout() -> u64 {
    10000
}

#[derive(Deserialize)]
struct CodeIntelArguments {
    #[serde(flatten)]
    target: TargetArguments,
    cwd: Option<String>,
    path: String,
    line: u64,
    column: u64,
    action: String,
    #[serde(default="default_diagnostics_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
pub(crate) struct FileReadMultiItem {
    pub(crate) path: String,
    pub(crate) start_line: Option<u64>,
    pub(crate) end_line: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct FileReadMultiArguments {
    #[serde(flatten)]
    pub(crate) target: TargetArguments,
    pub(crate) files: Vec<FileReadMultiItem>,
    #[serde(default="default_file_read_multi_bytes")]
    pub(crate) max_bytes_per_file: u64,
}

fn default_file_read_multi_bytes() -> u64 {
    262144
}

pub(crate) fn validate_file_read_multi(
    arguments: Map<String, Value>,
) -> Result<FileReadMultiArguments, ToolFailure> {
    let args: FileReadMultiArguments = serde_json::from_value(Value::Object(arguments))
        .map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
    let _ = args.target.validate()?;
    if args.files.is_empty() || args.files.len() > 10 || !(1..=1048576).contains(&args.max_bytes_per_file) {
        return Err(ToolFailure("INVALID_ARGUMENTS"));
    }
    for item in &args.files {
        if item.path.trim().is_empty()
            || item.path.encode_utf16().count() > 2000
            || item.path.chars().any(|c| c < '\u{20}' || c == '\u{7f}')
        {
            return Err(ToolFailure("INVALID_ARGUMENTS"));
        }
        if item.start_line.is_some_and(|v| v == 0) || item.end_line.is_some_and(|v| v == 0) {
            return Err(ToolFailure("INVALID_ARGUMENTS"));
        }
        if let (Some(s), Some(e)) = (item.start_line, item.end_line) {
            if s > e {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
        }
    }
    Ok(args)
}

#[derive(Deserialize)]
struct RepoArguments {
    #[serde(flatten)]
    target: TargetArguments,
    repo: String,
    run_as: Option<String>,
    base: Option<String>,
}

#[derive(Deserialize)]
struct DiffArguments {
    #[serde(flatten)]
    target: TargetArguments,
    repo: String,
    run_as: Option<String>,
    base: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default="default_context_lines")]
    context_lines: u64,
    #[serde(default="default_read_bytes")]
    max_diff_bytes: u64,
}

fn default_context_lines() -> u64 {

    5
}

#[derive(Deserialize)]
struct SearchArguments {
    #[serde(flatten)]
    target: TargetArguments,
    cwd: String,
    query: String,
    run_as: Option<String>,
    glob: Option<String>,
    #[serde(default)]
    regex: bool,
    #[serde(default="default_force")]
    case_sensitive: bool,
    #[serde(default)]
    hidden: bool,
    #[serde(default="default_matches")]
    max_results: u64,
    #[serde(default)]
    context_lines: u64,
}

fn default_check_timeout() -> u64 {

    120000
}

fn default_matches() -> u64 {

    50
}

fn validated_cwd(cwd: Option<String>) -> Result<Option<String>,ToolFailure> {

    let normalized = match cwd {
        Some(cwd) => {
            if cwd.encode_utf16().count()>2000 || cwd.chars().any(|character| character<'\u{20}' || character=='\u{7f}') {
                return Err(ToolFailure("INVALID_CWD"));
            }
            normalize_cwd(cwd.trim())
        }
        None => None,
    };

    Ok(normalized)
}

fn validate_git_ref(base: Option<String>) -> Result<Option<String>,ToolFailure> {

    let Some(base) = base else {
        return Ok(None);
    };
    let base = base.trim();
    if base.is_empty() || base.encode_utf16().count()>500 || base.starts_with('-')
        || base.chars().any(|character| character<'\u{20}' || character=='\u{7f}')
    {
        return Err(ToolFailure("INVALID_GIT_REF"));
    }
    let validated = Some(base.to_owned());

    Ok(validated)
}

pub(crate) fn shell_quote(value: &str) -> String {

    let quoted = format!("'{}'",value.replace('\'',"'\"'\"'"));

    quoted
}

#[derive(Deserialize)]
struct ArtifactArguments {
    #[serde(flatten)]
    target: TargetArguments,
    path: String,
    #[serde(default="default_artifact_bytes")]
    max_bytes: u64,
}

#[derive(Deserialize)]
struct FileReadArguments {
    #[serde(flatten)]
    target: TargetArguments,
    path: String,
    run_as: Option<String>,
    #[serde(default="default_read_bytes")]
    max_bytes: u64,
    start_line: Option<u64>,
    end_line: Option<u64>,
}

#[derive(Deserialize)]
struct ProcessStartArguments {
    #[serde(flatten)]
    target: TargetArguments,
    command: String,
    cwd: Option<String>,
    run_as: Option<String>,
}

#[derive(Deserialize)]
struct ProcessStatusArguments {
    #[serde(flatten)]
    target: TargetArguments,
    process_id: String,
    #[serde(default="default_lines")]
    lines: u64,
}

#[derive(Deserialize)]
struct ProcessStopArguments {
    #[serde(flatten)]
    target: TargetArguments,
    process_id: String,
    #[serde(default="default_force")]
    force: bool,
    #[serde(default="default_grace")]
    grace_ms: u64,
    #[serde(default="default_lines")]
    lines: u64,
}

#[derive(Deserialize)]
struct ProcessLogsArguments {
    #[serde(flatten)]
    target: TargetArguments,
    process_id: String,
    #[serde(default)]
    cursor: u64,
    #[serde(default="default_log_bytes")]
    max_bytes: u64,
}

/// validate_direct_job
///
/// @description Construct only fixed baseline Worker operations from typed
/// MCP input. The caller cannot choose arbitrary wire fields or operations.
pub(crate) fn validate_direct_job(name: &str,arguments: Map<String,Value>) -> Result<McpJobRequest,ToolFailure> {

    validate_run_as_argument(arguments.get("run_as"))?;
    for field in ["worker","profile","cwd","run_as","path","process_id","lines","force","grace_ms","cursor","max_bytes","start_line","end_line","timeout_ms","tail_lines","query","glob","regex","case_sensitive","hidden","max_results","repo","base","paths","context_lines","max_diff_bytes"] {
        if arguments.get(field).is_some_and(Value::is_null) {
            return Err(ToolFailure("INVALID_ARGUMENTS"));
        }
    }
    let value = Value::Object(arguments);
    let (target,kind,payload,timeout_ms) = match name {
        "check_run" => {
            let args: CheckArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.command.trim().is_empty() || args.command.encode_utf16().count()>32000 || args.command.contains('\0') {
                return Err(ToolFailure("INVALID_COMMAND"));
            }
            if !(100..=300000).contains(&args.timeout_ms) || !(10..=1000).contains(&args.tail_lines) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            if args.async_after_ms.is_some_and(|ms| ms != 0 && !(1000..=60000).contains(&ms)) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let cwd = validated_cwd(args.cwd)?;
            let mut payload = json!({"command":args.command,"cwd":cwd,"run_as":args.run_as,
                "timeout_ms":args.timeout_ms,"max_output_bytes":2*1024*1024});
            if let Some(ms) = args.async_after_ms.filter(|ms| *ms > 0) {
                payload["async_after_ms"] = json!(ms);
            }
            (target,McpJobKind::CheckRun {cwd,tail_lines:args.tail_lines as usize},payload,args.timeout_ms)
        }
        "git_diff" => {
            let args: DiffArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let repo = validated_cwd(Some(args.repo))?.ok_or(ToolFailure("INVALID_CWD"))?;
            let base = validate_git_ref(args.base)?.unwrap_or_else(|| "HEAD".to_owned());
            if args.paths.len()>100 || args.paths.iter().any(|path| path.is_empty() || path.encode_utf16().count()>2000
                || path.chars().any(|character| character<'\u{20}' || character=='\u{7f}')) {
                return Err(ToolFailure("INVALID_PATH_FILTER"));
            }
            if args.context_lines>50 || !(1024..=2*1024*1024).contains(&args.max_diff_bytes) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }

            let command = crate::services::coding_result_service::diff_command(&base,&args.paths,args.context_lines);
            let payload = json!({"command":command,"cwd":repo,"run_as":args.run_as,"timeout_ms":30000,
                "max_output_bytes":args.max_diff_bytes+512*1024});
            (target,McpJobKind::GitDiff {repo,base,max_diff_bytes:args.max_diff_bytes as usize},payload,30000)
        }
        "repo_snapshot" => {
            let args: RepoArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let repo = validated_cwd(Some(args.repo))?.ok_or(ToolFailure("INVALID_CWD"))?;
            let base = validate_git_ref(args.base)?;
            let command = crate::services::coding_result_service::snapshot_command(base.as_deref());
            let payload = json!({"command":command,"cwd":repo,"run_as":args.run_as,"timeout_ms":30000,"max_output_bytes":512*1024});
            (target,McpJobKind::RepoSnapshot {repo,base},payload,30000)
        }
        "code_search" => {
            let args: SearchArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let cwd = validated_cwd(Some(args.cwd))?.ok_or(ToolFailure("INVALID_CWD"))?;
            if args.query.is_empty() || args.query.encode_utf16().count()>4000 || args.query.contains('\0') {
                return Err(ToolFailure("INVALID_SEARCH_QUERY"));
            }
            if args.glob.as_deref().is_some_and(|glob| glob.is_empty() || glob.encode_utf16().count()>1000
                || glob.chars().any(|character| character<'\u{20}' || character=='\u{7f}')) {
                return Err(ToolFailure("INVALID_SEARCH_GLOB"));
            }
            if !(1..=500).contains(&args.max_results) || args.context_lines > 10 {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }

            let mut flags = vec!["--json".to_owned(),"--line-number".to_owned(),"--no-heading".to_owned(),
                "--max-count".to_owned(),args.max_results.to_string()];
            if args.context_lines > 0 {
                flags.push("-C".to_owned());
                flags.push(args.context_lines.to_string());
            }
            if !args.regex { flags.push("--fixed-strings".to_owned()); }
            if !args.case_sensitive { flags.push("--ignore-case".to_owned()); }
            if args.hidden { flags.push("--hidden".to_owned()); }
            if let Some(glob) = args.glob {
                flags.push("--glob".to_owned());
                flags.push(glob);
            }
            // Treat query and glob only as arguments; never as shell syntax.
            let flags = flags.iter().map(|flag| shell_quote(flag)).collect::<Vec<_>>().join(" ");
            let command = format!("rg {flags} -- {} .",shell_quote(&args.query));
            let payload = json!({"command":command,"cwd":cwd,"run_as":args.run_as,"timeout_ms":30000,"max_output_bytes":2*1024*1024});
            (target,McpJobKind::CodeSearch {cwd,query:args.query,limit:args.max_results as usize,context_lines:args.context_lines as usize},payload,30000)
        }
        "artifact_collect" => {
            let args: ArtifactArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.path.encode_utf16().count()>1000 || args.path.trim().is_empty()
                || args.path.chars().any(|character| character<'\u{20}' || character=='\u{7f}')
                || !(1..=10*1024*1024).contains(&args.max_bytes)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }

            let path = normalize_cwd(args.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
            let kind = McpJobKind::Artifact {max_bytes:args.max_bytes};
            (target,kind,json!({"path":path,"max_bytes":args.max_bytes,"run_as":null}),30000)
        }
        "file_read" => {
            let args: FileReadArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.path.encode_utf16().count()>2000 || args.path.trim().is_empty()
                || args.path.chars().any(|character| character<'\u{20}' || character=='\u{7f}')
                || !(1..=2*1024*1024).contains(&args.max_bytes)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            for line in [args.start_line,args.end_line].into_iter().flatten() {
                if !(1..=9_007_199_254_740_991).contains(&line) {
                    return Err(ToolFailure("INVALID_LINE_RANGE"));
                }
            }

            let path = normalize_cwd(args.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
            let payload = json!({"path":path,"max_bytes":args.max_bytes,"run_as":args.run_as});
            let kind = McpJobKind::FileRead {path,max_bytes:args.max_bytes,start_line:args.start_line,end_line:args.end_line};
            (target,kind,payload,30000)
        }
        "process_start" => {
            let args: ProcessStartArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.command.trim().is_empty() || args.command.encode_utf16().count()>32000 || args.command.contains('\0') {
                return Err(ToolFailure("INVALID_COMMAND"));
            }
            let cwd = match args.cwd {
                Some(cwd) => {
                    if cwd.encode_utf16().count()>2000 || cwd.chars().any(|character| character<'\u{20}' || character=='\u{7f}') {
                        return Err(ToolFailure("INVALID_CWD"));
                    }
                    normalize_cwd(cwd.trim())
                }
                None => None,
            };
            let payload = json!({"command":args.command,"cwd":cwd,"run_as":args.run_as});
            (target,McpJobKind::ProcessStart {cwd},payload,30000)
        }
        "process_status" => {
            let args: ProcessStatusArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if !valid_process_id(&args.process_id) || !(1..=1000).contains(&args.lines) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({"process_id":args.process_id,"lines":args.lines});
            (target,McpJobKind::ProcessStatus {process_id:args.process_id},payload,10000)
        }
        "process_stop" => {
            let args: ProcessStopArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if !valid_process_id(&args.process_id) || !(1..=1000).contains(&args.lines) || !(100..=5000).contains(&args.grace_ms) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({"process_id":args.process_id,"lines":args.lines,"force":args.force,"grace_ms":args.grace_ms});
            let timeout_ms = (args.grace_ms+5000).clamp(10000,30000);
            (target,McpJobKind::ProcessStop {process_id:args.process_id},payload,timeout_ms)
        }
        "process_logs" => {
            let args: ProcessLogsArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if !valid_process_id(&args.process_id) || !(1024..=512*1024).contains(&args.max_bytes)
                || args.cursor>9_007_199_254_740_991
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({"process_id":args.process_id,"cursor":args.cursor,"max_bytes":args.max_bytes});
            (target,McpJobKind::ProcessLogs {process_id:args.process_id,max_bytes:args.max_bytes},payload,10000)
        }
        "batch_patch" => {
            let args: BatchPatchArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_PATCH"))?;
            let target = args.target.validate()?;
            if args.edits.is_empty() || args.edits.len() > 50 || !(1..=MAX_FILE_MUTATION_BYTES).contains(&args.max_bytes) {
                return Err(ToolFailure("INVALID_PATCH"));
            }
            let mut normalized_edits = Vec::with_capacity(args.edits.len());
            for edit in args.edits {
                if edit.path.trim().is_empty() || edit.path.encode_utf16().count() > 2000
                    || edit.path.chars().any(|c| c < '\u{20}' || c == '\u{7f}')
                    || edit.old_text.is_empty()
                    || edit.old_text.encode_utf16().count() > MAX_PATCH_TEXT_UNITS
                    || edit.new_text.encode_utf16().count() > MAX_PATCH_TEXT_UNITS
                    || !(1..=1000).contains(&edit.expected_count)
                {
                    return Err(ToolFailure("INVALID_PATCH"));
                }
                if edit.expected_sha256.as_deref().is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
                    return Err(ToolFailure("INVALID_SHA256"));
                }
                let norm_path = normalize_cwd(edit.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
                normalized_edits.push(json!({
                    "path": norm_path,
                    "old_text": edit.old_text,
                    "new_text": edit.new_text,
                    "expected_sha256": edit.expected_sha256,
                    "expected_count": edit.expected_count,
                }));
            }
            let edit_count = normalized_edits.len();
            let payload = json!({
                "edits": normalized_edits,
                "max_bytes": args.max_bytes,
                "include_diagnostics": args.include_diagnostics,
                "dry_run": args.dry_run,
            });
            (target,McpJobKind::BatchPatch {_edit_count:edit_count},payload,MUTATION_TIMEOUT_MS)
        }
        "patch_undo" => {
            let args: PatchUndoArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let valid_cp = args.checkpoint_id.strip_prefix("brchk-")
                .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            if !valid_cp {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({"checkpoint_id":args.checkpoint_id,"force":args.force});
            (target,McpJobKind::PatchUndo {_checkpoint_id:args.checkpoint_id},payload,MUTATION_TIMEOUT_MS)
        }
        "patch_history" => {
            let args: PatchHistoryArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if !(1..=20).contains(&args.limit) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({"limit":args.limit});
            (target,McpJobKind::PatchHistory,payload,10000)
        }
        "image_read" => {
            let args: ImageReadArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.path.trim().is_empty() || args.path.encode_utf16().count() > 2000
                || args.path.chars().any(|c| c < '\u{20}' || c == '\u{7f}')
                || !(1..=2_500_000).contains(&args.max_bytes)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let norm_path = normalize_cwd(args.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
            let payload = json!({
                "path": norm_path,
                "max_bytes": args.max_bytes,
                "include_base64": true,
            });
            (target,McpJobKind::ImageRead {path:args.path,max_bytes:args.max_bytes},payload,15000)
        }
        "file_glob" => {
            let args: FileGlobArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let cwd = validated_cwd(Some(args.cwd))?.ok_or(ToolFailure("INVALID_CWD"))?;
            if !(1..=1000).contains(&args.max_results)
                || args.max_depth.is_some_and(|d| !(1..=32).contains(&d))
                || args.pattern.as_deref().is_some_and(|p| p.len() > 1000 || p.chars().any(|c| c < '\u{20}' || c == '\u{7f}'))
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let command = crate::services::coding_result_service::glob_command(
                args.pattern.as_deref(),
                args.max_depth,
                args.hidden,
            );
            let payload = json!({"command":command,"cwd":cwd,"run_as":null,"timeout_ms":15000,"max_output_bytes":512*1024});
            (target,McpJobKind::FileGlob {cwd,pattern:args.pattern,max_results:args.max_results as usize},payload,15000)
        }
        "code_outline" => {
            let args: CodeOutlineArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            if args.path.trim().is_empty() || args.path.encode_utf16().count() > 2000
                || args.path.chars().any(|c| c < '\u{20}' || c == '\u{7f}')
                || !(1..=500).contains(&args.max_symbols)
                || !(1..=MAX_FILE_MUTATION_BYTES).contains(&args.max_bytes)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let norm_path = normalize_cwd(args.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
            let payload = json!({"path":norm_path,"max_bytes":args.max_bytes});
            (target,McpJobKind::CodeOutline {path:args.path,max_bytes:args.max_bytes,max_symbols:args.max_symbols as usize},payload,15000)
        }
        "diagnostics" => {
            let args: DiagnosticsArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let cwd = validated_cwd(args.cwd)?;
            if args.paths.is_empty() || args.paths.len() > 25
                || args.paths.iter().any(|p| p.trim().is_empty() || p.encode_utf16().count() > 2000 || p.chars().any(|c| c < '\u{20}' || c == '\u{7f}'))
                || !(500..=30000).contains(&args.timeout_ms)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({
                "cwd": cwd,
                "paths": args.paths,
                "include_warnings": args.include_warnings,
                "timeout_ms": args.timeout_ms,
            });
            (target,McpJobKind::Diagnostics {_cwd:cwd},payload,args.timeout_ms + 5000)
        }
        "code_intel" => {
            let args: CodeIntelArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let cwd = validated_cwd(args.cwd)?;
            if args.path.trim().is_empty()
                || args.path.encode_utf16().count() > 2000
                || args.path.chars().any(|c| c < '\u{20}' || c == '\u{7f}')
                || args.line == 0
                || args.column == 0
                || !matches!(args.action.as_str(), "definition" | "references" | "hover")
                || !(500..=30000).contains(&args.timeout_ms)
            {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            let payload = json!({
                "cwd": cwd,
                "path": args.path,
                "line": args.line,
                "column": args.column,
                "action": args.action,
                "timeout_ms": args.timeout_ms,
            });
            (target,McpJobKind::CodeIntel {_cwd:cwd},payload,args.timeout_ms + 5000)
        }
        "repo_profile" => {
            let args: RepoProfileArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_ARGUMENTS"))?;
            let target = args.target.validate()?;
            let repo = validated_cwd(Some(args.repo))?.ok_or(ToolFailure("INVALID_CWD"))?;
            if args.changed_paths.len() > 100
                || args.changed_paths.iter().any(|p| p.trim().is_empty() || p.encode_utf16().count() > 2000 || p.chars().any(|c| c < '\u{20}' || c == '\u{7f}'))
            {
                return Err(ToolFailure("INVALID_PATH_FILTER"));
            }
            let command = crate::services::coding_result_service::profile_command();
            let payload = json!({"command":command,"cwd":repo,"run_as":null,"timeout_ms":15000,"max_output_bytes":256*1024});
            (target,McpJobKind::RepoProfile {repo,changed_paths:args.changed_paths,refresh:args.refresh},payload,15000)
        }
        _ => return Err(ToolFailure("INVALID_ARGUMENTS")),
    };
    let payload = payload.as_object().ok_or(ToolFailure("INVALID_ARGUMENTS"))?.clone();
    let request = McpJobRequest {target,kind,payload,timeout_ms};

    Ok(request)
}

const MAX_FILE_MUTATION_BYTES: u64 = 2*1024*1024;
const MAX_PATCH_TEXT_UNITS: usize = 1024*1024;
const MUTATION_TIMEOUT_MS: u64 = 30000;
// Reserve space for the Worker result envelope and bounded path metadata.
// Go's JSON encoder also escapes HTML characters and Unicode separators.
const MUTATION_FRAME_RESERVE: usize = 64*1024;

#[derive(Deserialize)]
struct MutationTarget {
    #[serde(flatten)]
    target: TargetArguments,
    path: String,
    run_as: Option<String>,
    expected_sha256: Option<String>,
}

#[derive(Deserialize)]
struct WriteArguments {
    #[serde(flatten)]
    target: MutationTarget,
    content: String,
    #[serde(default)]
    create_dirs: bool,
}

#[derive(Deserialize)]
struct PatchArguments {
    #[serde(flatten)]
    target: MutationTarget,
    old_text: String,
    new_text: String,
    #[serde(default="default_patch_count")]
    expected_count: usize,
    #[serde(default="default_artifact_bytes")]
    max_bytes: u64,
}

enum FileMutationAction {
    Write {content:String,create_dirs:bool},
    Patch {old_text:String,new_text:String,expected_count:usize},
}

pub(crate) struct FileMutationRequest {
    pub target: String,
    path: String,
    run_as: Option<String>,
    expected_sha256: Option<String>,
    max_bytes: u64,
    action: FileMutationAction,
}

pub(crate) struct PreparedFileMutation {
    sha256: String,
    size: usize,
    before_sha256: Option<String>,
    replacements: Option<usize>,
    created_dirs: bool,
}

/// validate_file_mutation
///
/// @description Accept only the captured file tool fields, with bounded text
/// and exact UTF-16 schema limits as well as UTF-8 byte limits.
pub(crate) fn validate_file_mutation(name:&str,arguments:Map<String,Value>) -> Result<FileMutationRequest,ToolFailure> {

    validate_run_as_argument(arguments.get("run_as"))?;
    for field in ["worker","profile","path","run_as","expected_sha256","content","create_dirs",
        "old_text","new_text","expected_count","max_bytes"] {
        if arguments.get(field).is_some_and(Value::is_null) {
            return Err(ToolFailure("INVALID_ARGUMENTS"));
        }
    }
    let value = Value::Object(arguments);
    let (input,action,max_bytes) = match name {
        "file_write" => {
            let args:WriteArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_FILE_CONTENT"))?;
            if args.content.len()>MAX_FILE_MUTATION_BYTES as usize {
                return Err(ToolFailure("FILE_TOO_LARGE"));
            }
            (args.target,FileMutationAction::Write {content:args.content,create_dirs:args.create_dirs},MAX_FILE_MUTATION_BYTES)
        }
        "file_patch" => {
            let args:PatchArguments = serde_json::from_value(value).map_err(|_| ToolFailure("INVALID_PATCH"))?;
            if args.old_text.is_empty() || args.old_text.encode_utf16().count()>MAX_PATCH_TEXT_UNITS
                || args.new_text.encode_utf16().count()>MAX_PATCH_TEXT_UNITS
                || !(1..=1000).contains(&args.expected_count) {
                return Err(ToolFailure("INVALID_PATCH"));
            }
            if !(1..=MAX_FILE_MUTATION_BYTES).contains(&args.max_bytes) {
                return Err(ToolFailure("INVALID_ARGUMENTS"));
            }
            (args.target,FileMutationAction::Patch {old_text:args.old_text,new_text:args.new_text,expected_count:args.expected_count},args.max_bytes)
        }
        _ => return Err(ToolFailure("INVALID_ARGUMENTS")),
    };
    let target = input.target.validate()?;
    if input.path.encode_utf16().count()>2000 || input.path.trim().is_empty()
        || input.path.chars().any(|character| character<'\u{20}' || character=='\u{7f}') {
        return Err(ToolFailure("INVALID_ARTIFACT_PATH"));
    }
    if input.expected_sha256.as_deref().is_some_and(|hash| hash.len()!=64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return Err(ToolFailure("INVALID_SHA256"));
    }
    let path = normalize_cwd(input.path.trim()).ok_or(ToolFailure("INVALID_ARTIFACT_PATH"))?;
    let request = FileMutationRequest {target,path,run_as:input.run_as,expected_sha256:input.expected_sha256,max_bytes,action};

    Ok(request)
}

impl FileMutationRequest {

    /// write_kind
    ///
    /// @description Logical audit event and fixed Worker write operation.
    pub(crate) fn write_kind(&self) -> McpJobKind {

        McpJobKind::FileMutation {path:self.path.clone(),patch:matches!(self.action,FileMutationAction::Patch {..})}
    }

    pub(crate) fn needs_pre_read(&self) -> bool {

        self.expected_sha256.is_some() || matches!(self.action,FileMutationAction::Patch {..})
    }

    pub(crate) fn read_request(&self) -> McpJobRequest {

        let payload = Map::from_iter([
            ("path".to_owned(),json!(self.path)),
            ("run_as".to_owned(),json!(self.run_as)),
            ("max_bytes".to_owned(),json!(self.max_bytes)),
        ]);
        McpJobRequest {target:self.target.clone(),kind:McpJobKind::Artifact {max_bytes:self.max_bytes},payload,timeout_ms:MUTATION_TIMEOUT_MS}
    }

    /// prepare_write
    ///
    /// @description Advisory expected-hash validation, not an atomic CAS.
    /// Check the entire patch expansion before allocating it or dispatching.
    pub(crate) fn prepare_write(&self,current:Option<Value>) -> Result<(McpJobRequest,PreparedFileMutation),ToolFailure> {

        let artifact = current.map(|value| validate_artifact(value,self.max_bytes)).transpose()?;
        if let Some(artifact) = artifact.as_ref()
            && artifact.path!=self.path {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
        if let Some(expected) = self.expected_sha256.as_deref() {
            let actual = artifact.as_ref().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
            if !actual.sha256.eq_ignore_ascii_case(expected) {
                return Err(ToolFailure("FILE_CHANGED"));
            }
        }
        let (content,created_dirs,replacements) = match &self.action {
            FileMutationAction::Write {content,create_dirs} => (content.clone(),*create_dirs,None),
            FileMutationAction::Patch {old_text,new_text,expected_count} => {
                let artifact = artifact.as_ref().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
                if !artifact.is_text {
                    return Err(ToolFailure("BINARY_FILE_UNSUPPORTED"));
                }
                let source = artifact.text.as_deref().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
                // Go JSON may replace malformed UTF-8; never patch a lossy
                // representation or trust a reported hash that contradicts it.
                if source.len() as u64!=artifact.size || !hash_text(source).eq_ignore_ascii_case(&artifact.sha256) {
                    return Err(ToolFailure("WORKER_INVALID_RESULT"));
                }
                let count = source.matches(old_text.as_str()).count();
                if count!=*expected_count {
                    return Err(ToolFailure("PATCH_CONTEXT_MISMATCH"));
                }
                let unchanged_bytes = source.len()-old_text.len()*count;
                let output_bytes = unchanged_bytes+new_text.len()*count;
                if output_bytes>self.max_bytes as usize {
                    return Err(ToolFailure("FILE_TOO_LARGE"));
                }
                (source.replace(old_text.as_str(),new_text.as_str()),false,Some(count))
            }
        };
        // A byte-valid patch can still expand beyond the serialized WSS
        // envelope. Refuse before write, including Go's readback encoding.
        if go_json_string_bytes(&content)>super::worker_protocol::MAX_MESSAGE_BYTES-MUTATION_FRAME_RESERVE {
            return Err(ToolFailure("FILE_TOO_LARGE"));
        }
        let sha256 = hash_text(&content);
        let size = content.len();
        let before_sha256 = artifact.map(|value| value.sha256);
        let payload = Map::from_iter([
            ("path".to_owned(),json!(self.path)),
            ("content".to_owned(),json!(content)),
            ("create_dirs".to_owned(),json!(created_dirs)),
            ("run_as".to_owned(),json!(self.run_as)),
        ]);
        let job = McpJobRequest {target:self.target.clone(),kind:self.write_kind(),payload,timeout_ms:MUTATION_TIMEOUT_MS};
        let prepared = PreparedFileMutation {sha256,size,before_sha256,replacements,created_dirs};
        let result = (job,prepared);

        Ok(result)
    }

    /// readback_result
    ///
    /// @description Return only baseline metadata after verifying the
    /// observed bytes match the intended write. Never retry a mutation.
    pub(crate) fn readback_result(&self,prepared:&PreparedFileMutation,written:Value,profile:&str) -> Result<Value,ToolFailure> {

        let artifact = validate_artifact(written,self.max_bytes)?;
        if artifact.path!=self.path || artifact.size!=prepared.size as u64
            || !artifact.sha256.eq_ignore_ascii_case(&prepared.sha256)
            || artifact.text.as_deref().is_some_and(|text| text.len() as u64!=artifact.size || !hash_text(text).eq_ignore_ascii_case(&artifact.sha256)) {
            return Err(ToolFailure("FILE_MUTATION_READBACK_MISMATCH"));
        }
        let response = match prepared.replacements {
            Some(count) => json!({"success":true,"profile":profile,"path":self.path,"replacements":count,
                "before_sha256":prepared.before_sha256,"after_sha256":artifact.sha256,"size":artifact.size}),
            None => json!({"success":true,"profile":profile,"path":self.path,"real_path":artifact.real_path,
                "size":artifact.size,"sha256":artifact.sha256,"created_dirs":prepared.created_dirs}),
        };

        Ok(response)
    }
}

fn default_patch_count() -> usize {

    1
}

fn hash_text(text:&str) -> String {

    let hash = ring::digest::digest(&ring::digest::SHA256,text.as_bytes());
    hex::encode(hash.as_ref())
}

fn go_json_string_bytes(text:&str) -> usize {

    text.chars().map(|character| match character {
        '"'|'\\'|'\n'|'\r'|'\t'|'\u{8}'|'\u{c}' => 2,
        '<'|'>'|'&'|'\u{2028}'|'\u{2029}'|'\u{0}'..='\u{1f}' => 6,
        _ => character.len_utf8(),
    }).sum::<usize>()+2
}

fn validate_target(worker: Option<&str>,profile: Option<&str>) -> Result<String,ToolFailure> {

    let target = match (worker.map(str::trim),profile.map(str::trim)) {
        (Some(worker),None) if valid_worker_uuid(worker) => worker,
        (None,Some(profile)) if !profile.is_empty() && profile.encode_utf16().count()<=100 => profile,
        _ => return Err(ToolFailure("INVALID_EXECUTION_TARGET")),
    };

    Ok(target.to_owned())
}

fn valid_process_id(id: &str) -> bool {

    id.strip_prefix("brproc-").is_some_and(|suffix| suffix.len()==16
        && suffix.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

/// validate_run_as_argument
///
/// @description Reject account-switching requests before dispatch. Keep the
/// legacy username validation error, but never silently ignore a supplied user.
fn validate_run_as_argument(value: Option<&Value>) -> Result<(),ToolFailure> {

    let Some(value) = value else {
        return Ok(());
    };
    let name = value.as_str().ok_or(ToolFailure("INVALID_ARGUMENTS"))?;
    if !valid_local_user(name) {
        return Err(ToolFailure("INVALID_RUN_AS"));
    }

    Err(ToolFailure("WORKER_RUN_AS_UNSUPPORTED"))
}

fn valid_local_user(name: &str) -> bool {

    !name.is_empty() && name.len()<=64
        && (name.as_bytes()[0].is_ascii_alphabetic() || name.starts_with('_'))
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn default_artifact_bytes() -> u64 {

    2*1024*1024
}

fn default_read_bytes() -> u64 {

    512*1024
}

fn default_lines() -> u64 {

    200
}

fn default_force() -> bool {

    true
}

fn default_grace() -> u64 {

    1000
}

fn default_log_bytes() -> u64 {

    64*1024
}

/// Code Mode never falls back from a Worker UUID to a mutable profile alias.
pub(crate) async fn resolve_mcp_target(
    connection:&mut SqliteConnection,scope:&WorkerScope<'_>,target:&str,auth:&McpToolAuth,
)->Result<ResolvedTarget,ToolFailure> {
    if !auth.strict_worker {
        return resolve_target(connection,scope,target).await;
    }
    let worker=worker_repository::find_worker_by_id(connection,scope,target).await
        .map_err(|_|ToolFailure("DATABASE_UNAVAILABLE"))?.ok_or(ToolFailure("PROFILE_NOT_FOUND"))?;
    if !worker.enabled {return Err(ToolFailure("WORKER_DISABLED"));}
    check_execution_mode(scope,&worker.execution_mode)?;
    Ok(ResolvedTarget {worker_id:worker.id,name:worker.name,profile_id:None})
}

pub(crate) async fn resolve_target(
    connection: &mut SqliteConnection,scope: &WorkerScope<'_>,target: &str,
) -> Result<ResolvedTarget,ToolFailure> {

    if direct_worker_uuid(target)
        && let Some(worker) = worker_repository::find_worker_by_id(connection,scope,target).await.map_err(|_| ToolFailure("DATABASE_UNAVAILABLE"))?
    {
        if !worker.enabled {
            return Err(ToolFailure("WORKER_DISABLED"));
        }

        check_execution_mode(scope,&worker.execution_mode)?;
        let resolved = ResolvedTarget {worker_id:worker.id,name:worker.name,profile_id:None};

        return Ok(resolved);
    }

    let profiles = worker_repository::list_profiles(connection,scope).await.map_err(|_| ToolFailure("DATABASE_UNAVAILABLE"))?;
    let mut matches = profiles.into_iter().filter(|profile| profile.name.to_lowercase()==target.to_lowercase());
    let profile = matches.next().ok_or(ToolFailure("PROFILE_NOT_FOUND"))?;
    if matches.next().is_some() {
        return Err(ToolFailure("PROFILE_NOT_FOUND"));
    }
    if !profile.enabled {
        return Err(ToolFailure("PROFILE_DISABLED"));
    }
    check_execution_mode(scope,&profile.execution_mode)?;
    let resolved = ResolvedTarget {worker_id:profile.worker_id,name:profile.name,profile_id:Some(profile.id)};

    Ok(resolved)
}

pub(crate) fn workspace_result(target: &ResolvedTarget,cwd: Option<String>,result: Value) -> Result<Value,ToolFailure> {

    if result.get("detached").and_then(Value::as_bool) == Some(true) {
        let mut response = result;
        response["success"] = json!(true);
        response["profile"] = json!(target.name);
        response["cwd"] = json!(cwd);
        response["hint"] = json!("Command exceeded async_after_ms and moved to background. Use process_status, process_logs, or process_stop with process_id.");
        return Ok(response);
    }
    let result: WorkspaceResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
    let response = json!({
        "success":true,"profile":target.name,"exit_code":result.exit_code,
        "stdout":result.stdout,"stderr":result.stderr,"duration_ms":result.duration_ms,
        "cwd":cwd,"stdout_truncated":result.stdout_truncated,"stderr_truncated":result.stderr_truncated,
    });

    Ok(response)
}

#[derive(Deserialize,Serialize)]
struct ArtifactResult {
    path: String,
    real_path: String,
    size: u64,
    mime_type: String,
    sha256: String,
    is_text: bool,
    text: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    base64: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    width: Option<u32>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    height: Option<u32>,
}

#[derive(Deserialize,Serialize)]
struct ProcessStartResult {
    process_id: String,
    pid: u64,
    state: String,
    started_at: String,
}

#[derive(Deserialize,Serialize)]
struct ProcessStatusResult {
    process_id: String,
    pid: u64,
    state: String,
    exit_code: Option<i64>,
    signal: Option<String>,
    started_at: String,
    exited_at: Option<String>,
    output_tail: String,
    output_tail_truncated: bool,
    log_limit_reached: bool,
}

#[derive(Deserialize,Serialize)]
struct ProcessStopResult {
    #[serde(flatten)]
    status: ProcessStatusResult,
    forced: bool,
}

#[derive(Deserialize,Serialize)]
struct ProcessLogsResult {
    process_id: String,
    cursor: u64,
    next_cursor: u64,
    text: String,
    eof: bool,
    truncated: bool,
    #[serde(skip_serializing_if="Option::is_none")]
    log_limit_reached: Option<bool>,
}

pub(crate) fn job_result(kind: &McpJobKind,target: &ResolvedTarget,result: Value) -> Result<Value,ToolFailure> {

    let mut response = match kind {
        McpJobKind::Workspace {cwd} => return workspace_result(target,cwd.clone(),result),
        McpJobKind::CheckRun {cwd,tail_lines} => {
            if result.get("detached").and_then(Value::as_bool) == Some(true) {
                let mut response = result;
                response["cwd"] = json!(cwd);
                response["hint"] = json!("Check exceeded async_after_ms and moved to background. Use process_status, process_logs, or process_stop with process_id.");
                response
            } else {
                let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
                crate::services::coding_result_service::check_result(result,cwd,*tail_lines)?
            }
        }
        McpJobKind::GitDiff {repo,base,max_diff_bytes} => {
            let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::diff_result(result,repo,base,*max_diff_bytes)?
        }
        McpJobKind::RepoSnapshot {repo,base} => {
            let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::snapshot_result(result,repo,base)?
        }
        McpJobKind::RepoProfile {repo,changed_paths,refresh} => {
            let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::profile_result(result,&target.worker_id,repo,changed_paths,*refresh)?
        }
        McpJobKind::FileGlob {cwd,pattern,max_results} => {
            let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::glob_result(result,cwd,pattern.as_deref(),*max_results)?
        }
        McpJobKind::CodeSearch {cwd,query,limit,context_lines} => {
            let result = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::search_result(result,cwd,query,*limit,*context_lines)?
        }
        McpJobKind::BatchPatch {..} | McpJobKind::PatchUndo {..} | McpJobKind::PatchHistory | McpJobKind::Diagnostics {..} | McpJobKind::CodeIntel {..} => {
            result
        }
        McpJobKind::Artifact {max_bytes} => {
            let artifact = validate_artifact(result,*max_bytes)?;
            let mut response = serde_json::to_value(artifact).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            response["success"] = json!(true);
            response
        }
        McpJobKind::ImageRead {path,max_bytes} => {
            let artifact = validate_artifact(result,*max_bytes)?;
            let Some(b64) = artifact.base64.filter(|s| !s.is_empty()) else {
                return Err(ToolFailure("UNSUPPORTED_IMAGE_TYPE"));
            };
            if !artifact.mime_type.starts_with("image/") {
                return Err(ToolFailure("UNSUPPORTED_IMAGE_TYPE"));
            }
            json!({
                "path": path,
                "real_path": artifact.real_path,
                "mime_type": artifact.mime_type,
                "size": artifact.size,
                "sha256": artifact.sha256,
                "width": artifact.width,
                "height": artifact.height,
                "__mcp_image_base64": b64,
            })
        }
        McpJobKind::CodeOutline {path,max_bytes,max_symbols} => {
            let artifact = validate_artifact(result,*max_bytes)?;
            if !artifact.is_text {
                return Err(ToolFailure("BINARY_FILE_UNSUPPORTED"));
            }
            let text = artifact.text.as_deref().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
            crate::services::coding_result_service::outline_result(
                path,
                &artifact.real_path,
                &artifact.sha256,
                text,
                *max_symbols,
            )
        }
        McpJobKind::FileRead {path,max_bytes,start_line,end_line} => {
            let artifact = validate_artifact(result,*max_bytes)?;
            if !artifact.is_text {
                return Err(ToolFailure("BINARY_FILE_UNSUPPORTED"));
            }
            let text = artifact.text.as_deref().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
            let total_lines = text.split('\n').count() as u64;
            let start = start_line.unwrap_or(1);
            let end = end_line.unwrap_or(total_lines);
            if end<start {
                return Err(ToolFailure("INVALID_LINE_RANGE"));
            }
            let first = (start-1).min(total_lines) as usize;
            let last = end.min(total_lines) as usize;
            let mut selected = String::new();
            for (index,row) in text.split('\n').skip(first).take(last-first).enumerate() {
                if index!=0 {
                    selected.push('\n');
                }
                selected.push_str(row);
            }
            json!({"path":path,"real_path":artifact.real_path,"sha256":artifact.sha256,"size":artifact.size,
                "total_lines":total_lines,"start_line":start,"end_line":last,"text":selected,
                "truncated":start>1 || end<total_lines})
        }
        McpJobKind::FileMutation {path,..} => {
            if result["path"].as_str()!=Some(path.as_str()) {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
            json!({"path":path})
        }
        McpJobKind::ProcessStart {cwd} => {
            let process: ProcessStartResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            if !valid_process_id(&process.process_id) || process.pid==0 || process.state!="RUNNING" {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
            let mut response = serde_json::to_value(process).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            response["cwd"] = json!(cwd);
            response["success"] = json!(true);
            response
        }
        McpJobKind::ProcessStatus {process_id} => {
            let status: ProcessStatusResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            validate_process_status(&status,process_id)?;
            serde_json::to_value(status).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?
        }
        McpJobKind::ProcessStop {process_id} => {
            let stopped: ProcessStopResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            validate_process_status(&stopped.status,process_id)?;
            let mut response = serde_json::to_value(stopped).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            response["success"] = json!(true);
            response
        }
        McpJobKind::ProcessLogs {process_id,max_bytes} => {
            let logs: ProcessLogsResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
            if logs.process_id!=*process_id || logs.next_cursor<logs.cursor || logs.next_cursor-logs.cursor>*max_bytes {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
            serde_json::to_value(logs).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?
        }
    };
    response["profile"] = json!(target.name);

    Ok(response)
}

fn validate_artifact(result: Value,max_bytes:u64) -> Result<ArtifactResult,ToolFailure> {

    let artifact: ArtifactResult = serde_json::from_value(result).map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
    if artifact.size>max_bytes || artifact.sha256.len()!=64
        || !artifact.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        || artifact.is_text!=artifact.text.is_some()
        || artifact.path.is_empty() || artifact.real_path.is_empty()
    {
        return Err(ToolFailure("WORKER_INVALID_RESULT"));
    }
    Ok(artifact)
}

fn validate_process_status(status: &ProcessStatusResult,process_id: &str) -> Result<(),ToolFailure> {

    if status.process_id!=process_id || status.pid==0 || !matches!(status.state.as_str(),"RUNNING"|"EXITED") {
        return Err(ToolFailure("WORKER_INVALID_RESULT"));
    }

    Ok(())
}

pub(crate) async fn audit_job(
    connection: &mut SqliteConnection,principal: &AuthenticatedPrincipal,target: &ResolvedTarget,
    kind: &McpJobKind,result: &Result<Value,ToolFailure>,
) {

    use crate::repositories::terminal_audit_repository::{self,TerminalAudit};
    let profile_name = if target.profile_id.is_none() {
        format!("{} (worker:{})",target.name,target.worker_id)
    } else {
        target.name.clone()
    };
    let detail = match result {
        Ok(value) => match kind {
            McpJobKind::Workspace {..} => {
                if value["detached"]==true {
                    format!("DETACHED_{}",value["process_id"].as_str().unwrap_or("UNKNOWN"))
                } else {
                    let exit = value["exit_code"].as_i64().unwrap_or(-1);
                    if exit==0 { "EXEC_OK".to_owned() } else { format!("EXEC_EXIT_{exit}") }
                }
            }
            McpJobKind::CheckRun {..} => value["status"].as_str().unwrap_or("UNKNOWN").to_owned(),
            McpJobKind::CodeSearch {..} => format!("MATCHES_{}",value["match_count"].as_u64().unwrap_or(0)),
            McpJobKind::RepoSnapshot {..} => if value["dirty"]==true {"DIRTY".to_owned()} else {"CLEAN".to_owned()},
            McpJobKind::RepoProfile {..} => if value["cached"]==true {"CACHED".to_owned()} else {"FRESH".to_owned()},
            McpJobKind::FileGlob {..} => format!("FILES_{}",value["returned"].as_u64().unwrap_or(0)),
            McpJobKind::GitDiff {..} => format!("FILES_{}",value["file_count"].as_u64().unwrap_or(0)),
            McpJobKind::Artifact {..} => "ARTIFACT_COLLECTED".to_owned(),
            McpJobKind::ImageRead {..} => "IMAGE_READ".to_owned(),
            McpJobKind::FileRead {..} => "FILE_READ".to_owned(),
            McpJobKind::CodeOutline {..} => format!("SYMBOLS_{}",value["symbol_count"].as_u64().unwrap_or(0)),
            McpJobKind::FileMutation {patch:false,..} => "FILE_WRITTEN".to_owned(),
            McpJobKind::FileMutation {patch:true,..} => format!("PATCHED_{}",value["replacements"].as_u64().unwrap_or(0)),
            McpJobKind::BatchPatch {..} => format!("BATCH_PATCHED_{}",value["files_modified"].as_u64().unwrap_or(0)),
            McpJobKind::PatchUndo {..} => format!("UNDONE_{}",value["restored_files"].as_array().map_or(0,Vec::len)),
            McpJobKind::PatchHistory => format!("HISTORY_{}",value["count"].as_u64().unwrap_or(0)),
            McpJobKind::Diagnostics {..} => format!("DIAGS_{}",value["diagnostics"].as_array().map_or(0,Vec::len)),
            McpJobKind::CodeIntel {..} => format!("INTEL_{}",value["locations"].as_array().map_or(0,Vec::len)),
            McpJobKind::ProcessStart {..} => value["process_id"].as_str().unwrap_or("UNKNOWN").to_owned(),
            McpJobKind::ProcessStatus {..} => value["state"].as_str().unwrap_or("UNKNOWN").to_owned(),
            McpJobKind::ProcessStop {..} => if value["forced"]==true { "FORCED".to_owned() } else { "GRACEFUL".to_owned() },
            McpJobKind::ProcessLogs {..} => if value["eof"]==true { "EOF".to_owned() } else { "MORE".to_owned() },
        },
        Err(error) => error.code().to_owned(),
    };
    let id = uuid::Uuid::new_v4().to_string();
    let created_at = DateTime::<Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let audit = TerminalAudit {
        id:&id,profile_id:target.profile_id.as_deref(),profile_name:&profile_name,
        actor_id:Some(&principal.actor_id),event_type:kind.event_type(),
        outcome:if result.is_ok() {"SUCCESS"} else {"FAILED"},
        detail_code:Some(&detail),created_at:&created_at,
    };
    // Baseline terminal audit is best effort; full MCP audit is separate.
    let _ = terminal_audit_repository::log(connection,&audit).await;
}

fn check_execution_mode(scope: &WorkerScope<'_>,mode: &str) -> Result<(),ToolFailure> {

    if matches!(scope,WorkerScope::Owner(_)) && mode!="personal" {
        return Err(ToolFailure("HOSTED_EXECUTION_DISABLED"));
    }

    Ok(())
}

fn valid_worker_uuid(value: &str) -> bool {

    if value.len()!=36 {
        return false;
    }

    let Ok(id) = uuid::Uuid::parse_str(value) else {
        return false;
    };
    id.is_nil() || id.is_max()
        || (id.get_variant()==uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num()))
}

fn direct_worker_uuid(value: &str) -> bool {

    value.len()==36 && uuid::Uuid::parse_str(value).is_ok_and(|id|
        id.get_variant()==uuid::Variant::RFC4122 && (1..=5).contains(&id.get_version_num())
    )
}

fn default_timeout() -> u64 {

    30000
}

fn normalize_cwd(cwd: &str) -> Option<String> {

    if cwd.is_empty() {
        return None;
    }
    let absolute = cwd.starts_with('/');
    let trailing_slash = cwd.ends_with('/');
    let mut parts = Vec::new();
    for part in cwd.split('/') {
        match part {
            ""|"." => {}
            ".." if parts.last().is_some_and(|last| *last!="..") => { parts.pop(); }
            ".." if absolute => {}
            _ => parts.push(part),
        }
    }

    let mut normalized = if absolute { format!("/{}",parts.join("/")) } else { parts.join("/") };
    if normalized.is_empty() {
        normalized.push('.');
    }
    if trailing_slash && !normalized.ends_with('/') {
        normalized.push('/');
    }

    Some(normalized)
}
