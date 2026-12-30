//! Strict synthetic dispatch policy. No remote authority or capability advertisement.
use crate::protocol::{
    MAX_ARTIFACT, MAX_COMMAND_BYTES, MAX_FILE_WRITE, MAX_STREAM_BYTES, ServerMessage,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{collections::BTreeSet, path::PathBuf};

pub const MAX_JOB_FRAME: usize = crate::protocol::MAX_MESSAGE_BYTES;
pub const MAX_JOB_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Operation {
    WorkspaceExec,
    ProcessStart,
    ProcessStatus,
    ProcessLogs,
    ProcessStop,
    FileWrite,
    FileBatchPatch,
    FileUndo,
    FileHistory,
    DiagnosticsCheck,
    CodeIntelQuery,
    ArtifactCollect,
    ShellInspect,
    ShellSend,
    ShellRead,
    ShellInterrupt,
    ShellAttach,
    TmuxInspect,
    TmuxSend,
    TmuxRead,
    TmuxInterrupt,
}

impl Operation {
    pub fn parse(operation: &str) -> Option<Self> {
        match operation {
            "workspace.exec" => Some(Self::WorkspaceExec),
            "process.start" => Some(Self::ProcessStart),
            "process.status" => Some(Self::ProcessStatus),
            "process.logs" => Some(Self::ProcessLogs),
            "process.stop" => Some(Self::ProcessStop),
            "file.write" => Some(Self::FileWrite),
            "file.batch_patch" => Some(Self::FileBatchPatch),
            "file.undo" => Some(Self::FileUndo),
            "file.history" => Some(Self::FileHistory),
            "diagnostics.check" => Some(Self::DiagnosticsCheck),
            "code_intel.query" => Some(Self::CodeIntelQuery),
            "artifact.collect" => Some(Self::ArtifactCollect),
            "shell.inspect" => Some(Self::ShellInspect),
            "shell.send" => Some(Self::ShellSend),
            "shell.read" => Some(Self::ShellRead),
            "shell.interrupt" => Some(Self::ShellInterrupt),
            "shell.attach" => Some(Self::ShellAttach),
            "tmux.inspect" => Some(Self::TmuxInspect),
            "tmux.send" => Some(Self::TmuxSend),
            "tmux.read" => Some(Self::TmuxRead),
            "tmux.interrupt" => Some(Self::TmuxInterrupt),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    NotConfirmed,
    StaleGeneration,
    Closed,
    Busy,
    MemoryEmergency,
    DuplicateJob,
    InvalidEnvelope,
    UnsupportedOperation,
    CapabilityDenied,
    ShellDisabled,
    RunAsUnsupported,
    InvalidPayload,
    FileTooLarge,
    JobTimeout,
    ClockReversed,
}

impl Rejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotConfirmed => "WORKER_CONNECTION_UNCONFIRMED",
            Self::StaleGeneration => "STALE_CONNECTION_GENERATION",
            Self::Closed => "WORKER_SHUTTING_DOWN",
            Self::Busy => "WORKER_BUSY",
            Self::MemoryEmergency => "WORKER_MEMORY_EMERGENCY",
            Self::DuplicateJob => "WORKER_DUPLICATE_JOB",
            Self::InvalidEnvelope => "WORKER_PROTOCOL_INVALID",
            Self::UnsupportedOperation => "WORKER_OPERATION_UNSUPPORTED",
            Self::CapabilityDenied => "WORKER_CAPABILITY_DENIED",
            Self::ShellDisabled => "WORKER_SHELL_DISABLED",
            Self::RunAsUnsupported => "WORKER_RUN_AS_UNSUPPORTED",
            Self::InvalidPayload => "INVALID_PAYLOAD",
            Self::FileTooLarge => "FILE_TOO_LARGE",
            Self::JobTimeout => "WORKER_JOB_TIMEOUT",
            Self::ClockReversed => "WORKER_CLOCK_REVERSED",
        }
    }
}

pub struct Policy {
    allowed: BTreeSet<Operation>,
    allow_shell: bool,
    max_job_ms: u64,
}

impl Policy {
    /// Grants come from the trusted local fixture harness, never the job payload
    /// or heartbeat. This is not a production principal-authentication API.
    pub fn new(
        allowed: impl IntoIterator<Item = Operation>,
        allow_shell: bool,
        max_job_ms: u64,
    ) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
            allow_shell,
            max_job_ms: if max_job_ms == 0 {
                300_000
            } else {
                max_job_ms.clamp(1000, 300_000)
            },
        }
    }

    pub(crate) fn authorize(&self, operation: Operation) -> Result<(), Rejection> {
        if !self.allowed.contains(&operation) {
            return Err(Rejection::CapabilityDenied);
        }
        if !self.allow_shell
            && matches!(
                operation,
                Operation::WorkspaceExec
                    | Operation::ProcessStart
                    | Operation::ShellInspect
                    | Operation::ShellSend
                    | Operation::ShellRead
                    | Operation::ShellInterrupt
                    | Operation::ShellAttach
                    | Operation::TmuxInspect
                    | Operation::TmuxSend
                    | Operation::TmuxRead
                    | Operation::TmuxInterrupt
            )
        {
            return Err(Rejection::ShellDisabled);
        }
        Ok(())
    }

    pub(crate) fn validate(&self, message: ServerMessage) -> Result<Job, Rejection> {
        let ServerMessage::Job {
            job_id,
            operation,
            payload,
            timeout_ms,
        } = message
        else {
            return Err(Rejection::InvalidEnvelope);
        };
        if job_id.is_empty()
            || job_id.len() > MAX_JOB_ID_BYTES
            || job_id.chars().any(char::is_control)
        {
            return Err(Rejection::InvalidEnvelope);
        }
        let operation = Operation::parse(&operation).ok_or(Rejection::UnsupportedOperation)?;
        self.authorize(operation)?;
        if payload
            .get("run_as")
            .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
        {
            return Err(Rejection::RunAsUnsupported);
        }
        let timeout_ms = timeout_ms.clamp(100, self.max_job_ms);
        let action = match operation {
            Operation::WorkspaceExec | Operation::ProcessStart => {
                let payload: StartPayload = decode(payload)?;
                // Both legacy and Rust gateways send null for an omitted CWD.
                let cwd = payload.cwd.as_deref().unwrap_or_default();
                if payload.command.trim().is_empty()
                    || payload.command.len() > MAX_COMMAND_BYTES
                    || payload.command.contains('\0')
                    || cwd.len() > 4096
                    || cwd.contains('\0')
                {
                    return Err(Rejection::InvalidPayload);
                }
                let cwd = if cwd.is_empty() { "." } else { cwd };
                let max_output_bytes = payload
                    .max_output_bytes
                    .unwrap_or(1024 * 1024)
                    .clamp(1, MAX_STREAM_BYTES as i64)
                    as usize;
                let execution_ms = payload
                    .timeout_ms
                    .unwrap_or(30_000)
                    .clamp(100, self.max_job_ms as i64) as u64;
                let async_after_ms = if operation == Operation::WorkspaceExec {
                    payload
                        .async_after_ms
                        .filter(|ms| *ms > 0)
                        .map(|ms| (ms as u64).clamp(1_000, 60_000))
                } else {
                    None
                };
                Action::Start {
                    managed: operation == Operation::ProcessStart,
                    command: payload.command,
                    cwd: PathBuf::from(cwd),
                    timeout_ms: timeout_ms.min(execution_ms),
                    max_output_bytes,
                    async_after_ms,
                }
            }
            Operation::ProcessStatus => {
                let payload: StatusPayload = decode(payload)?;
                validate_process_id(&payload.process_id)?;
                Action::Status {
                    process_id: payload.process_id,
                    lines: payload.lines.unwrap_or(200).clamp(1, 1000) as usize,
                }
            }
            Operation::ProcessLogs => {
                let payload: LogsPayload = decode(payload)?;
                validate_process_id(&payload.process_id)?;
                Action::Logs {
                    process_id: payload.process_id,
                    cursor: payload.cursor.unwrap_or(0).max(0),
                    max_bytes: payload.max_bytes.unwrap_or(64 * 1024).clamp(1, 512 * 1024),
                }
            }
            Operation::ProcessStop => {
                let payload: StopPayload = decode(payload)?;
                validate_process_id(&payload.process_id)?;
                Action::Stop {
                    process_id: payload.process_id,
                    grace_ms: payload.grace_ms.unwrap_or(1000).clamp(0, 30_000) as u64,
                    force: payload.force.unwrap_or(true),
                    lines: payload.lines.unwrap_or(200).clamp(1, 1000) as usize,
                }
            }
            Operation::FileWrite => {
                let payload: WritePayload = decode(payload)?;
                validate_path(&payload.path)?;
                if payload.content.len() > MAX_FILE_WRITE {
                    return Err(Rejection::FileTooLarge);
                }
                Action::Write {
                    path: PathBuf::from(payload.path),
                    content: payload.content,
                    create_dirs: payload.create_dirs,
                }
            }
            Operation::FileBatchPatch => {
                let payload: BatchPatchPayload = decode(payload)?;
                if payload.edits.is_empty() || payload.edits.len() > 50 {
                    return Err(Rejection::InvalidPayload);
                }
                for edit in &payload.edits {
                    validate_path(&edit.path)?;
                    if edit.old_text.is_empty()
                        || edit.old_text.len() > MAX_FILE_WRITE
                        || edit.new_text.len() > MAX_FILE_WRITE
                        || edit.expected_count == 0
                        || edit.expected_count > 1000
                    {
                        return Err(Rejection::InvalidPayload);
                    }
                }
                let max_bytes = payload
                    .max_bytes
                    .unwrap_or(MAX_FILE_WRITE as i64)
                    .clamp(1, MAX_FILE_WRITE as i64) as usize;
                Action::BatchPatch {
                    edits: payload.edits,
                    max_bytes,
                    include_diagnostics: payload.include_diagnostics.unwrap_or(false),
                    dry_run: payload.dry_run.unwrap_or(false),
                }
            }
            Operation::FileUndo => {
                let payload: UndoPayload = decode(payload)?;
                if payload.checkpoint_id.is_empty() || payload.checkpoint_id.len() > 64 {
                    return Err(Rejection::InvalidPayload);
                }
                Action::Undo {
                    checkpoint_id: payload.checkpoint_id,
                    force: payload.force.unwrap_or(false),
                }
            }
            Operation::FileHistory => {
                let payload: HistoryPayload = decode(payload)?;
                Action::History {
                    limit: payload.limit.unwrap_or(20).clamp(1, 20) as usize,
                }
            }
            Operation::DiagnosticsCheck => {
                let payload: DiagnosticsPayload = decode(payload)?;
                let cwd = payload.cwd.as_deref().unwrap_or(".");
                if cwd.len() > 4096 || cwd.contains('\0') {
                    return Err(Rejection::InvalidPayload);
                }
                if payload.paths.is_empty() || payload.paths.len() > 25 {
                    return Err(Rejection::InvalidPayload);
                }
                for path in &payload.paths {
                    validate_path(path)?;
                }
                Action::Diagnostics {
                    cwd: PathBuf::from(if cwd.is_empty() { "." } else { cwd }),
                    paths: payload.paths.into_iter().map(PathBuf::from).collect(),
                    include_warnings: payload.include_warnings.unwrap_or(false),
                    timeout_ms: payload.timeout_ms.unwrap_or(10_000).clamp(500, 30_000) as u64,
                }
            }
            Operation::CodeIntelQuery => {
                let payload: CodeIntelPayload = decode(payload)?;
                let cwd = payload.cwd.as_deref().unwrap_or(".");
                if cwd.len() > 4096 || cwd.contains('\0') {
                    return Err(Rejection::InvalidPayload);
                }
                validate_path(&payload.path)?;
                if !matches!(payload.action.as_str(), "definition" | "references" | "hover")
                    || payload.line == 0
                    || payload.column == 0
                {
                    return Err(Rejection::InvalidPayload);
                }
                Action::CodeIntel {
                    cwd: PathBuf::from(if cwd.is_empty() { "." } else { cwd }),
                    path: PathBuf::from(payload.path),
                    line: payload.line,
                    column: payload.column,
                    action: payload.action,
                    timeout_ms: payload.timeout_ms.unwrap_or(10_000).clamp(500, 30_000) as u64,
                }
            }
            Operation::ArtifactCollect => {
                let payload: ArtifactPayload = decode(payload)?;
                validate_path(&payload.path)?;
                Action::Collect {
                    path: PathBuf::from(payload.path),
                    max_bytes: payload
                        .max_bytes
                        .unwrap_or(2 * 1024 * 1024)
                        .clamp(1, MAX_ARTIFACT as i64) as usize,
                    include_base64: payload.include_base64.unwrap_or(false),
                }
            }
            Operation::ShellInspect
            | Operation::ShellSend
            | Operation::ShellRead
            | Operation::ShellInterrupt => {
                let payload: TerminalPayload = decode(payload)?;
                validate_terminal(
                    &payload.session_key,
                    &payload.text,
                    operation == Operation::ShellSend,
                )?;
                Action::Terminal {
                    operation,
                    key: payload.session_key,
                    text: payload.text,
                    submit: payload.submit.unwrap_or(true),
                    lines: payload.lines.unwrap_or(200).clamp(1, 10000) as usize,
                }
            }
            Operation::TmuxInspect
            | Operation::TmuxSend
            | Operation::TmuxRead
            | Operation::TmuxInterrupt => {
                let payload: TmuxPayload = decode(payload)?;
                validate_terminal(
                    &payload.tmux_session,
                    &payload.text,
                    operation == Operation::TmuxSend,
                )?;
                crate::tmux::validate_session(&payload.tmux_session)
                    .map_err(|_| Rejection::InvalidPayload)?;
                Action::Terminal {
                    operation,
                    key: payload.tmux_session,
                    text: payload.text,
                    submit: payload.submit.unwrap_or(true),
                    lines: payload.lines.unwrap_or(200).clamp(1, 10000) as usize,
                }
            }
            Operation::ShellAttach => return Err(Rejection::InvalidEnvelope),
        };
        Ok(Job {
            id: job_id,
            timeout_ms,
            action,
        })
    }
}

fn decode<T: serde::de::DeserializeOwned>(mut payload: Map<String, Value>) -> Result<T, Rejection> {
    payload.remove("run_as");
    serde_json::from_value(Value::Object(payload)).map_err(|_| Rejection::InvalidPayload)
}

fn validate_process_id(id: &str) -> Result<(), Rejection> {
    if id.strip_prefix("brproc-").is_some_and(|suffix| {
        suffix.len() == 16
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        Ok(())
    } else {
        Err(Rejection::InvalidPayload)
    }
}

fn validate_path(path: &str) -> Result<(), Rejection> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Rejection::InvalidPayload);
    }
    Ok(())
}
fn validate_terminal(key: &str, text: &str, send: bool) -> Result<(), Rejection> {
    if key.trim() != key
        || key.is_empty()
        || key.len() > 200
        || key.chars().any(char::is_control)
        || text.len() > 64 * 1024
        || (send && text.is_empty())
    {
        return Err(Rejection::InvalidPayload);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopPayload {
    process_id: String,
    grace_ms: Option<i64>,
    force: Option<bool>,
    lines: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WritePayload {
    path: String,
    content: String,
    #[serde(default)]
    create_dirs: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactPayload {
    path: String,
    max_bytes: Option<i64>,
    #[serde(default)]
    include_base64: Option<bool>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalPayload {
    session_key: String,
    #[serde(default)]
    text: String,
    submit: Option<bool>,
    lines: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TmuxPayload {
    tmux_session: String,
    #[serde(default)]
    text: String,
    submit: Option<bool>,
    lines: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartPayload {
    command: String,
    cwd: Option<String>,
    timeout_ms: Option<i64>,
    max_output_bytes: Option<i64>,
    #[serde(default)]
    async_after_ms: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchPatchPayload {
    edits: Vec<BatchEditPayload>,
    max_bytes: Option<i64>,
    include_diagnostics: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BatchEditPayload {
    pub path: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default = "default_batch_count")]
    pub expected_count: usize,
}
fn default_batch_count() -> usize {
    1
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UndoPayload {
    checkpoint_id: String,
    force: Option<bool>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryPayload {
    #[serde(default)]
    limit: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticsPayload {
    cwd: Option<String>,
    paths: Vec<String>,
    include_warnings: Option<bool>,
    timeout_ms: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeIntelPayload {
    cwd: Option<String>,
    path: String,
    line: u64,
    column: u64,
    action: String,
    timeout_ms: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusPayload {
    process_id: String,
    lines: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogsPayload {
    process_id: String,
    cursor: Option<i64>,
    max_bytes: Option<i64>,
}

pub(crate) struct Job {
    pub id: String,
    pub timeout_ms: u64,
    pub action: Action,
}

pub(crate) enum Action {
    Stop {
        process_id: String,
        grace_ms: u64,
        force: bool,
        lines: usize,
    },
    Write {
        path: PathBuf,
        content: String,
        create_dirs: bool,
    },
    BatchPatch {
        edits: Vec<BatchEditPayload>,
        max_bytes: usize,
        include_diagnostics: bool,
        dry_run: bool,
    },
    Undo {
        checkpoint_id: String,
        force: bool,
    },
    History {
        limit: usize,
    },
    Diagnostics {
        cwd: PathBuf,
        paths: Vec<PathBuf>,
        include_warnings: bool,
        timeout_ms: u64,
    },
    CodeIntel {
        cwd: PathBuf,
        path: PathBuf,
        line: u64,
        column: u64,
        action: String,
        timeout_ms: u64,
    },
    Collect {
        path: PathBuf,
        max_bytes: usize,
        include_base64: bool,
    },
    Terminal {
        operation: Operation,
        key: String,
        text: String,
        submit: bool,
        lines: usize,
    },
    Start {
        managed: bool,
        command: String,
        cwd: PathBuf,
        timeout_ms: u64,
        max_output_bytes: usize,
        async_after_ms: Option<u64>,
    },
    Status {
        process_id: String,
        lines: usize,
    },
    Logs {
        process_id: String,
        cursor: i64,
        max_bytes: i64,
    },
}

#[cfg(test)]
mod portable_tests {
    use super::*;
    use serde_json::json;

    fn request(payload: Value) -> ServerMessage {
        ServerMessage::Job {
            job_id: "synthetic-job".into(),
            operation: "workspace.exec".into(),
            payload: payload.as_object().unwrap().clone(),
            timeout_ms: 5000,
        }
    }

    #[cfg(windows)]
    #[test]
    fn workspace_dispatch_to_local_windows_executor() {
        use crate::{resource::Cancellation, windows_process::execute_workspace};
        use std::time::Duration;
        let policy = Policy::new([Operation::WorkspaceExec], true, 10000);
        let job = policy.validate(request(json!({
            "command":"[Console]::Write('fixture-out'); [Console]::Error.Write('fixture-err'); exit 7",
            "cwd":null,
            "timeout_ms":5000,
            "max_output_bytes":128
        }))).expect("authorized fixture request");
        let Action::Start {
            managed,
            command,
            cwd,
            timeout_ms,
            max_output_bytes,
        } = job.action
        else {
            panic!("unexpected action");
        };
        assert!(!managed);
        assert_eq!(cwd, PathBuf::from("."));
        // Fixture only: the caller supplies its trusted directory, not a remote path.
        let executable = std::env::current_exe().unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        let root = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(executable.parent().unwrap())
            .unwrap();
        let trusted_cwd = crate::windows_files::PinnedCwd::beneath(&root, &cwd).unwrap();
        let result = execute_workspace(
            &command,
            trusted_cwd.path(),
            Duration::from_millis(timeout_ms),
            max_output_bytes,
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(result.exit_code, 7);
        assert_eq!(result.stdout, "fixture-out");
        assert_eq!(result.stderr, "fixture-err");
        assert!(!result.stdout_truncated && !result.stderr_truncated);
    }

    #[test]
    fn authorization_and_limits_are_platform_independent() {
        let payload =
            json!({"command":"fixture","cwd":null,"timeout_ms":9000,"max_output_bytes":9999999});
        let denied = Policy::new([], true, 3000);
        assert_eq!(
            denied.validate(request(payload.clone())).err(),
            Some(Rejection::CapabilityDenied)
        );
        let disabled = Policy::new([Operation::WorkspaceExec], false, 3000);
        assert_eq!(
            disabled.validate(request(payload.clone())).err(),
            Some(Rejection::ShellDisabled)
        );
        let policy = Policy::new([Operation::WorkspaceExec], true, 3000);
        let mut elevated = payload.clone();
        elevated["run_as"] = json!("other-user");
        assert_eq!(
            policy.validate(request(elevated)).err(),
            Some(Rejection::RunAsUnsupported)
        );
        let mut malformed = payload.clone();
        malformed["unknown"] = json!(true);
        assert_eq!(
            policy.validate(request(malformed)).err(),
            Some(Rejection::InvalidPayload)
        );
        let job = policy
            .validate(request(payload))
            .expect("validated synthetic job");
        assert_eq!(job.id, "synthetic-job");
        assert_eq!(job.timeout_ms, 3000);
        match job.action {
            Action::Start {
                managed,
                command,
                cwd,
                timeout_ms,
                max_output_bytes,
                ..
            } => {
                assert!(!managed);
                assert_eq!(command, "fixture");
                assert_eq!(cwd, PathBuf::from("."));
                assert_eq!(timeout_ms, 3000);
                assert_eq!(max_output_bytes, MAX_STREAM_BYTES);
            }
            _ => panic!("unexpected action"),
        }
    }
}
