use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_UPTIME_SECONDS: u64 = 315360000;
const ALLOWED_PLATFORMS: [&str; 8] = [
    "linux/amd64", "linux/arm64", "linux/386", "linux/arm",
    "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64",
];
const ALLOWED_CAPABILITIES: [&str; 21] = [
    "tmux.inspect", "tmux.send", "tmux.read", "tmux.interrupt",
    "shell.inspect", "shell.send", "shell.read", "shell.interrupt", "shell.attach",
    "workspace.exec", "artifact.collect", "file.write", "file.batch_patch", "file.undo",
    "file.history", "diagnostics.check", "code_intel.query", "process.start", "process.status", "process.logs", "process.stop",
];

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WorkspaceHint {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutboundMessage {
    Connected { worker_id: String, server_time: String },
    HeartbeatAck { server_time: String },
    Job {
        job_id: String,
        operation: String,
        payload: Map<String, Value>,
        timeout_ms: u64,
    },
    StreamOpen { stream_id: String, operation: String, payload: Map<String, Value> },
    StreamInput { stream_id: String, data: String },
    StreamResize { stream_id: String, cols: u32, rows: u32 },
    StreamClose { stream_id: String },
}

#[derive(Deserialize)]
pub struct WorkerError {
    pub code: Option<String>,
    pub message: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InboundMessage {
    Heartbeat {
        #[serde(default)]
        capabilities: Value,
        #[serde(flatten)]
        runtime: Box<HeartbeatRuntime>,
    },
    Result {
        job_id: String,
        ok: bool,
        #[serde(default)]
        result: Value,
        error: Option<WorkerError>,
    },
    StreamState { stream_id: String, state: Option<String> },
    StreamOutput { stream_id: String, data: String },
    StreamError { stream_id: String, error: Option<WorkerError> },
    StreamClosed { stream_id: String, reason: Option<String> },
    ResourceAlert {
        code: Option<String>,
        severity: Option<String>,
        phase: Option<String>,
        worker_name: Option<String>,
        memory_used_percent: Option<f64>,
        memory_total_bytes: Option<u64>,
        memory_available_bytes: Option<u64>,
        threshold_percent: Option<f64>,
        resume_percent: Option<f64>,
        stopped: Option<Map<String, Value>>,
    },
    #[serde(other)]
    Unknown,
}

// Individual metadata fields are untrusted, optional self-reports. A malformed
// field must not suppress otherwise valid metadata or widen authorization.
#[derive(Deserialize)]
pub struct HeartbeatRuntime {
    #[serde(default)]
    version: Value,
    #[serde(default)]
    commit: Value,
    #[serde(default)]
    platform: Value,
    #[serde(default)]
    uptime_seconds: Value,
    #[serde(default)]
    update_check_protocol: Value,
    #[serde(default)]
    process_id: Value,
    #[serde(default)]
    executable_sha256: Value,
    #[serde(default)]
    pair_maintenance: Value,
    /// Stable per-machine identifier reported by newer Workers (SHA-256 of
    /// machine-id + hostname). Optional: older Workers omit it.
    #[serde(default)]
    host_id: Value,
    /// Optional workspace/project directory hints reported by newer Workers.
    #[serde(default)]
    workspaces: Value,
}

#[derive(Clone,Serialize,Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct PairMaintenance {
    pub transaction_id:String,
    pub phase:String,
    pub journal_sha256:Option<String>,
    pub recovery_sha256:Option<String>,
    pub acceptance_sha256:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub approval_sha256:Option<String>,
}
impl PairMaintenance {
    fn valid(&self)->bool {
        let hex=|v:&str,n|v.len()==n && v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        let digest=|v:&Option<String>|v.as_deref().is_some_and(|v|hex(v,64));
        hex(&self.transaction_id,32) && match self.phase.as_str() {
            "blocked"=>self.journal_sha256.is_none()&&self.recovery_sha256.is_none()&&self.acceptance_sha256.is_none()&&self.approval_sha256.is_none(),
            "accepted"=>digest(&self.journal_sha256)&&digest(&self.recovery_sha256)&&digest(&self.acceptance_sha256)&&self.approval_sha256.is_none(),
            "rolled_back"=>digest(&self.journal_sha256)&&digest(&self.recovery_sha256)&&self.acceptance_sha256.is_none()&&self.approval_sha256.is_none(),
            "preparation_aborted"=>self.journal_sha256.is_none()&&digest(&self.recovery_sha256)&&self.acceptance_sha256.is_none()&&digest(&self.approval_sha256),
            _=>false,
        }
    }
}

#[derive(Clone, Serialize, Debug, PartialEq, Eq)]
pub struct RuntimeReport {
    pub version: Option<String>,
    pub commit: Option<String>,
    pub platform: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub update_check_supported: bool,
    pub reported_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_maintenance: Option<PairMaintenance>,
    /// Grouping hint only: never authorization or proof of authenticity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspaces: Option<Vec<WorkspaceHint>>,
}

#[derive(Debug)]
pub enum ProtocolError {
    MessageTooLarge,
    InvalidEnvelope(serde_json::Error),
}

/// decode_message
///
/// @description Decode one bounded Worker message. Unknown tags are ignored
/// by callers; malformed known messages never become successful results.
pub fn decode_message(bytes: &[u8]) -> Result<InboundMessage, ProtocolError> {

    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge);
    }

    let message = serde_json::from_slice(bytes).map_err(ProtocolError::InvalidEnvelope)?;

    Ok(message)
}

/// encode_message
///
/// @description Keep original snake_case wire fields and enforce the same
/// byte ceiling on messages sent to the Worker.
pub fn encode_message(message: &OutboundMessage) -> Result<Vec<u8>, ProtocolError> {

    let bytes = serde_json::to_vec(message).map_err(ProtocolError::InvalidEnvelope)?;

    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge);
    }

    Ok(bytes)
}

/// runtime_report
///
/// @description Preserve bounded backward-compatible runtime observations.
/// These fields are not release verification or authorization.
pub fn runtime_report(runtime: &HeartbeatRuntime, now: DateTime<Utc>) -> Option<RuntimeReport> {

    let version = runtime.version.as_str().filter(|version| valid_version(version)).map(str::to_owned);
    let commit = runtime.commit.as_str().filter(|commit| {
        commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }).map(str::to_owned);
    let platform = runtime.platform.as_str().filter(|platform| ALLOWED_PLATFORMS.contains(platform)).map(str::to_owned);

    if version.is_none() && commit.is_none() && platform.is_none() {
        return None;
    }

    let uptime_seconds = runtime.uptime_seconds.as_f64().filter(|uptime| {
        *uptime >= 0.0 && *uptime <= MAX_UPTIME_SECONDS as f64 && uptime.fract() == 0.0
    }).map(|uptime| uptime as u64);
    let update_check_supported = version.is_some() && commit.is_some()
        && runtime.update_check_protocol.as_f64() == Some(1.0);

    let process_id = runtime.process_id.as_u64().and_then(|pid| u32::try_from(pid).ok()).filter(|pid| *pid != 0);
    let executable_sha256 = runtime.executable_sha256.as_str().filter(|hash| {
        hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }).map(str::to_owned);
    // An incomplete tuple is not reconnect evidence. Legacy reports remain valid.
    let (process_id, executable_sha256) = match (process_id, executable_sha256) {
        (Some(pid), Some(hash)) => (Some(pid), Some(hash)),
        _ => (None, None),
    };
    let pair_maintenance=serde_json::from_value::<PairMaintenance>(runtime.pair_maintenance.clone()).ok().filter(PairMaintenance::valid);
    // host_id is a grouping hint only: bounded hex digest, never a credential.
    let host_id = runtime.host_id.as_str()
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned);
    let workspaces = serde_json::from_value::<Vec<WorkspaceHint>>(runtime.workspaces.clone())
        .ok()
        .map(|items| {
            items.into_iter()
                .filter(|w| !w.name.trim().is_empty() && w.name.len() <= 100
                    && !w.path.trim().is_empty() && w.path.len() <= 1000 && !w.path.contains('\0'))
                .take(16)
                .collect::<Vec<_>>()
        })
        .filter(|items| !items.is_empty());
    let report = RuntimeReport {
        pair_maintenance,
        version, commit, platform, uptime_seconds, update_check_supported,
        process_id, executable_sha256, connection_id: None, host_id, workspaces,
        reported_at: now.to_rfc3339_opts(SecondsFormat::Millis, true),
    };

    Some(report)
}

/// normalize_capabilities
///
/// @description Filter and deduplicate the baseline operation allowlist.
pub fn normalize_capabilities(requested: &[Value]) -> Vec<String> {

    let mut capabilities = Vec::new();
    for item in requested {
        let Some(capability) = item.as_str() else {
            continue;
        };

        if ALLOWED_CAPABILITIES.contains(&capability) && !capabilities.iter().any(|value| value == capability) {
            capabilities.push(capability.to_owned());
        }
    }

    capabilities.sort();

    capabilities
}

/// available_capabilities
///
/// @description Heartbeats can narrow the originally authorized capabilities,
/// never add permission. Missing/malformed advertisements leave them unchanged.
pub fn available_capabilities(
    authorized: &[String],
    current: &[String],
    advertised: &Value,
) -> Vec<String> {

    let Some(advertised) = advertised.as_array() else {
        let capabilities = current.to_vec();
        return capabilities;
    };

    let mut capabilities = normalize_capabilities(advertised);
    let has_file_rw = authorized.iter().any(|c| c == "file.write")
        && authorized.iter().any(|c| c == "artifact.collect");
    let has_exec = authorized.iter().any(|c| c == "workspace.exec");
    capabilities.retain(|capability| {
        authorized.contains(capability)
            || (has_file_rw && matches!(capability.as_str(), "file.batch_patch" | "file.undo" | "file.history"))
            || (has_exec && matches!(capability.as_str(), "diagnostics.check" | "code_intel.query"))
    });

    capabilities
}

fn valid_version(version: &str) -> bool {

    if version.len() > 64 {
        return false;
    }

    let mut count = 0;
    for segment in version.split('.') {
        if segment.is_empty() || (segment.len() > 1 && segment.starts_with('0'))
            || !segment.bytes().all(|byte| byte.is_ascii_digit())
        {
            return false;
        }

        count += 1;
    }

    count == 3
}
