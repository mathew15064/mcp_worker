use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_UPTIME_SECONDS: u64 = 315360000;
const ALLOWED_PLATFORMS: [&str; 8] = [
    "linux/amd64", "linux/arm64", "linux/386", "linux/arm",
    "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64",
];
const ALLOWED_CAPABILITIES: [&str; 16] = [
    "tmux.inspect", "tmux.send", "tmux.read", "tmux.interrupt",
    "shell.inspect", "shell.send", "shell.read", "shell.interrupt", "shell.attach",
    "workspace.exec", "artifact.collect", "file.write", "process.start",
    "process.status", "process.logs", "process.stop",
];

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
        runtime: HeartbeatRuntime,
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
}

#[derive(Clone, Serialize, Debug, PartialEq, Eq)]
pub struct RuntimeReport {
    pub version: Option<String>,
    pub commit: Option<String>,
    pub platform: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub update_check_supported: bool,
    pub reported_at: String,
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

    let report = RuntimeReport {
        version, commit, platform, uptime_seconds, update_check_supported,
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
    capabilities.retain(|capability| authorized.contains(capability));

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
