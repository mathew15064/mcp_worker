use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const HEARTBEAT_INTERVAL_MS: u64 = 20_000;
pub const HANDSHAKE_TIMEOUT_MS: u64 = 12_000;
pub const MAX_CONCURRENT_JOBS: usize = 32;
pub const MAX_COMMAND_BYTES: usize = 32_000;
// Worst-case JSON escaping: six bytes per input byte, two streams.
// Leave envelope space below the 4 MiB wire ceiling.
pub const MAX_STREAM_BYTES: usize = 320 * 1024;
pub const MAX_FILE_WRITE: usize = 2 * 1024 * 1024;
pub const MAX_ARTIFACT: usize = 10 * 1024 * 1024;

fn default_job_timeout() -> u64 {
    u64::MAX
}

fn default_cols() -> u32 {
    80
}
fn default_rows() -> u32 {
    24
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Connected {
        worker_id: String,
        server_time: String,
    },
    HeartbeatAck {
        server_time: String,
    },
    Job {
        job_id: String,
        operation: String,
        payload: Map<String, Value>,
        #[serde(default = "default_job_timeout")]
        timeout_ms: u64,
    },
    StreamOpen {
        stream_id: String,
        operation: String,
        payload: Map<String, Value>,
    },
    StreamInput {
        stream_id: String,
        data: String,
    },
    StreamResize {
        stream_id: String,
        #[serde(default = "default_cols")]
        cols: u32,
        #[serde(default = "default_rows")]
        rows: u32,
    },
    StreamClose {
        stream_id: String,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct WorkspaceHint {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
}

/// Load optional workspace hints from `<home>/workspaces.json` (kept separate
/// from `config.json` so the config fingerprint never changes).
pub fn load_workspaces(home: &std::path::Path) -> Option<Vec<WorkspaceHint>> {
    let bytes = std::fs::read(home.join("workspaces.json")).ok()?;
    if bytes.len() > 32 * 1024 {
        return None;
    }
    let items: Vec<WorkspaceHint> = serde_json::from_slice(&bytes).ok()?;
    let valid: Vec<WorkspaceHint> = items
        .into_iter()
        .filter(|w| {
            !w.name.trim().is_empty()
                && w.name.len() <= 100
                && !w.path.trim().is_empty()
                && w.path.len() <= 1000
                && !w.path.contains('\0')
        })
        .take(16)
        .collect();
    if valid.is_empty() {
        None
    } else {
        Some(valid)
    }
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
pub struct WorkerError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerMessage {
    Heartbeat {
        at: String,
        runtime: String,
        version: String,
        commit: String,
        platform: String,
        uptime_seconds: u64,
        update_check_protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_id: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pair_maintenance: Option<serde_json::Value>,
        /// Stable per-machine identifier: SHA-256 of machine-id + hostname.
        /// Reported so the gateway can group the Workers that share a host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspaces: Option<Vec<WorkspaceHint>>,
        capabilities: Vec<String>,
    },
    Result {
        job_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WorkerError>,
    },
    StreamState {
        stream_id: String,
        state: String,
    },
    StreamOutput {
        stream_id: String,
        data: String,
    },
    StreamError {
        stream_id: String,
        error: WorkerError,
    },
    StreamClosed {
        stream_id: String,
        reason: String,
    },
    ResourceAlert {
        code: String,
        severity: String,
        phase: String,
        worker_id: String,
        worker_name: String,
        memory_used_percent: f64,
        memory_total_bytes: u64,
        memory_available_bytes: u64,
        threshold_percent: f64,
        stopped: Map<String, Value>,
        at: String,
    },
}

#[derive(Debug)]
pub enum ProtocolError {
    MessageTooLarge,
    InvalidResult,
    InvalidEnvelope(serde_json::Error),
}

pub fn decode_server(bytes: &[u8]) -> Result<ServerMessage, ProtocolError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge);
    }
    serde_json::from_slice(bytes).map_err(ProtocolError::InvalidEnvelope)
}

pub fn encode_worker(message: &WorkerMessage) -> Result<Vec<u8>, ProtocolError> {
    // The Go worker emits exactly one result or error, consistent with ok.
    if let WorkerMessage::Result {
        ok, result, error, ..
    } = message
    {
        let valid = if *ok {
            result.is_some() && error.is_none()
        } else {
            result.is_none() && error.is_some()
        };
        if !valid {
            return Err(ProtocolError::InvalidResult);
        }
    }
    let mut output = BoundedMessage {
        bytes: Vec::new(),
        overflow: false,
    };
    if let Err(error) = serde_json::to_writer(&mut output, message) {
        return Err(if output.overflow {
            ProtocolError::MessageTooLarge
        } else {
            ProtocolError::InvalidEnvelope(error)
        });
    }
    Ok(output.bytes)
}

struct BoundedMessage {
    bytes: Vec<u8>,
    overflow: bool,
}
impl std::io::Write for BoundedMessage {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_MESSAGE_BYTES - self.bytes.len() {
            self.overflow = true;
            return Err(std::io::Error::other("message too large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// host_id — stable identifier for the machine this Worker runs on.
///
/// SHA-256 of `/etc/machine-id` (or the D-Bus fallback) plus the hostname.
/// Both are stable across reboots and across Worker restarts; the digest
/// keeps raw machine identity off the wire. Returns None when neither source
/// is readable — the gateway then falls back to name-based grouping.
pub fn host_id() -> Option<String> {
    let machine = std::fs::read_to_string("/etc/machine-id")
        .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty());
    let host = hostname();
    let mut material = String::new();
    if let Some(machine) = &machine {
        material.push_str(machine);
    }
    if let Some(host) = &host {
        material.push('|');
        material.push_str(host);
    }
    if material.is_empty() {
        return None;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, material.as_bytes());
    Some(digest.as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(unix)]
fn hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: buffer is a valid writable array of the length we pass.
    let rc = unsafe { libc::gethostname(buffer.as_mut_ptr() as *mut libc::c_char, buffer.len()) };
    if rc != 0 {
        return None;
    }
    let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(buffer.len());
    let text = String::from_utf8_lossy(&buffer[..end]).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

#[cfg(not(unix))]
fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok().filter(|name| !name.is_empty())
}
