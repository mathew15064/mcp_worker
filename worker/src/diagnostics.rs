//! Warm LSP-style diagnostics daemon pool (TypeScript/JavaScript via tsserver).
//! Keeps up to 2 tsserver processes warm per Worker with idle reaping and soft RAM limits
//! well below the Worker's 98% emergency memory threshold.
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    files::Roots,
    resource::{Cancellation, MemorySnapshot},
};

const MAX_WARM_SESSIONS: usize = 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const SOFT_RAM_MIN_AVAIL_BYTES: u64 = 512 * 1024 * 1024;
const SOFT_RAM_EVICT_PERCENT: u64 = 88;
const MAX_DIAGNOSTICS: usize = 50;
const MAX_DIAGNOSTIC_PATHS: usize = 25;

#[derive(Clone, Debug, Serialize)]
pub struct DiagnosticItem {
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub severity: String,
    pub code: Option<i64>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiagnosticsResult {
    pub available: bool,
    pub engine: String,
    pub project_root: Option<String>,
    pub warm: bool,
    pub duration_ms: u64,
    pub error_count: usize,
    pub warning_count: usize,
    pub truncated: bool,
    pub diagnostics: Vec<DiagnosticItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

struct TsServerSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_seq: u64,
    last_used: Instant,
}

impl TsServerSession {
    fn spawn(project_root: &Path, tsserver_js: &Path) -> io::Result<Self> {
        let mut child = Command::new("node")
            .arg("--max-old-space-size=512")
            .arg(tsserver_js)
            .arg("--disableAutomaticTypingAcquisition")
            .current_dir(project_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("tsserver stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("tsserver stdout unavailable"))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_seq: 1,
            last_used: Instant::now(),
        })
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn send_request(&mut self, command: &str, arguments: Value) -> io::Result<u64> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let msg = json!({
            "seq": seq,
            "type": "request",
            "command": command,
            "arguments": arguments,
        });
        let line = serde_json::to_string(&msg).map_err(io::Error::other)?;
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.write_all(b"\n")?;
        self.stdin.flush()?;
        self.last_used = Instant::now();
        Ok(seq)
    }

    fn read_response(&mut self, expected_seq: u64, deadline: Instant) -> io::Result<Value> {
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DIAGNOSTICS_TIMEOUT",
                ));
            }
            let message = read_tsserver_message(&mut self.stdout)?;
            if message.get("type").and_then(Value::as_str) == Some("response")
                && message.get("request_seq").and_then(Value::as_u64) == Some(expected_seq)
            {
                return Ok(message);
            }
        }
    }

    fn shutdown(&mut self) {
        let _ = self.send_request("exit", json!({}));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for TsServerSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct DiagnosticsManager {
    sessions: BTreeMap<PathBuf, TsServerSession>,
}

impl Default for DiagnosticsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticsManager {
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Reap idle or dead tsserver sessions, and evict all sessions proactively if
    /// host RAM reaches the soft threshold (88%) before Worker's 98% emergency guard.
    pub fn reap(&mut self, snapshot: Option<MemorySnapshot>) {
        if memory_under_soft_pressure(snapshot) {
            self.shutdown_all();
            return;
        }
        let now = Instant::now();
        let stale: Vec<PathBuf> = self
            .sessions
            .iter_mut()
            .filter_map(|(root, session)| {
                if !session.is_alive() || now.duration_since(session.last_used) >= IDLE_TIMEOUT {
                    Some(root.clone())
                } else {
                    None
                }
            })
            .collect();
        for root in stale {
            if let Some(mut session) = self.sessions.remove(&root) {
                session.shutdown();
            }
        }
    }

    pub fn shutdown_all(&mut self) {
        let keys: Vec<PathBuf> = self.sessions.keys().cloned().collect();
        for key in keys {
            if let Some(mut session) = self.sessions.remove(&key) {
                session.shutdown();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &mut self,
        roots: &Roots,
        cwd: &Path,
        paths: &[PathBuf],
        include_warnings: bool,
        timeout: Duration,
        snapshot: Option<MemorySnapshot>,
        warm_only: bool,
        cancel: &Cancellation,
    ) -> io::Result<DiagnosticsResult> {
        let started = Instant::now();
        cancel.check()?;
        self.reap(snapshot);

        if paths.is_empty() || paths.len() > MAX_DIAGNOSTIC_PATHS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "INVALID_PAYLOAD",
            ));
        }

        // Resolve cwd and all target files under allowed roots.
        let (_, _, resolved_cwd) = roots.resolve(cwd)?;
        let mut resolved_files: Vec<PathBuf> = Vec::with_capacity(paths.len());
        for path in paths {
            let candidate = if path.is_absolute() {
                path.clone()
            } else {
                resolved_cwd.join(path)
            };
            let (_, _, real_path) = roots.resolve(&candidate)?;
            if is_ts_js_file(&real_path) {
                resolved_files.push(real_path);
            }
        }

        if resolved_files.is_empty() {
            return Ok(DiagnosticsResult {
                available: false,
                engine: "tsserver".into(),
                project_root: None,
                warm: false,
                duration_ms: started.elapsed().as_millis() as u64,
                error_count: 0,
                warning_count: 0,
                truncated: false,
                diagnostics: Vec::new(),
                note: Some("No TypeScript/JavaScript files in requested paths.".into()),
            });
        }

        let project_root = find_ts_project_root(&resolved_cwd)
            .or_else(|| {
                resolved_files
                    .first()
                    .and_then(|p| p.parent())
                    .and_then(find_ts_project_root)
            })
            .unwrap_or_else(|| resolved_cwd.clone());

        let was_warm = self
            .sessions
            .get_mut(&project_root)
            .is_some_and(TsServerSession::is_alive);

        if !was_warm && warm_only {
            return Ok(DiagnosticsResult {
                available: false,
                engine: "tsserver".into(),
                project_root: Some(project_root.to_string_lossy().into_owned()),
                warm: false,
                duration_ms: started.elapsed().as_millis() as u64,
                error_count: 0,
                warning_count: 0,
                truncated: false,
                diagnostics: Vec::new(),
                note: Some("tsserver not warm for this project; call diagnostics tool to warm it.".into()),
            });
        }

        if !was_warm {
            if !can_spawn_under_ram(snapshot) {
                return Ok(DiagnosticsResult {
                    available: false,
                    engine: "tsserver".into(),
                    project_root: Some(project_root.to_string_lossy().into_owned()),
                    warm: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error_count: 0,
                    warning_count: 0,
                    truncated: false,
                    diagnostics: Vec::new(),
                    note: Some("Skipped spawning tsserver due to low available RAM (<512 MiB or >=88% used).".into()),
                });
            }
            let Some(tsserver_js) = find_tsserver_js(&project_root) else {
                return Ok(DiagnosticsResult {
                    available: false,
                    engine: "tsserver".into(),
                    project_root: Some(project_root.to_string_lossy().into_owned()),
                    warm: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error_count: 0,
                    warning_count: 0,
                    truncated: false,
                    diagnostics: Vec::new(),
                    note: Some("typescript/lib/tsserver.js not found in project node_modules or global paths.".into()),
                });
            };
            // Evict oldest LRU session if pool is full.
            if self.sessions.len() >= MAX_WARM_SESSIONS
                && let Some(oldest_key) = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(k, _)| k.clone())
                && let Some(mut evicted) = self.sessions.remove(&oldest_key)
            {
                evicted.shutdown();
            }
            let session = TsServerSession::spawn(&project_root, &tsserver_js)?;
            self.sessions.insert(project_root.clone(), session);
        }

        let deadline = started + timeout.clamp(Duration::from_millis(500), Duration::from_secs(30));
        let session = self
            .sessions
            .get_mut(&project_root)
            .ok_or_else(|| io::Error::other("DIAGNOSTICS_UNAVAILABLE"))?;

        let mut items: Vec<DiagnosticItem> = Vec::new();
        let mut error_count = 0_usize;
        let mut warning_count = 0_usize;
        let mut truncated = false;

        let check_result: io::Result<()> = (|| {
            for file in &resolved_files {
                cancel.check()?;
                let file_str = file.to_string_lossy().into_owned();
                let content = std::fs::read_to_string(file)?;
                // `open` with fileContent updates the in-memory buffer even if already open.
                let _ = session.send_request(
                    "open",
                    json!({
                        "file": file_str,
                        "fileContent": content,
                    }),
                )?;

                for cmd in ["syntacticDiagnosticsSync", "semanticDiagnosticsSync"] {
                    cancel.check()?;
                    let seq = session.send_request(
                        cmd,
                        json!({
                            "file": file_str,
                            "includeLinePosition": true,
                        }),
                    )?;
                    let response = session.read_response(seq, deadline)?;
                    if let Some(body) = response.get("body").and_then(Value::as_array) {
                        for diag in body {
                            let category = diag
                                .get("category")
                                .and_then(Value::as_str)
                                .unwrap_or("error");
                            let is_warning = category.eq_ignore_ascii_case("warning")
                                || category.eq_ignore_ascii_case("suggestion");
                            if is_warning && !include_warnings {
                                continue;
                            }
                            if is_warning {
                                warning_count += 1;
                            } else {
                                error_count += 1;
                            }
                            if items.len() >= MAX_DIAGNOSTICS {
                                truncated = true;
                                continue;
                            }
                            let line = diag
                                .pointer("/startLocation/line")
                                .or_else(|| diag.pointer("/start/line"))
                                .and_then(Value::as_u64)
                                .unwrap_or(1);
                            let column = diag
                                .pointer("/startLocation/offset")
                                .or_else(|| diag.pointer("/start/offset"))
                                .and_then(Value::as_u64)
                                .unwrap_or(1);
                            let code = diag.get("code").and_then(Value::as_i64);
                            let message = diag
                                .get("message")
                                .or_else(|| diag.get("text"))
                                .and_then(Value::as_str)
                                .unwrap_or("Diagnostic error")
                                .to_owned();
                            items.push(DiagnosticItem {
                                file: file_str.clone(),
                                line,
                                column,
                                severity: category.to_owned(),
                                code,
                                message,
                            });
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = check_result {
            if let Some(mut broken) = self.sessions.remove(&project_root) {
                broken.shutdown();
            }
            return Err(err);
        }

        Ok(DiagnosticsResult {
            available: true,
            engine: "tsserver".into(),
            project_root: Some(project_root.to_string_lossy().into_owned()),
            warm: was_warm,
            duration_ms: started.elapsed().as_millis() as u64,
            error_count,
            warning_count,
            truncated,
            diagnostics: items,
            note: None,
        })
    }
}

impl Drop for DiagnosticsManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn read_tsserver_message<R: BufRead>(reader: &mut R) -> io::Result<Value> {
    let mut content_length: Option<usize> = None;
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tsserver closed stdout",
            ));
        }
        let trimmed = header.trim();
        if trimmed.is_empty() {
            if content_length.is_some() {
                break;
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:")
            && let Ok(len) = rest.trim().parse::<usize>()
        {
            content_length = Some(len);
        }
    }
    let len = content_length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    if len > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tsserver frame too large",
        ));
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn is_ts_js_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs")
    )
}

pub fn find_ts_project_root(start: &Path) -> Option<PathBuf> {
    let mut current = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if current.join("tsconfig.json").is_file()
            || current.join("jsconfig.json").is_file()
            || current.join("package.json").is_file()
        {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

fn find_tsserver_js(project_root: &Path) -> Option<PathBuf> {
    let mut current = project_root.to_path_buf();
    loop {
        let candidate = current
            .join("node_modules")
            .join("typescript")
            .join("lib")
            .join("tsserver.js");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !current.pop() {
            break;
        }
    }
    for global in [
        "/usr/local/lib/node_modules/typescript/lib/tsserver.js",
        "/usr/lib/node_modules/typescript/lib/tsserver.js",
    ] {
        let p = PathBuf::from(global);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn memory_under_soft_pressure(snapshot: Option<MemorySnapshot>) -> bool {
    let Some(s) = snapshot.filter(|s| s.total_bytes != 0) else {
        return false;
    };
    u128::from(s.total_bytes.saturating_sub(s.available_bytes)) * 100
        >= u128::from(s.total_bytes) * u128::from(SOFT_RAM_EVICT_PERCENT)
}

fn can_spawn_under_ram(snapshot: Option<MemorySnapshot>) -> bool {
    let Some(s) = snapshot.filter(|s| s.total_bytes != 0) else {
        return true;
    };
    s.available_bytes >= SOFT_RAM_MIN_AVAIL_BYTES && !memory_under_soft_pressure(Some(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tsserver_content_length_frame() {
        let payload = r#"{"seq":0,"type":"response","request_seq":2,"success":true,"body":[]}"#;
        let raw = format!("Content-Length: {}\r\n\r\n{}", payload.len(), payload);
        let mut cursor = io::Cursor::new(raw.into_bytes());
        let parsed = read_tsserver_message(&mut cursor).expect("parse frame");
        assert_eq!(parsed["type"], "response");
        assert_eq!(parsed["request_seq"], 2);
    }

    #[test]
    fn ram_guards_block_spawn_under_pressure() {
        let low_ram = MemorySnapshot {
            total_bytes: 1024 * 1024 * 1024,
            available_bytes: 200 * 1024 * 1024,
        };
        assert!(!can_spawn_under_ram(Some(low_ram)));
        let high_pct = MemorySnapshot {
            total_bytes: 10 * 1024 * 1024 * 1024,
            available_bytes: 1024 * 1024 * 1024, // 90% used
        };
        assert!(memory_under_soft_pressure(Some(high_pct)));
        assert!(!can_spawn_under_ram(Some(high_pct)));
        let healthy = MemorySnapshot {
            total_bytes: 8 * 1024 * 1024 * 1024,
            available_bytes: 4 * 1024 * 1024 * 1024,
        };
        assert!(can_spawn_under_ram(Some(healthy)));
    }
}
