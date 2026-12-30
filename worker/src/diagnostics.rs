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
pub struct CodeIntelLocation {
    pub file: String,
    pub line: u64,
    pub column: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_definition: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CodeIntelResult {
    pub available: bool,
    pub engine: String,
    pub action: String,
    pub warm: bool,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hover: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<CodeIntelLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
        let mut child = Command::new(resolve_bin("node"))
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
        let mut ts_files: Vec<PathBuf> = Vec::new();
        let mut rust_files: Vec<PathBuf> = Vec::new();
        let mut php_files: Vec<PathBuf> = Vec::new();
        let mut py_files: Vec<PathBuf> = Vec::new();
        for path in paths {
            let candidate = if path.is_absolute() {
                path.clone()
            } else {
                resolved_cwd.join(path)
            };
            let (_, _, real_path) = roots.resolve(&candidate)?;
            if is_ts_js_file(&real_path) {
                ts_files.push(real_path);
            } else if is_ext(&real_path, &["rs"]) {
                rust_files.push(real_path);
            } else if is_ext(&real_path, &["php"]) {
                php_files.push(real_path);
            } else if is_ext(&real_path, &["py"]) {
                py_files.push(real_path);
            }
        }

        if ts_files.is_empty() {
            if !rust_files.is_empty() {
                if warm_only {
                    return Ok(unavailable_result(
                        "cargo",
                        started,
                        "Skipped cold cargo check during batch_patch; call diagnostics directly.",
                    ));
                }
                return check_rust_diagnostics(
                    &resolved_cwd,
                    &rust_files,
                    include_warnings,
                    timeout,
                    started,
                    cancel,
                );
            }
            if !php_files.is_empty() {
                if warm_only {
                    return Ok(unavailable_result(
                        "php",
                        started,
                        "Skipped cold php lint during batch_patch; call diagnostics directly.",
                    ));
                }
                return check_php_diagnostics(
                    &resolved_cwd,
                    &php_files,
                    include_warnings,
                    timeout,
                    started,
                    cancel,
                );
            }
            if !py_files.is_empty() {
                if warm_only {
                    return Ok(unavailable_result(
                        "ruff",
                        started,
                        "Skipped cold python lint during batch_patch; call diagnostics directly.",
                    ));
                }
                return check_python_diagnostics(
                    &resolved_cwd,
                    &py_files,
                    include_warnings,
                    timeout,
                    started,
                    cancel,
                );
            }
            return Ok(unavailable_result(
                "auto",
                started,
                "No supported files (.ts/.tsx/.js/.jsx/.rs/.php/.py) in requested paths.",
            ));
        }

        let resolved_files = ts_files;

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

    #[allow(clippy::too_many_arguments)]
    pub fn query_intel(
        &mut self,
        roots: &Roots,
        cwd: &Path,
        path: &Path,
        line: u64,
        column: u64,
        action: &str,
        timeout: Duration,
        snapshot: Option<MemorySnapshot>,
        cancel: &Cancellation,
    ) -> io::Result<CodeIntelResult> {
        let started = Instant::now();
        cancel.check()?;
        self.reap(snapshot);

        let (_, _, resolved_cwd) = roots.resolve(cwd)?;
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            resolved_cwd.join(path)
        };
        let (_, _, real_path) = roots.resolve(&candidate)?;
        if !is_ts_js_file(&real_path) {
            return Ok(CodeIntelResult {
                available: false,
                engine: "tsserver".into(),
                action: action.to_owned(),
                warm: false,
                duration_ms: started.elapsed().as_millis() as u64,
                hover: None,
                locations: Vec::new(),
                note: Some("code_intel currently supports TypeScript/JavaScript files via warm tsserver.".into()),
            });
        }

        let project_root = find_ts_project_root(&resolved_cwd)
            .or_else(|| real_path.parent().and_then(find_ts_project_root))
            .unwrap_or_else(|| resolved_cwd.clone());

        let was_warm = self
            .sessions
            .get_mut(&project_root)
            .is_some_and(TsServerSession::is_alive);

        if !was_warm {
            if !can_spawn_under_ram(snapshot) {
                return Ok(CodeIntelResult {
                    available: false,
                    engine: "tsserver".into(),
                    action: action.to_owned(),
                    warm: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    hover: None,
                    locations: Vec::new(),
                    note: Some("Skipped spawning tsserver due to low available RAM.".into()),
                });
            }
            let Some(tsserver_js) = find_tsserver_js(&project_root) else {
                return Ok(CodeIntelResult {
                    available: false,
                    engine: "tsserver".into(),
                    action: action.to_owned(),
                    warm: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    hover: None,
                    locations: Vec::new(),
                    note: Some("typescript/lib/tsserver.js not found.".into()),
                });
            };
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

        let file_str = real_path.to_string_lossy().into_owned();
        let content = std::fs::read_to_string(&real_path)?;
        let ts_cmd = match action {
            "definition" => "definition",
            "references" => "references",
            "hover" => "quickinfo",
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "INVALID_PAYLOAD",
                ));
            }
        };

        let query_res: io::Result<Value> = (|| {
            let _ = session.send_request(
                "open",
                json!({ "file": file_str, "fileContent": content }),
            )?;
            let seq = session.send_request(
                ts_cmd,
                json!({ "file": file_str, "line": line, "offset": column }),
            )?;
            session.read_response(seq, deadline)
        })();

        let response = match query_res {
            Ok(resp) => resp,
            Err(err) => {
                if let Some(mut broken) = self.sessions.remove(&project_root) {
                    broken.shutdown();
                }
                return Err(err);
            }
        };

        let body = response.get("body");
        let mut hover = None;
        let mut locations = Vec::new();
        match action {
            "hover" => {
                if let Some(b) = body {
                    hover = Some(json!({
                        "kind": b.get("kind").and_then(Value::as_str).unwrap_or(""),
                        "display": b.get("displayString").and_then(Value::as_str).unwrap_or(""),
                        "documentation": b.get("documentation").and_then(Value::as_str).unwrap_or(""),
                    }));
                }
            }
            "definition" => {
                if let Some(arr) = body.and_then(Value::as_array) {
                    for entry in arr.iter().take(20) {
                        locations.push(CodeIntelLocation {
                            file: entry.get("file").and_then(Value::as_str).unwrap_or("").to_owned(),
                            line: entry.pointer("/start/line").and_then(Value::as_u64).unwrap_or(1),
                            column: entry.pointer("/start/offset").and_then(Value::as_u64).unwrap_or(1),
                            end_line: entry.pointer("/end/line").and_then(Value::as_u64),
                            line_text: None,
                            is_definition: Some(true),
                        });
                    }
                }
            }
            "references" => {
                if let Some(arr) = body.and_then(|b| b.get("refs")).and_then(Value::as_array) {
                    for entry in arr.iter().take(50) {
                        locations.push(CodeIntelLocation {
                            file: entry.get("file").and_then(Value::as_str).unwrap_or("").to_owned(),
                            line: entry.pointer("/start/line").and_then(Value::as_u64).unwrap_or(1),
                            column: entry.pointer("/start/offset").and_then(Value::as_u64).unwrap_or(1),
                            end_line: entry.pointer("/end/line").and_then(Value::as_u64),
                            line_text: entry.get("lineText").and_then(Value::as_str).map(|s| s.trim().chars().take(160).collect()),
                            is_definition: entry.get("isDefinition").and_then(Value::as_bool),
                        });
                    }
                }
            }
            _ => {}
        }

        Ok(CodeIntelResult {
            available: true,
            engine: "tsserver".into(),
            action: action.to_owned(),
            warm: was_warm,
            duration_ms: started.elapsed().as_millis() as u64,
            hover,
            locations,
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
    is_ext(path, &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"])
}

fn is_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| exts.iter().any(|allowed| ext.eq_ignore_ascii_case(allowed)))
}

fn resolve_bin(name: &str) -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        for rel in [".cargo/bin", ".local/bin", ".nvm/current/bin"] {
            let cand = home.join(rel).join(name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    for dir in ["/root/.cargo/bin", "/usr/local/bin", "/usr/bin"] {
        let cand = PathBuf::from(dir).join(name);
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(name)
}

fn unavailable_result(engine: &str, started: Instant, note: &str) -> DiagnosticsResult {
    DiagnosticsResult {
        available: false,
        engine: engine.into(),
        project_root: None,
        warm: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error_count: 0,
        warning_count: 0,
        truncated: false,
        diagnostics: Vec::new(),
        note: Some(note.into()),
    }
}

fn find_ancestor_with(start: &Path, marker: &str) -> Option<PathBuf> {
    let mut current = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if current.join(marker).is_file() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

fn run_command_bounded(
    mut cmd: Command,
    deadline: Instant,
    cancel: &Cancellation,
) -> io::Result<(i32, String, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = io::Read::read_to_end(&mut r, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = io::Read::read_to_end(&mut r, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let status = loop {
        if cancel.check().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::Interrupted, "CANCELLED"));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DIAGNOSTICS_TIMEOUT",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

fn check_rust_diagnostics(
    resolved_cwd: &Path,
    rust_files: &[PathBuf],
    include_warnings: bool,
    timeout: Duration,
    started: Instant,
    cancel: &Cancellation,
) -> io::Result<DiagnosticsResult> {
    let Some(project_root) = rust_files
        .first()
        .and_then(|p| find_ancestor_with(p, "Cargo.toml"))
        .or_else(|| find_ancestor_with(resolved_cwd, "Cargo.toml"))
    else {
        return Ok(unavailable_result(
            "cargo",
            started,
            "No Cargo.toml found in ancestor directories.",
        ));
    };
    let deadline = started + timeout.clamp(Duration::from_millis(500), Duration::from_secs(30));
    let cargo_bin = resolve_bin("cargo");
    let mut cmd = Command::new(&cargo_bin);
    if let Some(parent) = cargo_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
        let current_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths: Vec<PathBuf> = std::env::split_paths(&current_path).collect();
        if !paths.iter().any(|p| p == parent) {
            paths.insert(0, parent.to_path_buf());
            if let Ok(joined) = std::env::join_paths(paths) {
                cmd.env("PATH", joined);
            }
        }
    }
    cmd.arg("check")
        .arg("--message-format=json")
        .arg("--quiet")
        .current_dir(&project_root);
    let (_, stdout, stderr) = match run_command_bounded(cmd, deadline, cancel) {
        Ok(res) => res,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(unavailable_result(
                "cargo",
                started,
                "cargo binary not found in PATH.",
            ));
        }
        Err(err) => return Err(err),
    };
    let (items, error_count, warning_count, truncated) =
        parse_cargo_diagnostics(&stdout, &project_root, rust_files, include_warnings);
    let note = if items.is_empty() && !stderr.trim().is_empty() && error_count == 0 {
        Some(stderr.trim().chars().take(300).collect())
    } else {
        None
    };
    Ok(DiagnosticsResult {
        available: true,
        engine: "cargo".into(),
        project_root: Some(project_root.to_string_lossy().into_owned()),
        warm: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error_count,
        warning_count,
        truncated,
        diagnostics: items,
        note,
    })
}

fn parse_cargo_diagnostics(
    stdout: &str,
    project_root: &Path,
    requested_files: &[PathBuf],
    include_warnings: bool,
) -> (Vec<DiagnosticItem>, usize, usize, bool) {
    let mut all_items: Vec<DiagnosticItem> = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(Value::as_str).unwrap_or("error");
        let is_warning = level.eq_ignore_ascii_case("warning")
            || level.eq_ignore_ascii_case("note")
            || level.eq_ignore_ascii_case("help");
        if is_warning && !include_warnings {
            continue;
        }
        let text = msg
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("compiler diagnostic")
            .to_owned();
        let spans = msg.get("spans").and_then(Value::as_array);
        let primary = spans.and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        });
        let (file, line_no, col_no) = if let Some(span) = primary {
            let rel = span
                .get("file_name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let full = project_root.join(rel).to_string_lossy().into_owned();
            let ln = span.get("line_start").and_then(Value::as_u64).unwrap_or(1);
            let col = span.get("column_start").and_then(Value::as_u64).unwrap_or(1);
            (full, ln, col)
        } else {
            (project_root.to_string_lossy().into_owned(), 1, 1)
        };
        all_items.push(DiagnosticItem {
            file,
            line: line_no,
            column: col_no,
            severity: if is_warning { "warning".into() } else { "error".into() },
            code: None,
            message: text,
        });
    }

    // Prefer items matching requested files if any match; otherwise return crate-wide items.
    let filtered: Vec<DiagnosticItem> = if !requested_files.is_empty() {
        let matched: Vec<DiagnosticItem> = all_items
            .iter()
            .filter(|item| {
                requested_files.iter().any(|req| {
                    let req_s = req.to_string_lossy();
                    item.file == req_s || item.file.ends_with(req_s.as_ref())
                })
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            all_items
        } else {
            matched
        }
    } else {
        all_items
    };

    let mut error_count = 0;
    let mut warning_count = 0;
    for item in &filtered {
        if item.severity == "warning" {
            warning_count += 1;
        } else {
            error_count += 1;
        }
    }
    let truncated = filtered.len() > MAX_DIAGNOSTICS;
    let items = filtered.into_iter().take(MAX_DIAGNOSTICS).collect();
    (items, error_count, warning_count, truncated)
}

fn check_php_diagnostics(
    resolved_cwd: &Path,
    php_files: &[PathBuf],
    _include_warnings: bool,
    timeout: Duration,
    started: Instant,
    cancel: &Cancellation,
) -> io::Result<DiagnosticsResult> {
    let deadline = started + timeout.clamp(Duration::from_millis(500), Duration::from_secs(30));
    let mut items: Vec<DiagnosticItem> = Vec::new();
    let mut error_count = 0_usize;
    let mut truncated = false;

    for file in php_files {
        cancel.check()?;
        let mut cmd = Command::new(resolve_bin("php"));
        cmd.arg("-l").arg(file);
        let (code, stdout, stderr) = match run_command_bounded(cmd, deadline, cancel) {
            Ok(res) => res,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(unavailable_result(
                    "php",
                    started,
                    "php binary not found in PATH.",
                ));
            }
            Err(err) => return Err(err),
        };
        if code != 0 {
            let combined = if stderr.trim().is_empty() { stdout } else { stderr };
            for item in parse_php_lint_output(&combined, &file.to_string_lossy()) {
                error_count += 1;
                if items.len() < MAX_DIAGNOSTICS {
                    items.push(item);
                } else {
                    truncated = true;
                }
            }
        }
    }

    let project_root = php_files
        .first()
        .and_then(|p| find_ancestor_with(p, "composer.json"))
        .or_else(|| find_ancestor_with(resolved_cwd, "composer.json"));

    let mut engine = "php-lint".to_owned();
    if items.is_empty()
        && let Some(ref root) = project_root
    {
        let phpstan = root.join("vendor/bin/phpstan");
        if phpstan.is_file() {
            let mut cmd = Command::new(&phpstan);
            cmd.arg("analyse")
                .arg("--error-format=json")
                .arg("--no-progress")
                .current_dir(root);
            for file in php_files {
                cmd.arg(file);
            }
            if let Ok((_, stdout, _)) = run_command_bounded(cmd, deadline, cancel)
                && let Some(parsed) = parse_phpstan_json(&stdout)
            {
                engine = "phpstan".to_owned();
                for item in parsed {
                    error_count += 1;
                    if items.len() < MAX_DIAGNOSTICS {
                        items.push(item);
                    } else {
                        truncated = true;
                    }
                }
            }
        }
    }

    Ok(DiagnosticsResult {
        available: true,
        engine,
        project_root: project_root.map(|p| p.to_string_lossy().into_owned()),
        warm: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error_count,
        warning_count: 0,
        truncated,
        diagnostics: items,
        note: None,
    })
}

fn parse_php_lint_output(output: &str, default_file: &str) -> Vec<DiagnosticItem> {
    let mut items = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Errors parsing") {
            continue;
        }
        if trimmed.contains("error:") || trimmed.contains("Parse error:") || trimmed.contains("Fatal error:") {
            let line_no = trimmed
                .rsplit("on line ")
                .next()
                .and_then(|s| s.trim_end_matches('.').parse::<u64>().ok())
                .unwrap_or(1);
            items.push(DiagnosticItem {
                file: default_file.to_owned(),
                line: line_no,
                column: 1,
                severity: "error".into(),
                code: None,
                message: trimmed.to_owned(),
            });
        }
    }
    if items.is_empty() && !output.trim().is_empty() {
        items.push(DiagnosticItem {
            file: default_file.to_owned(),
            line: 1,
            column: 1,
            severity: "error".into(),
            code: None,
            message: output.trim().lines().next().unwrap_or("PHP syntax error").to_owned(),
        });
    }
    items
}

fn parse_phpstan_json(stdout: &str) -> Option<Vec<DiagnosticItem>> {
    let start = stdout.find('{')?;
    let val: Value = serde_json::from_str(&stdout[start..]).ok()?;
    let files = val.get("files")?.as_object()?;
    let mut items = Vec::new();
    for (file, info) in files {
        if let Some(messages) = info.get("messages").and_then(Value::as_array) {
            for msg in messages {
                let message = msg
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("PHPStan error")
                    .to_owned();
                let line = msg.get("line").and_then(Value::as_u64).unwrap_or(1);
                items.push(DiagnosticItem {
                    file: file.clone(),
                    line,
                    column: 1,
                    severity: "error".into(),
                    code: None,
                    message,
                });
            }
        }
    }
    Some(items)
}

fn check_python_diagnostics(
    resolved_cwd: &Path,
    py_files: &[PathBuf],
    include_warnings: bool,
    timeout: Duration,
    started: Instant,
    cancel: &Cancellation,
) -> io::Result<DiagnosticsResult> {
    let deadline = started + timeout.clamp(Duration::from_millis(500), Duration::from_secs(30));
    let mut ruff = Command::new(resolve_bin("ruff"));
    ruff.arg("check")
        .arg("--output-format=json")
        .current_dir(resolved_cwd);
    for file in py_files {
        ruff.arg(file);
    }
    match run_command_bounded(ruff, deadline, cancel) {
        Ok((_, stdout, _)) => {
            let (items, error_count, warning_count, truncated) =
                parse_ruff_json(&stdout, include_warnings);
            return Ok(DiagnosticsResult {
                available: true,
                engine: "ruff".into(),
                project_root: Some(resolved_cwd.to_string_lossy().into_owned()),
                warm: false,
                duration_ms: started.elapsed().as_millis() as u64,
                error_count,
                warning_count,
                truncated,
                diagnostics: items,
                note: None,
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Fallback to python3 -m py_compile.
        }
        Err(err) => return Err(err),
    }

    let mut py = Command::new(resolve_bin("python3"));
    py.arg("-m").arg("py_compile").current_dir(resolved_cwd);
    for file in py_files {
        py.arg(file);
    }
    let (code, _, stderr) = match run_command_bounded(py, deadline, cancel) {
        Ok(res) => res,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(unavailable_result(
                "python3",
                started,
                "Neither ruff nor python3 found in PATH.",
            ));
        }
        Err(err) => return Err(err),
    };
    let mut items = Vec::new();
    if code != 0 && !stderr.trim().is_empty() {
        let default_file = py_files
            .first()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        items.push(DiagnosticItem {
            file: default_file,
            line: 1,
            column: 1,
            severity: "error".into(),
            code: None,
            message: stderr.trim().chars().take(500).collect(),
        });
    }
    Ok(DiagnosticsResult {
        available: true,
        engine: "py_compile".into(),
        project_root: Some(resolved_cwd.to_string_lossy().into_owned()),
        warm: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error_count: items.len(),
        warning_count: 0,
        truncated: false,
        diagnostics: items,
        note: None,
    })
}

fn parse_ruff_json(stdout: &str, include_warnings: bool) -> (Vec<DiagnosticItem>, usize, usize, bool) {
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(stdout) else {
        return (Vec::new(), 0, 0, false);
    };
    let mut items = Vec::new();
    let mut error_count = 0;
    let mut warning_count = 0;
    let mut truncated = false;
    for entry in arr {
        let code_str = entry.get("code").and_then(Value::as_str).unwrap_or("");
        let is_error = code_str.starts_with('E') || code_str.starts_with('F') || code_str.is_empty();
        if !is_error && !include_warnings {
            continue;
        }
        if is_error {
            error_count += 1;
        } else {
            warning_count += 1;
        }
        if items.len() >= MAX_DIAGNOSTICS {
            truncated = true;
            continue;
        }
        let file = entry
            .get("filename")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let line = entry
            .pointer("/location/row")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let column = entry
            .pointer("/location/column")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let msg = entry
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Ruff diagnostic");
        let message = if code_str.is_empty() {
            msg.to_owned()
        } else {
            format!("[{code_str}] {msg}")
        };
        items.push(DiagnosticItem {
            file,
            line,
            column,
            severity: if is_error { "error".into() } else { "warning".into() },
            code: None,
            message,
        });
    }
    (items, error_count, warning_count, truncated)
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

    #[test]
    fn parses_cargo_ruff_and_php_diagnostics() {
        let cargo_out = r#"{"reason":"compiler-message","message":{"level":"error","message":"cannot find value `x`","spans":[{"file_name":"src/main.rs","line_start":12,"column_start":5,"is_primary":true}]}}
{"reason":"compiler-message","message":{"level":"warning","message":"unused variable","spans":[{"file_name":"src/main.rs","line_start":3,"column_start":9,"is_primary":true}]}}"#;
        let (items, errs, warns, _) = parse_cargo_diagnostics(
            cargo_out,
            Path::new("/repo"),
            &[PathBuf::from("/repo/src/main.rs")],
            false,
        );
        assert_eq!(errs, 1);
        assert_eq!(warns, 0);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].line, 12);

        let ruff_out = r#"[{"code":"F401","filename":"app.py","location":{"row":2,"column":8},"message":"`os` imported but unused"}]"#;
        let (py_items, py_errs, _, _) = parse_ruff_json(ruff_out, false);
        assert_eq!(py_errs, 1);
        assert_eq!(py_items[0].message, "[F401] `os` imported but unused");

        let php_out = "PHP Parse error:  syntax error, unexpected token \"}\" in /app/index.php on line 42\n";
        let php_items = parse_php_lint_output(php_out, "/app/index.php");
        assert_eq!(php_items.len(), 1);
        assert_eq!(php_items[0].line, 42);
    }
}
