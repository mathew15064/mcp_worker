//! Bounded Windows DEV connection probe, not an enrolled service.
//! Deliberately accepts only a synthetic fixture identity and a loopback HTTPS
//! origin. No capability advertisement, receipt persistence or remote execution.
use std::{
    fs::File,
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};

use crate::{
    auth::{CONNECT_PATH, Identity},
    config::{Config, State},
    lifecycle::{Connection, Phase, valid_gateway_time},
    protocol::{
        HANDSHAKE_TIMEOUT_MS, MAX_MESSAGE_BYTES, ServerMessage, WorkerMessage, decode_server,
        encode_worker,
    },
    windows_files::{
        OwnerLock, check_private_acl, invalidate_receipt, read_acl_child, write_receipt,
    },
};

const FIXTURE_ID: &str = "11111111-2222-4333-8444-555555555555";
const STATE_LIMIT: usize = 128 * 1024;

fn invalid(code: &'static str) -> io::Error {
    io::Error::other(code)
}

fn timestamp(now: Duration) -> io::Result<String> {
    let seconds = now.as_secs().try_into().map_err(io::Error::other)?;
    let mut calendar = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: both pointers are valid for the synchronous CRT conversion.
    if unsafe { libc::gmtime_s(calendar.as_mut_ptr(), &seconds) } != 0 {
        return Err(invalid("WORKER_CLOCK_INVALID"));
    }
    // SAFETY: a successful gmtime_s initialized the structure.
    let calendar = unsafe { calendar.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        calendar.tm_year + 1900,
        calendar.tm_mon + 1,
        calendar.tm_mday,
        calendar.tm_hour,
        calendar.tm_min,
        calendar.tm_sec,
        now.subsec_millis()
    ))
}

fn receipt_bytes(
    connection: &mut Connection,
    config: &Config,
    server_time: &str,
) -> io::Result<Vec<u8>> {
    if connection.phase() != Phase::Confirmed
        || connection.confirmed_server_time() != Some(server_time)
    {
        return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let fields = serde_json::json!({
        "pid": std::process::id(),
        "worker_id": connection.worker_id(),
        "config_sha256": config.fingerprint().map_err(|_| invalid("WORKER_CONFIG_INVALID"))?,
        "received_at": timestamp(now)?,
        "server_time": server_time
    });
    let mut bytes =
        serde_json::to_vec_pretty(&fields).map_err(|_| invalid("WORKER_RECEIPT_INVALID"))?;
    bytes.push(b'\n');
    if !connection.consume_receipt_ack(server_time) {
        return Err(invalid("WORKER_RECEIPT_ACK_CONSUMED"));
    }
    Ok(bytes)
}

/// Read-only candidate check. The caller supplies already qualified directory
/// handles and an independently approved digest; no live connection is opened.
/// This is not a startup authorization or proof of the running image.
pub fn check_owner_candidate(
    state_directory: &File,
    owner_directory: &File,
    approval_directory: &File,
    approval_name: &str,
    approval_sha256: &str,
) -> io::Result<()> {
    let config_bytes = read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?;
    let state_bytes = read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?;
    let config: Config =
        serde_json::from_slice(&config_bytes).map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state: State =
        serde_json::from_slice(&state_bytes).map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    crate::owner_release::Approval::check_windows_candidate(
        owner_directory,
        approval_directory,
        approval_name,
        approval_sha256,
        &config,
        &state,
    )?;
    if *config_bytes != *read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?
        || *state_bytes != *read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?
    {
        return Err(invalid("WORKER_STATE_CHANGED"));
    }
    Ok(())
}

/// Read-only startup verification; the returned image handle must be retained.
/// No execution grant is implied by a successful image/approval check.
pub fn pin_owner_startup(
    state_directory: &File,
    owner_directory: &File,
    approval_directory: &File,
    approval_name: &str,
    approval_sha256: &str,
) -> io::Result<File> {
    let config_bytes = read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?;
    let state_bytes = read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?;
    let config: Config =
        serde_json::from_slice(&config_bytes).map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state: State =
        serde_json::from_slice(&state_bytes).map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    if state.worker_id == FIXTURE_ID
        || !config.tmux_session.is_empty()
        || config.tmux_created_by_worker
        || (config.allow_shell
            && config
                .allowed_roots
                .as_deref()
                .unwrap_or_default()
                .is_empty())
    {
        return Err(invalid("WORKER_OWNER_STARTUP_UNSUPPORTED"));
    }
    let image = crate::owner_release::Approval::pin_windows_startup(
        owner_directory,
        approval_directory,
        approval_name,
        approval_sha256,
        &config,
        &state,
    )?;
    if *config_bytes != *read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?
        || *state_bytes != *read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?
    {
        return Err(invalid("WORKER_STATE_CHANGED"));
    }
    Ok(image)
}

/// Foreground Windows launcher, using the existing owner-managed environment
/// contract. All paths must already exist and be independently provisioned.
/// No enrollment, installation, permission changes or service registration.
pub fn run_go_compatible() -> io::Result<()> {
    owner_entry(None, None)
}

/// Local read-only verification using the same startup boundary as run.
pub fn check_go_compatible(updater: &std::path::Path) -> io::Result<()> {
    owner_entry(Some(updater), None)
}

/// Explicit, pinned task action. Never use inherited release selection variables.
pub fn run_owner_task(
    home: &std::path::Path,
    approval: &std::path::Path,
    sha: &str,
    package: &std::path::Path,
) -> io::Result<()> {
    owner_entry(
        None,
        Some((
            home.to_owned(),
            approval.to_owned(),
            sha.to_owned(),
            package.to_owned(),
        )),
    )
}

fn owner_entry(
    check_updater: Option<&std::path::Path>,
    selection: Option<(
        std::path::PathBuf,
        std::path::PathBuf,
        String,
        std::path::PathBuf,
    )>,
) -> io::Result<()> {
    use crate::windows_files::PinnedCwd;
    use std::path::{Path, PathBuf};
    let required_path = |name: &str| -> io::Result<PathBuf> {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))
    };
    let (home, approval, approval_sha, package_path) = if let Some(selection) = selection {
        selection
    } else {
        let home = match std::env::var_os("MCP_WORKER_WORKER_HOME") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => {
                let user = required_path("USERPROFILE")?;
                let legacy = user.join(".worker_mcp");
                match std::fs::symlink_metadata(&legacy) {
                    Ok(_) => legacy,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        user.join(".mcp_worker")
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        let approval = required_path("MCP_WORKER_OWNER_APPROVAL")?;
        let approval_sha = std::env::var("MCP_WORKER_OWNER_APPROVAL_SHA256")
            .map_err(|_| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
        (
            home,
            approval,
            approval_sha,
            required_path("MCP_WORKER_RELEASE_DIR")?,
        )
    };
    let approval_name = approval
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
    let approval_parent = approval
        .parent()
        .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
    let state = PinnedCwd::absolute(&home, false)?;
    check_private_acl(state.directory(), false)?;
    let package = PinnedCwd::absolute(&package_path, true)?;
    let owner = PinnedCwd::absolute(approval_parent, true)?;
    check_private_acl(package.directory(), true)?;
    check_private_acl(owner.directory(), true)?;
    // Use canonical, pinned paths rather than unchecked environment strings.
    fn overlaps(a: &Path, b: &Path) -> bool {
        let a = PathBuf::from(a.to_string_lossy().to_lowercase());
        let b = PathBuf::from(b.to_string_lossy().to_lowercase());
        a.starts_with(&b) || b.starts_with(&a)
    }
    if overlaps(state.path(), package.path())
        || overlaps(state.path(), owner.path())
        || overlaps(package.path(), owner.path())
    {
        return Err(invalid("WORKER_PATH_DENIED"));
    }
    let config: Config = serde_json::from_slice(&read_acl_child(
        state.directory(),
        "config.json",
        STATE_LIMIT,
        false,
    )?)
    .map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let mut pinned_roots = Vec::new();
    for root in config.allowed_roots.as_deref().unwrap_or_default() {
        let pinned = PinnedCwd::absolute(Path::new(root), false)?;
        if overlaps(pinned.path(), state.path())
            || overlaps(pinned.path(), owner.path())
            || overlaps(pinned.path(), package.path())
        {
            return Err(invalid("WORKER_PATH_DENIED"));
        }
        pinned_roots.push(pinned);
    }
    if let Some(updater) = check_updater {
        let _image = pin_owner_startup(
            state.directory(),
            package.directory(),
            owner.directory(),
            approval_name,
            &approval_sha,
        )?;
        crate::owner_release::Approval::check_windows_updater(
            owner.directory(),
            approval_name,
            &approval_sha,
            updater,
        )?;
        print!("{}", crate::release::version_output()?);
        return Ok(());
    }
    let roots = pinned_roots
        .iter()
        .map(|root| root.directory().try_clone())
        .collect::<io::Result<Vec<_>>>()?;
    // Retain every ancestor handle for the whole session.
    let result = run_owner_session(
        state.directory(),
        package.directory(),
        owner.directory(),
        approval_name,
        &approval_sha,
        roots,
    );
    drop((pinned_roots, owner, package, state));
    result
}

/// Run a single owner-approved Windows session. The OS-owner launcher must
/// supply directory handles pinned through trusted ancestors, with delete
/// sharing denied, and the independently provisioned approval digest.
/// Called only through the pinned owner-managed foreground launcher.
fn run_owner_session(
    state_directory: &File,
    owner_directory: &File,
    approval_directory: &File,
    approval_name: &str,
    approval_sha256: &str,
    roots: Vec<File>,
) -> io::Result<()> {
    use crate::{
        dispatch::{Action, MAX_JOB_ID_BYTES, Operation, Policy},
        protocol::{HEARTBEAT_INTERVAL_MS, WorkerError},
        resource::Cancellation,
        windows_files::PinnedCwd,
        windows_process::{CapturedResult, execute_workspace},
    };
    use std::{collections::BTreeSet, path::Path, time::Instant};
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

    const RECEIPT: &str = "connection-receipt.json";
    type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
    async fn send(socket: &mut Socket, message: WorkerMessage) -> io::Result<()> {
        let frame = encode_worker(&message).map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
        let frame = String::from_utf8(frame).map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
        tokio::time::timeout(
            Duration::from_secs(2),
            socket.send(Message::Text(frame.into())),
        )
        .await
        .map_err(|_| invalid("WORKER_WSS_WRITE_TIMEOUT"))?
        .map_err(|_| invalid("WORKER_WSS_WRITE_FAILED"))
    }
    fn rejected(job_id: String, code: &str) -> WorkerMessage {
        WorkerMessage::Result {
            job_id,
            ok: false,
            result: None,
            error: Some(WorkerError {
                code: code.into(),
                message: code.into(),
            }),
        }
    }
    struct Pending {
        id: String,
        cancellation: Cancellation,
        task: tokio::task::JoinHandle<io::Result<CapturedResult>>,
    }

    let _owner = OwnerLock::acquire_in(state_directory)?;
    let config_bytes = read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?;
    let state_bytes = read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?;
    let config: Config =
        serde_json::from_slice(&config_bytes).map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state: State =
        serde_json::from_slice(&state_bytes).map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    if state.worker_id == FIXTURE_ID
        || !config.tmux_session.is_empty()
        || config.tmux_created_by_worker
    {
        return Err(invalid("WORKER_OWNER_STARTUP_UNSUPPORTED"));
    }
    let identity = Identity::from_enrollment(&config, &state)?;
    let _image = crate::owner_release::Approval::pin_windows_startup(
        owner_directory,
        approval_directory,
        approval_name,
        approval_sha256,
        &config,
        &state,
    )?;
    let (commit, _) = crate::release::build_identity()?;
    let configured = config.allowed_roots.as_deref().unwrap_or_default();
    // MVP deliberately requires an explicit root list for execution; do not
    // silently expand an empty list to the entire machine.
    if configured.len() != roots.len() || (config.allow_shell && configured.is_empty()) {
        return Err(invalid("WORKER_PATH_DENIED"));
    }
    for (root, name) in roots.iter().zip(configured) {
        let pinned = PinnedCwd::beneath(root, Path::new("."))?;
        let actual = pinned
            .path()
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .ok_or_else(|| invalid("WORKER_PATH_DENIED"))?;
        if !Path::new(name).is_absolute() || Path::new(actual) != Path::new(name) {
            return Err(invalid("WORKER_PATH_DENIED"));
        }
    }
    let revalidate = || -> io::Result<()> {
        if *config_bytes != *read_acl_child(state_directory, "config.json", STATE_LIMIT, false)?
            || *state_bytes != *read_acl_child(state_directory, "state.json", STATE_LIMIT, false)?
            || crate::release::hash(&read_acl_child(
                approval_directory,
                approval_name,
                4096,
                true,
            )?) != approval_sha256
        {
            return Err(invalid("WORKER_STATE_CHANGED"));
        }
        Ok(())
    };
    revalidate()?;
    // Refuse uncertain/stale receipts; the owner installer must resolve them.
    match read_acl_child(state_directory, RECEIPT, 4096, false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(invalid("WORKER_RECEIPT_CHANGED")),
    }
    let endpoint = format!(
        "wss://{}{}",
        config
            .server_url
            .strip_prefix("https://")
            .ok_or_else(|| invalid("WORKER_HTTPS_REQUIRED"))?,
        CONNECT_PATH
    );
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| invalid("WORKER_ORIGIN_INVALID"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    for (name, value) in identity
        .connection_headers(now.as_millis().try_into().map_err(io::Error::other)?)
        .map_err(|_| invalid("WORKER_AUTH_INVALID"))?
    {
        request.headers_mut().insert(
            name,
            value.parse().map_err(|_| invalid("WORKER_AUTH_INVALID"))?,
        );
    }
    let policy = Policy::new(
        [Operation::WorkspaceExec],
        config.allow_shell,
        config.max_job_ms(),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut connection = Connection::new(state.worker_id.clone())
            .ok_or_else(|| invalid("WORKER_IDENTITY_INVALID"))?;
        let generation = connection
            .begin_attempt()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        let start = Instant::now();
        let options = WebSocketConfig::default()
            .write_buffer_size(0)
            .max_write_buffer_size(MAX_MESSAGE_BYTES + 1024)
            .max_message_size(Some(MAX_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_MESSAGE_BYTES));
        let (mut socket, _) = tokio::time::timeout(
            Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            connect_async_with_config(request, Some(options), true),
        )
        .await
        .map_err(|_| invalid("WORKER_HANDSHAKE_TIMEOUT"))?
        .map_err(|_| invalid("WORKER_WSS_CONNECT_FAILED"))?;
        if !connection.upgraded(generation) {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let mut receipt: Option<Vec<u8>> = None;
        let mut pending: Option<Pending> = None;
        let mut seen = BTreeSet::new();
        let mut ack_due: Option<u64> = None;
        let session: io::Result<()> = async {
            loop {
                revalidate()?;
                if let Some(bytes) = receipt.as_ref() {
                    if *read_acl_child(state_directory, RECEIPT, 4096, false)? != *bytes {
                        return Err(invalid("WORKER_RECEIPT_CHANGED"));
                    }
                }
                let ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                if (receipt.is_none() && ms >= HANDSHAKE_TIMEOUT_MS)
                    || ack_due.is_some_and(|due| ms >= due)
                {
                    return Err(invalid("WORKER_HEARTBEAT_TIMEOUT"));
                }
                if connection.heartbeat_due(generation, ms) {
                    send(
                        &mut socket,
                        WorkerMessage::Heartbeat {
                            at: timestamp(
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_err(io::Error::other)?,
                            )?,
                            runtime: "rust".into(),
                            version: env!("CARGO_PKG_VERSION").into(),
                            commit: commit.into(),
                            platform: "windows/amd64".into(),
                            uptime_seconds: start.elapsed().as_secs(),
                            update_check_protocol: 0,
                            process_id: None,
                            executable_sha256: None,
                pair_maintenance: None,
                            host_id: None,
                            workspaces: None,
                            capabilities: if config.allow_shell {
                                vec!["workspace.exec".into()]
                            } else {
                                Vec::new()
                            },
                        },
                    )
                    .await?;
                    ack_due = Some(ms.saturating_add(HEARTBEAT_INTERVAL_MS));
                }
                if pending.as_ref().is_some_and(|job| job.task.is_finished()) {
                    let job = pending
                        .take()
                        .ok_or_else(|| invalid("WORKER_JOB_INVALID"))?;
                    let result = job
                        .task
                        .await
                        .map_err(|_| invalid("WORKER_PROCESS_DRAIN_UNCONFIRMED"))?;
                    revalidate()?;
                    if receipt.as_ref().is_none_or(|bytes| {
                        read_acl_child(state_directory, RECEIPT, 4096, false)
                            .map_or(true, |current| current.as_slice() != bytes.as_slice())
                    }) {
                        return Err(invalid("WORKER_RECEIPT_CHANGED"));
                    }
                    let reply = match result {
                        Ok(value) => WorkerMessage::Result {
                            job_id: job.id,
                            ok: true,
                            result: Some(
                                serde_json::to_value(value)
                                    .map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?,
                            ),
                            error: None,
                        },
                        Err(error)
                            if matches!(
                                error.to_string().as_str(),
                                "WORKER_JOB_TIMEOUT" | "WORKER_MEMORY_EMERGENCY"
                            ) =>
                        {
                            rejected(job.id, &error.to_string())
                        }
                        Err(_) => return Err(invalid("WORKER_PROCESS_EXECUTION_UNCONFIRMED")),
                    };
                    send(&mut socket, reply).await?;
                }
                let incoming = tokio::select! {
                    incoming = socket.next() => incoming,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                };
                let incoming = incoming
                    .ok_or_else(|| invalid("WORKER_WSS_DISCONNECTED"))?
                    .map_err(|_| invalid("WORKER_WSS_DISCONNECTED"))?;
                let message = match incoming {
                    Message::Text(text) => decode_server(text.as_bytes())
                        .map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?,
                    Message::Ping(_) => {
                        tokio::time::timeout(Duration::from_secs(2), socket.flush())
                            .await
                            .map_err(|_| invalid("WORKER_WSS_WRITE_TIMEOUT"))?
                            .map_err(|_| invalid("WORKER_WSS_WRITE_FAILED"))?;
                        continue;
                    }
                    Message::Pong(_) => continue,
                    Message::Close(_) => return Ok(()),
                    _ => return Err(invalid("WORKER_PROTOCOL_INVALID")),
                };
                revalidate()?;
                match message {
                    ServerMessage::Connected {
                        worker_id,
                        server_time,
                    } if valid_gateway_time(&server_time)
                        && connection.connected(generation, &worker_id) => {}
                    ServerMessage::HeartbeatAck { server_time }
                        if ack_due.is_some()
                            && connection.heartbeat_ack(generation, &server_time) =>
                    {
                        let bytes = receipt_bytes(&mut connection, &config, &server_time)?;
                        write_receipt(state_directory, RECEIPT, receipt.as_deref(), &bytes)?;
                        receipt = Some(bytes);
                        ack_due = None;
                    }
                    job @ ServerMessage::Job { .. } => {
                        let ServerMessage::Job { job_id, .. } = &job else {
                            unreachable!()
                        };
                        if job_id.is_empty()
                            || job_id.len() > MAX_JOB_ID_BYTES
                            || job_id.chars().any(char::is_control)
                            || seen.len() >= 4096
                            || !seen.insert(job_id.clone())
                        {
                            return Err(invalid("WORKER_PROTOCOL_INVALID"));
                        }
                        let id = job_id.clone();
                        if connection.phase() != Phase::Confirmed || receipt.is_none() {
                            send(&mut socket, rejected(id, "WORKER_CONNECTION_UNCONFIRMED"))
                                .await?;
                            continue;
                        }
                        if pending.is_some() {
                            send(&mut socket, rejected(id, "WORKER_BUSY")).await?;
                            continue;
                        }
                        let job = match policy.validate(job) {
                            Ok(job) => job,
                            Err(error) => {
                                send(&mut socket, rejected(id, error.code())).await?;
                                continue;
                            }
                        };
                        let Action::Start {
                            managed: false,
                            command,
                            cwd,
                            timeout_ms,
                            max_output_bytes,
                        } = job.action
                        else {
                            send(&mut socket, rejected(id, "WORKER_OPERATION_UNSUPPORTED")).await?;
                            continue;
                        };
                        let resolved = if cwd.is_absolute() {
                            roots
                                .iter()
                                .find_map(|root| PinnedCwd::beneath(root, &cwd).ok())
                        } else {
                            roots
                                .first()
                                .and_then(|root| PinnedCwd::beneath(root, &cwd).ok())
                        };
                        let Some(resolved) = resolved else {
                            send(&mut socket, rejected(id, "WORKER_PATH_DENIED")).await?;
                            continue;
                        };
                        if *read_acl_child(state_directory, RECEIPT, 4096, false)?
                            != *receipt.as_ref().unwrap()
                        {
                            return Err(invalid("WORKER_RECEIPT_CHANGED"));
                        }
                        let cancellation = Cancellation::default();
                        let token = cancellation
                            .child_until(Instant::now() + Duration::from_millis(timeout_ms));
                        let task = tokio::task::spawn_blocking(move || {
                            execute_workspace(
                                &command,
                                resolved.path(),
                                Duration::from_millis(timeout_ms),
                                max_output_bytes,
                                &token,
                            )
                        });
                        pending = Some(Pending {
                            id: job.id,
                            cancellation,
                            task,
                        });
                    }
                    ServerMessage::Unknown => {}
                    _ => return Err(invalid("WORKER_PROTOCOL_INVALID")),
                }
            }
        }
        .await;
        // Drain before releasing owner lock or allowing any other generation.
        let drained = if let Some(job) = pending.take() {
            job.cancellation.cancel();
            match job.task.await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(error))
                    if matches!(
                        error.to_string().as_str(),
                        "WORKER_JOB_TIMEOUT" | "WORKER_MEMORY_EMERGENCY"
                    ) =>
                {
                    Ok(())
                }
                _ => Err(invalid("WORKER_PROCESS_DRAIN_UNCONFIRMED")),
            }
        } else {
            Ok(())
        };
        let invalidated = if let Some(bytes) = receipt {
            invalidate_receipt(state_directory, RECEIPT, &bytes)
        } else {
            Ok(())
        };
        drained?;
        invalidated?;
        session
    })
}

/// Takes handles from an isolated fixture harness only. The caller must
/// establish private ACLs and verify that the lock belongs to this directory.
/// This probe must not be used with real enrollment or as a service entrypoint.
pub fn probe_fixture(directory: &File, lock_file: File) -> io::Result<()> {
    check_private_acl(directory, false)?;
    check_private_acl(&lock_file, false)?;
    let _owner = OwnerLock::acquire(lock_file)?;
    let config_bytes = read_acl_child(directory, "config.json", STATE_LIMIT, false)?;
    let state_bytes = read_acl_child(directory, "state.json", STATE_LIMIT, false)?;
    let config: Config =
        serde_json::from_slice(&config_bytes).map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state: State =
        serde_json::from_slice(&state_bytes).map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    // Match the existing protocol_core synthetic public key, not merely its label.
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let fixture_key = Ed25519KeyPair::from_seed_unchecked(&[7_u8; 32])
        .map_err(|_| invalid("WORKER_DEV_FIXTURE_REQUIRED"))?;
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(fixture_key.public_key().as_ref());
    let expected_public_key = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    );
    if state.worker_id != FIXTURE_ID
        || state.name != "synthetic"
        || state.public_key != expected_public_key
    {
        return Err(invalid("WORKER_DEV_FIXTURE_REQUIRED"));
    }
    let identity = Identity::from_enrollment(&config, &state)?;
    let endpoint = format!(
        "wss://{}{}",
        config
            .server_url
            .strip_prefix("https://")
            .ok_or_else(|| invalid("WORKER_HTTPS_REQUIRED"))?,
        CONNECT_PATH,
    );
    let request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| invalid("WORKER_ORIGIN_INVALID"))?;
    if request.uri().host() != Some("127.0.0.1") {
        return Err(invalid("WORKER_DEV_LOOPBACK_REQUIRED"));
    }
    let revalidate = || -> io::Result<()> {
        if *config_bytes != *read_acl_child(directory, "config.json", STATE_LIMIT, false)?
            || *state_bytes != *read_acl_child(directory, "state.json", STATE_LIMIT, false)?
        {
            return Err(invalid("WORKER_STATE_CHANGED"));
        }
        Ok(())
    };
    revalidate()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_millis(HANDSHAKE_TIMEOUT_MS), async {
            let mut request = request;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?;
            let milliseconds = now.as_millis().try_into().map_err(io::Error::other)?;
            for (name, value) in identity
                .connection_headers(milliseconds)
                .map_err(|_| invalid("WORKER_AUTH_INVALID"))?
            {
                request.headers_mut().insert(
                    name,
                    value.parse().map_err(|_| invalid("WORKER_AUTH_INVALID"))?,
                );
            }
            let mut connection = Connection::new(FIXTURE_ID.into())
                .ok_or_else(|| invalid("WORKER_IDENTITY_INVALID"))?;
            let generation = connection
                .begin_attempt()
                .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
            let options = WebSocketConfig::default()
                .write_buffer_size(0)
                .max_write_buffer_size(MAX_MESSAGE_BYTES + 1024)
                .max_message_size(Some(MAX_MESSAGE_BYTES))
                .max_frame_size(Some(MAX_MESSAGE_BYTES));
            let (mut socket, _) = connect_async_with_config(request, Some(options), true)
                .await
                .map_err(|_| invalid("WORKER_WSS_CONNECT_FAILED"))?;
            if !connection.upgraded(generation) || !connection.heartbeat_due(generation, 0) {
                return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
            }
            revalidate()?;
            let heartbeat = WorkerMessage::Heartbeat {
                at: timestamp(now)?,
                runtime: "rust".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                commit: String::new(),
                platform: "windows/amd64".into(),
                uptime_seconds: 0,
                update_check_protocol: 0,
                process_id: None,
                executable_sha256: None,
                pair_maintenance: None,
                host_id: None,
                workspaces: None,
                capabilities: Vec::new(),
            };
            let bytes =
                encode_worker(&heartbeat).map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
            let text = String::from_utf8(bytes).map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
            socket
                .send(Message::Text(text.into()))
                .await
                .map_err(|_| invalid("WORKER_WSS_WRITE_FAILED"))?;
            loop {
                revalidate()?;
                let incoming = socket
                    .next()
                    .await
                    .ok_or_else(|| invalid("WORKER_WSS_DISCONNECTED"))?
                    .map_err(|_| invalid("WORKER_WSS_DISCONNECTED"))?;
                let message = match incoming {
                    Message::Text(text) => decode_server(text.as_bytes())
                        .map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?,
                    Message::Ping(_) => {
                        socket
                            .flush()
                            .await
                            .map_err(|_| invalid("WORKER_WSS_WRITE_FAILED"))?;
                        continue;
                    }
                    Message::Pong(_) => continue,
                    _ => return Err(invalid("WORKER_PROTOCOL_INVALID")),
                };
                match message {
                    ServerMessage::Connected {
                        worker_id,
                        server_time,
                    } if valid_gateway_time(&server_time)
                        && connection.connected(generation, &worker_id) => {}
                    ServerMessage::HeartbeatAck { server_time }
                        if connection.heartbeat_ack(generation, &server_time)
                            && connection.phase() == Phase::Confirmed =>
                    {
                        revalidate()?;
                        let receipt = receipt_bytes(&mut connection, &config, &server_time)?;
                        // This path is reserved for disposable fixtures. It must
                        // never publish a production connection receipt.
                        let name = "synthetic-connection-receipt.json";
                        write_receipt(directory, name, None, &receipt)?;
                        let confirmed = revalidate();
                        // A fixture never leaves a valid receipt behind.
                        invalidate_receipt(directory, name, &receipt)?;
                        confirmed?;
                        socket
                            .close(None)
                            .await
                            .map_err(|_| invalid("WORKER_WSS_WRITE_FAILED"))?;
                        return Ok(());
                    }
                    _ => return Err(invalid("WORKER_CONNECTION_UNCONFIRMED")),
                }
            }
        })
        .await
        .map_err(|_| invalid("WORKER_HANDSHAKE_TIMEOUT"))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_is_gateway_compatible() {
        let value = timestamp(Duration::from_secs(1_797_000_000)).unwrap();
        assert!(valid_gateway_time(&value));
    }
}
