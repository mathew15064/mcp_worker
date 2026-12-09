//! Shared authenticated WSS runtime. DEV entrypoints only until canonical
//! release authority is available.
use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{
        Error as WebSocketError, Message, client::IntoClientRequest, protocol::WebSocketConfig,
    },
};

use crate::{
    auth::CONNECT_PATH,
    dispatch::Operation,
    files::Roots,
    lifecycle::{Disconnect, Phase, classify_close, classify_handshake, valid_gateway_time},
    native_shutdown::NativeShutdown,
    private_state::NativeLifecycle,
    process_log::LogDirectory,
    protocol::{
        HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, MAX_MESSAGE_BYTES, ServerMessage, WorkerError,
        WorkerMessage, decode_server, encode_worker,
    },
    workload::{Workloads, timestamp},
};

const POLL_INTERVAL: Duration = Duration::from_millis(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const ALERT_DRAIN_GRACE: Duration = Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS);
// Match the Go default: private tmux has no native provisioning entrypoint
// yet. Do not advertise operations that cannot reach an owned session.
const CAPABILITIES: [&str; 12] = [
    "shell.inspect",
    "shell.send",
    "shell.read",
    "shell.interrupt",
    "shell.attach",
    "workspace.exec",
    "artifact.collect",
    "file.write",
    "process.start",
    "process.status",
    "process.logs",
    "process.stop",
];

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn error(code: &'static str) -> io::Error {
    io::Error::other(code)
}

/// Existing fixture entrypoint remains restricted to loopback.
pub fn run_dev_daemon(home: &Path) -> io::Result<()> {
    run_daemon(home, None, false, None)
}

/// Exercise an explicitly approved HTTPS origin under the isolated DEV slice.
/// Canonical production authority is not inferred from a URL or a build flag.
pub fn run_dev_release(home: &Path, approved_origin: &str) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    crate::private_state::validate_origin(approved_origin)?;
    run_daemon(home, Some(approved_origin), false, None)
}

/// Owner-managed installed entrypoint. The DEV slice, signed slot and
/// enrolled origin remain mandatory; canonical production is not enabled.
pub fn run_installed_dev(home: &Path, approved_origin: &str) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    crate::private_state::validate_origin(approved_origin)?;
    run_daemon(home, Some(approved_origin), true, None)
}

/// Ordinary Go-style foreground service. The OS owner supplies the same
/// independent immutable release approval used by owner-managed distribution.
/// Process-group mode has the trusted-owner operating boundary of Go fallback,
/// not delegated cgroup containment.
pub fn check_go_compatible(updater: &Path) -> io::Result<()> {
    crate::go_compat::check_candidate(updater)
}

pub fn run_go_compatible() -> io::Result<()> {
    let home = crate::go_compat::worker_home()?;
    let release = crate::go_compat::VerifiedRelease::from_environment()?;
    run_daemon(&home, None, false, Some(&release))
}

fn run_daemon(
    home: &Path,
    approved_origin: Option<&str>,
    require_installed: bool,
    compatibility_release: Option<&crate::go_compat::VerifiedRelease>,
) -> io::Result<()> {
    let shutdown = NativeShutdown::install()?;
    let mut lifecycle = NativeLifecycle::acquire(home)?;
    crate::native_recovery::require_clear(&lifecycle)?;
    let origin = lifecycle.snapshot().config().server_url.clone();
    let request = format!(
        "wss://{}{}",
        origin
            .strip_prefix("https://")
            .ok_or_else(|| error("WORKER_HTTPS_REQUIRED"))?,
        CONNECT_PATH
    );
    let endpoint = request;
    let request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| error("WORKER_ORIGIN_INVALID"))?;
    if let Some(release) = compatibility_release {
        // Approval binds the exact Go enrollment, including its HTTPS origin.
        // Never select this path as a fallback from failed DEV containment.
        lifecycle.initialize_go_compatible(release)?;
        crate::go_compat::prepare_logs(&lifecycle, home)?;
        eprintln!("WORKER_ISOLATION_MODE process-group-fallback");
    } else {
        match approved_origin {
            Some(approved) if approved != origin => {
                return Err(error("WORKER_DEV_ORIGIN_PIN_MISMATCH"));
            }
            None if request.uri().host() != Some("127.0.0.1") => {
                return Err(error("WORKER_DEV_LOOPBACK_REQUIRED"));
            }
            _ => {}
        }
        lifecycle.initialize_dev_installation(require_installed)?;
    }
    let configured = lifecycle
        .snapshot()
        .config()
        .allowed_roots
        .clone()
        .unwrap_or_default();
    let paths: Vec<PathBuf> = configured.iter().map(PathBuf::from).collect();
    let base = if compatibility_release.is_some() {
        std::env::current_dir()?
    } else {
        paths
            .first()
            .cloned()
            .ok_or_else(|| error("WORKER_PATH_DENIED"))?
    };
    let compatible_roots = if compatibility_release.is_some() {
        Some(Roots::open_go_compatible(&configured, &base, home)?)
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let durable = if approved_origin.is_some() {
        Some(crate::native_recovery::begin(&mut lifecycle)?)
    } else {
        None
    };
    loop {
        if shutdown.requested() {
            if let Some(record) = &durable {
                crate::native_recovery::finish(&lifecycle, record)?;
            }
            return Ok(());
        }
        let generation = lifecycle.begin_attempt()?;
        let logs = LogDirectory::open(&home.join("logs"))?;
        let workloads = if let Some(roots) = &compatible_roots {
            Workloads::new(roots.try_clone()?, logs)
        } else {
            Workloads::new_contained(Roots::open(&paths, &base)?, logs, generation)?
        };
        lifecycle.start_native_receipts()?;
        let request = endpoint
            .as_str()
            .into_client_request()
            .map_err(|_| error("WORKER_ORIGIN_INVALID"))?;
        let mut cause = Disconnect::Revoked;
        let outcome = runtime.block_on(run_connection(
            &mut lifecycle,
            &shutdown,
            generation,
            request,
            workloads,
            &mut cause,
        ));
        if let Err(error) = &outcome
            && matches!(error.kind(), io::ErrorKind::ConnectionAborted)
        {
            cause = Disconnect::Transient {
                reset_backoff: lifecycle.phase() == Phase::Confirmed,
            };
        }
        if shutdown.requested() {
            cause = Disconnect::Revoked;
        }
        eprintln!("WORKER_DISCONNECTED generation={generation} cause={cause:?}");
        let _ = lifecycle.disconnect_native(cause);
        let delay_ms = loop {
            match shutdown.poll(&mut lifecycle) {
                Ok(Phase::Stopped) => {
                    if let Some(record) = &durable {
                        crate::native_recovery::finish(&lifecycle, record)?;
                    }
                    return if shutdown.requested() {
                        lifecycle.finish_dev_trial()?;
                        Ok(())
                    } else {
                        outcome
                    };
                }
                Ok(Phase::Backoff { delay_ms }) => break delay_ms,
                Ok(Phase::Quarantined) => {
                    eprintln!("WORKER_CLEANUP_QUARANTINED");
                    loop {
                        std::thread::park_timeout(Duration::from_secs(1));
                    }
                }
                Ok(_) | Err(_) => std::thread::sleep(POLL_INTERVAL),
            }
        };
        eprintln!(
            "WORKER_RECONNECT_BACKOFF generation={generation} cause={cause:?} delay_ms={delay_ms}"
        );
        let backoff_started = Instant::now();
        while backoff_started.elapsed() < Duration::from_millis(delay_ms) {
            if shutdown.requested() {
                if let Some(record) = &durable {
                    crate::native_recovery::finish(&lifecycle, record)?;
                }
                return Ok(());
            }
            lifecycle.revalidate()?;
            let remaining =
                Duration::from_millis(delay_ms).saturating_sub(backoff_started.elapsed());
            std::thread::sleep(
                remaining.min(Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS)),
            );
        }
        lifecycle
            .backoff_elapsed(backoff_started.elapsed().as_millis().min(u64::MAX as u128) as u64)?;
    }
}

async fn run_connection(
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    generation: u64,
    mut request: tokio_tungstenite::tungstenite::http::Request<()>,
    workloads: Workloads,
    cause: &mut Disconnect,
) -> io::Result<()> {
    let start = Instant::now();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)?;
    for (name, value) in lifecycle.signed_headers(timestamp_ms)? {
        request.headers_mut().insert(
            name,
            value.parse().map_err(|_| error("WORKER_AUTH_INVALID"))?,
        );
    }
    let config = WebSocketConfig::default()
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE_BYTES + 1024)
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let connection = connect_async_with_config(request, Some(config), true);
    tokio::pin!(connection);
    let mut socket = loop {
        if shutdown.requested() {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_millis(HANDSHAKE_TIMEOUT_MS) {
            *cause = Disconnect::Transient {
                reset_backoff: false,
            };
            return Err(error("WORKER_HANDSHAKE_TIMEOUT"));
        }
        tokio::select! {
            result = &mut connection => {
                match result {
                    Ok((socket, _)) => break socket,
                    Err(WebSocketError::Http(response)) => {
                        let status = response.status().as_u16();
                        *cause = classify_handshake(status,
                            response.body().as_deref().unwrap_or_default());
                        eprintln!("WORKER_WSS_HTTP_REJECTED status={status} cause={cause:?}");
                        return Err(error("WORKER_WSS_HTTP_REJECTED"));
                    }
                    Err(WebSocketError::Io(io_error)) if io_error.kind() != io::ErrorKind::InvalidData => {
                        *cause = Disconnect::Transient { reset_backoff: false };
                        return Err(error("WORKER_WSS_CONNECT_FAILED"));
                    }
                    Err(_) => return Err(error("WORKER_WSS_CONNECT_FAILED")),
                }
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    };
    lifecycle.upgraded(generation)?;
    let mut workloads = Some(workloads);
    let mut pending_ack = None;
    let capabilities: Vec<String> = CAPABILITIES
        .iter()
        .filter(|name| {
            lifecycle.snapshot().config().allow_shell
                || matches!(
                    **name,
                    "artifact.collect"
                        | "file.write"
                        | "process.status"
                        | "process.logs"
                        | "process.stop"
                )
        })
        .map(|name| (*name).to_owned())
        .collect();
    loop {
        if shutdown.requested() {
            return Ok(());
        }
        let now_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        if workloads.is_some() && now_ms >= HANDSHAKE_TIMEOUT_MS {
            *cause = Disconnect::Transient {
                reset_backoff: false,
            };
            return Err(error("WORKER_CONFIRMATION_TIMEOUT"));
        }
        if pending_ack.is_some_and(|deadline| now_ms >= deadline) {
            *cause = Disconnect::Transient {
                reset_backoff: true,
            };
            return Err(error("WORKER_HEARTBEAT_TIMEOUT"));
        }
        if lifecycle.heartbeat_due(generation, now_ms) {
            lifecycle.revalidate()?;
            let heartbeat = WorkerMessage::Heartbeat {
                at: timestamp()?,
                runtime: "rust".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                commit: crate::release::build_identity()
                    .map(|(commit, _)| commit.to_owned())
                    .unwrap_or_default(),
                platform: "linux/amd64".into(),
                uptime_seconds: start.elapsed().as_secs(),
                update_check_protocol: 0,
                capabilities: capabilities.clone(),
            };
            send(
                &mut socket,
                &heartbeat,
                lifecycle,
                shutdown,
                workloads.is_none(),
            )
            .await?;
            pending_ack = Some(now_ms.saturating_add(HEARTBEAT_INTERVAL_MS));
        }
        if workloads.is_none()
            && let Some((frame, emergency)) = lifecycle.native_tick(generation)?
        {
            send_frame(&mut socket, frame, lifecycle, shutdown, !emergency).await?;
            if emergency {
                *cause = Disconnect::Transient {
                    reset_backoff: true,
                };
                lifecycle.disconnect_native(*cause)?;
                drain_alert(&mut socket, lifecycle, shutdown, cause).await?;
                return Err(error("WORKER_MEMORY_EMERGENCY"));
            }
            if lifecycle.native_memory_pending() {
                continue;
            }
        }
        if workloads.is_none() && lifecycle.native_memory_pending() {
            continue;
        }
        let (delay, notification) = lifecycle.native_wait();
        let incoming = tokio::select! {
            message = socket.next() => message,
            _ = tokio::time::sleep(delay) => continue,
            _ = async {
                if let Some(notification) = notification {
                    notification.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => continue,
        };
        let incoming = match incoming {
            Some(Ok(message)) => message,
            None
            | Some(Err(
                WebSocketError::ConnectionClosed
                | WebSocketError::AlreadyClosed
                | WebSocketError::Io(_),
            )) => {
                *cause = Disconnect::Transient {
                    reset_backoff: lifecycle.phase() == Phase::Confirmed,
                };
                return Err(error("WORKER_WSS_DISCONNECTED"));
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        };
        if shutdown.requested() {
            return Ok(());
        }
        let bytes = match incoming {
            Message::Text(text) => text.as_bytes().to_vec(),
            Message::Ping(_) => {
                bounded_write(socket.flush(), lifecycle, shutdown, workloads.is_none()).await?;
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(frame) => {
                *cause = frame.map_or(
                    Disconnect::Transient {
                        reset_backoff: lifecycle.phase() == Phase::Confirmed,
                    },
                    |frame| {
                        let code = u16::from(frame.code);
                        let classified = classify_close(code, &frame.reason);
                        eprintln!("WORKER_WSS_CLOSED code={code} cause={classified:?}");
                        classified
                    },
                );
                return Err(error("WORKER_WSS_CLOSED"));
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        };
        let message = decode_server(&bytes).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
        match message {
            ServerMessage::Connected {
                worker_id,
                server_time,
            } if valid_gateway_time(&server_time) => {
                lifecycle.connected(generation, &worker_id)?;
            }
            ServerMessage::HeartbeatAck { server_time } if pending_ack.is_some() => {
                lifecycle.acknowledge(generation, &server_time)?;
                pending_ack = None;
                if let Some(workloads) = workloads.take() {
                    lifecycle.start_confirmed_runtime(
                        workloads,
                        capabilities
                            .iter()
                            .filter_map(|name| Operation::parse(name)),
                    )?;
                }
            }
            ServerMessage::Unknown => {}
            ServerMessage::Job {
                job_id, operation, ..
            } if workloads.is_none() => {
                let snapshot = crate::resource::memory_snapshot().ok();
                let code = if crate::runtime::valid_id(&job_id)
                    && capabilities.contains(&operation)
                    && crate::resource::blocks_start(&operation, snapshot)
                {
                    lifecycle.native_drive()?;
                    let alert = lifecycle.resource_alert(
                        "task_start",
                        snapshot.expect("blocked by snapshot"),
                        Default::default(),
                    )?;
                    send(&mut socket, &alert, lifecycle, shutdown, true).await?;
                    Some("WORKER_MEMORY_EMERGENCY")
                } else {
                    match lifecycle.native_offer(generation, bytes) {
                        Ok(()) => None,
                        Err(rejection) if rejection.to_string() == "WORKER_BUSY" => {
                            Some("WORKER_BUSY")
                        }
                        Err(rejection) => return Err(rejection),
                    }
                };
                if let Some(code) = code {
                    let reply = WorkerMessage::Result {
                        job_id,
                        ok: false,
                        result: None,
                        error: Some(WorkerError {
                            code: code.into(),
                            message: code.into(),
                        }),
                    };
                    send(&mut socket, &reply, lifecycle, shutdown, true).await?;
                }
            }
            ServerMessage::StreamOpen { stream_id, .. }
            | ServerMessage::StreamInput { stream_id, .. }
            | ServerMessage::StreamResize { stream_id, .. }
            | ServerMessage::StreamClose { stream_id }
                if workloads.is_none() =>
            {
                if let Err(rejection) = lifecycle.native_offer(generation, bytes) {
                    if rejection.to_string() != "WORKER_BUSY" {
                        return Err(rejection);
                    }
                    let reply = WorkerMessage::StreamError {
                        stream_id,
                        error: WorkerError {
                            code: "WORKER_BUSY".into(),
                            message: "Worker busy".into(),
                        },
                    };
                    send(&mut socket, &reply, lifecycle, shutdown, true).await?;
                }
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        }
    }
}

// No job admission during this short best-effort delivery window. The
// controller has already cancelled the owner and invalidated its receipt.
// A Gateway may still abort provider delivery; there is no alert ACK.
async fn drain_alert(
    socket: &mut Socket,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    cause: &mut Disconnect,
) -> io::Result<()> {
    let deadline = Instant::now() + ALERT_DRAIN_GRACE;
    while Instant::now() < deadline {
        let phase = shutdown.poll(lifecycle)?;
        if shutdown.requested() || matches!(phase, Phase::Quarantined | Phase::Stopped) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(POLL_INTERVAL.min(remaining), socket.next()).await {
            Err(_) => {}
            Ok(Some(Ok(Message::Close(Some(frame))))) => {
                let classified = classify_close(u16::from(frame.code), &frame.reason);
                if classified == Disconnect::Revoked {
                    *cause = classified;
                    lifecycle.disconnect_native(classified)?;
                }
                break;
            }
            Ok(Some(Ok(Message::Close(None)))) | Ok(None) | Ok(Some(Err(_))) => break,
            Ok(Some(Ok(_))) => {} // No dispatch or ACK from a retired generation.
        }
    }
    Ok(())
}

async fn send(
    socket: &mut Socket,
    message: &WorkerMessage,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let frame = encode_worker(message).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
    send_frame(socket, frame, lifecycle, shutdown, drive).await
}

async fn send_frame(
    socket: &mut Socket,
    bytes: Vec<u8>,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let text = String::from_utf8(bytes).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
    bounded_write(
        socket.send(Message::Text(text.into())),
        lifecycle,
        shutdown,
        drive,
    )
    .await
}

// Keep the controller ticking while one bounded frame is pending.
// A failed or partial write closes the connection; never resend it.
async fn bounded_write(
    write: impl std::future::Future<Output = Result<(), WebSocketError>>,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let write = tokio::time::timeout(WRITE_TIMEOUT, write);
    tokio::pin!(write);
    loop {
        if shutdown.requested() {
            return Err(error("WORKER_SHUTTING_DOWN"));
        }
        tokio::select! {
            result = &mut write => {
                return result
                    .map_err(|_| {
                        eprintln!("WORKER_WSS_WRITE_TIMEOUT");
                        io::Error::new(io::ErrorKind::ConnectionAborted, "WORKER_WSS_WRITE_TIMEOUT")
                    })?
                    .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "WORKER_WSS_WRITE_FAILED"));
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {
                if drive {
                    lifecycle.native_drive()?;
                }
            }
        }
    }
}
