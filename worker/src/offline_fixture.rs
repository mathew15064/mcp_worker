//! Finite, in-memory protocol/clock fixture. No network client, socket,
//! actual receipt, live keys, or retry. Only test builds include this module.
use crate::{
    agent::SyntheticSupervisor,
    containment::DrainEvidence,
    dispatch::{Operation, Policy, Rejection},
    files::Roots,
    isolated::{IsolatedSupervisor, Outcome, Request},
    lifecycle::{Connection, Disconnect, Phase, valid_gateway_time},
    process_log::LogDirectory,
    protocol::{
        HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, ServerMessage, WorkerMessage, decode_server,
        encode_worker,
    },
    resource::{MEMORY_SAMPLE_MS, MemorySnapshot},
    workload::{CleanupReason, Workloads},
};
use std::{
    fs::DirBuilder,
    io,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const TIME: &str = "2026-12-08T12:00:00.123Z";
const NORMAL: MemorySnapshot = MemorySnapshot {
    total_bytes: 100,
    available_bytes: 3,
};
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct OfflineConfirmation {
    connection: Connection,
    generation: u64,
    now_ms: u64,
    deadline_ms: u64,
    awaiting_ack: bool,
}

impl OfflineConfirmation {
    fn new(now_ms: u64) -> Self {
        let mut connection = Connection::new(ID.into()).expect("fixture identity");
        let generation = connection.begin_attempt().expect("fixture attempt");
        Self {
            connection,
            generation,
            now_ms,
            deadline_ms: now_ms.saturating_add(HANDSHAKE_TIMEOUT_MS),
            awaiting_ack: false,
        }
    }

    fn advance(&mut self, now_ms: u64) -> io::Result<()> {
        if now_ms < self.now_ms {
            return Err(io::Error::other("WORKER_CLOCK_REVERSED"));
        }
        self.now_ms = now_ms;
        if self.connection.phase() != Phase::Confirmed && now_ms >= self.deadline_ms {
            self.connection.disconnect(
                self.generation,
                Disconnect::Transient {
                    reset_backoff: false,
                },
                0,
            );
            return Err(io::Error::other("WORKER_CONFIRMATION_TIMEOUT"));
        }
        Ok(())
    }

    fn upgraded(&mut self, now_ms: u64) -> io::Result<()> {
        self.advance(now_ms)?;
        if !self.connection.upgraded(self.generation) {
            return Err(io::Error::other("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(())
    }

    fn heartbeat(&mut self, now_ms: u64) -> io::Result<Option<Vec<u8>>> {
        self.advance(now_ms)?;
        if !self.connection.heartbeat_due(self.generation, now_ms) {
            return Ok(None);
        }
        self.awaiting_ack = true;
        // Deliberately no advertised capabilities or claim of release identity.
        let heartbeat = WorkerMessage::Heartbeat {
            at: TIME.into(),
            runtime: "rust".into(),
            version: "3.0.0".into(),
            commit: "0000000000000000000000000000000000000000".into(),
            platform: "linux/amd64".into(),
            uptime_seconds: now_ms / 1000,
            update_check_protocol: 0,
            process_id: None,
            executable_sha256: None,
                pair_maintenance: None,
            host_id: None,
            workspaces: None,
            capabilities: Vec::new(),
        };
        encode_worker(&heartbeat)
            .map(Some)
            .map_err(|_| io::Error::other("fixture encode"))
    }

    fn receive(&mut self, generation: u64, now_ms: u64, frame: &[u8]) -> io::Result<()> {
        if generation != self.generation {
            return Err(io::Error::other("STALE_CONNECTION_GENERATION"));
        }
        self.advance(now_ms)?;
        let message =
            decode_server(frame).map_err(|_| io::Error::other("WORKER_PROTOCOL_INVALID"))?;
        let accepted = match message {
            ServerMessage::Connected {
                worker_id,
                server_time,
            } if valid_gateway_time(&server_time) => {
                self.connection.connected(generation, &worker_id)
            }
            ServerMessage::HeartbeatAck { server_time } if self.awaiting_ack => {
                let accepted = self.connection.heartbeat_ack(generation, &server_time);
                if accepted {
                    self.awaiting_ack = false;
                }
                accepted
            }
            ServerMessage::Unknown => return Ok(()),
            _ => false,
        };
        if !accepted {
            return Err(io::Error::other("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(())
    }

    fn confirmed(self) -> io::Result<Connection> {
        if self.connection.phase() != Phase::Confirmed {
            return Err(io::Error::other("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(self.connection)
    }
}

fn confirmation() -> OfflineConfirmation {
    let mut fixture = OfflineConfirmation::new(0);
    fixture.upgraded(0).expect("modeled upgrade");
    let heartbeat = fixture.heartbeat(0).expect("heartbeat").expect("due");
    let heartbeat: serde_json::Value = serde_json::from_slice(&heartbeat).expect("frame");
    assert_eq!(heartbeat["type"], "heartbeat");
    assert_eq!(heartbeat["capabilities"], serde_json::json!([]));
    fixture.receive(1,1,br#"{"type":"connected","worker_id":"11111111-2222-4333-8444-555555555555","server_time":"2026-12-08T12:00:00.123Z"}"#).expect("connected fixture");
    fixture
        .receive(
            1,
            2,
            br#"{"type":"heartbeat_ack","server_time":"2026-12-08T12:00:00.123Z"}"#,
        )
        .expect("ack fixture");
    fixture
}

#[test]
fn offline_confirmation_and_heartbeat_cadence() {
    let mut fixture = confirmation();
    assert_eq!(fixture.connection.phase(), Phase::Confirmed);
    assert!(
        fixture
            .heartbeat(HEARTBEAT_INTERVAL_MS - 1)
            .expect("not due")
            .is_none()
    );
    assert!(
        fixture
            .heartbeat(HEARTBEAT_INTERVAL_MS)
            .expect("due")
            .is_some()
    );
    assert!(
        fixture
            .receive(
                1,
                HEARTBEAT_INTERVAL_MS,
                br#"{"type":"heartbeat_ack","server_time":"2026-12-08T12:00:00.123Z"}"#
            )
            .is_err()
    );
    fixture
        .receive(
            1,
            HEARTBEAT_INTERVAL_MS,
            br#"{"type":"heartbeat_ack","server_time":"2026-12-08T12:00:20.123Z"}"#,
        )
        .expect("new ack");
    assert!(
        fixture
            .receive(
                1,
                HEARTBEAT_INTERVAL_MS,
                br#"{"type":"heartbeat_ack","server_time":"2026-12-08T12:00:20.124Z"}"#
            )
            .is_err()
    );
    assert!(fixture.receive(2, u64::MAX, b"{}").is_err());
    assert!(
        fixture
            .heartbeat(HEARTBEAT_INTERVAL_MS + 1)
            .expect("stale event did not move clock")
            .is_none()
    );
}

#[test]
fn offline_handshake_timeout_requires_cleanup_without_retry() {
    let mut fixture = OfflineConfirmation::new(0);
    fixture.upgraded(0).expect("modeled upgrade");
    assert!(fixture.heartbeat(0).expect("heartbeat").is_some());
    assert!(
        fixture
            .receive(
                1,
                1,
                br#"{"type":"heartbeat_ack","server_time":"2026-12-08T12:00:00.123Z"}"#
            )
            .is_err()
    );
    assert!(fixture.heartbeat(HANDSHAKE_TIMEOUT_MS).is_err());
    assert!(matches!(
        fixture.connection.phase(),
        Phase::Cleanup(Disconnect::Transient { .. })
    ));
    assert!(!fixture.connection.backoff_elapsed(1, u64::MAX));
    assert!(fixture.connection.cleanup_finished(1, false, 0));
    assert_eq!(fixture.connection.phase(), Phase::Quarantined);
    assert!(fixture.connection.begin_attempt().is_none());
}

#[test]
fn offline_identity_mismatch_never_confirms() {
    let mut fixture = OfflineConfirmation::new(0);
    fixture.upgraded(0).expect("modeled upgrade");
    assert!(fixture.receive(1,1,br#"{"type":"connected","worker_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","server_time":"2026-12-08T12:00:00.123Z"}"#).is_err());
    assert_eq!(
        fixture.connection.phase(),
        Phase::Cleanup(Disconnect::IdentityMismatch)
    );
    assert!(fixture.confirmed().is_err());
}

struct Home(PathBuf);
impl Home {
    fn create() -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!(
                "brw-offline-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("fixture");
        DirBuilder::new()
            .mode(0o700)
            .create(path.join("logs"))
            .expect("logs");
        Self(path)
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn timed_local_pump_drives_jobs_and_cleanup_without_manual_ticks() {
    let home = Home::create();
    let roots = Roots::open(std::slice::from_ref(&home.0), &home.0).expect("roots");
    let logs = LogDirectory::open(&home.0.join("logs")).expect("logs");
    let connection = confirmation().confirmed().expect("fixture confirmation");
    let mut supervisor = SyntheticSupervisor::new(
        Workloads::new(roots, logs),
        Policy::new([Operation::WorkspaceExec, Operation::FileWrite], true, 1000),
        connection,
    );
    // No wall-clock sleeps inside jobs; actual owner thread runs disposable work.
    supervisor.submit(1,0,br#"{"type":"job","job_id":"write","operation":"file.write","payload":{"path":"fixture.txt","content":"fixture"},"timeout_ms":1000}"#).expect("queue");
    supervisor.submit(1,0,br#"{"type":"job","job_id":"job","operation":"workspace.exec","payload":{"command":"printf local-fixture"}}"#).expect("default timeout");
    let mut owner = IsolatedSupervisor::new(supervisor).expect("owner");
    let start = Instant::now();
    let mut next_memory_sample = 0;
    let mut replies = Vec::new();
    while replies.len() < 2 {
        let now_ms = start.elapsed().as_millis() as u64;
        assert!(now_ms < 2000, "finite fixture deadline");
        // Samples are independent of mailbox; never read actual host state.
        let snapshot = if now_ms >= next_memory_sample {
            next_memory_sample = now_ms + MEMORY_SAMPLE_MS;
            Some(NORMAL)
        } else {
            None
        };
        if let Some(outcome) = owner.drive(1, now_ms, snapshot).expect("drive") {
            match outcome {
                Outcome::Ticked(Ok(())) | Outcome::Reply(Ok(None)) => {}
                Outcome::Reply(Ok(Some(bytes))) => replies.push(
                    serde_json::from_slice::<serde_json::Value>(&bytes).expect("wire result"),
                ),
                other => panic!("unexpected {other:?}"),
            }
        }
        if !owner.in_flight() {
            owner.request(1, Request::TakeReply).expect("pull reply");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(replies[0]["job_id"], "write");
    assert_eq!(replies[0]["ok"], true);
    assert_eq!(replies[1]["result"]["stdout"], "local-fixture");
    assert_eq!(
        std::fs::read(home.0.join("fixture.txt")).expect("fixture"),
        b"fixture"
    );
    owner
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("cleanup");
    while owner.evidence() != DrainEvidence::DirectHandlesOnly {
        let now_ms = start.elapsed().as_millis() as u64;
        assert!(now_ms < 2000, "finite cleanup deadline");
        owner.drive(1, now_ms, Some(NORMAL)).expect("drain");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(owner.request(1, Request::TakeReply), Err(Rejection::Closed));
    owner.close_drained().expect("close");
    while !owner.try_join().expect("join") {
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn expired_startup_never_creates_managed_or_pty_handle() {
    use crate::{
        execution::StartRequest, pty::ShellRequest, resource::Cancellation, workload::WorkloadKind,
    };
    use std::path::Path;
    let home = Home::create();
    let roots = Roots::open(std::slice::from_ref(&home.0), &home.0).expect("roots");
    let logs = LogDirectory::open(&home.0.join("logs")).expect("logs");
    let mut workloads = Workloads::new(roots, logs);
    let generation = Cancellation::default();
    let expired = generation.child_until(Instant::now() - Duration::from_millis(1));
    let request = StartRequest {
        command: "printf no",
        cwd: Path::new("."),
        allow_shell: true,
        run_as: None,
        output_bytes: 32,
        timeout: Duration::from_secs(1),
    };
    assert_eq!(
        workloads
            .start_with_deadline(
                WorkloadKind::Managed,
                &request,
                generation.clone(),
                &expired,
                Some(NORMAL)
            )
            .expect_err("expired")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    let shell = ShellRequest {
        key: "fixture",
        cwd: Path::new("."),
        allow_shell: true,
        cols: 80,
        rows: 24,
    };
    assert_eq!(
        workloads
            .shell_open_with_deadline(&shell, generation.clone(), &expired, Some(NORMAL))
            .expect_err("expired")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    assert_eq!(workloads.active_count(), 0);
    assert!(generation.check().is_ok());
}

fn local_runtime(home: &Home, operations: &[Operation]) -> crate::runtime::LocalRuntime {
    let roots = Roots::open(std::slice::from_ref(&home.0), &home.0).expect("roots");
    let logs = LogDirectory::open(&home.0.join("logs")).expect("logs");
    let connection = confirmation().confirmed().expect("confirmation");
    crate::runtime::LocalRuntime::new(SyntheticSupervisor::new(
        Workloads::new(roots, logs),
        Policy::new(operations.iter().copied(), true, 3000),
        connection,
    ))
    .expect("runtime")
}

fn read_local(runtime: &mut crate::runtime::LocalRuntime) -> serde_json::Value {
    let start = Instant::now();
    loop {
        runtime
            .run_for(Duration::from_millis(20), || Some(NORMAL))
            .expect("runtime");
        if let Some(frame) = runtime.take_frame(1).expect("generation") {
            return serde_json::from_slice(&frame).expect("frame");
        }
        assert!(start.elapsed() < Duration::from_secs(2), "local output");
    }
}

fn finish_local(runtime: &mut crate::runtime::LocalRuntime) {
    use crate::runtime::RuntimeState;
    runtime
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("cleanup");
    assert_eq!(
        runtime
            .run_for(Duration::from_secs(2), || Some(NORMAL))
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
}

#[test]
fn runtime_owns_bounded_delivery_and_rejects_ungranted_operations() {
    use crate::runtime::RuntimeState;
    let home = Home::create();
    let mut runtime = local_runtime(&home, &[Operation::WorkspaceExec, Operation::FileWrite]);
    let frame=br#"{"type":"job","job_id":"one","operation":"workspace.exec","payload":{"command":"printf fixture"}}"#.to_vec();
    assert_eq!(
        runtime.offer(2, frame.clone()),
        Err(Rejection::StaleGeneration)
    );
    runtime.offer(1, frame.clone()).expect("offer");
    assert_eq!(runtime.offer(1, frame.clone()), Err(Rejection::Busy));
    let start = Instant::now();
    while runtime.delivery_bytes() == 0 {
        runtime
            .run_for(Duration::from_millis(20), || Some(NORMAL))
            .expect("drive");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    assert_eq!(runtime.offer(1, frame), Err(Rejection::Busy));
    let retained = runtime.delivery_bytes();
    assert_eq!(
        runtime
            .run_for(Duration::from_millis(40), || Some(NORMAL))
            .expect("backpressure"),
        RuntimeState::Running
    );
    assert_eq!(runtime.delivery_bytes(), retained);
    assert_eq!(runtime.take_frame(2), Err(Rejection::StaleGeneration));
    let result: serde_json::Value =
        serde_json::from_slice(&runtime.take_frame(1).expect("generation").expect("result"))
            .expect("JSON");
    assert_eq!(result["result"]["stdout"], "fixture");
    assert_eq!(runtime.delivery_bytes(), 0);
    runtime.offer(1,br#"{"type":"job","job_id":"denied","operation":"process.start","payload":{"command":"printf no > forbidden"}}"#.to_vec()).expect("local offer");
    let denied = read_local(&mut runtime);
    assert_eq!(denied["job_id"], "denied");
    assert_eq!(denied["error"]["code"], "WORKER_CAPABILITY_DENIED");
    assert!(!home.0.join("forbidden").exists());
    let oversize=serde_json::to_vec(&serde_json::json!({"type":"job","job_id":"large","operation":"file.write","payload":{"path":"forbidden","content":"x".repeat(2*1024*1024+1)}})).expect("fixture frame");
    runtime.offer(1, oversize).expect("offer");
    assert_eq!(read_local(&mut runtime)["error"]["code"], "FILE_TOO_LARGE");
    assert!(!home.0.join("forbidden").exists());
    finish_local(&mut runtime);
}

#[test]
fn runtime_pulls_stream_events_in_order_and_cancels_generation() {
    use crate::runtime::RuntimeState;
    use base64::{Engine, engine::general_purpose::STANDARD};
    let home = Home::create();
    let mut runtime = local_runtime(&home, &[Operation::ShellAttach, Operation::ShellSend]);
    runtime.offer(1,br#"{"type":"stream_open","stream_id":"fixture-stream","operation":"shell.attach","payload":{"session_key":"fixture-shell"}}"#.to_vec()).expect("open");
    let state = read_local(&mut runtime);
    assert_eq!(state["type"], "stream_state");
    let frame=serde_json::to_vec(&serde_json::json!({"type":"stream_input","stream_id":"fixture-stream","data":STANDARD.encode(b"printf '\\nfinal-%s\\n' fixture; exit\n")})).expect("input");
    // Consume any initial replay before offering input. Busy means the frame
    // was not accepted, so no uncertain mutation is retried.
    let start = Instant::now();
    let mut output = Vec::new();
    loop {
        match runtime.offer(1, frame.clone()) {
            Ok(()) => break,
            Err(Rejection::Busy) => {
                runtime
                    .run_for(Duration::from_millis(10), || Some(NORMAL))
                    .expect("drive");
                while let Some(bytes) = runtime.take_frame(1).expect("frame") {
                    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
                    if value["type"] == "stream_output" {
                        output.extend(
                            STANDARD
                                .decode(value["data"].as_str().expect("data"))
                                .expect("bytes"),
                        );
                    }
                }
            }
            Err(error) => panic!("unexpected {error:?}"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    loop {
        let event = read_local(&mut runtime);
        match event["type"].as_str() {
            Some("stream_output") => output.extend(
                STANDARD
                    .decode(event["data"].as_str().expect("data"))
                    .expect("bytes"),
            ),
            Some("stream_closed") => {
                assert_eq!(event["reason"], "shell-exited");
                break;
            }
            _ => panic!("unexpected event: {event}"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    assert!(
        String::from_utf8_lossy(&output)
            .lines()
            .any(|line| line.trim() == "final-fixture")
    );
    assert_eq!(
        runtime.disconnect(2, Disconnect::Revoked),
        Err(Rejection::StaleGeneration)
    );
    runtime
        .disconnect(
            1,
            Disconnect::Transient {
                reset_backoff: true,
            },
        )
        .expect("disconnect");
    assert_eq!(runtime.take_frame(1), Err(Rejection::Closed));
    assert_eq!(
        runtime
            .run_for(Duration::from_secs(2), || Some(NORMAL))
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
}

#[test]
fn runtime_cancels_staged_work_before_dispatch() {
    let home = Home::create();
    let mut runtime = local_runtime(&home, &[Operation::FileWrite]);
    runtime.offer(1,br#"{"type":"job","job_id":"pending","operation":"file.write","payload":{"path":"forbidden","content":"no"}}"#.to_vec()).expect("stage");
    runtime.disconnect(1, Disconnect::Revoked).expect("revoke");
    assert_eq!(
        runtime
            .run_for(Duration::from_secs(2), || Some(NORMAL))
            .expect("drain"),
        crate::runtime::RuntimeState::DirectHandlesJoined
    );
    assert!(!home.0.join("forbidden").exists());
    assert_eq!(runtime.delivery_bytes(), 0);
}

#[test]
fn staged_job_deadline_includes_wait_before_owner_dispatch() {
    let home = Home::create();
    let mut runtime = local_runtime(&home, &[Operation::FileWrite]);
    runtime.offer(1,br#"{"type":"job","job_id":"expired","operation":"file.write","payload":{"path":"forbidden","content":"no"},"timeout_ms":100}"#.to_vec()).expect("stage");
    std::thread::sleep(Duration::from_millis(120));
    let result = read_local(&mut runtime);
    assert_eq!(result["error"]["code"], "WORKER_JOB_TIMEOUT");
    assert!(!home.0.join("forbidden").exists());
    finish_local(&mut runtime);
}

#[test]
fn go_resize_missing_dimensions_use_default() {
    let message =
        decode_server(br#"{"type":"stream_resize","stream_id":"fixture"}"#).expect("resize");
    assert_eq!(
        message,
        ServerMessage::StreamResize {
            stream_id: "fixture".into(),
            cols: 80,
            rows: 24
        }
    );
}

#[test]
fn runtime_memory_cleanup_continues_with_held_delivery() {
    use crate::runtime::RuntimeState;
    let home = Home::create();
    let mut runtime = local_runtime(&home, &[Operation::ProcessStart]);
    runtime.offer(1, br#"{"type":"job","job_id":"managed","operation":"process.start","payload":{"command":"sleep 2"},"timeout_ms":1000}"#.to_vec()).expect("stage");
    let start = Instant::now();
    while runtime.delivery_bytes() == 0 {
        runtime
            .run_for(Duration::from_millis(20), || Some(NORMAL))
            .expect("drive");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    // Hold the start result instead of reading it. An independent synthetic
    // sample must still cancel the generation and drain the owned child.
    let high = MemorySnapshot {
        total_bytes: 100,
        available_bytes: 2,
    };
    assert_eq!(
        runtime
            .run_for(Duration::from_secs(2), || Some(high))
            .expect("RAM cleanup"),
        RuntimeState::DirectHandlesJoined
    );
    assert_eq!(runtime.delivery_bytes(), 0);
    assert_eq!(runtime.take_frame(1), Err(Rejection::Closed));
    assert_eq!(runtime.offer(1, br#"{"type":"job","job_id":"late","operation":"process.start","payload":{"command":":"}}"#.to_vec()), Err(Rejection::Closed));
}
