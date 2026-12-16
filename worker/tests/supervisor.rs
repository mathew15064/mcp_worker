#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use worker_rust::{
    agent::{ACTIVE_TICK_MS, OUTBOUND_BYTES, SyntheticSupervisor},
    dispatch::{MAX_JOB_FRAME, Operation, Policy, Rejection},
    files::Roots,
    lifecycle::Connection,
    process_log::LogDirectory,
    protocol::MAX_CONCURRENT_JOBS,
    resource::{MemorySnapshot, parse_meminfo},
    workload::{CleanupReason, RegistryState, Workloads},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const ID: &str = "11111111-2222-4333-8444-555555555555";
const NOW: &str = "2026-12-08T12:00:00.123Z";
const NORMAL: MemorySnapshot = MemorySnapshot {
    total_bytes: 100,
    available_bytes: 3,
};
const HIGH: MemorySnapshot = MemorySnapshot {
    total_bytes: 100,
    available_bytes: 2,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!(
                "brw-supervisor-{}-{}",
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
    fn supervisor(
        &self,
        allowed: &[Operation],
        allow_shell: bool,
        confirmed: bool,
    ) -> SyntheticSupervisor {
        let roots = Roots::open(std::slice::from_ref(&self.0), &self.0).expect("roots");
        let logs = LogDirectory::open(&self.0.join("logs")).expect("logs");
        let mut connection = Connection::new(ID.into()).expect("model");
        let generation = connection.begin_attempt().expect("generation");
        assert!(connection.upgraded(generation));
        if confirmed {
            assert!(connection.connected(generation, ID));
            assert!(connection.heartbeat_ack(generation, NOW));
        }
        SyntheticSupervisor::new(
            Workloads::new(roots, logs),
            Policy::new(allowed.iter().copied(), allow_shell, 300_000),
            connection,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn job(id: &str, operation: &str, payload: Value, timeout_ms: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"type":"job","job_id":id,"operation":operation,"payload":payload,"timeout_ms":timeout_ms})).expect("frame")
}

fn reply(supervisor: &mut SyntheticSupervisor) -> Value {
    let bytes = supervisor
        .take_reply(1)
        .expect("generation")
        .expect("reply");
    serde_json::from_slice(&bytes).expect("JSON")
}

fn drive_reply(supervisor: &mut SyntheticSupervisor, base: u64) -> Value {
    let start = Instant::now();
    loop {
        supervisor
            .tick(base + start.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("tick");
        if let Some(bytes) = supervisor.take_reply(1).expect("generation") {
            return serde_json::from_slice(&bytes).expect("JSON");
        }
        assert!(start.elapsed() < Duration::from_secs(2), "reply deadline");
        std::thread::sleep(Duration::from_millis(ACTIVE_TICK_MS));
    }
}

#[test]
fn preconfirmation_and_stale_generation_rejected() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, false);
    let frame = job(
        "one",
        "workspace.exec",
        json!({"command":"printf forbidden > sentinel"}),
        1000,
    );
    assert_eq!(
        supervisor.submit(1, 0, &frame),
        Err(Rejection::NotConfirmed)
    );
    assert_eq!(
        supervisor.submit(2, 0, &frame),
        Err(Rejection::StaleGeneration)
    );
    supervisor.tick(0, Some(NORMAL)).expect("tick");
    assert_eq!(supervisor.outstanding(), 0);
    assert!(!fixture.0.join("sentinel").exists());
}

#[test]
fn authorization_payload_and_frame_limits() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], false, true);
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job(
                "shell",
                "workspace.exec",
                json!({"command":"printf no"}),
                1000
            )
        ),
        Err(Rejection::ShellDisabled)
    );
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job("cap", "process.start", json!({"command":"printf no"}), 1000)
        ),
        Err(Rejection::CapabilityDenied)
    );
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job("unsupported", "worker.self_uninstall", json!({}), 1000)
        ),
        Err(Rejection::LocalUninstallRequired)
    );
    assert_eq!(Rejection::LocalUninstallRequired.code(), "WORKER_LOCAL_UNINSTALL_REQUIRED");
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    for payload in [
        json!({"command":"printf no","allow_shell":true}),
        json!({"command":1}),
        json!({"command":"\u{0}"}),
        json!({"command":""}),
    ] {
        assert_eq!(
            supervisor.submit(1, 0, &job("bad", "workspace.exec", payload, 1000)),
            Err(Rejection::InvalidPayload)
        );
    }
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job(
                "runas",
                "workspace.exec",
                json!({"command":"printf no","run_as":"other"}),
                1000
            )
        ),
        Err(Rejection::RunAsUnsupported)
    );
    assert_eq!(
        supervisor.submit(1, 0, &vec![b' '; MAX_JOB_FRAME + 1]),
        Err(Rejection::InvalidEnvelope)
    );
    assert_eq!(
        supervisor.submit(1, 0, b"{"),
        Err(Rejection::InvalidEnvelope)
    );
    assert_eq!(supervisor.outstanding(), 0);
}

#[test]
fn global_limit_across_operations_and_unconsumed_replies() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[Operation::WorkspaceExec, Operation::ProcessStart],
        true,
        true,
    );
    for index in 0..MAX_CONCURRENT_JOBS {
        let operation = if index % 2 == 0 {
            "workspace.exec"
        } else {
            "process.start"
        };
        supervisor
            .submit(
                1,
                0,
                &job(
                    &format!("job-{index}"),
                    operation,
                    json!({"command":"printf no"}),
                    100,
                ),
            )
            .expect("slot");
    }
    assert_eq!(supervisor.outstanding(), 32);
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job(
                "extra",
                "workspace.exec",
                json!({"command":"printf no"}),
                100
            )
        ),
        Err(Rejection::Busy)
    );
    // Expire queued work without launching any children.
    for _ in 0..32 {
        supervisor.tick(100, Some(NORMAL)).expect("expire");
    }
    assert_eq!(supervisor.active_count(), 0);
    assert_eq!(supervisor.outstanding(), 32);
    assert_eq!(
        supervisor.submit(
            1,
            100,
            &job(
                "extra",
                "workspace.exec",
                json!({"command":"printf no"}),
                100
            )
        ),
        Err(Rejection::Busy)
    );
    let first = reply(&mut supervisor);
    assert_eq!(first["error"]["code"], "WORKER_JOB_TIMEOUT");
    supervisor
        .submit(
            1,
            100,
            &job(
                "extra",
                "workspace.exec",
                json!({"command":"printf no"}),
                100,
            ),
        )
        .expect("freed slot");
    assert_eq!(supervisor.outstanding(), 32);
    assert!(supervisor.outbound_bytes() <= OUTBOUND_BYTES);
}

#[test]
fn duplicate_and_monotonic_clock() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    let frame = job(
        "same",
        "workspace.exec",
        json!({"command":"printf no"}),
        100,
    );
    supervisor.submit(1, 10, &frame).expect("queued");
    assert_eq!(
        supervisor.submit(1, 10, &frame),
        Err(Rejection::DuplicateJob)
    );
    assert_eq!(
        supervisor.submit(1, 9, &frame),
        Err(Rejection::ClockReversed)
    );
    supervisor.tick(110, Some(NORMAL)).expect("expired");
    assert_eq!(
        supervisor.submit(1, 110, &frame),
        Err(Rejection::DuplicateJob)
    );
    assert_eq!(
        reply(&mut supervisor)["error"]["code"],
        "WORKER_JOB_TIMEOUT"
    );
    assert_eq!(supervisor.outstanding(), 0);
}

#[test]
fn local_workspace_dispatch_and_idle_cadence() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    assert_eq!(supervisor.next_tick_ms(), 500);
    supervisor
        .submit(
            1,
            0,
            &job(
                "workspace",
                "workspace.exec",
                json!({"command":"printf fixture; exit 7","max_output_bytes":64}),
                1000,
            ),
        )
        .expect("queued");
    assert_eq!(supervisor.next_tick_ms(), 10);
    let result = drive_reply(&mut supervisor, 0);
    assert_eq!(result["job_id"], "workspace");
    assert_eq!(result["ok"], true);
    assert_eq!(result["result"]["stdout"], "fixture");
    assert_eq!(result["result"]["exit_code"], 7);
    assert_eq!(supervisor.outstanding(), 0);
    assert_eq!(supervisor.next_tick_ms(), 500);
}

#[test]
fn workspace_cwd_missing_null_empty_and_explicit() {
    for cwd in [None, Some(Value::Null), Some(json!("")), Some(json!("subdir"))] {
        let fixture = Fixture::new();
        let subdir = fixture.0.join("subdir");
        fs::create_dir(&subdir).expect("subdir");
        let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
        let mut payload = json!({"command":"pwd","run_as":null});
        let expected = if cwd.as_ref() == Some(&json!("subdir")) {
            &subdir
        } else {
            &fixture.0
        };
        if let Some(cwd) = cwd {
            payload["cwd"] = cwd;
        }
        supervisor
            .submit(1, 0, &job("cwd", "workspace.exec", payload, 1000))
            .expect("valid CWD");
        let result = drive_reply(&mut supervisor, 0);
        assert_eq!(result["ok"], true);
        assert_eq!(result["result"]["exit_code"], 0);
        assert_eq!(result["result"]["stdout"].as_str().expect("stdout").trim_end(), expected.to_str().expect("path"));
    }
}

#[test]
fn workspace_and_process_cwd_invalid_values_remain_rejected() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec, Operation::ProcessStart], true, true);
    for operation in ["workspace.exec", "process.start"] {
        for cwd in [json!(42), json!(false), json!([]), json!({}), json!("\u{0}"), json!("x".repeat(4097))] {
            let payload = json!({"command":"printf forbidden","cwd":cwd});
            assert_eq!(
                supervisor.submit(1, 0, &job("invalid-cwd", operation, payload, 1000)),
                Err(Rejection::InvalidPayload)
            );
        }
    }
    assert_eq!(supervisor.outstanding(), 0);
}

#[test]
fn managed_start_status_and_log_dispatch() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[
            Operation::ProcessStart,
            Operation::ProcessStatus,
            Operation::ProcessLogs,
        ],
        true,
        true,
    );
    supervisor
        .submit(
            1,
            0,
            &job(
                "start",
                "process.start",
                json!({"command":"printf fixture","cwd":null,"run_as":null}),
                1000,
            ),
        )
        .expect("start");
    supervisor.tick(0, Some(NORMAL)).expect("dispatch");
    let start = reply(&mut supervisor);
    assert_eq!(start["ok"], true);
    let process_id = start["result"]["process_id"].as_str().expect("id");
    let wait = Instant::now();
    while supervisor.active_count() != 0 {
        supervisor
            .tick(wait.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("tick");
        assert!(wait.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    let now = wait.elapsed().as_millis() as u64;
    supervisor
        .submit(
            1,
            now,
            &job(
                "status",
                "process.status",
                json!({"process_id":process_id}),
                1000,
            ),
        )
        .expect("status");
    supervisor
        .submit(
            1,
            now,
            &job(
                "logs",
                "process.logs",
                json!({"process_id":process_id,"max_bytes":3}),
                1000,
            ),
        )
        .expect("logs");
    supervisor.tick(now, Some(NORMAL)).expect("status");
    assert_eq!(reply(&mut supervisor)["result"]["state"], "EXITED");
    supervisor.tick(now, Some(NORMAL)).expect("logs");
    let page = reply(&mut supervisor);
    assert_eq!(page["result"]["text"], "fix");
    assert_eq!(page["result"]["next_cursor"], 3);
}

#[test]
fn generation_cancel_discards_queued_and_active_work() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "active",
                "workspace.exec",
                json!({"command":"sleep 2"}),
                3000,
            ),
        )
        .expect("active");
    supervisor.tick(0, Some(NORMAL)).expect("start");
    assert_eq!(supervisor.active_count(), 1);
    supervisor
        .submit(
            1,
            0,
            &job(
                "queued",
                "workspace.exec",
                json!({"command":"printf no > sentinel"}),
                3000,
            ),
        )
        .expect("queue");
    assert_eq!(
        supervisor.cancel_generation(2, CleanupReason::AuthorityRevoked),
        Err(Rejection::StaleGeneration)
    );
    supervisor
        .cancel_generation(1, CleanupReason::AuthorityRevoked)
        .expect("cancel");
    assert_eq!(supervisor.outstanding(), 0);
    assert_eq!(supervisor.take_reply(1), Err(Rejection::Closed));
    let start = Instant::now();
    while supervisor.active_count() != 0 {
        supervisor
            .tick(start.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("drain");
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(supervisor.registry_state(), RegistryState::Stopped);
    assert!(!fixture.0.join("sentinel").exists());
    assert_eq!(
        supervisor.submit(
            1,
            2000,
            &job(
                "new",
                "workspace.exec",
                json!({"command":"printf no"}),
                1000
            )
        ),
        Err(Rejection::Closed)
    );
}

#[test]
fn ram_guard_zero_and_active_emergency() {
    let zero =
        parse_meminfo("MemTotal: 100 kB\nMemAvailable: 0 kB\nMemFree: 10 kB\nCached: 20 kB\n")
            .expect("zero snapshot");
    assert_eq!(zero.available_bytes, 0);
    assert!(zero.emergency());
    let missing =
        parse_meminfo("MemTotal: 100 kB\nMemFree: 10 kB\nCached: 20 kB\n").expect("fallback");
    assert_eq!(missing.available_bytes, 30 * 1024);
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "start-denied",
                "workspace.exec",
                json!({"command":"printf no > sentinel"}),
                1000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(zero)).expect("RAM");
    assert_eq!(
        reply(&mut supervisor)["error"]["code"],
        "WORKER_MEMORY_EMERGENCY"
    );
    assert!(!fixture.0.join("sentinel").exists());
    supervisor
        .submit(
            1,
            0,
            &job(
                "active",
                "workspace.exec",
                json!({"command":"sleep 2"}),
                3000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(NORMAL)).expect("start");
    supervisor.tick(500, Some(HIGH)).expect("RAM cleanup");
    let start = Instant::now();
    loop {
        supervisor
            .tick(500 + start.elapsed().as_millis() as u64, Some(HIGH))
            .expect("drain");
        if let Some(bytes) = supervisor.take_reply(1).expect("reply") {
            let result: Value = serde_json::from_slice(&bytes).expect("JSON");
            assert_eq!(result["error"]["code"], "WORKER_MEMORY_EMERGENCY");
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn out_of_root_denied_at_dispatch() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::WorkspaceExec], true, true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "outside",
                "workspace.exec",
                json!({"command":"printf no","cwd":Path::new("../")}),
                1000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(NORMAL)).expect("dispatch");
    let result = reply(&mut supervisor);
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "WORKER_PATH_DENIED");
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn running_workspace_counts_against_global_admission() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[Operation::WorkspaceExec, Operation::ProcessStart],
        true,
        true,
    );
    supervisor
        .submit(
            1,
            0,
            &job(
                "running",
                "workspace.exec",
                json!({"command":"sleep 2"}),
                3000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(NORMAL)).expect("start");
    assert_eq!(supervisor.active_count(), 1);
    for index in 0..31 {
        supervisor
            .submit(
                1,
                0,
                &job(
                    &format!("pending-{index}"),
                    "process.start",
                    json!({"command":":"}),
                    3000,
                ),
            )
            .expect("pending");
    }
    assert_eq!(supervisor.outstanding(), 32);
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job("extra", "process.start", json!({"command":":"}), 3000)
        ),
        Err(Rejection::Busy)
    );
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("cancel");
    let start = Instant::now();
    while supervisor.active_count() != 0 {
        supervisor
            .tick(start.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("drain");
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(supervisor.registry_state(), RegistryState::Stopped);
}

#[test]
fn file_and_artifact_dispatch_with_capabilities() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[Operation::FileWrite, Operation::ArtifactCollect],
        false,
        true,
    );
    let content = "x".repeat(300 * 1024);
    supervisor
        .submit(
            1,
            0,
            &job(
                "write",
                "file.write",
                json!({"path":"fixture.txt","content":content}),
                1000,
            ),
        )
        .expect("write beyond old 256 KiB frame");
    supervisor.tick(0, Some(NORMAL)).expect("write");
    assert_eq!(reply(&mut supervisor)["ok"], true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "read",
                "artifact.collect",
                json!({"path":"fixture.txt","max_bytes":400*1024}),
                1000,
            ),
        )
        .expect("read");
    supervisor.tick(0, Some(NORMAL)).expect("collect");
    let result = reply(&mut supervisor);
    assert_eq!(result["result"]["size"], 300 * 1024);
    assert_eq!(
        result["result"]["text"].as_str().expect("text").len(),
        300 * 1024
    );
    supervisor
        .submit(
            1,
            0,
            &job(
                "outside",
                "file.write",
                json!({"path":"../not-authorized","content":"no"}),
                1000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(NORMAL)).expect("reject");
    assert_eq!(
        reply(&mut supervisor)["error"]["code"],
        "WORKER_PATH_DENIED"
    );
}

#[test]
fn inbound_byte_budget_across_jobs() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::FileWrite], false, true);
    let content = "x".repeat(2 * 1024 * 1024);
    for index in 0..3 {
        supervisor
            .submit(
                1,
                0,
                &job(
                    &format!("write-{index}"),
                    "file.write",
                    json!({"path":"never-written","content":content}),
                    100,
                ),
            )
            .expect("queue");
    }
    assert_eq!(
        supervisor.submit(
            1,
            0,
            &job(
                "overflow",
                "file.write",
                json!({"path":"never-written","content":content}),
                100
            )
        ),
        Err(Rejection::Busy)
    );
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("discard");
    supervisor.tick(100, Some(NORMAL)).expect("cleanup");
    assert!(!fixture.0.join("never-written").exists());
}

#[test]
fn shell_attach_requires_grant_and_send_grant() {
    use worker_rust::protocol::WorkerMessage;
    let fixture = Fixture::new();
    let open=br#"{"type":"stream_open","stream_id":"fixture-stream","operation":"shell.attach","payload":{"session_key":"fixture-shell"}}"#;
    let input = br#"{"type":"stream_input","stream_id":"fixture-stream","data":"YQ=="}"#;
    let mut denied = fixture.supervisor(&[Operation::ShellSend], true, true);
    assert_eq!(
        denied.stream_control(1, open, Some(NORMAL)),
        Err(Rejection::CapabilityDenied)
    );
    let mut supervisor = fixture.supervisor(&[Operation::ShellAttach], true, true);
    let messages = supervisor
        .stream_control(1, open, Some(NORMAL))
        .expect("attach");
    assert!(matches!(&messages[0],WorkerMessage::StreamState{state,..} if state=="CONNECTED"));
    assert_eq!(
        supervisor.stream_control(1, input, Some(NORMAL)),
        Err(Rejection::CapabilityDenied)
    );
    assert_eq!(
        supervisor.stream_control(2, open, Some(NORMAL)),
        Err(Rejection::StaleGeneration)
    );
    supervisor
        .stream_control(
            1,
            br#"{"type":"stream_close","stream_id":"fixture-stream"}"#,
            Some(NORMAL),
        )
        .expect("detach");
    let event = supervisor
        .next_stream_event(1, "fixture-stream")
        .expect("event")
        .expect("closed");
    assert!(matches!(event.message,WorkerMessage::StreamClosed{reason,..} if reason=="detached"));
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("cleanup");
}

#[test]
fn private_tmux_dispatch_never_adopts_unowned_session() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::TmuxInspect], true, true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "inspect",
                "tmux.inspect",
                json!({"tmux_session":"fixture"}),
                1000,
            ),
        )
        .expect("queue");
    supervisor.tick(0, Some(NORMAL)).expect("dispatch");
    assert_eq!(
        reply(&mut supervisor)["error"]["code"],
        "TMUX_SESSION_NOT_FOUND"
    );
}

#[test]
fn managed_stop_dispatch_waits_for_owned_exit() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[Operation::ProcessStart, Operation::ProcessStop],
        true,
        true,
    );
    supervisor
        .submit(
            1,
            0,
            &job("start", "process.start", json!({"command":"sleep 2"}), 3000),
        )
        .expect("start");
    supervisor.tick(0, Some(NORMAL)).expect("dispatch");
    let started = reply(&mut supervisor);
    let id = started["result"]["process_id"].as_str().expect("id");
    supervisor
        .submit(
            1,
            0,
            &job(
                "stop",
                "process.stop",
                json!({"process_id":id,"grace_ms":25,"force":true}),
                1000,
            ),
        )
        .expect("stop");
    supervisor.tick(0, Some(NORMAL)).expect("stop request");
    let stopped = drive_reply(&mut supervisor, 0);
    assert_eq!(stopped["ok"], true);
    assert_eq!(stopped["result"]["state"], "EXITED");
    assert!(stopped["result"]["forced"].is_boolean());
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn pty_job_dispatch_roundtrip() {
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(
        &[
            Operation::ShellInspect,
            Operation::ShellSend,
            Operation::ShellRead,
            Operation::ShellInterrupt,
        ],
        true,
        true,
    );
    supervisor
        .submit(
            1,
            0,
            &job(
                "inspect",
                "shell.inspect",
                json!({"session_key":"fixture"}),
                1000,
            ),
        )
        .expect("inspect");
    supervisor.tick(0, Some(NORMAL)).expect("tick");
    assert_eq!(reply(&mut supervisor)["ok"], true);
    supervisor
        .submit(
            1,
            0,
            &job(
                "send",
                "shell.send",
                json!({"session_key":"fixture","text":"printf '\\nfixture-%s\\n' ready"}),
                1000,
            ),
        )
        .expect("send");
    supervisor.tick(0, Some(NORMAL)).expect("tick");
    assert_eq!(reply(&mut supervisor)["result"]["code"], "INPUT_SENT");
    let start = Instant::now();
    loop {
        let now = start.elapsed().as_millis() as u64;
        supervisor
            .submit(
                1,
                now,
                &job(
                    "read",
                    "shell.read",
                    json!({"session_key":"fixture","lines":50}),
                    1000,
                ),
            )
            .expect("read");
        supervisor.tick(now, Some(NORMAL)).expect("tick");
        if reply(&mut supervisor)["result"]["text"]
            .as_str()
            .is_some_and(|text| text.lines().any(|line| line.trim() == "fixture-ready"))
        {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    let now = start.elapsed().as_millis() as u64;
    supervisor
        .submit(
            1,
            now,
            &job(
                "interrupt",
                "shell.interrupt",
                json!({"session_key":"fixture"}),
                1000,
            ),
        )
        .expect("interrupt");
    supervisor.tick(now, Some(NORMAL)).expect("tick");
    assert_eq!(reply(&mut supervisor)["result"]["code"], "INTERRUPT_SENT");
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("cleanup");
}

#[test]
fn tmux_job_dispatch_on_explicitly_owned_fixture() {
    use worker_rust::resource::Cancellation;
    let fixture = Fixture::new();
    let roots = Roots::open(std::slice::from_ref(&fixture.0), &fixture.0).expect("roots");
    let logs = LogDirectory::open(&fixture.0.join("logs")).expect("logs");
    let mut workloads = Workloads::new(roots, logs);
    workloads
        .tmux_start("fixture", true, &Cancellation::default(), Some(NORMAL))
        .expect("private tmux");
    let mut connection = Connection::new(ID.into()).expect("model");
    assert_eq!(connection.begin_attempt(), Some(1));
    assert!(connection.upgraded(1));
    assert!(connection.connected(1, ID));
    assert!(connection.heartbeat_ack(1, NOW));
    let mut supervisor = SyntheticSupervisor::new(
        workloads,
        Policy::new(
            [
                Operation::TmuxInspect,
                Operation::TmuxSend,
                Operation::TmuxRead,
                Operation::TmuxInterrupt,
            ],
            true,
            3000,
        ),
        connection,
    );
    for (id, op, payload) in [
        ("inspect", "tmux.inspect", json!({"tmux_session":"fixture"})),
        (
            "send",
            "tmux.send",
            json!({"tmux_session":"fixture","text":"printf 'fixture-%s\\n' ready"}),
        ),
        (
            "interrupt",
            "tmux.interrupt",
            json!({"tmux_session":"fixture"}),
        ),
    ] {
        supervisor
            .submit(1, 0, &job(id, op, payload, 3000))
            .expect("queue");
        supervisor.tick(0, Some(NORMAL)).expect("tick");
        assert_eq!(reply(&mut supervisor)["ok"], true);
    }
    supervisor
        .submit(
            1,
            0,
            &job(
                "read",
                "tmux.read",
                json!({"tmux_session":"fixture","lines":50}),
                3000,
            ),
        )
        .expect("read");
    supervisor.tick(0, Some(NORMAL)).expect("tick");
    assert_eq!(reply(&mut supervisor)["ok"], true);
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("cleanup");
}

#[test]
fn duplicate_stream_open_does_not_create_an_extra_shell() {
    use worker_rust::protocol::WorkerMessage;
    let fixture = Fixture::new();
    let mut supervisor = fixture.supervisor(&[Operation::ShellAttach], true, true);
    let frame = br#"{"type":"stream_open","stream_id":"same","operation":"shell.attach","payload":{"session_key":"first"}}"#;
    assert!(matches!(
        &supervisor
            .stream_control(1, frame, Some(NORMAL))
            .expect("open")[0],
        WorkerMessage::StreamState { .. }
    ));
    assert_eq!(supervisor.active_count(), 1);
    let duplicate=br#"{"type":"stream_open","stream_id":"same","operation":"shell.attach","payload":{"session_key":"second"}}"#;
    let response = supervisor
        .stream_control(1, duplicate, Some(NORMAL))
        .expect("error envelope");
    assert!(
        matches!(&response[0],WorkerMessage::StreamError{error,..} if error.code=="SHELL_STREAM_INVALID")
    );
    assert_eq!(supervisor.active_count(), 1);
    supervisor
        .cancel_generation(1, CleanupReason::Shutdown)
        .expect("cleanup");
}
