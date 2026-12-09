#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use worker_rust::{
    agent::SyntheticSupervisor,
    containment::DrainEvidence,
    dispatch::{Operation, Policy, Rejection},
    files::Roots,
    isolated::{IsolatedSupervisor, Outcome, Request},
    lifecycle::Connection,
    process_log::LogDirectory,
    resource::MemorySnapshot,
    workload::{CleanupReason, Workloads},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
const ID: &str = "11111111-2222-4333-8444-555555555555";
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
                "brw-isolated-{}-{}",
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
    fn owner(&self) -> IsolatedSupervisor {
        let roots = Roots::open(std::slice::from_ref(&self.0), &self.0).expect("roots");
        let logs = LogDirectory::open(&self.0.join("logs")).expect("logs");
        let mut connection = Connection::new(ID.into()).expect("model");
        let generation = connection.begin_attempt().expect("generation");
        assert!(connection.upgraded(generation));
        assert!(connection.connected(generation, ID));
        assert!(connection.heartbeat_ack(generation, "2026-12-08T12:00:00.123Z"));
        let supervisor = SyntheticSupervisor::new(
            Workloads::new(roots, logs),
            Policy::new(
                [
                    Operation::WorkspaceExec,
                    Operation::ProcessStart,
                    Operation::ShellAttach,
                    Operation::ShellSend,
                ],
                true,
                3000,
            ),
            connection,
        );
        IsolatedSupervisor::new(supervisor).expect("owner")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn submit(id: &str, operation: &str, command: &str, now_ms: u64) -> Request {
    Request::Submit{now_ms,received_ms:now_ms,frame:serde_json::to_vec(&json!({"type":"job","job_id":id,"operation":operation,"payload":{"command":command},"timeout_ms":3000})).expect("frame")}
}
fn wait(owner: &mut IsolatedSupervisor) -> Outcome {
    let start = Instant::now();
    loop {
        if let Some(outcome) = owner.poll().expect("poll") {
            return outcome;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "local owner response"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn request(owner: &mut IsolatedSupervisor, request: Request) -> Outcome {
    owner.request(1, request).expect("request");
    wait(owner)
}
fn tick(owner: &mut IsolatedSupervisor, now_ms: u64, snapshot: MemorySnapshot) -> Outcome {
    request(
        owner,
        Request::Tick {
            now_ms,
            snapshot: Some(snapshot),
        },
    )
}
fn finish(owner: &mut IsolatedSupervisor, base: u64) {
    let start = Instant::now();
    while owner.evidence() != DrainEvidence::DirectHandlesOnly {
        assert!(matches!(
            tick(owner, base + start.elapsed().as_millis() as u64, NORMAL),
            Outcome::Suppressed
        ));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "direct handles not drained"
        );
    }
    assert_eq!(owner.last_accounting().active(), 0);
    owner.close_drained().expect("close");
    while !owner.try_join().expect("join") {
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn mailbox_single_inflight_and_owned_accounting() {
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    assert_eq!(
        owner.request(2, submit("stale", "workspace.exec", ":", 0)),
        Err(Rejection::StaleGeneration)
    );
    owner
        .request(1, submit("job", "workspace.exec", "sleep 2", 0))
        .expect("submit");
    assert!(owner.in_flight());
    assert_eq!(owner.request(1, Request::TakeReply), Err(Rejection::Busy));
    assert!(matches!(wait(&mut owner), Outcome::Submitted(Ok(()))));
    assert!(matches!(
        tick(&mut owner, 0, NORMAL),
        Outcome::Ticked(Ok(()))
    ));
    assert_eq!(owner.last_accounting().workspace, 1);
    assert!(matches!(
        request(&mut owner, submit("managed", "process.start", "sleep 2", 0)),
        Outcome::Submitted(Ok(()))
    ));
    assert!(matches!(
        tick(&mut owner, 0, NORMAL),
        Outcome::Ticked(Ok(()))
    ));
    assert_eq!(owner.last_accounting().managed, 1);
    assert_eq!(owner.last_accounting().active(), 2);
    owner
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("stop");
    assert_eq!(
        owner.request(1, submit("late", "workspace.exec", ":", 0)),
        Err(Rejection::Closed)
    );
    finish(&mut owner, 0);
}

#[test]
fn isolated_dispatch_result_and_ram_guard() {
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    assert!(matches!(
        request(
            &mut owner,
            submit("one", "workspace.exec", "printf fixture", 0)
        ),
        Outcome::Submitted(Ok(()))
    ));
    let start = Instant::now();
    loop {
        assert!(matches!(
            tick(&mut owner, start.elapsed().as_millis() as u64, NORMAL),
            Outcome::Ticked(Ok(()))
        ));
        match request(&mut owner, Request::TakeReply) {
            Outcome::Reply(Ok(Some(bytes))) => {
                let result: Value = serde_json::from_slice(&bytes).expect("reply");
                assert_eq!(result["result"]["stdout"], "fixture");
                break;
            }
            Outcome::Reply(Ok(None)) => {}
            other => panic!("unexpected {other:?}"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    let now = start.elapsed().as_millis() as u64;
    assert!(matches!(
        request(&mut owner, submit("ram", "workspace.exec", "sleep 2", now)),
        Outcome::Submitted(Ok(()))
    ));
    assert!(matches!(
        tick(&mut owner, now, NORMAL),
        Outcome::Ticked(Ok(()))
    ));
    assert_eq!(owner.last_accounting().workspace, 1);
    assert!(matches!(
        tick(&mut owner, now + 500, HIGH),
        Outcome::Ticked(Ok(()))
    ));
    owner
        .begin_cleanup(1, CleanupReason::AuthorityRevoked)
        .expect("stop");
    finish(&mut owner, now + 500);
}

#[test]
fn controller_idle_memory_freeze_and_monotonic_pump() {
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    assert!(owner.observe_memory(1, Some(HIGH)).expect("freeze"));
    assert_eq!(
        owner.request(1, submit("blocked", "workspace.exec", ":", 0)),
        Err(Rejection::MemoryEmergency)
    );
    assert_eq!(Rejection::MemoryEmergency.code(), "WORKER_MEMORY_EMERGENCY");
    assert!(
        owner
            .observe_memory(1, None)
            .expect("missing sample retains freeze")
    );
    assert!(
        !owner
            .observe_memory(1, Some(NORMAL))
            .expect("clear idle freeze")
    );
    assert!(owner.drive(1, 10, Some(NORMAL)).expect("drive").is_none());
    assert!(owner.in_flight());
    assert!(matches!(wait(&mut owner), Outcome::Ticked(Ok(()))));
    assert!(
        owner
            .drive(1, 11, Some(NORMAL))
            .expect("idle cadence")
            .is_none()
    );
    assert!(!owner.in_flight());
    assert!(owner.drive(1, 9, Some(NORMAL)).is_err());
    owner
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("cleanup");
    finish(&mut owner, 11);
}

#[test]
fn isolated_stream_roundtrip_with_bounded_control_and_events() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use worker_rust::protocol::{WorkerMessage, encode_worker};
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    fn control(owner: &mut IsolatedSupervisor, frame: Value) -> Outcome {
        request(
            owner,
            Request::StreamControl {
                frame: serde_json::to_vec(&frame).expect("frame"),
                snapshot: Some(NORMAL),
            },
        )
    }
    let opened = control(
        &mut owner,
        json!({"type":"stream_open","stream_id":"fixture-stream","operation":"shell.attach","payload":{"session_key":"fixture-shell"}}),
    );
    assert!(
        matches!(opened,Outcome::StreamControl(Ok(messages)) if matches!(&messages[0],WorkerMessage::StreamState{state,..} if state=="CONNECTED"))
    );
    assert!(
        matches!(control(&mut owner,json!({"type":"stream_resize","stream_id":"fixture-stream","cols":100,"rows":35})),Outcome::StreamControl(Ok(messages)) if messages.is_empty())
    );
    assert!(
        matches!(control(&mut owner,json!({"type":"stream_input","stream_id":"fixture-stream","data":STANDARD.encode(b"printf '\\nfixture-%s\\n' stream; stty size; exit\n")})),Outcome::StreamControl(Ok(messages)) if messages.is_empty())
    );
    let start = Instant::now();
    let mut bytes = Vec::new();
    loop {
        assert!(matches!(
            tick(&mut owner, start.elapsed().as_millis() as u64, NORMAL),
            Outcome::Ticked(Ok(()))
        ));
        match request(
            &mut owner,
            Request::StreamEvent {
                stream_id: "fixture-stream".into(),
            },
        ) {
            Outcome::StreamEvent(Ok(Some(event))) => {
                assert!(encode_worker(&event.message).is_ok());
                match event.message {
                    WorkerMessage::StreamOutput { data, .. } => {
                        bytes.extend(STANDARD.decode(data).expect("bytes"))
                    }
                    WorkerMessage::StreamClosed { reason, .. } => {
                        assert_eq!(reason, "shell-exited");
                        break;
                    }
                    _ => panic!("unexpected event"),
                }
            }
            Outcome::StreamEvent(Ok(None)) => {}
            other => panic!("unexpected {other:?}"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.lines().any(|line| line.trim() == "fixture-stream"));
    assert!(text.lines().any(|line| line.trim() == "35 100"));
    owner
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("cleanup");
    finish(&mut owner, start.elapsed().as_millis() as u64);
}

#[test]
fn stale_drive_and_reversed_request_do_not_poison_owner_clock() {
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    assert!(owner.drive(2, u64::MAX, Some(NORMAL)).is_err());
    assert!(matches!(
        request(&mut owner, submit("job", "workspace.exec", ":", 100)),
        Outcome::Submitted(Ok(()))
    ));
    assert_eq!(
        owner.request(
            1,
            Request::Tick {
                now_ms: 99,
                snapshot: Some(NORMAL)
            }
        ),
        Err(Rejection::ClockReversed)
    );
    assert!(matches!(
        tick(&mut owner, 100, NORMAL),
        Outcome::Ticked(Ok(()))
    ));
    owner
        .begin_cleanup(1, CleanupReason::Shutdown)
        .expect("cleanup");
    finish(&mut owner, 100);
}
