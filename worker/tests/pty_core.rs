#![cfg(target_os = "linux")]
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use worker_rust::{
    files::Roots,
    process_log::LogDirectory,
    pty::ShellRequest,
    resource::{Cancellation, MemorySnapshot},
    tmux::{inspect_panes, read_tail, validate_session},
    workload::{CleanupReason, RegistryState, Workloads},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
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
                "worker-rust-pty-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("private directory");
        DirBuilder::new()
            .mode(0o700)
            .create(path.join("logs"))
            .expect("private logs");
        Self(path)
    }
    fn registry(&self) -> Workloads {
        Workloads::new(
            Roots::open(std::slice::from_ref(&self.0), &self.0).expect("roots"),
            LogDirectory::open(&self.0.join("logs")).expect("logs"),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(key: &str) -> ShellRequest<'_> {
    ShellRequest {
        key,
        cwd: Path::new("."),
        allow_shell: true,
        cols: 80,
        rows: 24,
    }
}

fn wait_for(registry: &mut Workloads, key: &str, needle: &str) {
    let start = Instant::now();
    loop {
        registry
            .tick(start.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("tick");
        let text = registry.shell_read(key, 100).expect("history").text;
        if text.lines().any(|line| line.trim() == needle) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "expected synthetic line not received"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn drain(registry: &mut Workloads) {
    let start = Instant::now();
    while registry.active_count() != 0 {
        registry
            .tick(1000 + start.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("tick");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "disposable shell did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn pty_open_attach_resize_and_detach() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    let first = registry
        .shell_open(&request("synthetic"), cancel.clone(), Some(NORMAL))
        .expect("PTY");
    assert_eq!(
        registry
            .shell_open(&request("synthetic"), Cancellation::default(), Some(NORMAL))
            .expect("reuse")
            .pid,
        first.pid
    );
    registry
        .shell_send(
            "synthetic",
            b"printf 'fixture-%s\\n' ready",
            true,
            &cancel,
            Some(NORMAL),
        )
        .expect("send");
    wait_for(&mut registry, "synthetic", "fixture-ready");
    let chunk = registry
        .shell_attach("synthetic", "stream-1", 1, 100, 35, &cancel)
        .expect("attach");
    assert!(
        String::from_utf8_lossy(&STANDARD.decode(chunk.data).expect("bytes"))
            .contains("fixture-ready")
    );
    assert!(
        registry
            .shell_stream_resize("stream-1", 2, 120, 40, &cancel)
            .is_err()
    );
    registry
        .shell_stream_resize("stream-1", 1, 120, 40, &cancel)
        .expect("resize");
    registry
        .shell_stream_input(
            "stream-1",
            1,
            &STANDARD.encode(b"stty size\n"),
            &cancel,
            Some(NORMAL),
        )
        .expect("stream input");
    wait_for(&mut registry, "synthetic", "40 120");
    let data = registry
        .shell_stream_read("stream-1", 1)
        .expect("stream read");
    assert!(
        String::from_utf8_lossy(&STANDARD.decode(data.data).expect("bytes")).contains("40 120")
    );
    registry.shell_detach("stream-1", 1).expect("detach");
    assert!(registry.shell_stream_read("stream-1", 1).is_err());
    assert_eq!(
        registry
            .shell_info("synthetic")
            .expect("session remains")
            .pid,
        first.pid
    );
    registry
        .shell_attach("synthetic", "stream-2", 1, 80, 24, &cancel)
        .expect("reattach");
    registry.shell_detach_generation(1);
    assert!(
        registry
            .shell_attach("synthetic", "stale", 1, 80, 24, &cancel)
            .is_err()
    );
    registry
        .shell_attach("synthetic", "stream-3", 2, 80, 24, &cancel)
        .expect("new generation fixture");
    assert!(
        registry
            .shell_stream_input("stream-3", 1, "YQ==", &cancel, Some(NORMAL))
            .is_err()
    );
    registry
        .begin_cleanup(CleanupReason::Shutdown)
        .expect("cleanup");
    drain(&mut registry);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert!(!Path::new(&format!("/proc/{}", first.pid)).exists());
}

#[test]
fn pty_interrupt_and_cancellation() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    registry
        .shell_open(&request("interrupt"), cancel.clone(), Some(NORMAL))
        .expect("shell");
    // Wait for a real terminal command, then interrupt its foreground sleep.
    registry
        .shell_send(
            "interrupt",
            b"printf 'fixture-%s\\n' started; sleep 2",
            true,
            &cancel,
            Some(NORMAL),
        )
        .expect("start");
    wait_for(&mut registry, "interrupt", "fixture-started");
    registry
        .shell_interrupt("interrupt", &cancel)
        .expect("interrupt");
    registry
        .shell_send(
            "interrupt",
            b"printf 'fixture-%s\\n' interrupted",
            true,
            &cancel,
            Some(NORMAL),
        )
        .expect("send");
    wait_for(&mut registry, "interrupt", "fixture-interrupted");
    cancel.cancel();
    drain(&mut registry);
    assert!(registry.shell_info("interrupt").is_err());
    assert_eq!(registry.state(), RegistryState::Ready);
}

#[test]
fn pty_ram_and_authority_cleanup() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    assert!(
        registry
            .shell_open(&request("denied"), cancel.clone(), Some(HIGH))
            .is_err()
    );
    let mut denied = request("denied");
    denied.allow_shell = false;
    assert!(
        registry
            .shell_open(&denied, cancel.clone(), Some(NORMAL))
            .is_err()
    );
    assert!(
        registry
            .shell_open(&request("bad\nkey"), cancel.clone(), Some(NORMAL))
            .is_err()
    );
    registry.tick(0, Some(HIGH)).expect("idle");
    registry
        .shell_open(&request("ram"), cancel.clone(), Some(NORMAL))
        .expect("shell");
    assert!(
        registry
            .shell_send("ram", b"must not send", true, &cancel, Some(HIGH))
            .is_err()
    );
    registry.tick(500, Some(HIGH)).expect("synthetic high");
    registry
        .begin_cleanup(CleanupReason::AuthorityRevoked)
        .expect("authority supersedes RAM");
    drain(&mut registry);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert!(!registry.resume_after_memory_emergency(NORMAL));
    assert!(
        registry
            .shell_open(&request("denied"), cancel, Some(NORMAL))
            .is_err()
    );
}

#[test]
fn tmux_validation_and_single_pane_contract() {
    assert_eq!(
        validate_session(" fixture-1 ").expect("session"),
        "fixture-1"
    );
    for invalid in ["", "a:b", "a;command", "a b"] {
        assert!(validate_session(invalid).is_err());
    }
    let single = inspect_panes("%0\tsh\n").expect("one");
    assert_eq!(single.single_pane().expect("target"), "%0");
    assert_eq!(single.pane_current_command.as_deref(), Some("sh"));
    let multiple = inspect_panes("%0\tsh\n%1\tcat\n").expect("many");
    assert_eq!(multiple.pane_count, 2);
    assert!(multiple.single_pane().is_err());
    assert!(inspect_panes("invalid\tsh").is_err());
    assert!(inspect_panes("").is_err());
    assert_eq!(
        read_tail("one\r\ntwo\r\nthree\n", 2),
        ("two\nthree".into(), 2, true)
    );
}

#[test]
fn temporary_disable_drains_pty_without_reopening() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    registry
        .shell_open(&request("disabled"), cancel.clone(), Some(NORMAL))
        .expect("PTY");
    registry
        .begin_cleanup(CleanupReason::TemporaryDisabled)
        .expect("disable");
    drain(&mut registry);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert_eq!(
        registry.cleanup_reason(),
        Some(CleanupReason::TemporaryDisabled)
    );
    assert!(!registry.resume_after_memory_emergency(NORMAL));
    registry
        .begin_cleanup(CleanupReason::AuthorityRevoked)
        .expect("revoke");
    assert_eq!(
        registry.cleanup_reason(),
        Some(CleanupReason::AuthorityRevoked)
    );
    assert!(
        registry
            .shell_open(&request("new"), cancel, Some(NORMAL))
            .is_err()
    );
}

#[test]
fn tmux_pure_argument_contract_and_no_ambiguous_target() {
    use worker_rust::tmux::inspect_args;
    assert_eq!(
        inspect_args("fixture").expect("inspect"),
        [
            "list-panes",
            "-t",
            "=fixture",
            "-F",
            "#{pane_id}\t#{pane_current_command}"
        ]
    );
    let one = inspect_panes("%42\tsh").expect("pane");
    assert_eq!(
        one.capture_args().expect("capture"),
        ["capture-pane", "-p", "-J", "-t", "%42", "-S", "-"]
    );
    assert_eq!(
        one.interrupt_args().expect("interrupt"),
        ["send-keys", "-t", "%42", "C-c"]
    );
    let two = inspect_panes("%1\tsh\n%2\tsh").expect("panes");
    assert!(two.capture_args().is_err());
    assert!(two.interrupt_args().is_err());
    assert!(inspect_args("x;unsafe").is_err());
}

#[test]
fn final_output_precedes_closed_event() {
    use worker_rust::protocol::{WorkerMessage, encode_worker};
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    registry
        .shell_open(&request("final"), cancel.clone(), Some(NORMAL))
        .expect("shell");
    registry
        .shell_attach("final", "final-stream", 1, 80, 24, &cancel)
        .expect("attach");
    registry
        .shell_send(
            "final",
            b"printf '\\nfinal-%s\\n' marker; exit",
            true,
            &cancel,
            Some(NORMAL),
        )
        .expect("input");
    drain(&mut registry);
    assert!(registry.shell_next_event("final-stream", 2).is_err());
    let mut bytes = Vec::new();
    let mut closed = false;
    for _ in 0..32 {
        let event = registry
            .shell_next_event("final-stream", 1)
            .expect("event")
            .expect("pending");
        assert!(!event.history_lost);
        assert!(encode_worker(&event.message).is_ok());
        match event.message {
            WorkerMessage::StreamOutput { data, .. } => {
                bytes.extend(STANDARD.decode(data).expect("bytes"))
            }
            WorkerMessage::StreamClosed { reason, .. } => {
                assert_eq!(reason, "shell-exited");
                closed = true;
                break;
            }
            _ => panic!("unexpected event"),
        }
    }
    assert!(closed);
    assert!(
        String::from_utf8_lossy(&bytes)
            .lines()
            .any(|line| line.trim() == "final-marker"),
        "synthetic terminal bytes: {:?}",
        String::from_utf8_lossy(&bytes)
    );
    assert!(registry.shell_next_event("final-stream", 1).is_err());
}

#[test]
fn detach_closed_event_once_and_generation_retirement() {
    use worker_rust::protocol::WorkerMessage;
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    registry
        .shell_open(&request("detach"), cancel.clone(), Some(NORMAL))
        .expect("shell");
    registry
        .shell_attach("detach", "detach-stream", 1, 80, 24, &cancel)
        .expect("attach");
    registry.shell_detach("detach-stream", 1).expect("detach");
    let event = registry
        .shell_next_event("detach-stream", 1)
        .expect("event")
        .expect("closed");
    assert!(matches!(event.message,WorkerMessage::StreamClosed{reason,..} if reason=="detached"));
    assert!(registry.shell_next_event("detach-stream", 1).is_err());
    registry.shell_detach_generation(1);
    assert!(
        registry
            .shell_attach("detach", "stale", 1, 80, 24, &cancel)
            .is_err()
    );
    registry
        .begin_cleanup(CleanupReason::Shutdown)
        .expect("cleanup");
    drain(&mut registry);
}

#[test]
fn synthetic_connection_cleanup_requires_drained_registry() {
    use worker_rust::lifecycle::{Connection, Disconnect, Phase};
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    registry
        .shell_open(&request("lifecycle"), cancel.clone(), Some(NORMAL))
        .expect("shell");
    let mut connection =
        Connection::new("11111111-2222-4333-8444-555555555555".into()).expect("connection model");
    let generation = connection.begin_attempt().expect("synthetic generation");
    assert!(connection.disconnect(generation, Disconnect::TemporarilyDisabled, 0));
    assert!(
        registry
            .coordinate_cleanup(&mut connection, generation + 1, 0, Some(NORMAL), 0)
            .is_err()
    );
    assert_eq!(registry.active_count(), 1);
    let start = Instant::now();
    loop {
        if registry
            .coordinate_cleanup(
                &mut connection,
                generation,
                start.elapsed().as_millis() as u64,
                Some(NORMAL),
                0,
            )
            .expect("coordinate")
        {
            break;
        }
        assert!(matches!(connection.phase(), Phase::Cleanup(_)));
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(registry.active_count(), 0);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert_eq!(connection.phase(), Phase::Backoff { delay_ms: 1000 });
    assert!(!registry.resume_after_memory_emergency(NORMAL));
}
