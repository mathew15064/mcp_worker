#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use worker_rust::{
    execution::{LocalExecutor, MAX_STREAM_BYTES, StartRequest},
    files::{MAX_FILE_WRITE, Root},
    resource::{Cancellation, JobLimit, MemoryGuard, MemorySnapshot, blocks_start, parse_meminfo},
};

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);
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
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let path = base.join(format!(
            "worker-rust-dev-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("exclusive fixture");
        Self(path)
    }

    fn root(&self) -> Root {
        Root::open(&self.0).expect("anchored fixture")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(command: &str) -> StartRequest<'_> {
    StartRequest {
        command,
        cwd: Path::new("."),
        allow_shell: true,
        run_as: None,
        output_bytes: 1024,
        timeout: Duration::from_secs(3),
    }
}

#[test]
fn anchored_read_write_and_mode() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let cancel = Cancellation::default();
    let path = Path::new("sub/file");
    assert!(root.write(path, b"first", false, &cancel).is_err());
    root.write(path, b"first", true, &cancel).expect("create");
    assert_eq!(
        fs::metadata(fixture.0.join(path))
            .expect("mode")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::set_permissions(fixture.0.join(path), fs::Permissions::from_mode(0o640)).expect("mode");
    root.write(path, b"second", false, &cancel)
        .expect("replace");
    assert_eq!(root.collect(path, 6, &cancel).expect("read"), b"second");
    assert_eq!(
        fs::metadata(fixture.0.join(path))
            .expect("mode")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        fs::read_dir(fixture.0.join("sub"))
            .expect("entries")
            .count(),
        1
    );
}

#[test]
fn anchored_traversal_and_symlink_denied() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    fs::write(outside.0.join("sentinel"), b"untouched").expect("sentinel");
    symlink(&outside.0, fixture.0.join("link")).expect("symlink");
    symlink(outside.0.join("sentinel"), fixture.0.join("filelink")).expect("symlink");
    let root = fixture.root();
    let cancel = Cancellation::default();
    for path in [
        Path::new("../outside"),
        outside.0.as_path(),
        Path::new("link/sentinel"),
        Path::new("filelink"),
    ] {
        assert!(root.collect(path, 100, &cancel).is_err());
        assert!(root.write(path, b"denied", false, &cancel).is_err());
    }
    assert!(root.directory(Path::new("link")).is_err());
    assert_eq!(
        fs::read(outside.0.join("sentinel")).expect("sentinel"),
        b"untouched"
    );
}

#[test]
fn anchored_root_survives_path_replacement() {
    let fixture = Fixture::new();
    let original = fixture.0.join("root");
    let moved = fixture.0.join("moved");
    fs::create_dir(&original).expect("root");
    let root = Root::open(&original).expect("anchor");
    fs::rename(&original, &moved).expect("rename");
    fs::create_dir(&original).expect("replacement");
    let cancel = Cancellation::default();
    root.write(Path::new("value"), b"anchored", false, &cancel)
        .expect("write");
    assert_eq!(
        fs::read(moved.join("value")).expect("anchored"),
        b"anchored"
    );
    assert!(!original.join("value").exists());
}

#[test]
fn file_bounds_and_cancelled_write_leave_original() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let cancel = Cancellation::default();
    root.write(Path::new("value"), b"original", false, &cancel)
        .expect("write");
    assert!(root.collect(Path::new("value"), 2, &cancel).is_err());
    assert!(root.collect(Path::new("."), 10, &cancel).is_err());
    assert!(
        root.write(
            Path::new("value"),
            &vec![0; MAX_FILE_WRITE + 1],
            false,
            &cancel
        )
        .is_err()
    );
    cancel.cancel();
    assert!(
        root.write(Path::new("value"), b"changed", false, &cancel)
            .is_err()
    );
    assert_eq!(
        fs::read(fixture.0.join("value")).expect("original"),
        b"original"
    );
    assert_eq!(fs::read_dir(&fixture.0).expect("entries").count(), 1);
}

#[test]
fn fifo_is_not_opened_for_io() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let fixture = Fixture::new();
    let path = CString::new(fixture.0.join("fifo").as_os_str().as_bytes()).expect("name");
    // SAFETY: fixture-only valid C path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let result = fixture
        .root()
        .collect(Path::new("fifo"), 10, &Cancellation::default());
    assert_eq!(
        result.expect_err("FIFO rejected").to_string(),
        "ARTIFACT_NOT_FILE"
    );
}

#[test]
fn workspace_output_exit_and_anchored_cwd() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.0.join("sub")).expect("directory");
    let executor = LocalExecutor::new(fixture.root());
    let mut req = request("printf 'hello'; printf 'error' >&2; pwd; exit 7");
    req.cwd = Path::new("sub");
    let result = executor
        .workspace_exec(&req, &Cancellation::default(), || Some(NORMAL))
        .expect("execution");
    assert_eq!(result.exit_code, 7);
    assert!(result.stdout.starts_with("hello"));
    assert!(
        result
            .stdout
            .contains(fixture.0.join("sub").to_str().expect("path"))
    );
    assert_eq!(result.stderr, "error");
    assert!(!result.stdout_truncated);
}

#[test]
fn workspace_output_truncated_and_wire_safe() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let mut req = request("printf '0123456789'; printf 'abcdefghij' >&2");
    req.output_bytes = 4;
    let result = executor
        .workspace_exec(&req, &Cancellation::default(), || Some(NORMAL))
        .expect("execution");
    assert_eq!(result.stdout, "0123");
    assert_eq!(result.stderr, "abcd");
    assert!(result.stdout_truncated && result.stderr_truncated);
    let worst = worker_rust::execution::ExecutionResult {
        exit_code: 0,
        stdout: "\0".repeat(MAX_STREAM_BYTES),
        stderr: "\0".repeat(MAX_STREAM_BYTES),
        duration_ms: 0,
        stdout_truncated: true,
        stderr_truncated: true,
    };
    assert!(
        serde_json::to_vec(&worst).expect("JSON").len() < worker_rust::protocol::MAX_MESSAGE_BYTES
    );
}

#[test]
fn shell_run_as_and_memory_admission_rejected() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let cancel = Cancellation::default();
    let mut req = request("printf 'must not execute' > sentinel");
    req.allow_shell = false;
    assert_eq!(
        executor
            .workspace_exec(&req, &cancel, || Some(NORMAL))
            .expect_err("denied")
            .to_string(),
        "WORKER_SHELL_DISABLED"
    );
    req.allow_shell = true;
    req.run_as = Some("other");
    assert_eq!(
        executor
            .workspace_exec(&req, &cancel, || Some(NORMAL))
            .expect_err("denied")
            .to_string(),
        "WORKER_RUN_AS_UNSUPPORTED"
    );
    req.run_as = None;
    assert_eq!(
        executor
            .workspace_exec(&req, &cancel, || Some(HIGH))
            .expect_err("denied")
            .to_string(),
        "WORKER_MEMORY_EMERGENCY"
    );
    assert!(!fixture.0.join("sentinel").exists());
}

#[test]
fn workspace_timeout_and_cancellation() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let mut req = request("sleep 2");
    req.timeout = Duration::from_millis(100);
    let start = Instant::now();
    assert_eq!(
        executor
            .workspace_exec(&req, &Cancellation::default(), || Some(NORMAL))
            .expect_err("timeout")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    let cancel = Cancellation::default();
    cancel.cancel();
    assert!(
        executor
            .workspace_exec(&req, &cancel, || Some(NORMAL))
            .is_err()
    );
}

#[test]
fn managed_process_poll_stop_and_cancel() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let cancel = Cancellation::default();
    let mut process = executor
        .start_managed(&request("printf 'managed'; sleep 2"), &cancel, Some(NORMAL))
        .expect("start");
    assert!(process.pid().is_some());
    let deadline = Instant::now() + Duration::from_millis(500);
    while process.logs().0.is_empty() && Instant::now() < deadline {
        assert!(
            !process
                .poll_guarded(&cancel, || Some(NORMAL))
                .expect("poll")
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(process.logs().0, b"managed");
    cancel.cancel();
    assert_eq!(
        process
            .poll_guarded(&cancel, || Some(NORMAL))
            .expect_err("cancel")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    assert!(process.pid().is_none());
    assert_eq!(process.result().expect("result").exit_code, -1);
    process.stop().expect("idempotent stop");
}

#[test]
fn managed_and_workspace_memory_emergency() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let cancel = Cancellation::default();
    let mut process = executor
        .start_managed(&request("sleep 2"), &cancel, Some(NORMAL))
        .expect("start");
    std::thread::sleep(Duration::from_millis(510));
    assert_eq!(
        process
            .poll_guarded(&cancel, || Some(HIGH))
            .expect_err("emergency")
            .to_string(),
        "WORKER_MEMORY_EMERGENCY"
    );
    assert!(process.pid().is_none());
    let mut sample = 0;
    let result = executor.workspace_exec(&request("sleep 2"), &cancel, || {
        sample += 1;
        Some(if sample == 1 { NORMAL } else { HIGH })
    });
    assert_eq!(
        result.expect_err("emergency").to_string(),
        "WORKER_MEMORY_EMERGENCY"
    );
}

#[test]
fn memory_guard_exact_boundary_idle_and_sampling() {
    assert!(!NORMAL.emergency());
    assert!(HIGH.emergency());
    assert!(
        !MemorySnapshot {
            total_bytes: 0,
            available_bytes: 0
        }
        .emergency()
    );
    for operation in ["workspace.exec", "process.start", "shell.send", "tmux.send"] {
        assert!(blocks_start(operation, Some(HIGH)));
        assert!(!blocks_start(operation, None));
    }
    assert!(!blocks_start("file.write", Some(HIGH)));
    let mut guard = MemoryGuard::default();
    assert!(!guard.sample(0, false, Some(HIGH)));
    assert!(!guard.sample(499, true, Some(HIGH)));
    assert!(guard.sample(500, true, Some(HIGH)));
    assert!(!guard.sample(1000, true, Some(HIGH)));
    assert!(!guard.sample(1500, true, Some(NORMAL)));
    assert!(guard.sample(2000, true, Some(HIGH)));
    assert!(!guard.sample(2500, false, Some(HIGH)));
    assert!(guard.sample(3000, true, Some(HIGH)));
    assert_eq!(
        parse_meminfo("MemTotal: 100 kB\nMemAvailable: 2 kB\n").expect("meminfo"),
        MemorySnapshot {
            total_bytes: 102400,
            available_bytes: 2048
        }
    );
    assert_eq!(
        parse_meminfo("MemTotal: 100 kB\nMemFree: 1 kB\nBuffers: 1 kB\nCached: 2 kB\n")
            .expect("fallback")
            .available_bytes,
        4096
    );
    assert!(parse_meminfo("MemFree: 1 kB").is_err());
}

#[test]
fn admission_32_and_release() {
    let limit = JobLimit::default();
    let mut permits = Vec::new();
    for _ in 0..32 {
        permits.push(limit.acquire().expect("permit"));
    }
    assert!(limit.acquire().is_none());
    permits.pop();
    assert!(limit.acquire().is_some());
    drop(permits);
    assert!(limit.acquire().is_some());
}

#[test]
fn owned_group_cleanup_stops_synthetic_descendant() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let cancel = Cancellation::default();
    let mut process = executor
        .start_managed(
            &request("sleep 2 & printf '%s\n' \"$!\"; wait"),
            &cancel,
            Some(NORMAL),
        )
        .expect("start group");
    let deadline = Instant::now() + Duration::from_millis(500);
    while !process.logs().0.contains(&b'\n') && Instant::now() < deadline {
        assert!(
            !process
                .poll_guarded(&cancel, || Some(NORMAL))
                .expect("poll")
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let child_pid: u32 = std::str::from_utf8(process.logs().0)
        .expect("PID")
        .trim()
        .parse()
        .expect("child PID");
    assert!(child_pid > 1);
    process.stop().expect("stop group");
    assert!(process.pid().is_none());
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match fs::read_to_string(format!("/proc/{child_pid}/stat")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Ok(stat)
                if stat
                    .rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with("Z ") || tail.starts_with("X ")) =>
            {
                break;
            }
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "synthetic descendant still running"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[test]
fn running_workspace_cancellation() {
    let fixture = Fixture::new();
    let executor = LocalExecutor::new(fixture.root());
    let cancel = Cancellation::default();
    let signal = cancel.clone();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        signal.cancel();
    });
    let result = executor.workspace_exec(&request("sleep 2"), &cancel, || Some(NORMAL));
    thread.join().expect("cancel thread");
    assert_eq!(
        result.expect_err("cancelled").to_string(),
        "WORKER_JOB_TIMEOUT"
    );
}
