#![cfg(target_os = "linux")]

use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use worker_rust::{
    execution::StartRequest,
    files::Roots,
    process_log::LogDirectory,
    resource::{Cancellation, MemorySnapshot},
    workload::{CleanupReason, RegistryState, WorkloadKind, Workloads},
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
        let base = std::env::temp_dir().canonicalize().expect("temp");
        let path = base.join(format!(
            "worker-rust-registry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("private fixture");
        for name in ["first", "second", "logs"] {
            DirBuilder::new()
                .mode(0o700)
                .create(path.join(name))
                .expect("private child");
        }
        Self(path)
    }

    fn roots(&self) -> Roots {
        Roots::open(
            &[self.0.join("first"), self.0.join("second")],
            &self.0.join("first"),
        )
        .expect("roots")
    }

    fn registry(&self) -> Workloads {
        Workloads::new(
            self.roots(),
            LogDirectory::open(&self.0.join("logs")).expect("log directory"),
        )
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

fn drain(registry: &mut Workloads, snapshot: MemorySnapshot) {
    let start = Instant::now();
    while registry.active_count() != 0 {
        registry
            .tick(start.elapsed().as_millis() as u64, Some(snapshot))
            .expect("tick");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "disposable group did not exit"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Run only inside the dedicated delegated DEV service, never the host cgroup.
#[test]
#[ignore = "requires an isolated systemd service with Delegate=yes and DelegateSubgroup=controller"]
fn native_descendant_cleanup_on_delegated_service() {
    use worker_rust::{
        containment::{KernelScope, OwnedWorkloads},
        pty::ShellRequest,
    };

    fn registry(fixture: &Fixture) -> Workloads {
        Workloads::new_contained(
            fixture.roots(),
            LogDirectory::open(&fixture.0.join("logs")).expect("logs"),
            1,
        )
        .expect("delegated native controller")
    }

    fn tick(registry: &mut Workloads, started: Instant) {
        registry
            .tick(started.elapsed().as_millis() as u64, Some(NORMAL))
            .expect("native tick");
    }

    fn descendant_command(marker: &Path) -> String {
        format!(
            "/usr/bin/setsid /bin/sh -c 'echo $$ > {}; exec /bin/sleep 30' & wait",
            marker.display()
        )
    }

    fn wait_for_scope(registry: &mut Workloads, marker: &Path, started: Instant) -> PathBuf {
        let deadline = Instant::now() + Duration::from_secs(2);
        let pid = loop {
            if let Ok(text) = fs::read_to_string(marker)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                break pid;
            }
            tick(registry, started);
            assert!(Instant::now() < deadline, "descendant did not start");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(pid > 1);
        // SAFETY: a read-only session query for the disposable descendant.
        assert_eq!(unsafe { libc::getsid(pid) }, pid, "separate session");
        let membership = fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("membership");
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .expect("cgroup v2");
        let path = Path::new("/sys/fs/cgroup").join(relative);
        let own_membership = fs::read_to_string("/proc/self/cgroup").expect("controller");
        let controller = own_membership
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .expect("controller membership");
        assert_eq!(
            path.parent(),
            Path::new("/sys/fs/cgroup").join(controller).parent()
        );
        assert!(
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("workload-")
        );
        let scope = KernelScope::pin(&path, 1).expect("pinned workload scope");
        assert!(
            !scope
                .observe_empty(OwnedWorkloads::default())
                .expect("populated")
        );
        path
    }

    fn await_drain(registry: &mut Workloads, started: Instant, paths: &[PathBuf]) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while registry.active_count() != 0 {
            tick(registry, started);
            assert!(Instant::now() < deadline, "native cleanup timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        for path in paths {
            // The registry only removes a pinned scope after kernel populated=0.
            // Kernel rmdir also refuses a populated cgroup.
            assert!(!path.exists(), "scope was not drained and removed");
        }
    }

    let fixture = Fixture::new();
    let mut registry = registry(&fixture);
    let started = Instant::now();

    let marker = fixture.0.join("first/timeout.pid");
    let command = descendant_command(&marker);
    let mut timed = request(&command);
    timed.timeout = Duration::from_secs(1);
    let job = registry
        .start(
            WorkloadKind::Workspace,
            &timed,
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("native workspace");
    let scope = wait_for_scope(&mut registry, &marker, started);
    await_drain(&mut registry, started, &[scope]);
    assert_eq!(
        registry
            .take_workspace_result(&job.process_id)
            .expect_err("timeout")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    println!("workspace timeout: separate session drained");

    let marker = fixture.0.join("first/cancel.pid");
    let command = descendant_command(&marker);
    let cancellation = Cancellation::default();
    let managed = registry
        .start(
            WorkloadKind::Managed,
            &request(&command),
            cancellation.clone(),
            Some(NORMAL),
        )
        .expect("native managed process");
    let scope = wait_for_scope(&mut registry, &marker, started);
    cancellation.cancel();
    await_drain(&mut registry, started, &[scope]);
    assert_eq!(
        registry
            .status(&managed.process_id, 1)
            .expect("status")
            .state,
        "EXITED"
    );
    println!("managed cancellation: separate session drained");

    let marker = fixture.0.join("first/exit.pid");
    let release = fixture.0.join("first/release");
    let command = format!(
        "/usr/bin/setsid /bin/sh -c 'echo $$ > {}; exec /bin/sleep 30' & while [ ! -e {} ]; do /bin/sleep 0.01; done",
        marker.display(),
        release.display()
    );
    let job = registry
        .start(
            WorkloadKind::Workspace,
            &request(&command),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("natural exit");
    let scope = wait_for_scope(&mut registry, &marker, started);
    fs::write(release, b"").expect("allow leader to exit");
    await_drain(&mut registry, started, &[scope]);
    assert_eq!(
        registry
            .take_workspace_result(&job.process_id)
            .expect("result")
            .expect("exited")
            .exit_code,
        0
    );
    println!("natural exit: separate session drained before result");

    let marker = fixture.0.join("first/shutdown-managed.pid");
    let command = descendant_command(&marker);
    registry
        .start(
            WorkloadKind::Managed,
            &request(&command),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("shutdown managed");
    let managed_scope = wait_for_scope(&mut registry, &marker, started);

    let marker = fixture.0.join("first/pty.pid");
    registry
        .shell_open(
            &ShellRequest {
                key: "native-pty",
                cwd: Path::new("."),
                allow_shell: true,
                cols: 80,
                rows: 24,
            },
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("native PTY");
    registry
        .shell_send(
            "native-pty",
            descendant_command(&marker).as_bytes(),
            true,
            &Cancellation::default(),
            Some(NORMAL),
        )
        .expect("PTY input");
    let pty_scope = wait_for_scope(&mut registry, &marker, started);

    let marker = fixture.0.join("first/tmux.pid");
    registry
        .tmux_start("native-tmux", true, &Cancellation::default(), Some(NORMAL))
        .expect("native tmux");
    registry
        .tmux_send(
            descendant_command(&marker).as_bytes(),
            true,
            &Cancellation::default(),
            Some(NORMAL),
        )
        .expect("tmux input");
    let tmux_scope = wait_for_scope(&mut registry, &marker, started);
    assert_ne!(managed_scope, pty_scope);
    assert_ne!(managed_scope, tmux_scope);
    assert_ne!(pty_scope, tmux_scope);

    let cleanup_started = Instant::now();
    registry
        .begin_cleanup(CleanupReason::Shutdown)
        .expect("shutdown");
    registry
        .begin_cleanup(CleanupReason::Shutdown)
        .expect("idempotent shutdown");
    await_drain(
        &mut registry,
        started,
        &[managed_scope, pty_scope, tmux_scope],
    );
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert!(cleanup_started.elapsed() < Duration::from_secs(10));
    assert!(
        registry
            .start(
                WorkloadKind::Workspace,
                &request("true"),
                Cancellation::default(),
                Some(NORMAL)
            )
            .is_err()
    );
    println!(
        "shutdown: managed, PTY and tmux scopes drained in {}ms",
        cleanup_started.elapsed().as_millis()
    );
}

#[test]
fn multiple_roots_and_artifact_metadata() {
    let fixture = Fixture::new();
    let roots = fixture.roots();
    let cancel = Cancellation::default();
    roots
        .write(Path::new("fixture.txt"), b"hello", false, &cancel)
        .expect("relative");
    let second = fixture.0.join("second/binary.bin");
    roots
        .write(&second, b"\0\x01\x02", false, &cancel)
        .expect("absolute");
    let text = roots
        .collect(Path::new("fixture.txt"), 100, &cancel)
        .expect("text");
    assert_eq!(text.path, "fixture.txt");
    assert_eq!(
        text.real_path,
        fixture.0.join("first/fixture.txt").to_string_lossy()
    );
    assert_eq!(
        text.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(text.size, 5);
    assert_eq!(text.mime_type, "text/plain; charset=utf-8");
    assert!(text.is_text);
    assert_eq!(text.text.as_deref(), Some("hello"));
    let binary = roots.collect(&second, 100, &cancel).expect("binary");
    assert_eq!(binary.size, 3);
    assert!(!binary.is_text);
    assert!(binary.text.is_none());
    assert!(
        roots
            .collect(Path::new("../second/binary.bin"), 100, &cancel)
            .is_err()
    );
    assert!(
        roots
            .write(&fixture.0.join("outside"), b"deny", false, &cancel)
            .is_err()
    );
    symlink(&second, fixture.0.join("first/link")).expect("symlink");
    assert!(roots.collect(Path::new("link"), 100, &cancel).is_err());
    assert!(Roots::open(&[], &fixture.0).is_err());
}

#[test]
fn registry_workspace_result_and_managed_cursor() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let job = registry
        .start(
            WorkloadKind::Workspace,
            &request("printf 'workspace'; exit 7"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("job");
    let process = registry
        .start(
            WorkloadKind::Managed,
            &request("printf 'one\n'; printf 'two\n' >&2; printf 'three'"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("process");
    drain(&mut registry, NORMAL);
    let result = registry
        .take_workspace_result(&job.process_id)
        .expect("result")
        .expect("complete");
    assert_eq!(result.stdout, "workspace");
    assert_eq!(result.exit_code, 7);
    assert!(registry.take_workspace_result(&job.process_id).is_err());
    let status = registry.status(&process.process_id, 2).expect("status");
    assert_eq!(status.state, "EXITED");
    assert_eq!(status.pid, process.pid);
    assert_eq!(status.exit_code, Some(0));
    assert_eq!(status.signal, None);
    assert_eq!(status.output_tail, "two\nthree");
    assert!(status.exited_at.is_some());
    let page = registry.logs(&process.process_id, -1, 4).expect("page");
    assert_eq!(page.text, "one\n");
    assert_eq!(page.cursor, 0);
    assert_eq!(page.next_cursor, 4);
    assert!(!page.eof && page.truncated);
    let next = registry.logs(&process.process_id, 4, 1024).expect("next");
    assert_eq!(next.text, "two\nthree");
    assert!(next.eof && !next.truncated);
    let end = registry
        .logs(&process.process_id, i64::MAX, 1024)
        .expect("clamp");
    assert_eq!(end.cursor, 13);
    assert!(end.eof && end.text.is_empty());
    assert_eq!(
        fs::read_dir(fixture.0.join("logs")).expect("logs").count(),
        1
    );
    assert!(registry.status("unknown", 2).is_err());
    registry.stop(&process.process_id).expect("idempotent stop");
}

#[test]
fn worker_wide_ram_cleanup_and_recovery() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    registry.tick(0, Some(HIGH)).expect("idle high ignored");
    assert_eq!(registry.state(), RegistryState::Ready);
    assert!(
        registry
            .start(
                WorkloadKind::Workspace,
                &request("sleep 2"),
                Cancellation::default(),
                Some(HIGH)
            )
            .is_err()
    );
    let job = registry
        .start(
            WorkloadKind::Workspace,
            &request("sleep 2"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("job");
    let managed = registry
        .start(
            WorkloadKind::Managed,
            &request("sleep 2"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("managed");
    registry.tick(499, Some(HIGH)).expect("not due");
    assert_eq!(registry.active_count(), 2);
    registry.tick(500, Some(HIGH)).expect("emergency");
    assert_ne!(registry.state(), RegistryState::Ready);
    assert!(
        registry
            .start(
                WorkloadKind::Managed,
                &request("printf x"),
                Cancellation::default(),
                Some(HIGH)
            )
            .is_err()
    );
    drain(&mut registry, HIGH);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert_eq!(
        registry
            .take_workspace_result(&job.process_id)
            .expect_err("memory failure")
            .to_string(),
        "WORKER_MEMORY_EMERGENCY"
    );
    assert_eq!(
        registry
            .status(&managed.process_id, 1)
            .expect("status")
            .state,
        "EXITED"
    );
    assert!(!registry.resume_after_memory_emergency(HIGH));
    assert!(registry.resume_after_memory_emergency(NORMAL));
    let next = registry
        .start(
            WorkloadKind::Workspace,
            &request("printf recovered"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("next");
    drain(&mut registry, NORMAL);
    assert_eq!(
        registry
            .take_workspace_result(&next.process_id)
            .expect("result")
            .expect("done")
            .stdout,
        "recovered"
    );
}

#[test]
fn authority_revocation_cannot_resume_after_memory_cleanup() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    registry
        .start(
            WorkloadKind::Managed,
            &request("sleep 2"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("managed");
    registry
        .begin_cleanup(CleanupReason::MemoryEmergency)
        .expect("cleanup");
    registry
        .begin_cleanup(CleanupReason::AuthorityRevoked)
        .expect("revocation");
    drain(&mut registry, HIGH);
    assert_eq!(registry.state(), RegistryState::Stopped);
    assert!(!registry.resume_after_memory_emergency(NORMAL));
    assert!(
        registry
            .start(
                WorkloadKind::Managed,
                &request("printf no"),
                Cancellation::default(),
                Some(NORMAL)
            )
            .is_err()
    );
}

#[test]
fn managed_stop_and_workspace_cancel() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let cancel = Cancellation::default();
    let job = registry
        .start(
            WorkloadKind::Workspace,
            &request("sleep 2"),
            cancel.clone(),
            Some(NORMAL),
        )
        .expect("job");
    let managed = registry
        .start(
            WorkloadKind::Managed,
            &request("sleep 2"),
            Cancellation::default(),
            Some(NORMAL),
        )
        .expect("managed");
    cancel.cancel();
    registry
        .stop_graceful(&managed.process_id, 25, true)
        .expect("TERM");
    drain(&mut registry, NORMAL);
    assert_eq!(
        registry
            .take_workspace_result(&job.process_id)
            .expect_err("cancelled")
            .to_string(),
        "WORKER_JOB_TIMEOUT"
    );
    assert_eq!(
        registry
            .status(&managed.process_id, 1)
            .expect("status")
            .state,
        "EXITED"
    );
    assert_eq!(registry.state(), RegistryState::Ready);
}

#[test]
fn registry_drop_drains_small_owned_group() {
    let fixture = Fixture::new();
    let pid = {
        let mut registry = fixture.registry();
        registry
            .start(
                WorkloadKind::Managed,
                &request("sleep 2"),
                Cancellation::default(),
                Some(NORMAL),
            )
            .expect("managed")
            .pid
    };
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    assert_eq!(
        fs::read_dir(fixture.0.join("logs")).expect("logs").count(),
        0
    );
}

#[test]
fn completed_record_retention_evicts_oldest_log_only() {
    let fixture = Fixture::new();
    let mut registry = fixture.registry();
    let mut oldest = String::new();
    let mut newest = String::new();
    // Sequential tiny no-op children only; never more than one running.
    for index in 0..=worker_rust::workload::MAX_MANAGED_RECORDS {
        let process = registry
            .start(
                WorkloadKind::Managed,
                &request(":"),
                Cancellation::default(),
                Some(NORMAL),
            )
            .expect("start");
        drain(&mut registry, NORMAL);
        if index == 0 {
            oldest = process.process_id.clone();
        }
        newest = process.process_id;
    }
    assert!(registry.status(&oldest, 1).is_err());
    assert!(
        !fixture
            .0
            .join("logs")
            .join(format!("{oldest}.log"))
            .exists()
    );
    assert_eq!(registry.status(&newest, 1).expect("status").state, "EXITED");
    assert_eq!(
        fs::read_dir(fixture.0.join("logs")).expect("logs").count(),
        128
    );
}
