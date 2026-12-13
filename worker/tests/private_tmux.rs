#![cfg(target_os = "linux")]
use std::{
    path::Path,
    time::{Duration, Instant},
};
use worker_rust::{private_tmux::PrivateTmux, resource::Cancellation};

#[test]
fn disposable_tmux_roundtrip() {
    let cancel = Cancellation::default();
    let mut server = PrivateTmux::start("fixture", &cancel).expect("private server");
    let pid = server.pid().expect("owned server");
    let info = server.inspect(&cancel).expect("inspect");
    assert_eq!(info.pane_count, 1);
    let response = server
        .send(b"printf 'fixture-%s\\n' ready", true, &cancel)
        .expect("paste and enter");
    assert_eq!(response.code, "INPUT_SENT");
    assert_eq!(response.target_pane, info.single_pane().expect("pane"));
    let start = Instant::now();
    loop {
        let history = server.read(100, &cancel).expect("read");
        if history
            .text
            .lines()
            .any(|line| line.trim() == "fixture-ready")
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "synthetic output missing"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    server.interrupt(&cancel).expect("interrupt");
    drop(server);
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn registry_ram_guard_owns_disposable_tmux() {
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::DirBuilderExt,
    };
    use worker_rust::{
        files::Roots,
        process_log::LogDirectory,
        resource::MemorySnapshot,
        workload::{RegistryState, Workloads},
    };
    let directory = std::env::temp_dir()
        .canonicalize()
        .expect("temp")
        .join(format!("brw-tmux-registry-{}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("private fixture");
    {
        let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
        let logs = LogDirectory::open(&directory).expect("logs");
        let mut registry = Workloads::new(roots, logs);
        let cancel = Cancellation::default();
        let normal = MemorySnapshot {
            total_bytes: 100,
            available_bytes: 3,
        };
        let high = MemorySnapshot {
            total_bytes: 100,
            available_bytes: 2,
        };
        assert!(
            registry
                .tmux_start("guard", true, &cancel, Some(high))
                .is_err()
        );
        registry
            .tmux_start("guard", true, &cancel, Some(normal))
            .expect("private server");
        assert_eq!(registry.active_count(), 1);
        assert_eq!(
            registry.tmux_inspect(&cancel).expect("inspect").pane_count,
            1
        );
        assert!(
            registry
                .tmux_send(b"printf no", true, &cancel, Some(high))
                .is_err()
        );
        registry.tick(0, Some(high)).expect("RAM cleanup");
        let start = Instant::now();
        while registry.active_count() != 0 {
            registry
                .tick(500 + start.elapsed().as_millis() as u64, Some(high))
                .expect("drain");
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(registry.state(), RegistryState::Stopped);
        assert!(registry.tmux_read(10, &cancel).is_err());
    }
    fs::remove_dir(directory).expect("fixture cleanup");
}
