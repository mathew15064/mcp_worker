#[cfg(target_os = "linux")]
#[test]
fn go_style_run_requires_independent_approval() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_worker-rust"))
        .arg("run")
        .env("MCP_WORKER_WORKER_HOME", "/nonexistent-worker-compat-test")
        .env_remove("MCP_WORKER_OWNER_APPROVAL")
        .env_remove("MCP_WORKER_OWNER_APPROVAL_SHA256")
        .env_remove("MCP_WORKER_RELEASE_DIR")
        .output()
        .expect("run compatibility entrypoint");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "WORKER_OWNER_RELEASE_APPROVAL_REQUIRED\n"
    );
}

#[test]
fn scaffold_refuses_execution() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_worker-rust"))
        .output()
        .expect("run scaffold");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        concat!(
            "Rust Worker ",
            env!("CARGO_PKG_VERSION"),
            " DEV scaffold only; execution is unavailable.\n"
        )
    );
}
