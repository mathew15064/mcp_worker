#[test]
fn scaffold_refuses_execution() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_worker-rust"))
        .output()
        .expect("run scaffold");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Rust Worker 3.0.0 DEV scaffold only; execution is unavailable.\n"
    );
}
