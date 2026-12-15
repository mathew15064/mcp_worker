#![cfg(target_os = "linux")]
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
};
use worker_rust::{
    lifecycle::{Connection, Disconnect},
    private_state::{
        CONFIG_NAME, FixtureHome, NativeLifecycle, STATE_NAME, load_native_enrollment,
    },
    receipt::FixtureReceiptCheck,
    resource::Cancellation,
};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const SERVER_TIME: &str = "2026-12-08T11:30:00.123Z";
const RECEIPT: &str = "synthetic-connection-receipt.json";
fn synthetic_state() -> Value {
    synthetic_state_with_seed([7_u8; 32])
}

fn synthetic_state_with_seed(seed: [u8; 32]) -> Value {
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).expect("synthetic seed");
    let mut private_der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    private_der.extend(seed);
    let mut public_der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    public_der.extend(key.public_key().as_ref());
    json!({
        "private_key":format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",STANDARD.encode(private_der)),
        "public_key":format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(public_der)),
        "worker_id":ID,"name":"synthetic","server_url":"https://fixture.invalid","enrolled_at":SERVER_TIME
    })
}

fn config() -> Value {
    json!({"server_url":"https://fixture.invalid","worker_name":"fixture","profile_name":"fixture","allowed_roots":[],"allow_shell":false,"allow_insecure_http":false,"max_job_ms":300000,"updated_at":SERVER_TIME})
}

fn write_json(home: &FixtureHome, name: &str, value: &Value) {
    let path = home.path().join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("fixture");
    file.write_all(&serde_json::to_vec(value).expect("JSON"))
        .expect("write");
}

fn fixture() -> FixtureHome {
    let home = FixtureHome::create().expect("private home");
    write_json(&home, CONFIG_NAME, &config());
    write_json(&home, STATE_NAME, &synthetic_state());
    home
}

fn confirmed() -> Connection {
    let mut connection = Connection::new(ID.into()).expect("model");
    let generation = connection.begin_attempt().expect("synthetic generation");
    assert!(connection.upgraded(generation));
    assert!(connection.connected(generation, ID));
    assert!(connection.heartbeat_ack(generation, SERVER_TIME));
    connection
}

fn check() -> FixtureReceiptCheck<'static> {
    FixtureReceiptCheck {
        pid: 4242,
        generation: 1,
        since: "2026-12-08T11:30:00.123000000Z",
        now: "2026-12-08T11:30:00.124Z",
    }
}

#[test]
fn enrolled_origin_must_match_and_disallow_http() {
    let home = fixture();
    let mut altered = config();
    altered["server_url"] = json!("https://fixture.invalid:443");
    write_json(&home, CONFIG_NAME, &altered);
    assert_eq!(
        home.load().err().expect("mismatch").to_string(),
        "WORKER_ENROLLED_ORIGIN_MISMATCH"
    );
    altered = config();
    altered["allow_insecure_http"] = json!(true);
    write_json(&home, CONFIG_NAME, &altered);
    assert!(home.load().is_err());
}

#[test]
fn private_loader_key_consistency_and_permissions() {
    let home = fixture();
    let loaded = home.load().expect("valid state");
    assert_eq!(loaded.worker_id(), ID);
    assert_eq!(
        loaded.config_hash(),
        loaded.config().fingerprint().expect("hash")
    );
    let state_path = home.path().join(STATE_NAME);
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644)).expect("public mode");
    assert!(home.load().is_err());
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o400)).expect("private readonly");
    assert!(home.load().is_ok());
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).expect("restore");
    let mut state = synthetic_state();
    state["public_key"] = json!("not a key");
    write_json(&home, STATE_NAME, &state);
    assert_eq!(
        home.load().err().expect("invalid key").to_string(),
        "WORKER_IDENTITY_INVALID"
    );
    write_json(&home, STATE_NAME, &synthetic_state());
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755)).expect("public home");
    assert!(home.load().is_err());
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).expect("restore");
}

#[test]
fn symlink_hardlink_and_oversize_state_refused() {
    let home = fixture();
    let other = fixture();
    let path = home.path().join(STATE_NAME);
    let target = other.path().join(STATE_NAME);
    fs::remove_file(&path).expect("remove fixture");
    symlink(&target, &path).expect("symlink");
    assert!(home.load().is_err());
    fs::remove_file(&path).expect("remove link");
    fs::hard_link(&target, &path).expect("hardlink");
    assert!(home.load().is_err());
    fs::remove_file(&path).expect("remove hardlink");
    assert!(other.load().is_ok());
    write_json(&home, STATE_NAME, &json!({"oversize":"x".repeat(128*1024)}));
    assert!(home.load().is_err());
}

#[test]
fn synthetic_receipt_roundtrip_and_stale_rejection() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    let expected = check();
    home.persist_synthetic_receipt(
        &mut connection,
        &loaded,
        &expected,
        SERVER_TIME,
        &Cancellation::default(),
    )
    .expect("fixture receipt");
    let receipt = home
        .verify_synthetic_receipt(&connection, &expected)
        .expect("fresh");
    assert_eq!(receipt.pid, 4242);
    assert_eq!(receipt.worker_id, ID);
    assert_eq!(receipt.config_sha256, loaded.config_hash());
    assert_eq!(receipt.server_time, SERVER_TIME);
    let path = home.path().join(RECEIPT);
    assert_eq!(
        fs::metadata(&path).expect("mode").permissions().mode() & 0o777,
        0o600
    );
    assert!(!home.path().join("connection-receipt.json").exists());
    let raw: Value = serde_json::from_slice(&fs::read(&path).expect("receipt")).expect("JSON");
    assert_eq!(raw["fixture_kind"], "worker-rust-dev-synthetic-v1");
    assert!(raw.get("pid").is_none());
    assert_eq!(raw["receipt"]["pid"], 4242);
    let stale = FixtureReceiptCheck {
        since: "2026-12-08T11:30:00.124000000Z",
        ..check()
    };
    assert!(home.verify_synthetic_receipt(&connection, &stale).is_err());
    let future = FixtureReceiptCheck {
        now: "2026-12-08T11:30:00.123999999Z",
        ..check()
    };
    assert!(home.verify_synthetic_receipt(&connection, &future).is_err());
    assert!(
        home.verify_synthetic_receipt(
            &connection,
            &FixtureReceiptCheck {
                pid: 4243,
                ..check()
            }
        )
        .is_err()
    );
    assert!(
        home.verify_synthetic_receipt(
            &connection,
            &FixtureReceiptCheck {
                generation: 2,
                ..check()
            }
        )
        .is_err()
    );
    let mut altered = config();
    altered["worker_name"] = json!("changed");
    write_json(&home, CONFIG_NAME, &altered);
    assert_eq!(
        home.verify_synthetic_receipt(&connection, &expected)
            .expect_err("changed config")
            .to_string(),
        "WORKER_CONFIG_CHANGED"
    );
    assert_eq!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &expected,
            SERVER_TIME,
            &Cancellation::default()
        )
        .expect_err("old snapshot")
        .to_string(),
        "WORKER_CONFIG_CHANGED"
    );
    write_json(&home, CONFIG_NAME, &config());
    home.invalidate_synthetic_receipt().expect("invalidate");
    assert!(
        home.verify_synthetic_receipt(&connection, &expected)
            .is_err()
    );
    home.invalidate_synthetic_receipt()
        .expect("idempotent fixture invalidation");
}

#[test]
fn receipt_requires_confirmed_matching_ack_and_identity() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = Connection::new(ID.into()).expect("model");
    let expected = check();
    let cancel = Cancellation::default();
    assert!(
        home.persist_synthetic_receipt(&mut connection, &loaded, &expected, SERVER_TIME, &cancel)
            .is_err()
    );
    connection = confirmed();
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &expected,
            "2026-12-08T11:30:00.125Z",
            &cancel
        )
        .is_err()
    );
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &FixtureReceiptCheck { pid: 1, ..check() },
            SERVER_TIME,
            &cancel
        )
        .is_err()
    );
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &FixtureReceiptCheck {
                generation: 2,
                ..check()
            },
            SERVER_TIME,
            &cancel
        )
        .is_err()
    );
    assert!(connection.disconnect(1, Disconnect::Revoked, 0));
    assert!(
        home.persist_synthetic_receipt(&mut connection, &loaded, &expected, SERVER_TIME, &cancel)
            .is_err()
    );
    assert!(!home.path().join(RECEIPT).exists());
}

#[test]
fn atomic_receipt_cancel_and_unsafe_target() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    let cancel = Cancellation::default();
    home.persist_synthetic_receipt(&mut connection, &loaded, &check(), SERVER_TIME, &cancel)
        .expect("receipt");
    let path = home.path().join(RECEIPT);
    let original = fs::read(&path).expect("original");
    let later = FixtureReceiptCheck {
        now: "2026-12-08T11:30:00.125Z",
        ..check()
    };
    cancel.cancel();
    assert!(
        home.persist_synthetic_receipt(&mut connection, &loaded, &later, SERVER_TIME, &cancel)
            .is_err()
    );
    assert_eq!(fs::read(&path).expect("unchanged"), original);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("public");
    let new_ack = "2026-12-08T11:30:00.124Z";
    assert!(connection.heartbeat_ack(1, new_ack));
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &later,
            new_ack,
            &Cancellation::default()
        )
        .is_err()
    );
    assert!(
        home.verify_synthetic_receipt(&connection, &check())
            .is_err()
    );
    fs::remove_file(&path).expect("remove fixture");
    let other = fixture();
    let target = other.path().join(CONFIG_NAME);
    let before = fs::read(&target).expect("target");
    symlink(&target, &path).expect("symlink");
    let final_ack = "2026-12-08T11:30:00.125Z";
    assert!(connection.heartbeat_ack(1, final_ack));
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &later,
            final_ack,
            &Cancellation::default()
        )
        .is_err()
    );
    assert!(home.invalidate_synthetic_receipt().is_err());
    assert_eq!(fs::read(&target).expect("target untouched"), before);
}

#[test]
fn timestamp_parsing_rejects_malformed_and_future() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    for invalid in [
        "2026-02-30T11:30:00Z",
        "2026-12-08T24:00:00Z",
        "2026-12-08T11:30:00.1234567890Z",
        "2026-12-08T11:30:00.Z",
        "2026-12-08T11:30:00+00:00",
    ] {
        assert!(
            home.persist_synthetic_receipt(
                &mut connection,
                &loaded,
                &FixtureReceiptCheck {
                    now: invalid,
                    ..check()
                },
                SERVER_TIME,
                &Cancellation::default()
            )
            .is_err()
        );
    }
    let next = FixtureReceiptCheck {
        since: "2026-12-08T11:30:00Z",
        now: "2026-12-08T11:30:00.000000001Z",
        ..check()
    };
    home.persist_synthetic_receipt(
        &mut connection,
        &loaded,
        &next,
        SERVER_TIME,
        &Cancellation::default(),
    )
    .expect("nanosecond");
    assert!(home.verify_synthetic_receipt(&connection, &next).is_ok());
}

#[test]
fn receipt_replacement_and_key_rotation_invalidate_old_snapshot() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    let cancellation = Cancellation::default();
    home.persist_synthetic_receipt(
        &mut connection,
        &loaded,
        &check(),
        SERVER_TIME,
        &cancellation,
    )
    .expect("first");
    let path = home.path().join(RECEIPT);
    let old_file = fs::File::open(&path).expect("old inode");
    let old_bytes = fs::read(&path).expect("old bytes");
    let next_server_time = "2026-12-08T11:30:00.125Z";
    assert!(connection.heartbeat_ack(1, next_server_time));
    let next = FixtureReceiptCheck {
        now: "2026-12-08T11:30:00.126Z",
        ..check()
    };
    home.persist_synthetic_receipt(
        &mut connection,
        &loaded,
        &next,
        next_server_time,
        &cancellation,
    )
    .expect("replace");
    use std::os::unix::fs::MetadataExt;
    assert_ne!(
        old_file.metadata().expect("old").ino(),
        fs::metadata(&path).expect("new").ino()
    );
    let mut observed = Vec::new();
    use std::io::Read;
    (&old_file)
        .read_to_end(&mut observed)
        .expect("old inode bytes");
    assert_eq!(observed, old_bytes);
    assert_eq!(
        home.verify_synthetic_receipt(&connection, &next)
            .expect("fresh")
            .server_time,
        next_server_time
    );
    assert_eq!(fs::read_dir(home.path()).expect("entries").count(), 3);
    write_json(&home, STATE_NAME, &synthetic_state_with_seed([8_u8; 32]));
    assert!(home.load().is_ok());
    assert_eq!(
        home.verify_synthetic_receipt(&connection, &next)
            .expect_err("rotated key")
            .to_string(),
        "WORKER_CONFIG_CHANGED"
    );
    assert!(
        home.persist_synthetic_receipt(
            &mut connection,
            &loaded,
            &next,
            next_server_time,
            &cancellation
        )
        .is_err()
    );
}

#[test]
fn plain_go_receipt_and_wrong_fixture_marker_rejected() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    home.persist_synthetic_receipt(
        &mut connection,
        &loaded,
        &check(),
        SERVER_TIME,
        &Cancellation::default(),
    )
    .expect("synthetic");
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(home.path().join(RECEIPT)).expect("file")).expect("JSON");
    write_json(&home, RECEIPT, &envelope["receipt"]);
    assert!(
        home.verify_synthetic_receipt(&connection, &check())
            .is_err()
    );
    envelope["fixture_kind"] = json!("wrong");
    write_json(&home, RECEIPT, &envelope);
    assert!(
        home.verify_synthetic_receipt(&connection, &check())
            .is_err()
    );
}

#[test]
fn receipt_ack_is_single_use_and_replay_cannot_refresh() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    let cancel = Cancellation::default();
    home.persist_synthetic_receipt(&mut connection, &loaded, &check(), SERVER_TIME, &cancel)
        .expect("first");
    let before = fs::read(home.path().join(RECEIPT)).expect("receipt");
    assert!(!connection.heartbeat_ack(1, SERVER_TIME));
    let later = FixtureReceiptCheck {
        now: "2026-12-08T11:30:01Z",
        ..check()
    };
    assert_eq!(
        home.persist_synthetic_receipt(&mut connection, &loaded, &later, SERVER_TIME, &cancel)
            .expect_err("replay")
            .to_string(),
        "WORKER_RECEIPT_ACK_CONSUMED"
    );
    assert_eq!(
        fs::read(home.path().join(RECEIPT)).expect("receipt"),
        before
    );
}

#[test]
fn receipt_verification_denied_after_generation_disconnect() {
    let home = fixture();
    let loaded = home.load().expect("snapshot");
    let mut connection = confirmed();
    let cancel = Cancellation::default();
    home.persist_synthetic_receipt(&mut connection, &loaded, &check(), SERVER_TIME, &cancel)
        .expect("first");
    assert!(home.verify_synthetic_receipt(&connection, &check()).is_ok());
    assert!(connection.disconnect(
        1,
        Disconnect::Transient {
            reset_backoff: true
        },
        0
    ));
    assert!(
        home.verify_synthetic_receipt(&connection, &check())
            .is_err()
    );
    assert!(home.path().join(RECEIPT).exists());
    home.invalidate_synthetic_receipt()
        .expect("explicit invalidation");
}

fn session_workloads(work: &FixtureHome) -> worker_rust::workload::Workloads {
    use worker_rust::{files::Roots, process_log::LogDirectory, workload::Workloads};
    let roots = Roots::open(&[work.path().to_owned()], work.path()).expect("fixture roots");
    let logs = LogDirectory::open(work.path()).expect("fixture logs");
    Workloads::new(roots, logs)
}

fn session_fixture(work: &FixtureHome) -> FixtureHome {
    let home = fixture();
    let mut cfg = config();
    cfg["allowed_roots"] = json!([work.path()]);
    cfg["allow_shell"] = json!(true);
    write_json(&home, CONFIG_NAME, &cfg);
    home
}

fn confirm_session(session: &mut worker_rust::session::FixtureSession) {
    session.modeled_upgrade(1, 0).expect("modeled upgrade");
    assert!(session.heartbeat_due(1, 0).expect("due"));
    session
        .receive_control(
            1,
            1,
            &serde_json::to_vec(
                &json!({"type":"connected","worker_id":ID,"server_time":SERVER_TIME}),
            )
            .expect("frame"),
            None,
        )
        .expect("identity");
    session
        .receive_control(
            1,
            2,
            &serde_json::to_vec(&json!({"type":"heartbeat_ack","server_time":SERVER_TIME}))
                .expect("frame"),
            Some(&check()),
        )
        .expect("synthetic ack");
}

#[test]
fn session_confirm_dispatch_shutdown_and_receipt_invalidation() {
    use std::time::{Duration, Instant};
    use worker_rust::{
        dispatch::{Operation, Rejection},
        resource::MemorySnapshot,
        runtime::RuntimeState,
        session::FixtureSession,
    };
    let work = FixtureHome::create().expect("workspace fixture");
    let home = session_fixture(&work);
    let receipt_path = home.path().join(RECEIPT);
    // Startup invalidates an old synthetic receipt, never a live receipt name.
    write_json(&home, RECEIPT, &json!({"stale":true}));
    let mut session = FixtureSession::new(home, 0).expect("session");
    assert!(!receipt_path.exists());
    assert_eq!(session.offer(1, b"{}".to_vec()), Err(Rejection::Closed));
    confirm_session(&mut session);
    assert_eq!(session.verify_receipt(&check()).expect("receipt").pid, 4242);
    session
        .start_runtime(session_workloads(&work), [Operation::WorkspaceExec])
        .expect("runtime");
    session.offer(1,br#"{"type":"job","job_id":"fixture","operation":"workspace.exec","payload":{"command":"printf session-fixture"}}"#.to_vec()).expect("offer");
    let normal = || {
        Some(MemorySnapshot {
            total_bytes: 100,
            available_bytes: 3,
        })
    };
    let start = Instant::now();
    loop {
        session
            .run_for(Duration::from_millis(20), normal)
            .expect("drive");
        if let Some(frame) = session.take_frame(1).expect("delivery") {
            let result: Value = serde_json::from_slice(&frame).expect("JSON");
            assert_eq!(result["result"]["stdout"], "session-fixture");
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    assert!(session.heartbeat_due(1, 20_000).expect("next heartbeat"));
    let ack = serde_json::to_vec(
        &json!({"type":"heartbeat_ack","server_time":"2026-12-08T11:30:20.123Z"}),
    )
    .expect("frame");
    let next = FixtureReceiptCheck {
        now: "2026-12-08T11:30:20.124Z",
        ..check()
    };
    assert!(
        session
            .receive_control(
                1,
                20_001,
                &ack,
                Some(&FixtureReceiptCheck { pid: 4243, ..next })
            )
            .is_err()
    );
    session
        .receive_control(1, 20_001, &ack, Some(&next))
        .expect("fresh ack");
    assert_eq!(
        session
            .verify_receipt(&next)
            .expect("fresh receipt")
            .server_time,
        "2026-12-08T11:30:20.123Z"
    );
    let stop = session.shutdown_request();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        stop.request();
    });
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), normal)
            .expect("shared stop and drain"),
        RuntimeState::DirectHandlesJoined
    );
    trigger.join().expect("trigger");
    assert!(!receipt_path.exists());
    assert!(session.verify_receipt(&next).is_err());
    assert_eq!(session.take_frame(1), Err(Rejection::Closed));
}

#[test]
fn session_rejects_root_mismatch_and_heartbeat_timeout() {
    use std::time::Duration;
    use worker_rust::{dispatch::Operation, runtime::RuntimeState, session::FixtureSession};
    let work = FixtureHome::create().expect("workspace fixture");
    let other = FixtureHome::create().expect("other workspace fixture");
    let home = session_fixture(&work);
    let receipt_path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    assert_eq!(
        session
            .start_runtime(session_workloads(&other), [Operation::FileWrite])
            .expect_err("mismatch")
            .to_string(),
        "WORKER_PATH_DENIED"
    );
    assert!(!receipt_path.exists());

    let home = session_fixture(&work);
    let receipt_path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    assert!(session.heartbeat_due(1, 20_000).expect("next heartbeat"));
    assert!(session.tick_protocol(2, u64::MAX).is_err());
    assert!(session.tick_protocol(1, 39_999).is_ok());
    assert_eq!(
        session
            .tick_protocol(1, 40_000)
            .expect_err("timeout")
            .to_string(),
        "WORKER_HEARTBEAT_TIMEOUT"
    );
    assert!(!receipt_path.exists());
    assert_eq!(
        session.run_for(Duration::ZERO, || None).expect("no owner"),
        RuntimeState::DirectHandlesJoined
    );
}

#[test]
fn receipt_snapshot_cannot_cross_fixture_home() {
    let first = fixture();
    let second = fixture();
    let loaded = first.load().expect("snapshot");
    let mut connection = confirmed();
    assert_eq!(
        second
            .persist_synthetic_receipt(
                &mut connection,
                &loaded,
                &check(),
                SERVER_TIME,
                &Cancellation::default()
            )
            .expect_err("wrong fixture")
            .to_string(),
        "WORKER_CONFIG_CHANGED"
    );
    assert!(!second.path().join(RECEIPT).exists());
}

#[test]
fn session_running_clock_expires_unanswered_heartbeat() {
    use std::time::{Duration, Instant};
    use worker_rust::{
        dispatch::{Operation, Rejection},
        runtime::RuntimeState,
        session::FixtureSession,
    };
    let work = FixtureHome::create().expect("work");
    let home = session_fixture(&work);
    let path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    session
        .start_runtime(session_workloads(&work), [Operation::FileWrite])
        .expect("runtime");
    assert!(session.heartbeat_due(1, 20_000).expect("due"));
    session.tick_protocol(1, 39_980).expect("before timeout");
    let started = Instant::now();
    assert_eq!(
        session
            .run_for(Duration::from_secs(1), || None)
            .expect_err("timeout")
            .to_string(),
        "WORKER_HEARTBEAT_TIMEOUT"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!path.exists());
    assert_eq!(session.offer(1, b"{}".to_vec()), Err(Rejection::Closed));
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), || None)
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
}

#[test]
fn failed_receipt_invalidation_never_reports_success_or_retries() {
    use std::time::Duration;
    use worker_rust::{dispatch::Operation, runtime::RuntimeState, session::FixtureSession};
    let work = FixtureHome::create().expect("work");
    let home = session_fixture(&work);
    let path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    session
        .start_runtime(session_workloads(&work), [Operation::FileWrite])
        .expect("runtime");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("unsafe fixture");
    assert!(session.shutdown().is_err());
    assert!(session.verify_receipt(&check()).is_err());
    // Restore fixture mode: a subsequent shutdown must not retry the removal.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("restore");
    assert_eq!(
        session.shutdown().expect_err("sticky failure").to_string(),
        "WORKER_RECEIPT_INVALIDATION_FAILED"
    );
    assert!(path.exists());
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), || None)
            .expect_err("invalidation failure")
            .to_string(),
        "WORKER_RECEIPT_INVALIDATION_FAILED"
    );
    assert_eq!(
        session.runtime_state(),
        Some(RuntimeState::DirectHandlesJoined)
    );
    assert!(path.exists());
}

#[test]
fn idle_session_reads_real_procfs_memory_without_host_mutation() {
    use std::time::Duration;
    use worker_rust::{
        dispatch::Operation, resource::memory_snapshot, runtime::RuntimeState,
        session::FixtureSession,
    };
    let snapshot = memory_snapshot().expect("procfs read");
    assert!(snapshot.total_bytes > 0);
    assert!(snapshot.available_bytes <= snapshot.total_bytes);
    let work = FixtureHome::create().expect("work");
    let home = session_fixture(&work);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    session
        .start_runtime(session_workloads(&work), [Operation::FileWrite])
        .expect("runtime");
    assert_eq!(
        session
            .run_for_os_memory(Duration::from_millis(20))
            .expect("idle memory sample"),
        RuntimeState::Running
    );
    session.shutdown().expect("shutdown");
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), || None)
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
}

#[test]
fn session_config_change_discards_staged_job_before_owner_dispatch() {
    use std::time::Duration;
    use worker_rust::{
        dispatch::{Operation, Rejection},
        lifecycle::Phase,
        runtime::RuntimeState,
        session::FixtureSession,
    };
    let work = FixtureHome::create().expect("work");
    let home = session_fixture(&work);
    let config_path = home.path().join(CONFIG_NAME);
    let receipt_path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    session
        .start_runtime(session_workloads(&work), [Operation::FileWrite])
        .expect("runtime");
    session.offer(1,br#"{"type":"job","job_id":"pending","operation":"file.write","payload":{"path":"forbidden","content":"no"}}"#.to_vec()).expect("staged");
    let mut changed: Value =
        serde_json::from_slice(&fs::read(&config_path).expect("config")).expect("JSON");
    changed["max_job_ms"] = json!(1000);
    fs::write(&config_path, serde_json::to_vec(&changed).expect("JSON")).expect("fixture fault");
    assert_eq!(
        session
            .run_for(Duration::ZERO, || None)
            .expect_err("changed")
            .to_string(),
        "WORKER_CONFIG_CHANGED"
    );
    assert!(!receipt_path.exists());
    assert_eq!(session.offer(1, b"{}".to_vec()), Err(Rejection::Closed));
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), || None)
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
    assert_eq!(session.phase(), Phase::Stopped);
    assert!(!work.path().join("forbidden").exists());
}

#[test]
fn session_modified_receipt_closes_admission_before_frame_delivery() {
    use std::time::Duration;
    use worker_rust::{
        dispatch::{Operation, Rejection},
        lifecycle::Phase,
        runtime::RuntimeState,
        session::FixtureSession,
    };
    let work = FixtureHome::create().expect("work");
    let home = session_fixture(&work);
    let receipt_path = home.path().join(RECEIPT);
    let mut session = FixtureSession::new(home, 0).expect("session");
    confirm_session(&mut session);
    session
        .start_runtime(session_workloads(&work), [Operation::FileWrite])
        .expect("runtime");
    let mut changed: Value =
        serde_json::from_slice(&fs::read(&receipt_path).expect("receipt")).expect("JSON");
    changed["receipt"]["received_at"] = json!("2026-12-08T11:30:00.1235Z");
    fs::write(&receipt_path, serde_json::to_vec(&changed).expect("JSON")).expect("fixture fault");
    assert_eq!(session.take_frame(1), Err(Rejection::Closed));
    assert!(!receipt_path.exists());
    assert_eq!(
        session
            .run_for(Duration::from_secs(2), || None)
            .expect("drain"),
        RuntimeState::DirectHandlesJoined
    );
    assert_eq!(session.phase(), Phase::Stopped);
}

#[test]
fn native_enrollment_reads_only_explicit_go_layout() {
    let home = fixture();
    // Synthetic credentials only, under a freshly allocated disposable directory.
    assert!(load_native_enrollment(home.path()).is_err());
    write_json(&home, "config.json", &config());
    write_json(&home, "state.json", &synthetic_state());
    let enrollment = load_native_enrollment(home.path()).expect("Go layout");
    assert_eq!(enrollment.snapshot().worker_id(), ID);
    assert_eq!(
        enrollment.snapshot().config_hash(),
        home.load().expect("snapshot").config_hash()
    );
    let state_path = home.path().join("state.json");
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644)).expect("unsafe mode");
    assert!(load_native_enrollment(home.path()).is_err());
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).expect("restore");
    let mut altered = config();
    altered["server_url"] = json!("https://other.invalid");
    write_json(&home, "config.json", &altered);
    assert!(load_native_enrollment(home.path()).is_err());
    fs::remove_file(home.path().join("config.json")).expect("remove test config");
    fs::remove_file(state_path).expect("remove test state");
    assert!(home.load().is_ok());
}

#[test]
fn native_lifecycle_uses_go_owner_lock_and_closes_on_state_change() {
    use std::os::fd::AsRawFd;
    use worker_rust::lifecycle::Phase;
    let home = fixture();
    write_json(&home, "config.json", &config());
    write_json(&home, "state.json", &synthetic_state());
    let lock_path = home.path().join(".worker-log-owner.lock");
    let go_lock = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .expect("Go lock layout");
    // Same flock primitive as Go openLogOwner, no Go runtime or live state.
    assert_eq!(
        unsafe { libc::flock(go_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    drop(go_lock);
    let mut lifecycle = NativeLifecycle::acquire(home.path()).expect("exclusive native owner");
    assert_eq!(lifecycle.snapshot().worker_id(), ID);
    assert_eq!(lifecycle.phase(), Phase::Ready);
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    let started = std::time::Instant::now();
    for _ in 0..1000 {
        lifecycle.revalidate().expect("unchanged enrollment");
    }
    println!(
        "1000 authority revalidations: {} us",
        started.elapsed().as_micros()
    );
    // A harmless change in JSON formatting retains the existing semantic contract.
    let path = home.path().join("config.json");
    let mut formatted = fs::read(&path).expect("read config");
    formatted.push(b'\n');
    fs::write(&path, formatted).expect("reformat config");
    lifecycle.revalidate().expect("equivalent config");
    assert_eq!(lifecycle.begin_attempt().expect("first attempt model"), 1);
    assert_eq!(lifecycle.phase(), Phase::Handshake);
    let mut changed = config();
    changed["worker_name"] = json!("changed");
    write_json(&home, "config.json", &changed);
    assert!(lifecycle.revalidate().is_err());
    assert_eq!(lifecycle.phase(), Phase::Cleanup(Disconnect::Revoked));
    write_json(&home, "config.json", &config());
    assert!(lifecycle.begin_attempt().is_err());
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    drop(lifecycle);
    assert!(lock_path.is_file());
    let owner = NativeLifecycle::acquire(home.path()).expect("released descriptor");
    drop(owner);
    for name in ["config.json", "state.json", ".worker-log-owner.lock"] {
        fs::remove_file(home.path().join(name)).expect("remove disposable file");
    }
}

#[test]
fn dual_connection_homes_hold_independent_native_owner_locks() {
    let primary_home = fixture();
    let maintenance_home = fixture();
    let mut maintenance_state = synthetic_state_with_seed([8_u8; 32]);
    let maintenance_id = "22222222-2222-4222-8222-222222222222";
    maintenance_state["worker_id"] = json!(maintenance_id);
    for (home, state) in [
        (&primary_home, synthetic_state()),
        (&maintenance_home, maintenance_state),
    ] {
        write_json(home, "config.json", &config());
        write_json(home, "state.json", &state);
    }
    let mut primary = NativeLifecycle::acquire(primary_home.path()).expect("primary lock");
    let mut maintenance = NativeLifecycle::acquire(maintenance_home.path()).expect("maintenance lock");
    assert_eq!(primary.snapshot().worker_id(), ID);
    assert_eq!(maintenance.snapshot().worker_id(), maintenance_id);
    assert!(NativeLifecycle::acquire(primary_home.path()).is_err());
    assert!(NativeLifecycle::acquire(maintenance_home.path()).is_err());

    drop(primary);
    maintenance.revalidate().expect("maintenance remains valid");
    primary = NativeLifecycle::acquire(primary_home.path()).expect("restart primary");
    drop(maintenance);
    primary.revalidate().expect("primary remains valid");
    drop(primary);
    for home in [&primary_home, &maintenance_home] {
        for name in ["config.json", "state.json", ".worker-log-owner.lock"] {
            fs::remove_file(home.path().join(name)).expect("remove disposable file");
        }
    }
}

#[test]
fn native_lifecycle_refuses_unsafe_lock_and_detects_replacement() {
    let home = fixture();
    write_json(&home, "config.json", &config());
    write_json(&home, "state.json", &synthetic_state());
    let lock_path = home.path().join(".worker-log-owner.lock");
    let other = home.path().join("config.json");
    symlink(&other, &lock_path).expect("symlink");
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    fs::remove_file(&lock_path).expect("remove symlink");
    fs::hard_link(&other, &lock_path).expect("hard link");
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    fs::remove_file(&lock_path).expect("remove hardlink");
    let mut lifecycle = NativeLifecycle::acquire(home.path()).expect("create owner lock");
    assert_eq!(
        fs::metadata(&lock_path).expect("lock").permissions().mode() & 0o777,
        0o600
    );
    let retained = home.path().join("retained-lock");
    fs::rename(&lock_path, &retained).expect("fixture replacement");
    let replacement = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .expect("new inode");
    drop(replacement);
    assert!(lifecycle.begin_attempt().is_err());
    assert_eq!(
        lifecycle.phase(),
        worker_rust::lifecycle::Phase::Cleanup(Disconnect::Revoked)
    );
    drop(lifecycle);
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).expect("unsafe mode");
    assert!(NativeLifecycle::acquire(home.path()).is_err());
    for name in [
        "config.json",
        "state.json",
        ".worker-log-owner.lock",
        "retained-lock",
    ] {
        fs::remove_file(home.path().join(name)).expect("remove disposable file");
    }
}

#[test]
fn native_shutdown_drains_pre_admission_owner() {
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    use worker_rust::{
        files::Roots, lifecycle::Phase, native_shutdown::NativeShutdown, process_log::LogDirectory,
    };

    // Install process-wide handlers only inside a dedicated test subprocess.
    const CHILD_SIGNAL: &str = "WORKER_NATIVE_SHUTDOWN_TEST_SIGNAL";
    let Some(signal) = std::env::var_os(CHILD_SIGNAL) else {
        for signal in ["INT", "TERM"] {
            let output = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", "native_shutdown_drains_pre_admission_owner"])
                .env(CHILD_SIGNAL, signal)
                .output()
                .expect("dedicated child");
            assert!(
                output.status.success(),
                "{signal}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        return;
    };
    let signal = match signal.to_str() {
        Some("INT") => libc::SIGINT,
        Some("TERM") => libc::SIGTERM,
        _ => panic!("unexpected test signal"),
    };
    let shutdown = NativeShutdown::install().expect("native signal handler");
    assert!(NativeShutdown::install().is_err());
    let home = fixture();
    let work = FixtureHome::create().expect("private work directory");
    write_json(&home, "config.json", &config());
    write_json(&home, "state.json", &synthetic_state());
    let mut lifecycle = NativeLifecycle::acquire(home.path()).expect("native owner");
    assert_eq!(lifecycle.begin_attempt().expect("pre-admission attempt"), 1);
    let roots = Roots::open(&[work.path().to_owned()], work.path()).expect("roots");
    let logs = LogDirectory::open(work.path()).expect("logs");
    lifecycle
        .prepare_workloads(roots, logs)
        .expect("owner thread");
    assert_eq!(
        shutdown.poll(&mut lifecycle).expect("idle poll"),
        Phase::Handshake
    );
    assert!(!shutdown.requested());

    // SAFETY: raise delivers the selected signal to this test thread only.
    assert_eq!(unsafe { libc::raise(signal) }, 0);
    assert!(shutdown.requested());
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let phase = shutdown.poll(&mut lifecycle).expect("native cleanup");
        assert!(NativeLifecycle::acquire(home.path()).is_err());
        if phase == Phase::Stopped {
            break;
        }
        assert_eq!(phase, Phase::Cleanup(Disconnect::Revoked));
        assert!(Instant::now() < deadline, "owner failed to join");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(lifecycle.begin_attempt().is_err());
    assert_eq!(
        shutdown.poll(&mut lifecycle).expect("idempotent stop"),
        Phase::Stopped
    );
    drop(lifecycle);
    drop(NativeLifecycle::acquire(home.path()).expect("released after join"));
    for name in ["config.json", "state.json", ".worker-log-owner.lock"] {
        fs::remove_file(home.path().join(name)).expect("remove disposable file");
    }
}

struct LegacyMigrationFixture {
    home: FixtureHome,
}

impl LegacyMigrationFixture {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let home = FixtureHome::create().expect("disposable original OS home");
        let state = home.path().join(".worker_mcp");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .expect("legacy state");
        let fixture = Self { home };
        fixture.write_state(
            "config.json",
            &serde_json::to_vec(&config()).expect("config"),
        );
        fixture.write_state(
            "state.json",
            &serde_json::to_vec(&synthetic_state()).expect("state"),
        );
        fixture.write_state(".worker-log-owner.lock", b"");
        fixture
    }

    fn path(&self) -> &std::path::Path {
        self.home.path()
    }

    fn write_state(&self, name: &str, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(self.path().join(".worker_mcp").join(name))
            .expect("fixture state");
        file.write_all(bytes).expect("write");
    }

    fn install_manual(&self) {
        use std::os::unix::fs::DirBuilderExt;
        for relative in [
            ".local",
            ".local/share",
            ".local/share/worker_mcp",
            ".local/share/worker_mcp/current",
            ".local/bin",
        ] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(self.path().join(relative))
                .expect("fixture directory");
        }
        let root = self.path().join(".local/share/worker_mcp");
        let alias = self.path().join(".local/bin/worker_mcp");
        let binary = root.join("current/worker_mcp");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&binary)
            .expect("fixture binary");
        file.write_all(b"non-executable test bytes")
            .expect("fixture bytes");
        symlink(binary, &alias).expect("fixture alias");
        self.write_state("install-root", root.to_str().expect("path").as_bytes());
        self.write_state("bin-path", alias.to_str().expect("path").as_bytes());
    }
}

impl Drop for LegacyMigrationFixture {
    fn drop(&mut self) {
        // Only known entries under this freshly created test directory.
        for relative in [
            ".worker_mcp/config.json",
            ".worker_mcp/state.json",
            ".worker_mcp/.worker-log-owner.lock",
            ".worker_mcp/worker.pid",
            ".worker_mcp/release-version",
            ".worker_mcp/service-mode",
            ".worker_mcp/local-dev-install",
            ".worker_mcp/.personal-update.lock",
            ".worker_mcp/install-root",
            ".worker_mcp/bin-path",
            ".local/bin/worker_mcp",
            ".local/share/worker_mcp/current/worker_mcp",
            ".mcp_worker",
        ] {
            let _ = fs::remove_file(self.path().join(relative));
        }
        for relative in [
            ".local/share/worker_mcp/current",
            ".local/share/worker_mcp",
            ".local/share",
            ".local/bin",
            ".local",
            ".worker_mcp",
        ] {
            let _ = fs::remove_dir(self.path().join(relative));
        }
    }
}

#[test]
fn migration_preflight_preserves_state_only_and_manual_layout() {
    use worker_rust::private_state::{LegacyLayout, preflight_legacy_migration};
    let fixture = LegacyMigrationFixture::new();
    let state_path = fixture.path().join(".worker_mcp/state.json");
    let bytes = fs::read(&state_path).expect("before");
    let before = preflight_legacy_migration(fixture.path()).expect("state-only candidate");
    assert_eq!(before.layout, LegacyLayout::StateOnly);
    assert_eq!(before.worker_id, ID);
    fixture.install_manual();
    let installed = preflight_legacy_migration(fixture.path()).expect("manual layout");
    assert_eq!(installed.layout, LegacyLayout::ManualInstallation);
    assert_eq!(installed.config_sha256, before.config_sha256);
    assert_eq!(fs::read(state_path).expect("after"), bytes);
    assert!(!fixture.path().join(".mcp_worker").exists());
    let alias = fixture.path().join(".local/bin/worker_mcp");
    fs::remove_file(&alias).expect("fixture alias");
    symlink("unexpected-relative-target", &alias).expect("incorrect alias");
    assert!(preflight_legacy_migration(fixture.path()).is_err());
}

#[test]
fn migration_preflight_refuses_managed_signed_pid_and_ambiguous_state() {
    use worker_rust::private_state::preflight_legacy_migration;
    let fixture = LegacyMigrationFixture::new();
    for name in [
        "release-version",
        "service-mode",
        "local-dev-install",
        ".personal-update.lock",
        "worker.pid",
        "install-root",
    ] {
        fixture.write_state(name, b"synthetic marker");
        assert!(
            preflight_legacy_migration(fixture.path()).is_err(),
            "{name}"
        );
        fs::remove_file(fixture.path().join(".worker_mcp").join(name)).expect("remove marker");
    }
    let canonical = fixture.path().join(".mcp_worker");
    symlink("missing-target", &canonical).expect("dangling canonical entry");
    assert!(preflight_legacy_migration(fixture.path()).is_err());
    fs::remove_file(canonical).expect("remove entry");
    let mut changed = config();
    changed["allowed_roots"] = json!(["relative-root"]);
    fixture.write_state(
        "config.json",
        &serde_json::to_vec(&changed).expect("config"),
    );
    assert!(preflight_legacy_migration(fixture.path()).is_err());
}

#[test]
fn migration_preflight_never_creates_lock_or_accepts_busy_owner() {
    use std::os::fd::AsRawFd;
    use worker_rust::private_state::preflight_legacy_migration;
    let fixture = LegacyMigrationFixture::new();
    let lock_path = fixture.path().join(".worker_mcp/.worker-log-owner.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("owner");
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert!(preflight_legacy_migration(fixture.path()).is_err());
    drop(lock);
    assert!(preflight_legacy_migration(fixture.path()).is_ok());
    fs::remove_file(&lock_path).expect("fixture missing owner");
    assert!(preflight_legacy_migration(fixture.path()).is_err());
    assert!(!lock_path.exists());
}
