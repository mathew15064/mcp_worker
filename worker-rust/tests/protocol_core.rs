use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value, json};
use worker_rust::{
    auth::{AuthError, Identity, canonical_message},
    config::{Config, State, validate_origin},
    lifecycle::{Connection, Disconnect, Phase, classify_close, classify_handshake},
    protocol::{
        MAX_MESSAGE_BYTES, ProtocolError, ServerMessage, WorkerError, WorkerMessage, decode_server,
        encode_worker,
    },
};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const OTHER_ID: &str = "11111111-2222-4333-8444-555555555556";
const SERVER_TIME: &str = "2026-12-08T11:30:00.123Z";

#[test]
fn https_exact_origin_subset() {
    for valid in [
        "https://fixture.invalid",
        "https://host.invalid:443",
        "https://127.0.0.1:8443",
        "https://[::1]:443",
    ] {
        assert!(validate_origin(valid).is_ok(), "{valid}");
    }
    for invalid in [
        "http://fixture.invalid",
        "https://",
        "https://user@host.invalid",
        "https://fixture.invalid/",
        "https://fixture.invalid?q=1",
        "https://fixture.invalid#fragment",
        "https://fixture.invalid:0",
        "https://fixture.invalid:65536",
        "https://fixture.invalid:",
        "https://a..invalid",
        "https://-a.invalid",
        "https://a.invalid\\evil",
        "https://%65vil.invalid",
        "https://127.1",
        "https://0x7f000001",
        "https://[::1%25eth0]",
        "https://fixture.invalid ",
        "https://例.invalid",
    ] {
        assert!(validate_origin(invalid).is_err(), "{invalid}");
    }
}

// Synthetic seed and canonical Go PKCS#8 v1/SPKI layout, never enrolled.
fn synthetic_state() -> Value {
    let seed = [7_u8; 32];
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

#[test]
fn go_config_fingerprint_matches_canonical_vector() {
    let config: Config = serde_json::from_value(json!({
        "server_url":"https://fixture.invalid",
        "worker_name":"A<&>\u{2028}\u{2029}",
        "profile_name":"fixture",
        "tmux_session":"worker",
        "tmux_created_by_worker":false,
        "allowed_roots":["/tmp/fixture"],
        "allow_shell":true,
        "allow_insecure_http":false,
        "max_job_ms":42,
        "updated_at":SERVER_TIME
    }))
    .expect("config");
    let canonical = r#"{"server_url":"https://fixture.invalid","worker_name":"A\u003c\u0026\u003e\u2028\u2029","profile_name":"fixture","tmux_session":"worker","tmux_created_by_worker":false,"allowed_roots":["/tmp/fixture"],"allow_shell":true,"allow_insecure_http":false,"max_job_ms":42,"updated_at":"2026-12-08T11:30:00.123Z"}"#;
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    let expected: String = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(config.fingerprint().expect("fingerprint"), expected);
    assert_eq!(config.max_job_ms(), 1000);
}

#[test]
fn config_nil_roots_and_job_limits() {
    let mut config: Config = serde_json::from_str("{}").expect("default config");
    assert_eq!(config.max_job_ms(), 300_000);
    assert!(serde_json::to_value(&config).expect("config")["allowed_roots"].is_null());
    let nil_hash = config.fingerprint().expect("nil roots");
    config.allowed_roots = Some(vec![]);
    assert_ne!(config.fingerprint().expect("empty roots"), nil_hash);
    config.max_job_ms = 999_999;
    assert_eq!(config.max_job_ms(), 300_000);
    config.max_job_ms = -1;
    assert_eq!(config.max_job_ms(), 300_000);
}

#[test]
fn pkcs8_v1_identity_signs_exact_headers() {
    let state: State = serde_json::from_value(synthetic_state()).expect("synthetic state");
    let identity = Identity::from_state(&state).expect("matching keypair");
    let headers = identity
        .connection_headers(1_797_000_000_000)
        .expect("signed headers");
    assert_eq!(headers.len(), 8);
    assert_eq!(headers["x-br-worker-id"], ID);
    assert_eq!(headers["x-br-worker-runtime"], "rust");
    assert_eq!(headers["x-br-worker-protocol"], "1");
    assert_eq!(headers["x-br-worker-version"], env!("CARGO_PKG_VERSION"));
    let platform = if cfg!(windows) {
        "windows/amd64"
    } else {
        "linux/amd64"
    };
    assert_eq!(headers["x-br-worker-platform"], platform);
    let nonce = &headers["x-br-worker-nonce"];
    assert_eq!(nonce.len(), 32);
    assert!(
        nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    );
    let message = canonical_message(ID, &headers["x-br-worker-timestamp"], nonce);
    let signature = STANDARD
        .decode(&headers["x-br-worker-signature"])
        .expect("signature");
    let key = Ed25519KeyPair::from_seed_unchecked(&[7_u8; 32]).expect("synthetic seed");
    let verifier = UnparsedPublicKey::new(&ED25519, key.public_key().as_ref());
    assert!(verifier.verify(message.as_bytes(), &signature).is_ok());
    assert!(
        verifier
            .verify(format!("{message}\n").as_bytes(), &signature)
            .is_err()
    );
    assert!(matches!(
        identity.connection_headers(1),
        Err(AuthError::InvalidTimestamp)
    ));
}

#[test]
fn mismatched_and_malformed_identity_rejected() {
    let mut value = synthetic_state();
    let mut public_der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    public_der.extend([0_u8; 32]);
    value["public_key"] = json!(format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        STANDARD.encode(public_der)
    ));
    let state: State = serde_json::from_value(value).expect("state");
    assert!(matches!(
        Identity::from_state(&state),
        Err(AuthError::KeyMismatch)
    ));
    let mut value = synthetic_state();
    value["private_key"] = json!("not a key");
    let state: State = serde_json::from_value(value).expect("state");
    assert!(matches!(
        Identity::from_state(&state),
        Err(AuthError::InvalidPrivateKey)
    ));
    let mut value = synthetic_state();
    value["worker_id"] = json!("invalid");
    let state: State = serde_json::from_value(value).expect("state");
    assert!(matches!(
        Identity::from_state(&state),
        Err(AuthError::InvalidIdentity)
    ));
}

#[test]
fn parsed_enrollment_validation_is_platform_independent() {
    let state: State = serde_json::from_value(synthetic_state()).expect("state");
    let mut config = Config {
        server_url: "https://fixture.invalid".into(),
        ..Config::default()
    };
    assert!(Identity::from_enrollment(&config, &state).is_ok());
    config.allow_insecure_http = true;
    assert_eq!(
        Identity::from_enrollment(&config, &state)
            .err()
            .unwrap()
            .to_string(),
        "WORKER_ENROLLED_ORIGIN_MISMATCH"
    );
    config.allow_insecure_http = false;
    config.server_url = "https://other.invalid".into();
    assert_eq!(
        Identity::from_enrollment(&config, &state)
            .err()
            .unwrap()
            .to_string(),
        "WORKER_ENROLLED_ORIGIN_MISMATCH"
    );
    config.server_url = "https://fixture.invalid".into();
    for (field, value, expected) in [
        ("private_key", "invalid", "WORKER_IDENTITY_INVALID"),
        ("name", " ", "WORKER_STATE_INVALID"),
        ("enrolled_at", "", "WORKER_STATE_INVALID"),
        (
            "server_url",
            "http://fixture.invalid",
            "WORKER_SERVER_URL_INVALID",
        ),
    ] {
        let mut altered = synthetic_state();
        altered[field] = json!(value);
        let altered: State = serde_json::from_value(altered).expect("state");
        assert_eq!(
            Identity::from_enrollment(&config, &altered)
                .err()
                .unwrap()
                .to_string(),
            expected,
            "{field}"
        );
    }
}

#[test]
fn gateway_fixture_canonical_bytes() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../rust-backend/tests/fixtures/worker-connect.json"
    ))
    .expect("fixture");
    let timestamp = fixture["timestamp"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| fixture["timestamp"].to_string());
    let message = canonical_message(
        fixture["id"].as_str().expect("id"),
        &timestamp,
        fixture["nonce"].as_str().expect("nonce"),
    );
    let pem = fixture["public_key"].as_str().expect("public key");
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(encoded).expect("DER");
    let signature = STANDARD
        .decode(fixture["signature"].as_str().expect("signature"))
        .expect("signature bytes");
    let verifier = UnparsedPublicKey::new(&ED25519, &der[12..]);
    assert!(verifier.verify(message.as_bytes(), &signature).is_ok());
    assert!(
        verifier
            .verify(format!("{message}\n").as_bytes(), &signature)
            .is_err()
    );
}

#[test]
fn all_gateway_wire_tags_roundtrip() {
    let messages = [
        json!({"type":"connected","worker_id":ID,"server_time":SERVER_TIME}),
        json!({"type":"heartbeat_ack","server_time":SERVER_TIME}),
        json!({"type":"job","job_id":"job-1","operation":"workspace.exec","payload":{},"timeout_ms":1000}),
        json!({"type":"stream_open","stream_id":"stream-1","operation":"shell.attach","payload":{}}),
        json!({"type":"stream_input","stream_id":"stream-1","data":"text"}),
        json!({"type":"stream_resize","stream_id":"stream-1","cols":80,"rows":24}),
        json!({"type":"stream_close","stream_id":"stream-1"}),
    ];
    for message in messages {
        let decoded =
            decode_server(&serde_json::to_vec(&message).expect("JSON")).expect("server message");
        assert_eq!(serde_json::to_value(decoded).expect("JSON"), message);
    }
    assert_eq!(
        decode_server(br#"{"type":"future_extension","ignored":true}"#).expect("unknown"),
        ServerMessage::Unknown
    );
    assert!(matches!(
        decode_server(br#"{"type":"job","job_id":"job-1"}"#),
        Err(ProtocolError::InvalidEnvelope(_))
    ));
    assert!(matches!(
        decode_server(b"not json"),
        Err(ProtocolError::InvalidEnvelope(_))
    ));
}

#[test]
fn all_worker_wire_tags_roundtrip() {
    let messages = [
        json!({"type":"heartbeat","at":SERVER_TIME,"runtime":"rust","version":"3.0.0","commit":"0000000000000000000000000000000000000000","platform":"linux/amd64","uptime_seconds":1,"update_check_protocol":0,"capabilities":[]}),
        json!({"type":"result","job_id":"job-1","ok":true,"result":{"synthetic":true}}),
        json!({"type":"result","job_id":"job-1","ok":false,"error":{"code":"WORKER_BUSY","message":"Worker concurrent job limit reached."}}),
        json!({"type":"stream_state","stream_id":"stream-1","state":"attached"}),
        json!({"type":"stream_output","stream_id":"stream-1","data":"fixture"}),
        json!({"type":"stream_error","stream_id":"stream-1","error":{"code":"SHELL_RESIZE_FAILED","message":"fixture"}}),
        json!({"type":"stream_closed","stream_id":"stream-1","reason":"detached"}),
        json!({"type":"resource_alert","code":"WORKER_MEMORY_EMERGENCY","severity":"critical","phase":"task_start","worker_id":ID,"worker_name":"fixture","memory_used_percent":98.0,"memory_total_bytes":100,"memory_available_bytes":2,"threshold_percent":98.0,"stopped":{},"at":SERVER_TIME}),
    ];
    for message in messages {
        let decoded: WorkerMessage =
            serde_json::from_value(message.clone()).expect("worker message");
        let encoded: Value =
            serde_json::from_slice(&encode_worker(&decoded).expect("encode")).expect("JSON");
        assert_eq!(encoded, message);
    }
}

#[test]
fn message_size_bounds_both_directions() {
    let mut data = br#"{"type":"future"}"#.to_vec();
    data.resize(MAX_MESSAGE_BYTES, b' ');
    assert_eq!(
        decode_server(&data).expect("at limit"),
        ServerMessage::Unknown
    );
    data.push(b' ');
    assert!(matches!(
        decode_server(&data),
        Err(ProtocolError::MessageTooLarge)
    ));
    let empty = WorkerMessage::StreamOutput {
        stream_id: "s".into(),
        data: String::new(),
    };
    let overhead = encode_worker(&empty).expect("empty").len();
    let exact = WorkerMessage::StreamOutput {
        stream_id: "s".into(),
        data: "a".repeat(MAX_MESSAGE_BYTES - overhead),
    };
    assert_eq!(
        encode_worker(&exact).expect("at limit").len(),
        MAX_MESSAGE_BYTES
    );
    let oversized = WorkerMessage::Result {
        job_id: "s".into(),
        ok: false,
        result: None,
        error: Some(WorkerError {
            code: "E".into(),
            message: "a".repeat(MAX_MESSAGE_BYTES),
        }),
    };
    assert!(matches!(
        encode_worker(&oversized),
        Err(ProtocolError::MessageTooLarge)
    ));
}

#[test]
fn exact_authority_classification() {
    assert_eq!(
        classify_close(4003, "worker-disabled"),
        Disconnect::TemporarilyDisabled
    );
    for reason in [
        "owner-disabled",
        "owner-status-unavailable",
        "worker-status-unavailable",
        "worker-capability-revoked",
        "worker-identity-changed",
    ] {
        assert_eq!(classify_close(4003, reason), Disconnect::Revoked);
    }
    assert_eq!(classify_close(4004, "worker-removed"), Disconnect::Revoked);
    for (code, reason) in [
        (4001, "replaced"),
        (4002, "heartbeat-expired"),
        (4003, "worker-disabled "),
        (4004, "other"),
        (1000, ""),
    ] {
        assert_eq!(
            classify_close(code, reason),
            Disconnect::Transient {
                reset_backoff: true
            }
        );
    }
    assert_eq!(
        classify_handshake(403, br#"{"code":"WORKER_DISABLED"}"#),
        Disconnect::TemporarilyDisabled
    );
    assert_eq!(
        classify_handshake(403, br#"{"code":"WORKER_DISABLED"} trailing"#),
        Disconnect::TemporarilyDisabled
    );
    for status in [401, 403] {
        assert_eq!(classify_handshake(status, b"invalid"), Disconnect::Revoked);
    }
    assert_eq!(
        classify_handshake(503, br#"{"code":"WORKER_OWNER_UNAVAILABLE"}"#),
        Disconnect::Revoked
    );
    assert_eq!(
        classify_handshake(503, b"{}"),
        Disconnect::Transient {
            reset_backoff: false
        }
    );
    let oversized = vec![b' '; 1025];
    assert_eq!(classify_handshake(403, &oversized), Disconnect::Revoked);
}

#[test]
fn receipt_requires_matching_generation_identity_and_ack() {
    let mut connection = Connection::new(ID.into()).expect("connection");
    let generation = connection.begin_attempt().expect("attempt");
    assert!(!connection.heartbeat_ack(generation, SERVER_TIME));
    assert!(!connection.heartbeat_due(generation, 0));
    assert!(connection.upgraded(generation));
    assert!(connection.heartbeat_due(generation, 0));
    assert!(!connection.heartbeat_due(generation, 19_999));
    assert!(connection.heartbeat_due(generation, 20_000));
    assert!(!connection.heartbeat_ack(generation, SERVER_TIME));
    assert!(connection.connected(generation, ID));
    assert!(!connection.heartbeat_ack(generation, "2026-02-30T11:30:00.123Z"));
    assert!(!connection.heartbeat_ack(generation, "not a timestamp"));
    assert!(connection.heartbeat_ack(generation, SERVER_TIME));
    assert_eq!(connection.phase(), Phase::Confirmed);
    assert!(!connection.heartbeat_ack(generation + 1, SERVER_TIME));
    assert!(!connection.heartbeat_due(generation + 1, 40_000));
}

#[test]
fn mismatch_requires_cleanup_before_modeled_backoff() {
    let mut connection = Connection::new(ID.into()).expect("connection");
    let generation = connection.begin_attempt().expect("attempt");
    assert!(connection.upgraded(generation));
    assert!(!connection.connected(generation, OTHER_ID));
    assert_eq!(
        connection.phase(),
        Phase::Cleanup(Disconnect::IdentityMismatch)
    );
    assert!(!connection.heartbeat_ack(generation, SERVER_TIME));
    assert!(!connection.connected(generation, ID));
    assert!(connection.begin_attempt().is_none());
    assert!(connection.cleanup_finished(generation, true, 0));
    assert_eq!(connection.phase(), Phase::Backoff { delay_ms: 1000 });
}

#[test]
fn bounded_backoff_and_stale_generation() {
    let mut connection = Connection::new(ID.into()).expect("connection");
    for base_ms in [1000, 2000, 4000, 8000, 16000, 32000, 32000] {
        let generation = connection.begin_attempt().expect("attempt");
        assert!(connection.disconnect(
            generation,
            Disconnect::Transient {
                reset_backoff: false
            },
            600
        ));
        assert!(matches!(
            connection.phase(),
            Phase::Cleanup(Disconnect::Transient { .. })
        ));
        assert!(!connection.backoff_elapsed(generation, 999_999));
        assert!(connection.cleanup_finished(generation, true, 600));
        assert_eq!(
            connection.phase(),
            Phase::Backoff {
                delay_ms: base_ms + 499
            }
        );
        assert!(!connection.backoff_elapsed(generation - 1, base_ms + 499));
        assert!(!connection.backoff_elapsed(generation, base_ms + 498));
        assert!(connection.backoff_elapsed(generation, base_ms + 499));
    }
    let generation = connection.begin_attempt().expect("attempt");
    assert!(connection.disconnect(
        generation,
        Disconnect::Transient {
            reset_backoff: true
        },
        0
    ));
    assert!(connection.cleanup_finished(generation, true, 0));
    assert_eq!(connection.phase(), Phase::Backoff { delay_ms: 1000 });
}

#[test]
fn temporary_disable_only_resumes_after_successful_cleanup() {
    let mut connection = Connection::new(ID.into()).expect("connection");
    let generation = connection.begin_attempt().expect("attempt");
    assert!(connection.disconnect(generation, Disconnect::TemporarilyDisabled, 0));
    assert!(connection.begin_attempt().is_none());
    assert!(!connection.cleanup_finished(generation + 1, true, 0));
    assert!(connection.cleanup_finished(generation, true, 5));
    assert_eq!(connection.phase(), Phase::Backoff { delay_ms: 1005 });
    assert!(connection.backoff_elapsed(generation, 1005));
    let next = connection
        .begin_attempt()
        .expect("next synthetic generation");
    assert!(!connection.connected(generation, ID));
    assert!(connection.upgraded(next));
    assert!(connection.heartbeat_due(next, 100));
}

#[test]
fn failed_cleanup_quarantines_and_permanent_revocation_stops() {
    for (cause, drained, expected) in [
        (Disconnect::TemporarilyDisabled, false, Phase::Quarantined),
        (Disconnect::Revoked, false, Phase::Quarantined),
        (Disconnect::Revoked, true, Phase::Stopped),
    ] {
        let mut connection = Connection::new(ID.into()).expect("connection");
        let generation = connection.begin_attempt().expect("attempt");
        assert!(connection.disconnect(generation, cause, 0));
        assert!(connection.cleanup_finished(generation, drained, 0));
        assert_eq!(connection.phase(), expected);
        assert!(!connection.backoff_elapsed(generation, 999_999));
        assert!(!connection.cleanup_finished(generation, true, 0));
        connection.stop();
        assert_eq!(connection.phase(), expected);
        assert!(connection.begin_attempt().is_none());
    }
}

#[test]
fn result_envelope_cannot_contradict_ok() {
    let invalid = WorkerMessage::Result {
        job_id: "job-1".into(),
        ok: true,
        result: None,
        error: Some(WorkerError {
            code: "E".into(),
            message: "synthetic".into(),
        }),
    };
    assert!(matches!(
        encode_worker(&invalid),
        Err(ProtocolError::InvalidResult)
    ));
    let missing = WorkerMessage::Result {
        job_id: "job-1".into(),
        ok: false,
        result: None,
        error: None,
    };
    assert!(matches!(
        encode_worker(&missing),
        Err(ProtocolError::InvalidResult)
    ));
    let nil_result = WorkerMessage::Result {
        job_id: "job-1".into(),
        ok: true,
        result: Some(Value::Null),
        error: None,
    };
    let encoded: Value =
        serde_json::from_slice(&encode_worker(&nil_result).expect("null result")).expect("JSON");
    assert_eq!(
        encoded,
        json!({"type":"result","job_id":"job-1","ok":true,"result":null})
    );
}

#[test]
fn explicit_stop_during_disable_cannot_resume() {
    let mut connection = Connection::new(ID.into()).expect("connection");
    let generation = connection.begin_attempt().expect("attempt");
    assert!(connection.disconnect(generation, Disconnect::TemporarilyDisabled, 0));
    connection.stop();
    assert!(connection.cleanup_finished(generation, true, 0));
    assert_eq!(connection.phase(), Phase::Stopped);
    assert!(connection.begin_attempt().is_none());
}

#[test]
fn authoritative_revocation_supersedes_pending_backoff_or_cleanup() {
    for initial in [
        Disconnect::TemporarilyDisabled,
        Disconnect::Transient {
            reset_backoff: true,
        },
    ] {
        let mut connection = Connection::new(ID.into()).expect("connection");
        let generation = connection.begin_attempt().expect("attempt");
        assert!(connection.disconnect(generation, initial, 0));
        assert!(!connection.disconnect(generation - 1, Disconnect::Revoked, 0));
        assert!(connection.disconnect(generation, Disconnect::Revoked, 0));
        assert_eq!(connection.phase(), Phase::Cleanup(Disconnect::Revoked));
        assert!(connection.cleanup_finished(generation, true, 0));
        assert_eq!(connection.phase(), Phase::Stopped);
        assert!(connection.begin_attempt().is_none());
    }
}
