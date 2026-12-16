use chrono::DateTime;
use serde_json::json;

use app::services::worker_protocol::{self, InboundMessage, OutboundMessage, ProtocolError};

#[test]
fn job_and_stream_wire_fields_match_baseline() {

    let payload = json!({"command":"pwd","timeout_ms":30000});
    let job = OutboundMessage::Job {
        job_id: "job_012".into(),
        operation: "workspace.exec".into(),
        payload: payload.as_object().expect("object").clone(),
        timeout_ms: 30000,
    };

    let bytes = worker_protocol::encode_message(&job).expect("encode job");
    let wire: serde_json::Value = serde_json::from_slice(&bytes).expect("parse job");
    assert_eq!(wire,json!({"type":"job","job_id":"job_012","operation":"workspace.exec","payload":payload,"timeout_ms":30000}));

    let resize = OutboundMessage::StreamResize { stream_id: "fixture".into(), cols: 80, rows: 24 };
    let bytes = worker_protocol::encode_message(&resize).expect("encode resize");
    let wire: serde_json::Value = serde_json::from_slice(&bytes).expect("parse resize");
    assert_eq!(wire,json!({"type":"stream_resize","stream_id":"fixture","cols":80,"rows":24}));
}

#[test]
fn result_preserves_boolean_and_opaque_payload() {

    let result = worker_protocol::decode_message(br#"{"type":"result","job_id":"job_012","ok":true,"result":{"exit_code":0,"stdout":"fixture"}}"#)
        .expect("decode result");

    let InboundMessage::Result { job_id, ok, result, error } = result else {
        panic!("expected result");
    };

    assert_eq!(job_id,"job_012");
    assert!(ok);
    assert_eq!(result["exit_code"],0);
    assert!(error.is_none());

    let result = worker_protocol::decode_message(br#"{"type":"result","job_id":"job_012","ok":false,"error":{"code":"WORKER_BUSY","message":"fixture"}}"#)
        .expect("decode failure");
    let InboundMessage::Result { ok, error, .. } = result else {
        panic!("expected result");
    };
    assert!(!ok);
    assert_eq!(error.expect("error").code.as_deref(),Some("WORKER_BUSY"));
}

#[test]
fn malformed_envelopes_and_oversized_messages_are_denied() {

    for invalid in [
        "{broken", "null", "[]", "{}", r#"{"type":"result","job_id":"job","ok":"true"}"#,
        r#"{"type":"result","ok":true}"#,
        r#"{"type":"result","job_id":"job","ok":true,"ok":false}"#,
    ] {
        assert!(worker_protocol::decode_message(invalid.as_bytes()).is_err(),"{invalid}");
    }

    assert!(matches!(worker_protocol::decode_message(&vec![b'x';worker_protocol::MAX_MESSAGE_BYTES+1]),Err(ProtocolError::MessageTooLarge)));
    assert!(matches!(worker_protocol::decode_message(br#"{"type":"future_event"}"#),Ok(InboundMessage::Unknown)));
}

fn report(message: &str) -> Option<worker_protocol::RuntimeReport> {

    let message = worker_protocol::decode_message(message.as_bytes()).expect("decode heartbeat");
    let InboundMessage::Heartbeat { runtime, .. } = message else {
        panic!("expected heartbeat");
    };
    let timestamp = DateTime::from_timestamp_millis(1234567890000).expect("fixture timestamp");
    worker_protocol::runtime_report(&runtime,timestamp)
}

#[test]
fn heartbeat_metadata_preserves_legacy_and_modern_node_contract() {

    let legacy = report(r#"{"type":"heartbeat","version":"2.0.0","platform":"linux/amd64"}"#).expect("legacy report");
    assert_eq!(serde_json::to_value(legacy).expect("serialize report"),json!({
        "version":"2.0.0","commit":null,"platform":"linux/amd64","uptime_seconds":null,
        "update_check_supported":false,"reported_at":"2009-02-13T23:31:30.000Z",
    }));

    let modern = report(&json!({"type":"heartbeat","version":"2.1.0","commit":"a".repeat(40),"platform":"linux/arm64","uptime_seconds":60.0,"update_check_protocol":1.0}).to_string()).expect("modern report");
    assert!(modern.update_check_supported);
    assert_eq!(modern.uptime_seconds,Some(60));
}

#[test]
fn rust_runtime_reports_local_uninstall_only_and_legacy_stays_compatible() {

    let rust = report(r#"{"type":"heartbeat","runtime":"rust","version":"3.0.11","platform":"linux/amd64"}"#).expect("Rust report");
    assert_eq!(rust.self_uninstall_supported,Some(false));
    let go = report(r#"{"type":"heartbeat","runtime":"go","version":"2.4.5","platform":"linux/amd64"}"#).expect("Go report");
    assert_eq!(go.self_uninstall_supported,None);
    let malformed = report(r#"{"type":"heartbeat","runtime":{},"version":"3.0.11"}"#).expect("partial report");
    assert_eq!(malformed.self_uninstall_supported,None);
}

#[test]
fn runtime_fields_are_independently_bounded_and_not_attestation() {

    assert!(report(r#"{"type":"heartbeat","version":"<script>","commit":"bad","platform":"evil","uptime_seconds":-1,"update_check_protocol":1}"#).is_none());
    let partial = report(r#"{"type":"heartbeat","version":"2.1.0","commit":{},"platform":7,"uptime_seconds":315360001,"update_check_protocol":1}"#).expect("partial report");
    assert_eq!(partial.version.as_deref(),Some("2.1.0"));
    assert!(partial.commit.is_none());
    assert!(partial.uptime_seconds.is_none());
    assert!(!partial.update_check_supported);

    for version in ["01.2.3","1.2.3-dev","1.2.3 ","1.2","1.2.3.4"] {
        assert!(report(&json!({"type":"heartbeat","version":version}).to_string()).is_none());
    }
}

#[test]
fn heartbeat_capabilities_only_intersect_authorized_baseline_allowlist() {

    let authorized = vec!["workspace.exec".into(),"process.status".into()];
    let current = vec!["process.status".into()];
    let advertisement = json!(["workspace.exec","workspace.exec","file.write","unknown",42]);
    assert_eq!(worker_protocol::available_capabilities(&authorized,&current,&advertisement),vec!["workspace.exec"]);
    assert_eq!(worker_protocol::available_capabilities(&authorized,&current,&json!(null)),current);
    assert!(worker_protocol::available_capabilities(&authorized,&current,&json!([])).is_empty());
}
