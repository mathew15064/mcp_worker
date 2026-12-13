use serde::Deserialize;

use app::services::application_key_service::{self, ApplicationKeyError};

const SYNTHETIC_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SYNTHETIC_AAD: &str = "mcp_worker:turnstile-secret:v1";
const SYNTHETIC_PLAINTEXT: &str = "fixture-only-秘密-🔒";
const VERSION: &str = "enc:v1";

#[derive(Deserialize)]
struct NodeFixture {
    envelope: String,
}

#[test]
fn decrypts_actual_node_envelope() {

    let fixture: NodeFixture = serde_json::from_str(include_str!("fixtures/application-key.json"))
        .expect("read synthetic Node fixture");
    let key = application_key_service::read_key(Some(SYNTHETIC_KEY), None)
        .expect("parse synthetic key");
    let secret = application_key_service::decrypt_string(
        &key, &fixture.envelope, SYNTHETIC_AAD, VERSION,
    ).expect("decrypt actual Node envelope");

    assert_eq!(secret.as_str(), SYNTHETIC_PLAINTEXT);
}

#[test]
fn rust_envelope_roundtrip_and_nonce_uniqueness() {

    let key = application_key_service::read_key(Some(SYNTHETIC_KEY), None)
        .expect("parse synthetic key");

    let envelope = application_key_service::encrypt_string(
        &key, SYNTHETIC_PLAINTEXT, SYNTHETIC_AAD, VERSION,
    ).expect("encrypt fixture");
    let other_envelope = application_key_service::encrypt_string(
        &key, SYNTHETIC_PLAINTEXT, SYNTHETIC_AAD, VERSION,
    ).expect("encrypt second fixture");

    assert_ne!(envelope, other_envelope);
    assert!(!envelope.contains(SYNTHETIC_PLAINTEXT));
    assert!(envelope.starts_with("enc:v1:"));

    let secret = application_key_service::decrypt_string(
        &key, &envelope, SYNTHETIC_AAD, VERSION,
    ).expect("decrypt Rust envelope");
    assert_eq!(secret.as_str(), SYNTHETIC_PLAINTEXT);

    // This intentionally public synthetic ciphertext is used by the separate
    // Node compatibility probe. No runtime key or real plaintext is printed.
    println!("SYNTHETIC_ENVELOPE={envelope}");
}

#[test]
fn invalid_primary_key_does_not_fall_back() {

    let missing = application_key_service::read_key(None, None);
    assert!(matches!(missing, Err(ApplicationKeyError::MissingKey)));

    let invalid = application_key_service::read_key(Some("invalid"), Some(SYNTHETIC_KEY));
    assert!(matches!(invalid, Err(ApplicationKeyError::InvalidKey)));

    let fallback = application_key_service::read_key(Some(""), Some(SYNTHETIC_KEY));
    assert!(fallback.is_ok());

    let unpadded = SYNTHETIC_KEY.trim_end_matches('=');
    assert!(application_key_service::read_key(Some(unpadded), None).is_ok());
}

#[test]
fn wrong_aad_version_and_tampered_ciphertext_are_rejected() {

    let fixture: NodeFixture = serde_json::from_str(include_str!("fixtures/application-key.json"))
        .expect("read synthetic Node fixture");
    let key = application_key_service::read_key(Some(SYNTHETIC_KEY), None)
        .expect("parse synthetic key");

    let wrong_aad = application_key_service::decrypt_string(
        &key, &fixture.envelope, "wrong-aad", VERSION,
    );
    assert!(matches!(wrong_aad, Err(ApplicationKeyError::DecryptionFailed)));

    let wrong_version = application_key_service::decrypt_string(
        &key, &fixture.envelope, SYNTHETIC_AAD, "enc:v2",
    );
    assert!(matches!(wrong_version, Err(ApplicationKeyError::InvalidEnvelope)));

    let mut tampered = fixture.envelope.clone();
    let ciphertext_start = tampered.rfind(':').expect("find ciphertext separator") + 1;
    let replacement = if tampered.as_bytes()[ciphertext_start] == b'A' { "B" } else { "A" };
    tampered.replace_range(ciphertext_start..ciphertext_start + 1, replacement);

    let altered = application_key_service::decrypt_string(&key, &tampered, SYNTHETIC_AAD, VERSION);
    assert!(matches!(altered, Err(ApplicationKeyError::DecryptionFailed)));
}

#[test]
fn malformed_envelopes_and_empty_plaintext_fail_closed() {

    let key = application_key_service::read_key(Some(SYNTHETIC_KEY), None)
        .expect("parse synthetic key");

    for envelope in ["plaintext", "enc:v1:a:b:c", "enc:v1:a:b:c:d", "enc:v1:::"] {
        let decrypted = application_key_service::decrypt_string(
            &key, envelope, SYNTHETIC_AAD, VERSION,
        );
        assert!(decrypted.is_err());
    }

    let encrypted = application_key_service::encrypt_string(&key, "", SYNTHETIC_AAD, VERSION);
    assert!(matches!(encrypted, Err(ApplicationKeyError::EmptySecret)));
}
