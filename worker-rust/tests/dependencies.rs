use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroize;

#[test]
fn synthetic_gateway_signature() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../rust-backend/tests/fixtures/worker-connect.json"
    ))
    .expect("synthetic fixture JSON");
    let pem = fixture["public_key"].as_str().expect("public key");
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(encoded).expect("public key DER");
    let prefix = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    assert_eq!(der.len(), 44);
    assert_eq!(&der[..12], &prefix);
    let key = UnparsedPublicKey::new(&ED25519, &der[12..]);
    let signature = STANDARD
        .decode(fixture["signature"].as_str().expect("signature"))
        .expect("signature bytes");
    let timestamp = fixture["timestamp"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| fixture["timestamp"].to_string());
    let message = format!(
        "{}\n{}\n{}\n/worker/v1/connect",
        fixture["id"].as_str().expect("ID"),
        timestamp,
        fixture["nonce"].as_str().expect("nonce")
    );
    assert!(key.verify(message.as_bytes(), &signature).is_ok());
    assert!(
        key.verify(format!("{message}\n").as_bytes(), &signature)
            .is_err()
    );
}

#[tokio::test]
async fn in_memory_wire_message() {
    let mut messages =
        futures_util::stream::iter([Message::Text(r#"{"type":"heartbeat"}"#.into())]);
    use futures_util::StreamExt;
    let message = messages.next().await.expect("message");
    #[derive(serde::Deserialize)]
    struct Envelope {
        #[serde(rename = "type")]
        message_type: String,
    }
    let parsed: Envelope = serde_json::from_str(message.to_text().expect("text")).expect("JSON");
    assert_eq!(parsed.message_type, "heartbeat");
}

#[test]
fn tls_provider_config_without_connection() {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(config.alpn_protocols.is_empty());
}

#[test]
fn synthetic_secret_zeroization() {
    let mut bytes = [0x5a_u8; 32];
    bytes.zeroize();
    assert_eq!(bytes, [0; 32]);
}

#[test]
fn offline_webpki_rejects_wrong_name_untrusted_ca_and_expired_cert() {
    use rustls::{
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    use std::{sync::Arc, time::Duration};

    let leaf = CertificateDer::from(include_bytes!("fixtures/offline-tls/leaf.der").to_vec());
    let ca = CertificateDer::from(include_bytes!("fixtures/offline-tls/ca.der").to_vec());
    let other = CertificateDer::from(include_bytes!("fixtures/offline-tls/other.der").to_vec());
    // Use the fixture validity window, never current wall clock or host CA store.
    let not_before: u64 = include_str!("fixtures/offline-tls/not-before.txt")
        .trim()
        .parse()
        .expect("fixture epoch");
    let valid = UnixTime::since_unix_epoch(Duration::from_secs(not_before + 60));
    let expired = UnixTime::since_unix_epoch(Duration::from_secs(not_before + 3 * 86400));
    let name = ServerName::try_from("fixture.invalid").expect("fixture name");
    let wrong_name = ServerName::try_from("wrong.invalid").expect("wrong name");
    let mut trusted = rustls::RootCertStore::empty();
    trusted.add(ca).expect("fixture root");
    let verifier = WebPkiServerVerifier::builder(Arc::new(trusted))
        .build()
        .expect("verifier");
    assert!(
        verifier
            .verify_server_cert(&leaf, &[], &name, &[], valid)
            .is_ok()
    );
    assert!(
        verifier
            .verify_server_cert(&leaf, &[], &wrong_name, &[], valid)
            .is_err()
    );
    assert!(
        verifier
            .verify_server_cert(&leaf, &[], &name, &[], expired)
            .is_err()
    );
    let mut untrusted = rustls::RootCertStore::empty();
    untrusted.add(other).expect("other fixture root");
    let verifier = WebPkiServerVerifier::builder(Arc::new(untrusted))
        .build()
        .expect("verifier");
    assert!(
        verifier
            .verify_server_cert(&leaf, &[], &name, &[], valid)
            .is_err()
    );
}
