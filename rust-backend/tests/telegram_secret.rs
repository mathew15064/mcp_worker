use serde::Deserialize;

use app::services::telegram_secret_service::{self, TelegramKeys, TelegramSecretError};

const APPLICATION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const LEGACY_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const SESSION_SECRET: &str = "synthetic-session-secret-only-for-legacy-fixtures";
const PLAINTEXT: &str = "fixture-only-telegram-秘密";

#[derive(Deserialize)]
struct NodeFixture {
    v1: String,
    v2: String,
    v3: String,
}

fn fixture_keys() -> TelegramKeys<'static> {

    TelegramKeys {
        application_key: Some(APPLICATION_KEY),
        terminal_key: None,
        legacy_telegram_key: Some(LEGACY_KEY),
        session_secret: Some(SESSION_SECRET),
    }
}

fn fixture() -> NodeFixture {

    serde_json::from_str(include_str!("fixtures/telegram-secret.json"))
        .expect("read synthetic Node fixtures")
}

#[test]
fn reads_all_three_node_envelope_versions() {

    let fixture = fixture();
    let keys = fixture_keys();

    for envelope in [&fixture.v1, &fixture.v2, &fixture.v3] {
        let plaintext = telegram_secret_service::decrypt(Some(envelope), &keys)
            .expect("decrypt Node fixture");
        assert_eq!(plaintext.as_str(), PLAINTEXT);
    }
}

#[test]
fn only_current_version_is_written_and_node_can_verify_it() {

    let keys = fixture_keys();
    let encrypted = telegram_secret_service::encrypt(" fixture-only-telegram-秘密 ", &keys)
        .expect("encrypt synthetic token");
    assert!(encrypted.starts_with("enc:v3:"));
    assert!(!telegram_secret_service::needs_migration(&encrypted));

    let decrypted = telegram_secret_service::decrypt(Some(&encrypted), &keys)
        .expect("decrypt Rust fixture");
    assert_eq!(decrypted.as_str(), PLAINTEXT);

    println!("SYNTHETIC_TELEGRAM_ENVELOPE={encrypted}");
}

#[test]
fn legacy_plaintext_is_migratable_but_unknown_encryption_is_not_plaintext() {

    let keys = fixture_keys();
    let legacy = telegram_secret_service::decrypt(Some(" legacy-value "), &keys)
        .expect("read old plaintext fixture");
    assert_eq!(legacy.as_str(), "legacy-value");
    assert!(telegram_secret_service::needs_migration(" legacy-value "));
    assert!(!telegram_secret_service::needs_migration(" "));
    assert!(!telegram_secret_service::is_encrypted("legacy-value"));
    assert!(telegram_secret_service::is_encrypted("enc:v4:unknown"));

    let unsupported = telegram_secret_service::decrypt(Some("enc:v4:unknown"), &keys);
    assert!(matches!(unsupported, Err(TelegramSecretError::UnsupportedVersion)));
}

#[test]
fn missing_version_specific_keys_and_bad_primary_key_fail_closed() {

    let fixture = fixture();
    let keys = TelegramKeys {
        application_key: Some("invalid"),
        terminal_key: Some(APPLICATION_KEY),
        legacy_telegram_key: None,
        session_secret: None,
    };

    let v1 = telegram_secret_service::decrypt(Some(&fixture.v1), &keys);
    assert!(matches!(v1, Err(TelegramSecretError::InvalidKey)));
    let v2 = telegram_secret_service::decrypt(Some(&fixture.v2), &keys);
    assert!(v2.is_err());
    let v3 = telegram_secret_service::decrypt(Some(&fixture.v3), &keys);
    assert!(matches!(v3, Err(TelegramSecretError::InvalidKey)));
}

#[test]
fn size_limit_and_malformed_envelopes_are_rejected() {

    let keys = fixture_keys();
    let empty = telegram_secret_service::encrypt(" ", &keys);
    assert!(matches!(empty, Err(TelegramSecretError::MissingToken)));

    let oversized = "x".repeat(4097);
    let too_large = telegram_secret_service::encrypt(&oversized, &keys);
    assert!(matches!(too_large, Err(TelegramSecretError::TokenTooLarge)));

    let boundary = "x".repeat(4096);
    let encrypted = telegram_secret_service::encrypt(&boundary, &keys)
        .expect("encrypt maximum size");
    let decrypted = telegram_secret_service::decrypt(Some(&encrypted), &keys)
        .expect("decrypt maximum size");
    assert_eq!(decrypted.as_str(), boundary);

    let malformed = telegram_secret_service::decrypt(Some("enc:v3:a:b:c:d"), &keys);
    assert!(matches!(malformed, Err(TelegramSecretError::InvalidEnvelope)));
}
