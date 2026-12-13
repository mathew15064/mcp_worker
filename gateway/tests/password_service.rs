use serde::Deserialize;

use app::auth::password_service::{self, PasswordError};

#[derive(Deserialize)]
struct NodeFixture {
    password: String,
    hash: String,
    long_hash: String,
}

fn fixture() -> NodeFixture {

    serde_json::from_str(include_str!("fixtures/bcrypt.json"))
        .expect("read synthetic Node fixture")
}

#[test]
fn new_password_length_matches_utf16_and_rejects_silent_truncation() {

    assert!(matches!(password_service::validate_new_password("short"),
        Err(PasswordError::InvalidLength)));
    assert!(password_service::validate_new_password("🔒🔒🔒🔒🔒").is_ok());
    assert!(password_service::validate_new_password(&"a".repeat(72)).is_ok());
    assert!(matches!(password_service::validate_new_password(&"é".repeat(37)),
        Err(PasswordError::BcryptInputTooLong)));
    assert!(matches!(password_service::validate_new_password(&"a".repeat(257)),
        Err(PasswordError::InvalidLength)));
}

#[tokio::test]
async fn verifies_actual_bcryptjs_unicode_hash() {

    let fixture = fixture();
    assert!(password_service::verify_legacy_password(&fixture.password, &fixture.hash)
        .await.expect("verify Node hash"));
    assert!(!password_service::verify_legacy_password("wrong-password", &fixture.hash)
        .await.expect("reject wrong password"));
}

#[tokio::test]
async fn legacy_long_password_can_still_authenticate() {

    let fixture = fixture();
    let original = format!("{}legacy-tail", "a".repeat(72));
    assert!(password_service::verify_legacy_password(&original, &fixture.long_hash)
        .await.expect("verify historical truncation"));
}

#[tokio::test]
async fn rust_hash_uses_cost_twelve_and_verifies() {

    let password = "synthetic-password-秘密";
    let hash = password_service::hash_new_password(password)
        .await.expect("hash synthetic password");
    assert!(hash.contains("$12$"));
    assert!(password_service::verify_legacy_password(password, &hash)
        .await.expect("verify Rust hash"));

    // Synthetic fixture only, for the independent Node compatibility probe.
    println!("SYNTHETIC_BCRYPT_HASH={hash}");
}

#[tokio::test]
async fn invalid_stored_hash_fails_without_authentication() {

    let verification = password_service::verify_legacy_password("fixture-password", "invalid").await;
    assert!(matches!(verification, Err(PasswordError::Hash(_))));
}
