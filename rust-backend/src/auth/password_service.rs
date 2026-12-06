use zeroize::Zeroizing;

const MIN_PASSWORD_UTF16_UNITS: usize = 10;
const MAX_PASSWORD_UTF16_UNITS: usize = 256;
const BCRYPT_COST: u32 = 12;
const MAX_BCRYPT_BYTES: usize = 72;

#[derive(Debug)]
pub enum PasswordError {
    InvalidLength,
    BcryptInputTooLong,
    Hash(bcrypt::BcryptError),
    Task(tokio::task::JoinError),
}

/// validate_new_password
///
/// @description Preserve the legacy length units while refusing silent bcrypt
/// truncation for newly issued passwords. Existing hashes remain verifiable.
pub fn validate_new_password(password: &str) -> Result<(), PasswordError> {

    let length = password.encode_utf16().count();

    if !(MIN_PASSWORD_UTF16_UNITS..=MAX_PASSWORD_UTF16_UNITS).contains(&length) {
        return Err(PasswordError::InvalidLength);
    }

    if password.len() > MAX_BCRYPT_BYTES {
        return Err(PasswordError::BcryptInputTooLong);
    }

    Ok(())
}

/// hash_new_password
///
/// @description Hash a validated password at the baseline bcrypt cost.
/// Run the CPU-intensive operation outside the async executor.
pub async fn hash_new_password(password: &str) -> Result<String, PasswordError> {

    validate_new_password(password)?;

    let password_bytes = Zeroizing::new(password.as_bytes().to_vec());
    let hash = tokio::task::spawn_blocking(move || {
        bcrypt::hash(&*password_bytes, BCRYPT_COST)
    })
    .await
    .map_err(PasswordError::Task)?
    .map_err(PasswordError::Hash)?;

    Ok(hash)
}

/// verify_legacy_password
///
/// @description Preserve bcryptjs compatibility, including the existing
/// 72-byte truncation behavior for stored legacy hashes. Do not apply new
/// password validation to an existing user's login.
pub async fn verify_legacy_password(password: &str, password_hash: &str) -> Result<bool, PasswordError> {

    let password_bytes = Zeroizing::new(password.as_bytes().to_vec());
    let stored_hash = password_hash.to_owned();

    let verified = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&*password_bytes, &stored_hash)
    })
    .await
    .map_err(PasswordError::Task)?
    .map_err(PasswordError::Hash)?;

    Ok(verified)
}
