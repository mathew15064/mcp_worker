use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum ApplicationKeyError {
    MissingKey,
    InvalidKey,
    EmptySecret,
    InvalidEnvelope,
    EncryptionFailed,
    DecryptionFailed,
}

/// ApplicationKey
///
/// @description Hold an authenticated encryption key without exposing it via
/// Debug or serialization. Configuration supplies the key explicitly.
pub struct ApplicationKey(LessSafeKey);

/// read_key
///
/// @description Preserve the application's primary/legacy key selection.
/// A configured but invalid primary key must not fall back to another key.
pub fn read_key(
    primary_key: Option<&str>,
    legacy_key: Option<&str>,
) -> Result<ApplicationKey, ApplicationKeyError> {

    let encoded_key = match primary_key {
        Some(value) if !value.is_empty() => value,
        _ => match legacy_key {
            Some(value) if !value.is_empty() => value,
            _ => return Err(ApplicationKeyError::MissingKey),
        },
    };

    let unpadded_key = encoded_key.trim().trim_end_matches('=');
    let decoded_key = STANDARD_NO_PAD.decode(unpadded_key)
        .map_err(|_| ApplicationKeyError::InvalidKey)?;
    let key_bytes = Zeroizing::new(decoded_key);

    if key_bytes.len() != KEY_BYTES {
        return Err(ApplicationKeyError::InvalidKey);
    }

    // The strict decoder accepts only canonical standard base64. The
    // temporary decoded key is zeroized after creating the AEAD key.
    let application_key = key_from_bytes(&key_bytes)?;

    Ok(application_key)
}

pub(crate) fn key_from_bytes(key_bytes: &[u8]) -> Result<ApplicationKey, ApplicationKeyError> {

    let unbound_key = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| ApplicationKeyError::InvalidKey)?;
    let application_key = ApplicationKey(LessSafeKey::new(unbound_key));

    Ok(application_key)
}

/// encrypt_string
///
/// @description Encrypt a nonempty string in the existing Node envelope
/// order: version, base64url nonce, authentication tag, ciphertext.
pub fn encrypt_string(
    key: &ApplicationKey,
    plaintext: &str,
    aad: &str,
    version: &str,
) -> Result<String, ApplicationKeyError> {

    if plaintext.is_empty() {
        return Err(ApplicationKeyError::EmptySecret);
    }

    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    SystemRandom::new().fill(&mut nonce_bytes)
        .map_err(|_| ApplicationKeyError::EncryptionFailed)?;

    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut ciphertext = Zeroizing::new(plaintext.as_bytes().to_vec());

    let tag = key.0.seal_in_place_separate_tag(
        nonce,
        Aad::from(aad.as_bytes()),
        &mut ciphertext,
    ).map_err(|_| ApplicationKeyError::EncryptionFailed)?;

    let encoded_nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
    let encoded_tag = URL_SAFE_NO_PAD.encode(tag.as_ref());
    let encoded_ciphertext = URL_SAFE_NO_PAD.encode(&*ciphertext);
    let envelope = format!("{version}:{encoded_nonce}:{encoded_tag}:{encoded_ciphertext}");

    Ok(envelope)
}

/// decrypt_string
///
/// @description Authenticate an existing Node envelope against its version,
/// nonce, tag, ciphertext and caller-provided AAD. Invalid envelopes never
/// yield plaintext or fall back to unencrypted values.
pub fn decrypt_string(
    key: &ApplicationKey,
    envelope: &str,
    aad: &str,
    version: &str,
) -> Result<Zeroizing<String>, ApplicationKeyError> {

    let prefix = format!("{version}:");
    let payload = envelope.strip_prefix(&prefix)
        .ok_or(ApplicationKeyError::InvalidEnvelope)?;
    let parts: Vec<&str> = payload.split(':').collect();

    if parts.len() != 3 {
        return Err(ApplicationKeyError::InvalidEnvelope);
    }

    let nonce_bytes = decode_segment(parts[0])?;
    let tag = decode_segment(parts[1])?;
    let ciphertext = decode_segment(parts[2])?;

    if nonce_bytes.len() != NONCE_BYTES || tag.len() != TAG_BYTES || ciphertext.is_empty() {
        return Err(ApplicationKeyError::InvalidEnvelope);
    }

    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| ApplicationKeyError::InvalidEnvelope)?;

    let mut encrypted_bytes = Zeroizing::new(ciphertext);
    encrypted_bytes.extend_from_slice(&tag);

    let plaintext = key.0.open_in_place(nonce, Aad::from(aad.as_bytes()), &mut encrypted_bytes)
        .map_err(|_| ApplicationKeyError::DecryptionFailed)?;

    let decoded = std::str::from_utf8(plaintext)
        .map_err(|_| ApplicationKeyError::DecryptionFailed)?;
    let secret = Zeroizing::new(decoded.to_owned());

    Ok(secret)
}

fn decode_segment(encoded: &str) -> Result<Vec<u8>, ApplicationKeyError> {

    let bytes = URL_SAFE_NO_PAD.decode(encoded)
        .map_err(|_| ApplicationKeyError::InvalidEnvelope)?;

    Ok(bytes)
}
