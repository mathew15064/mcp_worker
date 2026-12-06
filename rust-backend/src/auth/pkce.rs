use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{digest, SHA256};
use subtle::ConstantTimeEq;

const S256: &str = "S256";
const CHALLENGE_LENGTH: usize = 43;
const MIN_VERIFIER_LENGTH: usize = 43;
const MAX_VERIFIER_LENGTH: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum PkceError {
    MissingChallenge,
    UnsupportedMethod,
    InvalidChallenge,
    MissingVerifier,
    InvalidVerifier,
    VerificationFailed,
}

/// validate_challenge
///
/// @description Require a canonical S256 challenge. Plain PKCE is forbidden.
pub fn validate_challenge(challenge: &str, method: &str) -> Result<(), PkceError> {

    if challenge.is_empty() {
        return Err(PkceError::MissingChallenge);
    }

    if method != S256 {
        return Err(PkceError::UnsupportedMethod);
    }

    if challenge.len() != CHALLENGE_LENGTH {
        return Err(PkceError::InvalidChallenge);
    }

    let decoded = URL_SAFE_NO_PAD.decode(challenge)
        .map_err(|_| PkceError::InvalidChallenge)?;

    if decoded.len() != 32 {
        return Err(PkceError::InvalidChallenge);
    }

    Ok(())
}

/// verify
///
/// @description Verify the original S256 grant using a RFC7636 verifier.
/// Reject invalid verifier syntax before hashing, without consuming a grant.
pub fn verify(challenge: &str, method: &str, verifier: &str) -> Result<(), PkceError> {

    validate_challenge(challenge, method)?;

    if verifier.is_empty() {
        return Err(PkceError::MissingVerifier);
    }

    if !(MIN_VERIFIER_LENGTH..=MAX_VERIFIER_LENGTH).contains(&verifier.len()) {
        return Err(PkceError::InvalidVerifier);
    }

    for character in verifier.bytes() {
        if !character.is_ascii_alphanumeric() && !b"-._~".contains(&character) {
            return Err(PkceError::InvalidVerifier);
        }
    }

    let verifier_digest = digest(&SHA256, verifier.as_bytes());
    let calculated_challenge = URL_SAFE_NO_PAD.encode(verifier_digest.as_ref());

    if !bool::from(calculated_challenge.as_bytes().ct_eq(challenge.as_bytes())) {
        return Err(PkceError::VerificationFailed);
    }

    Ok(())
}
