use app::auth::pkce::{self, PkceError};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn rfc7636_s256_vector_matches() {

    pkce::validate_challenge(CHALLENGE, "S256").expect("canonical challenge");
    pkce::verify(CHALLENGE, "S256", VERIFIER).expect("RFC7636 example");
}

#[test]
fn plain_missing_and_noncanonical_challenges_are_rejected() {

    assert_eq!(pkce::validate_challenge("", "S256"), Err(PkceError::MissingChallenge));
    assert_eq!(pkce::validate_challenge(CHALLENGE, "plain"), Err(PkceError::UnsupportedMethod));

    for challenge in ["abc", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"] {
        assert_eq!(pkce::validate_challenge(challenge, "S256"), Err(PkceError::InvalidChallenge));
    }
}

#[test]
fn verifier_length_and_charset_are_enforced() {

    assert_eq!(pkce::verify(CHALLENGE, "S256", ""), Err(PkceError::MissingVerifier));

    for invalid in ["a".repeat(42), "a".repeat(129), " ".repeat(43), "é".repeat(43)] {
        assert_eq!(pkce::verify(CHALLENGE, "S256", &invalid), Err(PkceError::InvalidVerifier));
    }
}

#[test]
fn wrong_verifier_cannot_match_original_challenge() {

    assert_eq!(pkce::verify(CHALLENGE, "S256", &"a".repeat(43)), Err(PkceError::VerificationFailed));
}
