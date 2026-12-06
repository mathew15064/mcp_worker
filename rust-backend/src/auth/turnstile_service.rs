use std::time::Duration;

use reqwest::{Client, Response};
use serde::Deserialize;
use zeroize::Zeroizing;

const VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TIMEOUT_SECONDS: u64 = 5;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_TOKEN_UNITS: usize = 2048;
const TEST_SITE_KEYS: [&str; 3] = [
    "1x00000000000000000000AA",
    "2x00000000000000000000AB",
    "3x00000000000000000000FF",
];

#[derive(Clone, Copy)]
pub enum Purpose {
    Login,
    Register,
    ConfigTest,
}

impl Purpose {

    fn action(self) -> &'static str {

        (match self {
            Self::Login => "login",
            Self::Register => "register",
            Self::ConfigTest => "config-test",
        }) as _
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    InvalidConfiguration,
    InvalidToken,
    Unavailable,
    InvalidResponse,
    HostnameMismatch,
    ActionMismatch,
    Rejected,
}

pub struct TurnstileVerifier {
    client: Client,
    secret: Zeroizing<String>,
    hostname: String,
    development_test_key: bool,
}

#[derive(Deserialize)]
struct SiteverifyResult {
    success: bool,
    hostname: Option<String>,
    action: Option<String>,
}

impl TurnstileVerifier {

    /// new
    ///
    /// @description Construct an explicitly enabled verifier. Missing or
    /// invalid configuration is an error, never a successful verification.
    /// The caller must decrypt the existing secret and enforce enable policy.
    pub fn new(
        site_key: &str,
        secret: &str,
        public_base_url: &str,
        production: bool,
    ) -> Result<Self, VerifyError> {

        if !(12..=128).contains(&site_key.len())
            || !site_key.bytes().all(|character| character.is_ascii_alphanumeric() || b"_-".contains(&character))
            || !(12..=512).contains(&secret.encode_utf16().count())
            || secret.chars().any(char::is_whitespace)
        {
            return Err(VerifyError::InvalidConfiguration);
        }

        let test_key = TEST_SITE_KEYS.contains(&site_key);
        if production && test_key {
            return Err(VerifyError::InvalidConfiguration);
        }

        let origin = url::Url::parse(public_base_url).map_err(|_| VerifyError::InvalidConfiguration)?;
        let hostname = origin.host_str().ok_or(VerifyError::InvalidConfiguration)?;

        if (origin.scheme() != "https" && origin.scheme() != "http")
            || !origin.username().is_empty() || origin.password().is_some()
            || (production && origin.scheme() != "https")
        {
            return Err(VerifyError::InvalidConfiguration);
        }

        // Reuse the pinned framework's TLS initialization; keep certificate validation enabled.
        laravel_core::tls::install_crypto_provider();

        let client = Client::builder()
            .timeout(Duration::from_secs(TIMEOUT_SECONDS))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build().map_err(|_| VerifyError::Unavailable)?;

        let verifier = Self {
            client,
            secret: Zeroizing::new(secret.to_owned()),
            hostname: hostname.to_owned(),
            development_test_key: test_key && !production,
        };

        Ok(verifier)
    }

    /// verify
    ///
    /// @description Send the token only to the fixed Cloudflare endpoint,
    /// with no redirect or retry. Return only sanitized typed failures.
    pub async fn verify(&self, token: &str, purpose: Purpose) -> Result<(), VerifyError> {

        validate_token(token)?;

        let response = self.client.post(VERIFY_URL)
            .form(&[("secret", self.secret.as_str()), ("response", token)])
            .send().await.map_err(|_| VerifyError::Unavailable)?;

        let body = read_response(response).await?;
        self.validate_response(&body, purpose)
    }

    fn validate_response(&self, body: &[u8], purpose: Purpose) -> Result<(), VerifyError> {

        let result: SiteverifyResult = serde_json::from_slice(body)
            .map_err(|_| VerifyError::InvalidResponse)?;

        if !result.success {
            return Err(VerifyError::Rejected);
        }

        if !self.development_test_key && result.hostname.as_deref() != Some(self.hostname.as_str()) {
            return Err(VerifyError::HostnameMismatch);
        }

        if result.action.as_deref() != Some(purpose.action()) {
            return Err(VerifyError::ActionMismatch);
        }

        Ok(())
    }
}

fn validate_token(token: &str) -> Result<(), VerifyError> {

    if token.trim().is_empty() || token.encode_utf16().count() > MAX_TOKEN_UNITS {
        return Err(VerifyError::InvalidToken);
    }

    Ok(())
}

async fn read_response(mut response: Response) -> Result<Vec<u8>, VerifyError> {

    if !response.status().is_success() {
        return Err(VerifyError::Unavailable);
    }

    if response.content_length().is_some_and(|length| length > MAX_RESPONSE_BYTES as u64) {
        return Err(VerifyError::InvalidResponse);
    }

    let mut body = Vec::new();

    while let Some(chunk) = response.chunk().await.map_err(|_| VerifyError::Unavailable)? {
        if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
            return Err(VerifyError::InvalidResponse);
        }

        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE_KEY: &str = "synthetic_site_key";
    const SECRET: &str = "synthetic-secret-key";
    const ORIGIN: &str = "https://example.invalid";

    #[test]
    fn enabled_configuration_rejects_missing_invalid_or_production_test_keys() {

        assert!(matches!(TurnstileVerifier::new("", SECRET, ORIGIN, true), Err(VerifyError::InvalidConfiguration)));
        assert!(matches!(TurnstileVerifier::new(SITE_KEY, "", ORIGIN, true), Err(VerifyError::InvalidConfiguration)));
        assert!(matches!(TurnstileVerifier::new(TEST_SITE_KEYS[0], SECRET, ORIGIN, true), Err(VerifyError::InvalidConfiguration)));
        assert!(matches!(TurnstileVerifier::new(SITE_KEY, SECRET, "http://example.invalid", true), Err(VerifyError::InvalidConfiguration)));
    }

    #[tokio::test]
    async fn malformed_and_missing_tokens_fail_before_network_access() {

        let verifier = TurnstileVerifier::new(SITE_KEY, SECRET, ORIGIN, true).expect("fixture verifier");

        assert_eq!(verifier.verify("", Purpose::Login).await, Err(VerifyError::InvalidToken));
        assert_eq!(verifier.verify(&"a".repeat(2049), Purpose::Login).await, Err(VerifyError::InvalidToken));
    }

    #[tokio::test]
    async fn response_requires_true_success_expected_hostname_and_exact_action() {

        let verifier = TurnstileVerifier::new(SITE_KEY, SECRET, ORIGIN, true).expect("fixture verifier");
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"example.invalid","action":"login"}"#, Purpose::Login), Ok(()));
        assert_eq!(verifier.validate_response(br#"{"success":false}"#, Purpose::Login), Err(VerifyError::Rejected));
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"other.invalid","action":"login"}"#, Purpose::Login), Err(VerifyError::HostnameMismatch));
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"example.invalid","action":"register"}"#, Purpose::Login), Err(VerifyError::ActionMismatch));
        assert_eq!(verifier.validate_response(br#"{"success":"true"}"#, Purpose::Login), Err(VerifyError::InvalidResponse));
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"example.invalid"}"#, Purpose::Login), Err(VerifyError::ActionMismatch));
    }

    #[tokio::test]
    async fn development_test_key_keeps_action_check() {

        let verifier = TurnstileVerifier::new(TEST_SITE_KEYS[0], SECRET, ORIGIN, false).expect("fixture verifier");
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"fixture.invalid","action":"config-test"}"#, Purpose::ConfigTest), Ok(()));
        assert_eq!(verifier.validate_response(br#"{"success":true,"hostname":"fixture.invalid","action":"login"}"#, Purpose::ConfigTest), Err(VerifyError::ActionMismatch));
    }
    #[tokio::test]
    async fn response_reader_rejects_status_and_oversized_body_on_loopback() {

        use axum::{Router, http::StatusCode, routing::get};

        let verifier = TurnstileVerifier::new(SITE_KEY, SECRET, ORIGIN, true)
            .expect("fixture verifier");

        let router = Router::new()
            .route("/valid", get(|| async {
                r#"{"success":true,"hostname":"example.invalid","action":"login"}"#
            }))
            .route("/error", get(|| async { StatusCode::BAD_GATEWAY }))
            .route("/oversized", get(|| async { "x".repeat(MAX_RESPONSE_BYTES + 1) }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await.expect("bind disposable loopback server");
        let address = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve disposable router");
        });

        // Exercise the actual response transport without contacting Cloudflare
        // or sending credentials. The public verifier URL remains fixed.
        let base = format!("http://{address}");
        let response = verifier.client.get(format!("{base}/valid"))
            .send().await.expect("fixture response");
        let body = read_response(response).await.expect("read bounded response");
        assert_eq!(verifier.validate_response(&body, Purpose::Login), Ok(()));

        let response = verifier.client.get(format!("{base}/error"))
            .send().await.expect("fixture error");
        assert_eq!(read_response(response).await, Err(VerifyError::Unavailable));

        let response = verifier.client.get(format!("{base}/oversized"))
            .send().await.expect("fixture oversized response");
        assert_eq!(read_response(response).await, Err(VerifyError::InvalidResponse));

        server.abort();
        let _ = server.await;
    }

}
