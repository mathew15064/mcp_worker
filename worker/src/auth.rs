use std::{collections::BTreeMap, io};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use zeroize::Zeroizing;

use crate::config::{Config, State, validate_origin};

pub const CONNECT_PATH: &str = "/worker/v1/connect";
const PUBLIC_KEY_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    InvalidIdentity,
    InvalidPrivateKey,
    InvalidPublicKey,
    KeyMismatch,
    InvalidTimestamp,
    RandomUnavailable,
    UnsupportedPlatform,
}

pub struct Identity {
    worker_id: String,
    key: Ed25519KeyPair,
}

impl Identity {
    /// Validate parsed enrollment only; callers must establish private storage and ownership.
    pub fn from_enrollment(config: &Config, state: &State) -> io::Result<Self> {
        let invalid = |code| io::Error::new(io::ErrorKind::InvalidData, code);
        validate_origin(&config.server_url)?;
        validate_origin(&state.server_url)?;
        if config.server_url != state.server_url || config.allow_insecure_http {
            return Err(invalid("WORKER_ENROLLED_ORIGIN_MISMATCH"));
        }
        let identity = Self::from_state(state).map_err(|_| invalid("WORKER_IDENTITY_INVALID"))?;
        if state.name.trim().is_empty() || state.enrolled_at.trim().is_empty() {
            return Err(invalid("WORKER_STATE_INVALID"));
        }
        Ok(identity)
    }

    pub fn from_state(state: &State) -> Result<Self, AuthError> {
        if !valid_worker_id(&state.worker_id) {
            return Err(AuthError::InvalidIdentity);
        }
        let private_der =
            decode_pem(&state.private_key, "PRIVATE KEY").ok_or(AuthError::InvalidPrivateKey)?;
        // Go writes PKCS#8 v1; Ring checks the separately stored public key below.
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&private_der)
            .map_err(|_| AuthError::InvalidPrivateKey)?;
        let public_der =
            decode_pem(&state.public_key, "PUBLIC KEY").ok_or(AuthError::InvalidPublicKey)?;
        if public_der.len() != 44 || public_der[..12] != PUBLIC_KEY_PREFIX {
            return Err(AuthError::InvalidPublicKey);
        }
        if key.public_key().as_ref() != &public_der[12..] {
            return Err(AuthError::KeyMismatch);
        }
        Ok(Self {
            worker_id: state.worker_id.clone(),
            key,
        })
    }

    /// Only called by the native owner-approved pair proof path.
    #[cfg(target_os = "linux")]
    pub(crate) fn sign_pair_challenge(&self, message: &str) -> String {
        self.key.sign(message.as_bytes()).as_ref().iter()
            .map(|byte| format!("{byte:02x}")).collect()
    }

    /// Construct only the signed header values; no socket or HTTP operation.
    pub fn connection_headers(
        &self,
        timestamp_ms: u64,
    ) -> Result<BTreeMap<&'static str, String>, AuthError> {
        let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "linux/amd64",
            ("windows", "x86_64") => "windows/amd64",
            _ => return Err(AuthError::UnsupportedPlatform),
        };
        let timestamp = timestamp_ms.to_string();
        if !(10..=16).contains(&timestamp.len()) {
            return Err(AuthError::InvalidTimestamp);
        }
        let mut nonce_bytes = [0_u8; 24];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| AuthError::RandomUnavailable)?;
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let message = canonical_message(&self.worker_id, &timestamp, &nonce);
        let signature = STANDARD.encode(self.key.sign(message.as_bytes()).as_ref());
        Ok(BTreeMap::from([
            ("x-br-worker-id", self.worker_id.clone()),
            ("x-br-worker-timestamp", timestamp),
            ("x-br-worker-nonce", nonce),
            ("x-br-worker-signature", signature),
            ("x-br-worker-version", env!("CARGO_PKG_VERSION").to_owned()),
            ("x-br-worker-runtime", "rust".to_owned()),
            ("x-br-worker-platform", platform.to_owned()),
            ("x-br-worker-protocol", "1".to_owned()),
        ]))
    }
}

pub fn canonical_message(worker_id: &str, timestamp: &str, nonce: &str) -> String {
    format!("{worker_id}\n{timestamp}\n{nonce}\n{CONNECT_PATH}")
}

pub fn valid_worker_id(worker_id: &str) -> bool {
    worker_id.len() == 36
        && worker_id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn decode_pem(text: &str, label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut lines = text.trim().lines();
    if lines.next()? != format!("-----BEGIN {label}-----") {
        return None;
    }
    let mut encoded = Zeroizing::new(String::new());
    let end = format!("-----END {label}-----");
    while let Some(line) = lines.next() {
        if line == end {
            if lines.any(|line| !line.trim().is_empty()) {
                return None;
            }
            return STANDARD.decode(encoded.as_bytes()).ok().map(Zeroizing::new);
        }
        encoded.push_str(line);
    }
    None
}
