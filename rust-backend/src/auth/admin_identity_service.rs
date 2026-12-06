use ring::digest::{digest, SHA256};
use subtle::ConstantTimeEq;

use crate::auth::memory_session_store::SessionPayload;
use crate::auth::passkey_bindings::{BindingError, PasskeyBindings};

pub const ADMIN_ID: &str = "env-admin";
pub const ADMIN_ROLE: &str = "admin";
pub const SESSION_VERSION: i64 = 1;
const MIN_PASSWORD_UNITS: usize = 8;

#[derive(Debug)]
pub enum AdminConfigError {
    InvalidUsername,
    InvalidPassword,
    Binding(BindingError),
}

// Explicitly configured identity. Do not read environment or log credentials.
// Clone is provided so a canonical fixture entry can construct exactly one
// verified authority and hand equivalent copies to every mounted slice. The
// copies share the same credential digests and generation binding; no clone
// creates or widens authority.
#[derive(Clone)]
pub struct AdminIdentity {
    username: String,
    username_digest: [u8; 32],
    password_digest: [u8; 32],
    generation: String,
}

// Only successful authentication constructs this proof.
pub struct VerifiedAdmin<'a> {
    identity: &'a AdminIdentity,
}

impl AdminIdentity {

    /// new
    ///
    /// @description Validate an explicitly supplied configuration and retain
    /// only the credential digests and the domain-separated generation binding.
    pub fn new(username: &str, password: &str, bindings: &PasskeyBindings) -> Result<Self, AdminConfigError> {

        if username.trim().is_empty() {
            return Err(AdminConfigError::InvalidUsername);
        }

        if password.trim().encode_utf16().count() < MIN_PASSWORD_UNITS {
            return Err(AdminConfigError::InvalidPassword);
        }

        let generation = bindings.admin_generation(username, password)
            .map_err(AdminConfigError::Binding)?;

        let identity = Self {
            username: username.to_owned(),
            username_digest: digest_text(username),
            password_digest: digest_text(password),
            generation,
        };

        Ok(identity)
    }

    pub(crate) fn username(&self) -> &str {

        &self.username
    }

    pub(crate) fn generation(&self) -> &str {

        &self.generation
    }

    /// authenticate
    ///
    /// @description Match both configured values exactly, comparing fixed-size
    /// digests without early exit. An invalid password never yields a proof.
    pub fn authenticate(&self, username: &str, password: &str) -> Option<VerifiedAdmin<'_>> {

        let username_matches = digest_text(username).ct_eq(&self.username_digest);
        let password_matches = digest_text(password).ct_eq(&self.password_digest);

        if !bool::from(username_matches & password_matches) {
            return None;
        }

        let verified = VerifiedAdmin { identity: self };

        Some(verified)
    }

    /// session_is_current
    ///
    /// @description Check an authenticated server-side session and its admin generation.
    /// Passkey sessions additionally require store-issued verification proof;
    /// credential validity is checked at the dev gateway boundary.
    pub fn session_is_current(&self, session: &SessionPayload) -> bool {

        if crate::auth::memory_session_store::unverified_passkey(session)
            || session.get("userId").and_then(|value| value.as_str()) != Some(ADMIN_ID)
            || session.get("role").and_then(|value| value.as_str()) != Some(ADMIN_ROLE)
            || session.get("authSource").and_then(|value| value.as_str()) != Some("env")
            || session.get("sessionVersion").and_then(|value| value.as_i64()) != Some(SESSION_VERSION)
        {
            return false;
        }

        let Some(generation) = session.get("adminGeneration").and_then(|value| value.as_str()) else {
            return false;
        };

        bool::from(generation.as_bytes().ct_eq(self.generation.as_bytes()))
    }
    /// verify_session
    ///
    /// @description Produce a proof only for a current server-side session.
    pub(crate) fn verify_session(&self,session:&SessionPayload) -> Option<VerifiedAdmin<'_>> {

        if !self.session_is_current(session) {
            return None;
        }
        let verified = VerifiedAdmin {identity:self};

        Some(verified)
    }

}

impl VerifiedAdmin<'_> {

    pub(crate) fn username(&self) -> &str {

        (self.identity.username.as_str()) as _
    }

    pub(crate) fn generation(&self) -> &str {

        (self.identity.generation.as_str()) as _
    }
}

fn digest_text(value: &str) -> [u8; 32] {

    let hashed = digest(&SHA256, value.as_bytes());
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(hashed.as_ref());

    bytes
}
