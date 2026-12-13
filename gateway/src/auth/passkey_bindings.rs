use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use zeroize::Zeroizing;

const USER_HANDLE_PURPOSE: &str = "passkey-user-handle";
const SESSION_BINDING_PURPOSE: &str = "passkey-challenge-session";
const ADMIN_GENERATION_PURPOSE: &str = "admin-passkey-generation";

#[derive(Debug)]
pub enum BindingError {
    EmptySigningKey,
    Serialization(serde_json::Error),
}

/// PasskeyBindings
///
/// @description Preserve the baseline domain-separated HMAC encoding.
/// The caller supplies configuration explicitly; no environment access.
pub struct PasskeyBindings {
    key: hmac::Key,
}

impl PasskeyBindings {

    pub fn new(secret: &str) -> Result<Self, BindingError> {

        if secret.is_empty() {
            return Err(BindingError::EmptySigningKey);
        }

        let bindings = Self { key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()) };

        Ok(bindings)
    }

    /// user_handle
    ///
    /// @description Generate the stable opaque handle of an owner.
    pub fn user_handle(&self, owner_id: &str) -> Result<String, BindingError> {

        let handle = self.encode(USER_HANDLE_PURPOSE, owner_id)?;

        Ok(handle)
    }

    /// session_binding
    ///
    /// @description Bind a challenge to its original server-side session.
    pub fn session_binding(&self, session_id: &str) -> Result<String, BindingError> {

        let binding = self.encode(SESSION_BINDING_PURPOSE, session_id)?;

        Ok(binding)
    }

    /// admin_generation
    ///
    /// @description Derive the legacy generation binding from configured
    /// admin credentials. Changing either value invalidates old bindings.
    pub fn admin_generation(&self, username: &str, password: &str) -> Result<String, BindingError> {

        let encoded = serde_json::to_string(&[username, password])
            .map_err(BindingError::Serialization)?;
        let credentials = Zeroizing::new(encoded);
        let binding = self.encode(ADMIN_GENERATION_PURPOSE, &credentials)?;

        Ok(binding)
    }

    fn encode(&self, purpose: &str, value: &str) -> Result<String, BindingError> {

        let encoded = serde_json::to_string(&[purpose, value])
            .map_err(BindingError::Serialization)?;
        let message = Zeroizing::new(encoded);
        let signature = hmac::sign(&self.key, message.as_bytes());
        let binding = URL_SAFE_NO_PAD.encode(signature.as_ref());

        Ok(binding)
    }
}
