use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;

use crate::auth::admin_identity_service::{VerifiedAdmin, ADMIN_ID, ADMIN_ROLE, SESSION_VERSION};
use crate::auth::memory_session_store::{MemorySessionStore, SessionPayload, SessionStoreError};
use crate::repositories::user_repository::PublicUser;

const RANDOM_ID_BYTES: usize = 24;
const SESSION_ID_LENGTH: usize = 32;
const CSRF_TOKEN_LENGTH: usize = 48;
const COOKIE_PREFIX: &str = "s:";
pub const COOKIE_NAME: &str = "mcp_worker.sid";

#[derive(Debug)]
pub enum SessionSecurityError {
    InvalidSigningKey,
    InvalidSessionId,
    InvalidSignature,
    RandomnessUnavailable,
    InvalidUser,
    Store(SessionStoreError),
}

/// SessionSigner
///
/// @description Sign and verify the decoded Express-compatible cookie value.
/// The HTTP layer remains responsible for percent encoding and cookie flags.
pub struct SessionSigner {
    key: hmac::Key,
}

impl SessionSigner {

    pub fn new(secret: &str) -> Result<Self, SessionSecurityError> {

        if secret.is_empty() {
            return Err(SessionSecurityError::InvalidSigningKey);
        }

        let signer = Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        };

        Ok(signer)
    }

    /// sign
    ///
    /// @description Return the standard cookie-signature HMAC format.
    pub fn sign(&self, session_id: &str) -> Result<String, SessionSecurityError> {

        validate_session_id(session_id)?;

        let signature = hmac::sign(&self.key, session_id.as_bytes());
        let encoded_signature = STANDARD_NO_PAD.encode(signature.as_ref());
        let cookie_value = format!("{COOKIE_PREFIX}{session_id}.{encoded_signature}");

        Ok(cookie_value)
    }

    /// verify
    ///
    /// @description Authenticate an already decoded cookie value. Only a
    /// matching server-side session can establish an identity.
    pub fn verify<'a>(&self, cookie_value: &'a str) -> Result<&'a str, SessionSecurityError> {

        let signed = cookie_value.strip_prefix(COOKIE_PREFIX)
            .ok_or(SessionSecurityError::InvalidSignature)?;
        let (session_id, signature) = signed.split_once('.')
            .ok_or(SessionSecurityError::InvalidSignature)?;

        validate_session_id(session_id)?;

        if signature.len() != 43 {
            return Err(SessionSecurityError::InvalidSignature);
        }

        let decoded_signature = STANDARD_NO_PAD.decode(signature)
            .map_err(|_| SessionSecurityError::InvalidSignature)?;

        hmac::verify(&self.key, session_id.as_bytes(), &decoded_signature)
            .map_err(|_| SessionSecurityError::InvalidSignature)?;

        Ok(session_id)
    }
}

/// establish_user_session
///
/// @description Establish a fresh server-side session only after the caller
/// authenticates the user. Do not copy the previous session's private payload.
/// The returned ID must be signed by the HTTP boundary; it is not an identity.
pub fn establish_user_session(
    store: &mut MemorySessionStore,
    previous_session_id: Option<&str>,
    user: &PublicUser,
    now_ms: i64,
) -> Result<String, SessionSecurityError> {

    if user.role != "user" || user.status != "active" || user.id.is_empty() {
        return Err(SessionSecurityError::InvalidUser);
    }

    let session_id = random_session_id()?;
    let csrf_token = random_csrf_token()?;

    let mut payload = SessionPayload::new();
    payload.insert("userId".into(), serde_json::Value::String(user.id.clone()));
    payload.insert("username".into(), serde_json::Value::String(user.username.clone()));
    payload.insert("role".into(), serde_json::Value::String(user.role.clone()));
    payload.insert("sessionVersion".into(), serde_json::Value::from(user.session_version));
    payload.insert("authSource".into(), serde_json::Value::String("database".into()));
    payload.insert("csrfToken".into(), serde_json::Value::String(csrf_token));

    store.set(&session_id, &payload, now_ms, None)
        .map_err(SessionSecurityError::Store)?;

    if let Some(previous_id) = previous_session_id {
        store.destroy(previous_id);
    }

    Ok(session_id)
}


/// establish_admin_session
///
/// @description Regenerate the server-side session using a verified admin
/// proof, not a client-provided role or ID. Bind it to current credentials.
pub fn establish_admin_session(
    store: &mut MemorySessionStore,
    previous_session_id: Option<&str>,
    admin: &VerifiedAdmin<'_>,
    now_ms: i64,
) -> Result<String, SessionSecurityError> {

    let session_id = random_session_id()?;
    let csrf_token = random_csrf_token()?;

    let mut payload = SessionPayload::new();
    payload.insert("userId".into(), serde_json::Value::String(ADMIN_ID.into()));
    payload.insert("username".into(), serde_json::Value::String(admin.username().into()));
    payload.insert("role".into(), serde_json::Value::String(ADMIN_ROLE.into()));
    payload.insert("sessionVersion".into(), serde_json::Value::from(SESSION_VERSION));
    payload.insert("authSource".into(), serde_json::Value::String("env".into()));
    payload.insert("adminGeneration".into(), serde_json::Value::String(admin.generation().into()));
    payload.insert("csrfToken".into(), serde_json::Value::String(csrf_token));

    store.set(&session_id, &payload, now_ms, None).map_err(SessionSecurityError::Store)?;

    if let Some(previous_id) = previous_session_id {
        store.destroy(previous_id);
    }

    Ok(session_id)
}


/// establish_verified_admin_passkey_session
///
/// @description Called only after the passkey service has verified and
/// committed the current configured administrator credential.
pub(crate) fn establish_verified_admin_passkey_session(
    store:&mut MemorySessionStore,previous_id:&str,admin:&crate::auth::admin_identity_service::AdminIdentity,
    credential_id:&str,rp_id:&str,now_ms:i64,
) -> Result<String,SessionSecurityError> {

    let id = random_session_id()?;
    let mut payload = SessionPayload::new();
    payload.insert("userId".into(),serde_json::Value::String(ADMIN_ID.into()));
    payload.insert("username".into(),serde_json::Value::String(admin.username().into()));
    payload.insert("role".into(),serde_json::Value::String(ADMIN_ROLE.into()));
    payload.insert("sessionVersion".into(),serde_json::Value::from(SESSION_VERSION));
    payload.insert("authSource".into(),serde_json::Value::String("env".into()));
    payload.insert("adminGeneration".into(),serde_json::Value::String(admin.generation().into()));
    payload.insert("csrfToken".into(),serde_json::Value::String(random_csrf_token()?));
    store.set(&id,&payload,now_ms,None).map_err(SessionSecurityError::Store)?;
    if !store.mark_verified_passkey(&id,credential_id,rp_id) {
        store.destroy(&id);
        return Err(SessionSecurityError::InvalidUser);
    }
    store.destroy(previous_id);

    Ok(id)
}

pub struct AnonymousSession {
    pub id: String,
    pub csrf_token: String,
}

/// establish_anonymous_session
///
/// @description Create a fresh anonymous browser session for login CSRF.
/// This session contains no authenticated identity.
pub fn establish_anonymous_session(
    store: &mut MemorySessionStore,
    now_ms: i64,
) -> Result<AnonymousSession, SessionSecurityError> {

    let id = random_session_id()?;
    let csrf_token = random_csrf_token()?;
    let mut payload = SessionPayload::new();
    payload.insert("csrfToken".into(), serde_json::Value::String(csrf_token.clone()));

    store.set(&id, &payload, now_ms, None).map_err(SessionSecurityError::Store)?;

    let session = AnonymousSession { id, csrf_token };

    Ok(session)
}
/// csrf_required
///
/// @description Preserve the baseline machine-route exclusions. Callers
/// supply the normalized request path, not an arbitrary URL or query string.
/// Machine endpoints require their own independent authentication policy.
pub fn csrf_required(method: &str, path: &str) -> bool {

    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return false;
    }

    if matches!(path, "/mcp" | "/oauth/register" | "/oauth/token" | "/oauth/revoke")
        || path.starts_with("/mcp/")
        || path.starts_with("/.well-known/")
        || path.starts_with("/worker/v1/")
    {
        return false;
    }

    true
}

/// verify_csrf
///
/// @description Require the stored browser token, prioritizing a submitted
/// form string over the request header just as the Node baseline does.
pub fn verify_csrf(stored: Option<&str>, body: Option<&str>, header: Option<&str>) -> bool {

    let Some(expected) = stored else {
        return false;
    };

    let Some(submitted) = body.or(header) else {
        return false;
    };

    if expected.len() != CSRF_TOKEN_LENGTH || submitted.len() != CSRF_TOKEN_LENGTH {
        return false;
    }

    bool::from(expected.as_bytes().ct_eq(submitted.as_bytes()))
}

fn validate_session_id(session_id: &str) -> Result<(), SessionSecurityError> {

    if session_id.len() != SESSION_ID_LENGTH {
        return Err(SessionSecurityError::InvalidSessionId);
    }

    let decoded = URL_SAFE_NO_PAD.decode(session_id)
        .map_err(|_| SessionSecurityError::InvalidSessionId)?;

    if decoded.len() != RANDOM_ID_BYTES {
        return Err(SessionSecurityError::InvalidSessionId);
    }

    Ok(())
}

fn random_session_id() -> Result<String, SessionSecurityError> {

    let bytes = random_bytes()?;
    let session_id = URL_SAFE_NO_PAD.encode(bytes);

    Ok(session_id)
}

fn random_csrf_token() -> Result<String, SessionSecurityError> {

    let bytes = random_bytes()?;
    let token = hex::encode(bytes);

    Ok(token)
}

fn random_bytes() -> Result<[u8; RANDOM_ID_BYTES], SessionSecurityError> {

    let mut bytes = [0_u8; RANDOM_ID_BYTES];
    SystemRandom::new().fill(&mut bytes)
        .map_err(|_| SessionSecurityError::RandomnessUnavailable)?;

    Ok(bytes)
}
