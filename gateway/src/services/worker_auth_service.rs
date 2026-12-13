use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::db::sqlx::{self, SqliteConnection};
use ring::signature::{ED25519, UnparsedPublicKey};
use uuid::Uuid;

use crate::repositories::worker_repository;
use crate::services::worker_protocol;

pub const CONNECT_PATH: &str = "/worker/v1/connect";
const MAX_CLOCK_SKEW_MS: u64 = 60_000;
const NONCE_RETENTION: Duration = Duration::from_secs(120);
const MAX_SEEN_NONCES: usize = 16_384;
// RFC 8410 DER SubjectPublicKeyInfo for an Ed25519 key, with no parameters.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];

pub struct ConnectRequest<'a> {
    pub worker_id: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub signature: &'a str,
}

#[derive(Debug)]
pub enum WorkerAuthError {
    InvalidHeaders,
    Expired,
    Replay,
    ReplayCapacity,
    UnknownWorker,
    DisabledWorker,
    InvalidPublicKey,
    InvalidSignature,
    DisabledOwner,
    IdentityChanged,
    CapabilityRevoked,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for WorkerAuthError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

// Private fields prevent callers from manufacturing authentication proof.
pub struct AuthenticatedWorker {
    worker_id: String,
    owner_user_id: Option<String>,
    public_key: String,
    capabilities: Vec<String>,
}

impl AuthenticatedWorker {

    pub fn worker_id(&self) -> &str {

        self.worker_id.as_str()
    }

    pub fn owner_user_id(&self) -> Option<&str> {

        self.owner_user_id.as_deref()
    }

    pub(crate) fn public_key(&self) -> &str {

        self.public_key.as_str()
    }

    pub fn capabilities(&self) -> &[String] {

        self.capabilities.as_slice()
    }
}

#[derive(Default)]
pub struct WorkerAuthService {
    seen_nonces: HashMap<(String, String), Instant>,
}

impl WorkerAuthService {

    /// authenticate_connect
    ///
    /// @description Authenticate a fresh signed connection. A single shared
    /// instance must be held exclusively across this operation to prevent
    /// concurrent nonce reuse. The caller also owns the SQLite runtime lock.
    /// No enrollment, socket registration or presence write occurs here.
    pub async fn authenticate_connect(
        &mut self,
        connection: &mut SqliteConnection,
        request: &ConnectRequest<'_>,
        now_ms: i64,
        monotonic_now: Instant,
    ) -> Result<AuthenticatedWorker, WorkerAuthError> {

        validate_headers(request, now_ms)?;

        self.seen_nonces.retain(|_, expiry| *expiry > monotonic_now);
        let replay_key = (request.worker_id.to_owned(), request.nonce.to_owned());

        if self.seen_nonces.contains_key(&replay_key) {
            return Err(WorkerAuthError::Replay);
        }

        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            return Err(WorkerAuthError::ReplayCapacity);
        }

        let (worker, owner_status) = worker_repository::find_connect_identity(connection, request.worker_id)
            .await?.ok_or(WorkerAuthError::UnknownWorker)?;

        let public_key = decode_public_key(&worker.public_key)?;
        let signature = STANDARD.decode(request.signature)
            .map_err(|_| WorkerAuthError::InvalidSignature)?;

        if signature.len() != 64 {
            return Err(WorkerAuthError::InvalidSignature);
        }

        let message = canonical_connect_message(request);
        let verifier = UnparsedPublicKey::new(&ED25519, public_key);
        verifier.verify(message.as_bytes(), &signature).map_err(|_| WorkerAuthError::InvalidSignature)?;

        if worker.owner_user_id.is_some() && owner_status.as_deref() != Some("active") {
            return Err(WorkerAuthError::DisabledOwner);
        }

        if !worker.enabled {
            return Err(WorkerAuthError::DisabledWorker);
        }

        let expiry = monotonic_now + NONCE_RETENTION;
        self.seen_nonces.insert(replay_key, expiry);

        let identity = AuthenticatedWorker {
            worker_id: worker.id,
            owner_user_id: worker.owner_user_id,
            public_key: worker.public_key,
            capabilities: worker_protocol::normalize_capabilities(&worker.capabilities),
        };

        Ok(identity)
    }
}

/// revalidate_authenticated
///
/// @description Recheck the proof after HTTP upgrade, before registering
/// the socket. The caller holds the same database lock through registration.
pub(crate) async fn revalidate_authenticated(
    connection: &mut SqliteConnection,
    proof: &AuthenticatedWorker,
) -> Result<(), WorkerAuthError> {

    let (worker, owner_status) = worker_repository::find_connect_identity(connection, proof.worker_id())
        .await?.ok_or(WorkerAuthError::UnknownWorker)?;

    if worker.owner_user_id != proof.owner_user_id || worker.public_key != proof.public_key {
        return Err(WorkerAuthError::IdentityChanged);
    }

    let current_capabilities = worker_protocol::normalize_capabilities(&worker.capabilities);
    if proof.capabilities.iter().any(|grant| !current_capabilities.contains(grant)) {
        return Err(WorkerAuthError::CapabilityRevoked);
    }

    if worker.owner_user_id.is_some() && owner_status.as_deref() != Some("active") {
        return Err(WorkerAuthError::DisabledOwner);
    }

    if !worker.enabled {
        return Err(WorkerAuthError::DisabledWorker);
    }

    Ok(())
}

/// canonical_connect_message
///
/// @description Preserve the original Node/Go signed message bytes.
pub fn canonical_connect_message(request: &ConnectRequest<'_>) -> String {

    let message = format!("{}\n{}\n{}\n{}", request.worker_id, request.timestamp, request.nonce, CONNECT_PATH);

    message
}

fn validate_headers(request: &ConnectRequest<'_>, now_ms: i64) -> Result<(), WorkerAuthError> {

    if request.worker_id.len() != 36 || Uuid::parse_str(request.worker_id).is_err()
        || !(10..=16).contains(&request.timestamp.len())
        || !request.timestamp.bytes().all(|byte| byte.is_ascii_digit())
        || !(16..=120).contains(&request.nonce.len())
        || !request.nonce.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte,b'_'|b'-'))
        || request.signature.len() != 88
    {
        return Err(WorkerAuthError::InvalidHeaders);
    }

    let timestamp = request.timestamp.parse::<i64>().map_err(|_| WorkerAuthError::InvalidHeaders)?;
    if now_ms.abs_diff(timestamp) > MAX_CLOCK_SKEW_MS {
        return Err(WorkerAuthError::Expired);
    }

    Ok(())
}

pub(crate) fn decode_public_key(pem: &str) -> Result<[u8; 32], WorkerAuthError> {

    if pem.len() > 4096 {
        return Err(WorkerAuthError::InvalidPublicKey);
    }

    let body = pem.trim().strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|body| body.strip_suffix("-----END PUBLIC KEY-----"))
        .ok_or(WorkerAuthError::InvalidPublicKey)?;

    let encoded: String = body.split_ascii_whitespace().collect();
    let der = STANDARD.decode(encoded).map_err(|_| WorkerAuthError::InvalidPublicKey)?;

    if der.len() != 44 || !der.starts_with(&ED25519_SPKI_PREFIX) {
        return Err(WorkerAuthError::InvalidPublicKey);
    }

    let key = der[ED25519_SPKI_PREFIX.len()..].try_into()
        .map_err(|_| WorkerAuthError::InvalidPublicKey)?;

    Ok(key)
}

pub(crate) fn encode_public_key(public_key: &[u8;32]) -> String {

    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(public_key);
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(spki));

    pem
}
