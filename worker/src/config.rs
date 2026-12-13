use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};
use zeroize::Zeroize;

pub const DEFAULT_MAX_JOB_MS: i64 = 300_000;

// Field order is part of the existing Go config fingerprint.
#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub worker_name: String,
    pub profile_name: String,
    pub tmux_session: String,
    pub tmux_created_by_worker: bool,
    pub allowed_roots: Option<Vec<String>>,
    pub allow_shell: bool,
    pub allow_insecure_http: bool,
    pub max_job_ms: i64,
    pub updated_at: String,
}

impl Config {
    pub fn max_job_ms(&self) -> u64 {
        if self.max_job_ms <= 0 {
            return DEFAULT_MAX_JOB_MS as u64;
        }
        self.max_job_ms.clamp(1000, DEFAULT_MAX_JOB_MS) as u64
    }

    /// Match Go encoding/json.Marshal HTML and Unicode separator escaping.
    pub fn fingerprint(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_string(self)?;
        let canonical = json
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        let hash = digest(&SHA256, canonical.as_bytes());
        Ok(hash
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

// Never derive Debug or Serialize for private enrollment material.
#[derive(Deserialize)]
pub struct State {
    pub(crate) private_key: String,
    pub public_key: String,
    pub worker_id: String,
    pub name: String,
    pub server_url: String,
    pub enrolled_at: String,
}

impl Drop for State {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

/// Deliberately strict ASCII HTTPS origin subset, not a general URL parser.
/// No network resolution, userinfo, path, query, fragment, or normalization.
pub fn validate_origin(value: &str) -> io::Result<()> {
    let denied = || io::Error::new(io::ErrorKind::InvalidData, "WORKER_SERVER_URL_INVALID");
    let authority = value.strip_prefix("https://").ok_or_else(denied)?;
    if authority.is_empty() || authority.len() > 300 || !authority.is_ascii() {
        return Err(denied());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or_else(denied)?;
        host.parse::<Ipv6Addr>().map_err(|_| denied())?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(denied)?)
        };
        (host, port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() || host.len() > 253 {
            return Err(denied());
        }
        if host.parse::<Ipv4Addr>().is_err() {
            // Reject alternate all-numeric IP spellings and ambiguous numeric TLDs.
            let last = host.rsplit('.').next().ok_or_else(denied)?;
            if !last.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                return Err(denied());
            }
            for label in host.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err(denied());
                }
            }
        }
        (host, port)
    };
    if host.is_empty() {
        return Err(denied());
    }
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|port| *port != 0).is_none())
    {
        return Err(denied());
    }
    Ok(())
}
