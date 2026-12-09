use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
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
