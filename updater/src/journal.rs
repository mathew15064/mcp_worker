use std::fs;
#[cfg(not(windows))]
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::release::{ReleasePin, valid_hex};

const MAX_JOURNAL_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Staged,
    Applying,
    Verifying,
    Accepted,
    RolledBack,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub transaction_id: String,
    pub target: ReleasePin,
    pub phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance_sha256: Option<String>,
}

impl Journal {
    fn validate(&self) -> io::Result<()> {
        if !valid_hex(&self.transaction_id, 32) {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid transaction id"));
        }
        if self.recovery_sha256.as_ref().is_some_and(|hash| !valid_hex(hash, 64)) {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid recovery digest"));
        }
        if (self.phase == Phase::Accepted) != self.acceptance_sha256.is_some()
            || self.acceptance_sha256.as_ref().is_some_and(|hash| !valid_hex(hash,64))
            || (self.phase == Phase::Accepted && self.recovery_sha256.is_none()) {
            return Err(io::Error::new(ErrorKind::InvalidData,"missing or invalid acceptance evidence"));
        }
        self.target.validate()
    }

    /// Read a bounded record; corrupt or missing state is not silently reset.
    pub fn load(path: &Path) -> io::Result<Self> {
        if !fs::symlink_metadata(path)?.file_type().is_file() {
            return Err(io::Error::new(ErrorKind::InvalidData, "unsafe journal"));
        }
        let mut bytes = Vec::new();
        #[cfg(windows)]
        crate::lifecycle::windows::open_regular(path)?.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
        #[cfg(not(windows))]
        File::open(path)?.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidData, "oversized journal"));
        }
        let journal: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        journal.validate()?;
        if let Some(pin)=journal.acceptance_sha256.as_deref() {
            #[cfg(not(target_os="linux"))]
            return Err(io::Error::new(ErrorKind::Unsupported,"signed acceptance not qualified on this platform"));
            // The transaction loader additionally verifies the receipt tuple,
            // prior bytes, immutable identity and committed trust.
            let marker=path.with_file_name("signed-acceptance.json");
            if !fs::symlink_metadata(&marker)?.file_type().is_file() {
                return Err(io::Error::new(ErrorKind::InvalidData,"unsafe acceptance evidence"));
            }
            let mut bytes=Vec::new();
            #[cfg(windows)]
            crate::lifecycle::windows::open_regular(&marker)?.take(16385).read_to_end(&mut bytes)?;
            #[cfg(not(windows))]
            File::open(&marker)?.take(16385).read_to_end(&mut bytes)?;
            if bytes.len()>16384 || crate::release::sha256(&bytes)!=pin {
                return Err(io::Error::new(ErrorKind::InvalidData,"acceptance evidence digest differs"));
            }
            #[cfg(target_os="linux")]
            crate::recovery::validate_acceptance_marker(&bytes,&journal)?;
        }
        Ok(journal)
    }

    /// Start without overwriting any existing transaction, including recovery evidence.
    pub fn create(&self, path: &Path) -> io::Result<()> {
        if self.phase != Phase::Staged {
            return Err(io::Error::new(ErrorKind::InvalidInput, "initial phase must be staged"));
        }
        let temporary = self.prepare(path)?;
        temporary.persist_noclobber(path).map_err(|error| error.error)?;
        sync_parent(path)
    }

    /// Caller must hold the exclusive update lock throughout the transaction.
    /// Atomic replacement prevents partial journal contents, not concurrent writers.
    pub fn advance(&mut self, path: &Path, phase: Phase) -> io::Result<()> {
        if Self::load(path)? != *self {
            return Err(io::Error::new(ErrorKind::InvalidData, "journal state changed"));
        }
        // Acceptance requires authenticated evidence and a durable trust commit;
        // the generic journal transition cannot authorize it.
        let allowed = matches!((self.phase, phase),
            (Phase::Staged, Phase::Applying | Phase::RolledBack)
            | (Phase::Applying, Phase::Verifying | Phase::RolledBack)
            | (Phase::Verifying, Phase::RolledBack));
        if !allowed {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid journal transition"));
        }
        let mut next = self.clone();
        next.phase = phase;
        next.prepare(path)?.persist(path).map_err(|error| error.error)?;
        sync_parent(path)?;
        *self = next;
        Ok(())
    }

    /// Only the signed transaction core may publish this final phase, after
    /// a durable acceptance marker and exact target trust have been checked.
    #[cfg(target_os = "linux")]
    pub(crate) fn commit_accepted(&mut self,path:&Path,pin:&str)->io::Result<()> {
        if self.phase!=Phase::Verifying || Self::load(path)?!=*self || !valid_hex(pin,64) {
            return Err(io::Error::new(ErrorKind::InvalidData,"acceptance journal differs"));
        }
        let mut next=self.clone();
        next.phase=Phase::Accepted;
        next.acceptance_sha256=Some(pin.to_owned());
        next.prepare(path)?.persist(path).map_err(|error|error.error)?;
        sync_parent(path)?;
        *self=next;
        Ok(())
    }

    fn prepare(&self, path: &Path) -> io::Result<NamedTempFile> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidData, "oversized journal"));
        }
        let directory = path.parent().ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing journal parent"))?;
        let mut temporary = NamedTempFile::new_in(directory)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        #[cfg(windows)]
        crate::lifecycle::windows::private_acl(temporary.as_file(), false)?;
        Ok(temporary)
    }
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path.parent().ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing journal parent"))?)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
