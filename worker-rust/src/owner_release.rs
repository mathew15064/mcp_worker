//! Owner-managed immutable artifact verification. No signed trust adoption.
//! The approval is independent of the downloaded bundle and bound to enrollment.
use crate::release::{MAX_RELEASE_ARTIFACT, compare_versions, hash, source_commit};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "WORKER_OWNER_RELEASE_APPROVAL_REQUIRED",
    )
}

fn sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalRef {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolPin {
    pub version: String,
    pub commit: String,
    pub binary_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub channel: String,
    pub platform: String,
    pub worker_id: String,
    pub config_sha256: String,
    pub public_key_sha256: String,
    pub artifact_commit: String,
    pub version: String,
    pub commit: String,
    pub manifest_sha256: String,
    pub binary_sha256: String,
    pub updater: Option<ToolPin>,
}

impl ApprovalRef {
    /// An OS-owner-controlled approval, not a file writable by the Worker UID.
    /// Refuse symlinks, writable ancestors and unexpected file types.
    pub(crate) fn load(&self) -> io::Result<Approval> {
        if !sha(&self.sha256)
            || !self.path.is_absolute()
            || std::fs::canonicalize(&self.path)? != self.path
        {
            return Err(denied());
        }
        for parent in self.path.ancestors().skip(1) {
            let info = std::fs::symlink_metadata(parent)?;
            if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
                return Err(denied());
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)?;
        let info = file.metadata()?;
        if !info.is_file()
            || info.uid() != 0
            || info.nlink() != 1
            || info.mode() & 0o7777 != 0o444
            || info.len() > 4096
        {
            return Err(denied());
        }
        let mut bytes = Vec::new();
        (&mut file).take(4097).read_to_end(&mut bytes)?;
        let named = std::fs::symlink_metadata(&self.path)?;
        if bytes.len() as u64 != info.len()
            || (info.dev(), info.ino()) != (named.dev(), named.ino())
            || hash(&bytes) != self.sha256
        {
            return Err(denied());
        }
        let approval: Approval = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        approval.validate()?;
        Ok(approval)
    }
}

impl Approval {
    fn validate(&self) -> io::Result<()> {
        if self.channel != "owner-managed"
            || self.platform != "linux/amd64"
            || self.worker_id.is_empty()
            || !sha(&self.config_sha256)
            || !sha(&self.public_key_sha256)
            || !source_commit(&self.artifact_commit)
            || !source_commit(&self.commit)
            || !sha(&self.manifest_sha256)
            || !sha(&self.binary_sha256)
            || self.version.len() > 32
            || compare_versions(&self.version, &self.version).is_err()
        {
            return Err(denied());
        }
        if let Some(updater) = &self.updater {
            if compare_versions(&self.version, "3.0.0")?.is_lt()
                || updater.version.len() > 32
                || compare_versions(&updater.version, &updater.version).is_err()
                || !source_commit(&updater.commit)
                || !sha(&updater.binary_sha256)
            {
                return Err(denied());
            }
        } else if self.version != "2.4.5" {
            return Err(denied());
        }
        Ok(())
    }

    pub(crate) fn bind_enrollment(
        &self,
        worker_id: &str,
        config: &str,
        public_key: &str,
    ) -> io::Result<()> {
        if self.worker_id != worker_id
            || self.config_sha256 != config
            || self.public_key_sha256 != public_key
        {
            return Err(denied());
        }
        Ok(())
    }

    fn worker_filename(&self) -> String {
        format!("owner-managed-{}-worker_mcp-linux-amd64", self.version)
    }

    /// Verify the independently pinned exact manifest and its release metadata.
    /// The owner verifies the complete distribution before preparing local files.
    pub(crate) fn verify_metadata(&self, manifest: &[u8], metadata: &[u8]) -> io::Result<()> {
        self.validate()?;
        if manifest.len() > 4096 || hash(manifest) != self.manifest_sha256 || metadata.len() > 16384
        {
            return Err(denied());
        }
        let text = std::str::from_utf8(manifest).map_err(|_| denied())?;
        let body = text.strip_suffix('\n').ok_or_else(denied)?;
        let mut entries = std::collections::BTreeMap::new();
        let mut previous = "";
        for line in body.split('\n') {
            let (digest, name) = line.split_once("  ").ok_or_else(denied)?;
            if !sha(digest)
                || name <= previous
                || name.is_empty()
                || name.starts_with('.')
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err(denied());
            }
            entries.insert(name, digest);
            previous = name;
        }
        if entries.get("RELEASE_METADATA.json") != Some(&hash(metadata).as_str())
            || entries.get(self.worker_filename().as_str()) != Some(&self.binary_sha256.as_str())
            || !["LICENSE", "RELEASE_NOTES.md", "THIRD_PARTY_NOTICES.tar.gz"]
                .iter()
                .all(|name| entries.contains_key(name))
        {
            return Err(denied());
        }
        let value: serde_json::Value = serde_json::from_slice(metadata).map_err(|_| denied())?;
        if let Some(updater) = &self.updater {
            let filename = format!(
                "owner-managed-{}-mcp-worker-updater-linux-amd64",
                updater.version
            );
            if entries.get(filename.as_str()) != Some(&updater.binary_sha256.as_str())
                || value["canonical_signed_release"].as_bool() != Some(false)
                || value["source"]["worker"]["version"].as_str() != Some(&self.version)
                || value["source"]["worker"]["source_commit"].as_str() != Some(&self.commit)
                || value["source"]["updater"]["version"].as_str() != Some(&updater.version)
                || value["source"]["updater"]["source_commit"].as_str() != Some(&updater.commit)
                || value["platform"].as_str() != Some("linux/amd64")
            {
                return Err(denied());
            }
        } else if value["canonical_signed_release"].as_bool() != Some(false)
            || value["version"].as_str() != Some(&self.version)
            || value["source_commit"].as_str() != Some(&self.commit)
        {
            return Err(denied());
        }
        Ok(())
    }

    pub(crate) fn verify_binary(&self, binary: &[u8]) -> io::Result<()> {
        if binary.len() > MAX_RELEASE_ARTIFACT
            || !binary.starts_with(b"\x7fELF")
            || hash(binary) != self.binary_sha256
        {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn historical_go_pin() -> Approval {
        // Historical artifact pins, with a test-only enrollment.
        Approval {
            channel: "owner-managed".into(),
            platform: "linux/amd64".into(),
            worker_id: "disposable-test-enrollment".into(),
            config_sha256: "a".repeat(64),
            public_key_sha256: "b".repeat(64),
            artifact_commit: "618a54ed313a816314181e79cdb249a240939406".into(),
            version: "2.4.5".into(),
            commit: "3ee78b4c254a767911bd81e30a663146192a599e".into(),
            manifest_sha256: "66287a191d4524724409450df11e7836e711c267ac15570225a36af1f0d056fa"
                .into(),
            binary_sha256: "626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba"
                .into(),
            updater: None,
        }
    }

    #[test]
    fn existing_immutable_go_manifest_matches_independent_pins() {
        let manifest = include_bytes!("../../artifacts/worker-2.4.5/SHA256SUMS");
        let metadata = include_bytes!("../../artifacts/worker-2.4.5/RELEASE_METADATA.json");
        let pin = historical_go_pin();
        assert!(pin.verify_metadata(manifest, metadata).is_ok());
        assert!(pin.verify_metadata(manifest, b"{}").is_err());
        assert!(
            pin.verify_metadata(&manifest[..manifest.len() - 1], metadata)
                .is_err()
        );
        assert!(pin.verify_binary(b"\x7fELF-not-approved").is_err());
        assert!(
            pin.bind_enrollment("other", &pin.config_sha256, &pin.public_key_sha256)
                .is_err()
        );
        assert!(
            pin.bind_enrollment(&pin.worker_id, &pin.config_sha256, &pin.public_key_sha256)
                .is_ok()
        );
    }

    #[test]
    fn owner_managed_rust_requires_both_source_and_tool_pins() {
        // Pure data test only; no binary identity, owner approval or executable.
        let mut pin = historical_go_pin();
        pin.version = "3.0.0".into();
        pin.commit = "c".repeat(40);
        pin.updater = Some(ToolPin {
            version: "0.1.0".into(),
            commit: "d".repeat(40),
            binary_sha256: "e".repeat(64),
        });
        let metadata = serde_json::to_vec(&serde_json::json!({
            "canonical_signed_release": false, "platform": "linux/amd64",
            "source": {"worker":{"version":"3.0.0","source_commit":pin.commit},
                       "updater":{"version":"0.1.0","source_commit":pin.updater.as_ref().unwrap().commit}}
        })).unwrap();
        let manifest = format!(
            "{}  LICENSE\n{}  RELEASE_METADATA.json\n{}  RELEASE_NOTES.md\n{}  THIRD_PARTY_NOTICES.tar.gz\n{}  owner-managed-0.1.0-mcp-worker-updater-linux-amd64\n{}  owner-managed-3.0.0-worker_mcp-linux-amd64\n",
            "a".repeat(64),
            hash(&metadata),
            "a".repeat(64),
            "a".repeat(64),
            pin.updater.as_ref().unwrap().binary_sha256,
            pin.binary_sha256,
        );
        pin.manifest_sha256 = hash(manifest.as_bytes());
        assert!(pin.verify_metadata(manifest.as_bytes(), &metadata).is_ok());
        let mut wrong = pin.clone();
        wrong.updater.as_mut().unwrap().binary_sha256 = "f".repeat(64);
        assert!(
            wrong
                .verify_metadata(manifest.as_bytes(), &metadata)
                .is_err()
        );
        wrong = pin.clone();
        wrong.commit = "1".repeat(40);
        assert!(
            wrong
                .verify_metadata(manifest.as_bytes(), &metadata)
                .is_err()
        );
        wrong = pin.clone();
        wrong.updater = None;
        assert!(
            wrong
                .verify_metadata(manifest.as_bytes(), &metadata)
                .is_err()
        );
        let unsafe_manifest = format!("{manifest}{}  ../other\n", "f".repeat(64));
        pin.manifest_sha256 = hash(unsafe_manifest.as_bytes());
        assert!(
            pin.verify_metadata(unsafe_manifest.as_bytes(), &metadata)
                .is_err()
        );
        assert!(
            ApprovalRef {
                path: PathBuf::from("relative.json"),
                sha256: "a".repeat(64)
            }
            .load()
            .is_err()
        );
    }
}
