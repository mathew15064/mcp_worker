//! Owner-managed immutable artifact verification. No signed trust adoption.
//! The approval is independent of the downloaded bundle and bound to enrollment.
use crate::release::{MAX_RELEASE_ARTIFACT, compare_versions, hash, source_commit};
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(target_os = "linux")]
use std::{
    io::Read,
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

#[cfg(target_os = "linux")]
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
    // A separate OS-owner pin for an observation-only maintenance enrollment.
    // Old approvals remain unchanged and do not authorize a remote origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_origin: Option<String>,
}

#[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
    fn validate(&self) -> io::Result<()> {
        self.validate_for("linux/amd64")
    }

    fn validate_for(&self, platform: &str) -> io::Result<()> {
        if !matches!(platform, "linux/amd64" | "windows/amd64")
            || self.channel != "owner-managed"
            || self.platform != platform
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
        if let Some(origin) = &self.maintenance_origin {
            if platform != "linux/amd64" || self.updater.is_none() {
                return Err(denied());
            }
            crate::config::validate_origin(origin)?;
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
        } else if platform != "linux/amd64" || self.version != "2.4.5" {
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

    fn artifact_name(version: &str, tool: &str, platform: &str) -> String {
        let suffix = if platform == "windows/amd64" {
            "windows-amd64.exe"
        } else {
            "linux-amd64"
        };
        format!("owner-managed-{version}-{tool}-{suffix}")
    }

    /// Verify the independently pinned exact manifest and its release metadata.
    /// The owner verifies the complete distribution before preparing local files.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_metadata(&self, manifest: &[u8], metadata: &[u8]) -> io::Result<()> {
        self.verify_metadata_for(manifest, metadata, "linux/amd64")
    }

    fn verify_metadata_for(
        &self,
        manifest: &[u8],
        metadata: &[u8],
        platform: &str,
    ) -> io::Result<()> {
        self.validate_for(platform)?;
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
            || entries.get(Self::artifact_name(&self.version, "worker_mcp", platform).as_str())
                != Some(&self.binary_sha256.as_str())
            || !["LICENSE", "RELEASE_NOTES.md", "THIRD_PARTY_NOTICES.tar.gz"]
                .iter()
                .all(|name| entries.contains_key(name))
        {
            return Err(denied());
        }
        let value: serde_json::Value = serde_json::from_slice(metadata).map_err(|_| denied())?;
        if let Some(updater) = &self.updater {
            let filename = Self::artifact_name(&updater.version, "mcp-worker-updater", platform);
            if entries.get(filename.as_str()) != Some(&updater.binary_sha256.as_str())
                || value["canonical_signed_release"].as_bool() != Some(false)
                || value["source"]["worker"]["version"].as_str() != Some(&self.version)
                || value["source"]["worker"]["source_commit"].as_str() != Some(&self.commit)
                || value["source"]["updater"]["version"].as_str() != Some(&updater.version)
                || value["source"]["updater"]["source_commit"].as_str() != Some(&updater.commit)
                || value["platform"].as_str() != Some(platform)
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

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_binary(&self, binary: &[u8]) -> io::Result<()> {
        self.validate()?;
        if binary.len() > MAX_RELEASE_ARTIFACT
            || !binary.starts_with(b"\x7fELF")
            || hash(binary) != self.binary_sha256
        {
            return Err(denied());
        }
        Ok(())
    }
    /// Verify the installed image and embedded provenance against the same
    /// independently pinned owner approval. Still a read-only startup check.
    #[cfg(windows)]
    pub(crate) fn pin_windows_startup(
        directory: &std::fs::File,
        approval_directory: &std::fs::File,
        approval_name: &str,
        approval_sha256: &str,
        config: &crate::config::Config,
        state: &crate::config::State,
    ) -> io::Result<std::fs::File> {
        Self::check_windows_candidate(
            directory,
            approval_directory,
            approval_name,
            approval_sha256,
            config,
            state,
        )?;
        let bytes =
            crate::windows_files::read_acl_child(approval_directory, approval_name, 4096, true)?;
        if hash(&bytes) != approval_sha256 {
            return Err(denied());
        }
        let approval: Self = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        let (commit, _) = crate::release::build_identity()?;
        if approval.commit != commit || approval.version != env!("CARGO_PKG_VERSION") {
            return Err(denied());
        }
        let name = Self::artifact_name(&approval.version, "worker_mcp", "windows/amd64");
        crate::windows_files::pin_current_image(directory, &name, &approval.binary_sha256)
    }

    /// Check the caller's independent updater against the exact package pin.
    #[cfg(windows)]
    pub(crate) fn check_windows_updater(
        approval_directory: &std::fs::File,
        approval_name: &str,
        approval_sha256: &str,
        updater: &std::path::Path,
    ) -> io::Result<()> {
        use crate::windows_files::{PinnedCwd, read_acl_child};
        let bytes = read_acl_child(approval_directory, approval_name, 4096, true)?;
        if hash(&bytes) != approval_sha256 {
            return Err(denied());
        }
        let approval: Self = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        approval.validate_for("windows/amd64")?;
        let pin = approval.updater.as_ref().ok_or_else(denied)?;
        let parent = PinnedCwd::absolute(updater.parent().ok_or_else(denied)?, true)?;
        let name = updater
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(denied)?;
        let bytes = read_acl_child(parent.directory(), name, MAX_RELEASE_ARTIFACT, true)?;
        if !pe_amd64(&bytes) || hash(&bytes) != pin.binary_sha256 {
            return Err(denied());
        }
        Ok(())
    }

    /// Read and verify a candidate package from an independently qualified,
    /// owner-controlled directory handle. Never authorizes runtime startup.
    #[cfg(windows)]
    pub(crate) fn check_windows_candidate(
        directory: &std::fs::File,
        approval_directory: &std::fs::File,
        approval_name: &str,
        approval_sha256: &str,
        config: &crate::config::Config,
        state: &crate::config::State,
    ) -> io::Result<()> {
        use crate::windows_files::read_acl_child;
        if !sha(approval_sha256) {
            return Err(denied());
        }
        let bytes = read_acl_child(approval_directory, approval_name, 4096, true)?;
        if hash(&bytes) != approval_sha256 {
            return Err(denied());
        }
        let approval: Self = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        approval.validate_for("windows/amd64")?;
        let manifest = read_acl_child(directory, "SHA256SUMS", 4096, true)?;
        let metadata = read_acl_child(directory, "RELEASE_METADATA.json", 16384, true)?;
        approval.verify_metadata_for(&manifest, &metadata, "windows/amd64")?;
        let worker_name = Self::artifact_name(&approval.version, "worker_mcp", "windows/amd64");
        let updater = approval.updater.as_ref().ok_or_else(denied)?;
        let updater_name =
            Self::artifact_name(&updater.version, "mcp-worker-updater", "windows/amd64");
        let binary = read_acl_child(directory, &worker_name, MAX_RELEASE_ARTIFACT, true)?;
        let updater_binary = read_acl_child(directory, &updater_name, MAX_RELEASE_ARTIFACT, true)?;
        approval.verify_windows(
            &manifest,
            &metadata,
            &binary,
            &updater_binary,
            config,
            state,
        )?;
        // Recheck the independent approval after reading the package.
        if *bytes != *read_acl_child(approval_directory, approval_name, 4096, true)? {
            return Err(denied());
        }
        Ok(())
    }

    /// Validate Windows release bytes against an independently obtained approval
    /// digest. This is a data verifier, not proof of OS-owner provenance or a
    /// permission to connect or execute. The Windows owner loader must establish
    /// trusted directory/ACL provenance before using it.
    #[cfg(any(windows, test))]
    pub(crate) fn verify_windows(
        &self,
        manifest: &[u8],
        metadata: &[u8],
        binary: &[u8],
        updater_binary: &[u8],
        config: &crate::config::Config,
        state: &crate::config::State,
    ) -> io::Result<()> {
        self.verify_metadata_for(manifest, metadata, "windows/amd64")?;
        let updater = self.updater.as_ref().ok_or_else(denied)?;
        if !pe_amd64(binary)
            || !pe_amd64(updater_binary)
            || hash(binary) != self.binary_sha256
            || hash(updater_binary) != updater.binary_sha256
        {
            return Err(denied());
        }
        crate::auth::Identity::from_enrollment(config, state)?;
        self.bind_enrollment(
            &state.worker_id,
            &config.fingerprint().map_err(|_| denied())?,
            &hash(state.public_key.as_bytes()),
        )
    }
}

/// Minimal bounded PE header validation; hashes authenticate the exact bytes.
/// Reject DLLs, 32-bit images, wrong machine, missing sections and truncated headers.
#[cfg(any(windows, test))]
fn pe_amd64(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_RELEASE_ARTIFACT || !bytes.starts_with(b"MZ") {
        return false;
    }
    let u16_at = |offset: usize| {
        bytes
            .get(offset..offset.checked_add(2)?)
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
    };
    let u32_at = |offset: usize| {
        bytes
            .get(offset..offset.checked_add(4)?)
            .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    };
    let Some(pe) = u32_at(0x3c).map(|v| v as usize) else {
        return false;
    };
    if pe < 64
        || pe > bytes.len().saturating_sub(24)
        || bytes.get(pe..pe + 4) != Some(b"PE\0\0")
        || u16_at(pe + 4) != Some(0x8664)
    {
        return false;
    }
    let sections = usize::from(u16_at(pe + 6).unwrap_or(0));
    let optional = usize::from(u16_at(pe + 20).unwrap_or(0));
    let flags = u16_at(pe + 22).unwrap_or(0);
    sections > 0
        && sections <= 96
        && optional >= 112
        && flags & 0x0002 != 0
        && flags & 0x2000 == 0
        && u16_at(pe + 24) == Some(0x020b)
        && pe
            .checked_add(24 + optional + sections * 40)
            .is_some_and(|end| end <= bytes.len())
}

#[cfg(test)]
mod windows_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn pe_fixture() -> Vec<u8> {
        let mut bytes = vec![0; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1_u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112_u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2_u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x020b_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn windows_owner_manifest_binary_and_enrollment_binding() {
        let seed = [7_u8; 32];
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut private = vec![
            0x30, 0x2e, 0x02, 0x01, 0, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
            0x20,
        ];
        private.extend(seed);
        let mut public = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0,
        ];
        public.extend(key.public_key().as_ref());
        let mut state: crate::config::State = serde_json::from_value(serde_json::json!({
            "worker_id":"11111111-2222-4333-8444-555555555555","name":"synthetic",
            "server_url":"https://fixture.invalid","enrolled_at":"2026-12-08T11:30:00.123Z",
            "private_key":format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",STANDARD.encode(private)),
            "public_key":format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(public))
        })).unwrap();
        let mut config = crate::config::Config {
            server_url: state.server_url.clone(),
            ..Default::default()
        };
        let binary = pe_fixture();
        let mut updater_binary = pe_fixture();
        updater_binary[511] = 1;
        let mut pin = Approval {
            channel: "owner-managed".into(),
            platform: "windows/amd64".into(),
            worker_id: state.worker_id.clone(),
            config_sha256: config.fingerprint().unwrap(),
            public_key_sha256: hash(state.public_key.as_bytes()),
            artifact_commit: "a".repeat(40),
            version: "3.0.4".into(),
            commit: "b".repeat(40),
            manifest_sha256: "0".repeat(64),
            binary_sha256: hash(&binary),
            maintenance_origin: None,
            updater: Some(ToolPin {
                version: "0.1.2".into(),
                commit: "c".repeat(40),
                binary_sha256: hash(&updater_binary),
            }),
        };
        let metadata = serde_json::to_vec(&serde_json::json!({
            "canonical_signed_release":false,"platform":"windows/amd64",
            "source":{"worker":{"version":pin.version,"source_commit":pin.commit},
            "updater":{"version":"0.1.2","source_commit":"c".repeat(40)}}
        }))
        .unwrap();
        let manifest = format!(
            "{}  LICENSE\n{}  RELEASE_METADATA.json\n{}  RELEASE_NOTES.md\n{}  THIRD_PARTY_NOTICES.tar.gz\n{}  owner-managed-0.1.2-mcp-worker-updater-windows-amd64.exe\n{}  owner-managed-3.0.4-worker_mcp-windows-amd64.exe\n",
            "a".repeat(64),
            hash(&metadata),
            "a".repeat(64),
            "a".repeat(64),
            hash(&updater_binary),
            hash(&binary)
        );
        pin.manifest_sha256 = hash(manifest.as_bytes());
        assert!(
            pin.verify_windows(
                manifest.as_bytes(),
                &metadata,
                &binary,
                &updater_binary,
                &config,
                &state
            )
            .is_ok()
        );
        assert!(
            pin.verify_metadata_for(manifest.as_bytes(), &metadata, "linux/amd64")
                .is_err()
        );
        assert!(
            pin.verify_windows(
                manifest.as_bytes(),
                &metadata,
                &binary,
                &binary,
                &config,
                &state
            )
            .is_err()
        );
        assert!(
            pin.verify_windows(
                b"invalid",
                &metadata,
                &binary,
                &updater_binary,
                &config,
                &state
            )
            .is_err()
        );
        assert!(
            pin.verify_windows(
                manifest.as_bytes(),
                b"{}",
                &binary,
                &updater_binary,
                &config,
                &state
            )
            .is_err()
        );
        config.allow_shell = true;
        assert!(
            pin.verify_windows(
                manifest.as_bytes(),
                &metadata,
                &binary,
                &updater_binary,
                &config,
                &state
            )
            .is_err()
        );
        config.allow_shell = false;
        state.worker_id = "11111111-2222-4333-8444-555555555556".into();
        assert!(
            pin.verify_windows(
                manifest.as_bytes(),
                &metadata,
                &binary,
                &updater_binary,
                &config,
                &state
            )
            .is_err()
        );
        pin.updater = None;
        assert!(pin.validate_for("windows/amd64").is_err());
    }

    #[test]
    fn pe_header_rejects_wrong_architecture_dll_and_truncation() {
        let mut binary = pe_fixture();
        assert!(pe_amd64(&binary));
        binary[68..70].copy_from_slice(&0x014c_u16.to_le_bytes());
        assert!(!pe_amd64(&binary));
        binary = pe_fixture();
        binary[86..88].copy_from_slice(&0x2002_u16.to_le_bytes());
        assert!(!pe_amd64(&binary));
        binary = pe_fixture();
        binary[88..90].copy_from_slice(&0x010b_u16.to_le_bytes());
        assert!(!pe_amd64(&binary));
        assert!(!pe_amd64(&pe_fixture()[..100]));
        assert!(!pe_amd64(b"\x7fELF"));
    }
}

#[cfg(all(test, target_os = "linux"))]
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
            maintenance_origin: None,
        }
    }

    #[test]
    fn existing_immutable_go_manifest_matches_independent_pins() {
        let manifest = include_bytes!("../../legacy/fixtures/worker-2.4.5/SHA256SUMS");
        let metadata = include_bytes!("../../legacy/fixtures/worker-2.4.5/RELEASE_METADATA.json");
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
