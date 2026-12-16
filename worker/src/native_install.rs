//! Offline signed-slot DEV installation. Not canonical signed distribution.
//! One fsynced record selects immutable executable slots. No service management.
use crate::{
    containment::DelegatedScopes,
    files::Root,
    owner_release::{Approval, ApprovalRef},
    private_state::{LoadedState, NativeLifecycle},
    receipt::ReceiptFields,
    release::{
        ExperimentalBytes, ExperimentalPins, InstalledTrust, MAX_RELEASE_ARTIFACT, ReleaseBytes,
        ReleasePins, hash, verify_linux_amd64, verify_release_bytes,
    },
    resource::Cancellation,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const RECORD: &str = "dev-install.json";
const PREVIOUS: &str = "dev-worker-go";
const CANDIDATE: &str = "dev-worker-rust";
const PROOF: &str = "dev-trial-receipt.json";
const UNINSTALLED: &str = "dev-uninstall.json";
const RECORD_LIMIT: usize = 64 * 1024;
const GO_SHA: &str = "626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba";
const GO_COMMIT: &str = "3ee78b4c254a767911bd81e30a663146192a599e";
// Explicit test metadata, never an assertion of a source Git commit.
const DEV_COMMIT: &str = "1111111111111111111111111111111111111111";
pub const DEV_VERSION_OUTPUT: &str = concat!(
    "worker_mcp ",
    env!("CARGO_PKG_VERSION"),
    " DEV linux/amd64\n"
);

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SignedRecord {
    #[serde(default)]
    experimental: Option<ExperimentalIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_approval: Option<ApprovalRef>,
    version: String,
    commit: String,
    manifest_sha256: String,
    binary_sha256: String,
    public_key_pem: String,
    manifest: String,
    signature: String,
    metadata: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ExperimentalIdentity {
    updater_version: String,
    updater_commit: String,
}

impl SignedRecord {
    fn owner_metadata(&self, key_pin: &str) -> io::Result<Approval> {
        if !key_pin.is_empty()
            || self.experimental.is_some()
            || !self.public_key_pem.is_empty()
            || !self.signature.is_empty()
        {
            return Err(invalid("WORKER_RELEASE_CHANNEL_MISMATCH"));
        }
        let approval = self
            .owner_approval
            .as_ref()
            .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?
            .load()?;
        if approval.maintenance_origin.is_some() || approval.version != self.version
            || approval.commit != self.commit
            || approval.manifest_sha256 != self.manifest_sha256
            || approval.binary_sha256 != self.binary_sha256
        {
            return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
        }
        approval.verify_metadata(self.manifest.as_bytes(), self.metadata.as_bytes())?;
        Ok(approval)
    }

    fn experimental_pins(&self) -> Option<ExperimentalPins<'_>> {
        self.experimental.as_ref().map(|identity| ExperimentalPins {
            worker: self.pins(),
            updater_version: &identity.updater_version,
            updater_commit: &identity.updater_commit,
        })
    }

    // Both records have already passed signed metadata verification.
    fn require_updater_successor(&self, previous: &SignedRecord) -> io::Result<()> {
        if self.owner_approval.is_some() && previous.owner_approval.is_some() {
            let next = self.owner_metadata("")?.updater;
            let old = previous.owner_metadata("")?.updater;
            if let (Some(next), Some(old)) = (next, old) {
                let order = crate::release::compare_versions(&next.version, &old.version)?;
                if order.is_lt() || (order.is_eq() && next != old) {
                    return Err(invalid("WORKER_OWNER_UPDATER_DOWNGRADE_OR_REUSE"));
                }
            }
            return Ok(());
        }
        let (Some(next), Some(old)) = (&self.experimental, &previous.experimental) else {
            return Ok(());
        };
        let order = crate::release::compare_versions(&next.updater_version, &old.updater_version)?;
        if order.is_lt()
            || (order.is_eq()
                && (next != old
                    || self.manifest.lines().nth(1) != previous.manifest.lines().nth(1)))
        {
            return Err(invalid("WORKER_EXPERIMENTAL_UPDATER_DOWNGRADE_OR_REUSE"));
        }
        Ok(())
    }

    fn rust_slot(&self) -> io::Result<String> {
        if self.version.len() > 32
            || crate::release::compare_versions(&self.version, "3.0.0")?.is_lt()
            || if self.experimental.is_some() || self.owner_approval.is_some() {
                !crate::release::source_commit(&self.commit)
            } else {
                self.commit != DEV_COMMIT
            }
        {
            return Err(invalid("WORKER_DEV_RELEASE_REQUIRED"));
        }
        Ok(if self.version == "3.0.0" {
            CANDIDATE.into()
        } else {
            format!("{CANDIDATE}-{}", self.version)
        })
    }

    fn pins(&self) -> ReleasePins<'_> {
        ReleasePins {
            version: &self.version,
            commit: &self.commit,
            manifest_sha256: &self.manifest_sha256,
        }
    }

    // A failed trial's signed identity remains pinned even if its binary is
    // damaged. Only metadata is authenticated here, never the executable.
    fn verify_inactive(&self, key_pin: &str, previous: &SignedRecord) -> io::Result<()> {
        self.rust_slot()?;
        if !crate::release::compare_versions(&self.version, &previous.version)?.is_gt() {
            return Err(invalid("WORKER_UPDATE_DOWNGRADE"));
        }
        if self.owner_approval.is_some() {
            let approval = self.owner_metadata(key_pin)?;
            if approval.updater.is_none() || previous.owner_approval.is_none() {
                return Err(invalid("WORKER_RELEASE_CHANNEL_MISMATCH"));
            }
            return Ok(());
        }
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| invalid("WORKER_DEV_SIGNATURE_INVALID"))?;
        let bytes = ReleaseBytes {
            public_key_pem: &self.public_key_pem,
            manifest: self.manifest.as_bytes(),
            signature: &signature,
            metadata: self.metadata.as_bytes(),
            linux_amd64: &[],
        };
        let signed_hash = if let Some(pins) = self.experimental_pins() {
            crate::release::verified_experimental_hashes(key_pin, &pins, &bytes)?[3]
        } else {
            crate::release::verified_binary_hash(key_pin, &self.pins(), &bytes)?
        };
        if signed_hash != self.binary_sha256 {
            return Err(invalid("WORKER_DEV_BINARY_CHANGED"));
        }
        Ok(())
    }

    fn verify(
        &self,
        key_pin: &str,
        binary: &[u8],
        previous: Option<&SignedRecord>,
    ) -> io::Result<()> {
        if hash(binary) != self.binary_sha256 || !binary.starts_with(b"\x7fELF") {
            return Err(invalid("WORKER_DEV_BINARY_CHANGED"));
        }
        if self.owner_approval.is_some() {
            let approval = self.owner_metadata(key_pin)?;
            approval.verify_binary(binary)?;
            match previous {
                None if approval.updater.is_none()
                    && self.version == "2.4.5"
                    && self.commit == GO_COMMIT
                    && self.binary_sha256 == GO_SHA =>
                {
                    return Ok(());
                }
                Some(previous) => return self.verify_inactive(key_pin, previous),
                None => return Err(invalid("WORKER_DEV_ROLLBACK_PIN_REQUIRED")),
            }
        }
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| invalid("WORKER_DEV_SIGNATURE_INVALID"))?;
        let bytes = ReleaseBytes {
            public_key_pem: &self.public_key_pem,
            manifest: self.manifest.as_bytes(),
            signature: &signature,
            metadata: self.metadata.as_bytes(),
            linux_amd64: binary,
        };
        match previous {
            None => {
                if self.experimental.is_some()
                    || self.version != "2.4.5"
                    || self.commit != GO_COMMIT
                    || self.binary_sha256 != GO_SHA
                {
                    return Err(invalid("WORKER_DEV_ROLLBACK_PIN_REQUIRED"));
                }
                verify_release_bytes(key_pin, &self.pins(), &bytes)
            }
            Some(previous) => {
                self.rust_slot()?;
                if self.experimental.is_some() {
                    return self.verify_inactive(key_pin, previous);
                }
                verify_linux_amd64(
                    &InstalledTrust {
                        release: previous.pins(),
                        public_key_sha256: key_pin,
                    },
                    &self.pins(),
                    &bytes,
                )
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
enum Selection {
    Go,
    Trial(String),
    Rust,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    #[serde(default)]
    experimental: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    owner_managed: bool,
    worker_id: String,
    config_sha256: String,
    public_key_sha256: String,
    key_pin: String,
    previous: SignedRecord,
    candidate: Option<SignedRecord>,
    // The last accepted Rust stays immutable while a newer trial is pending.
    // Absent on legacy 3.0.0 records; Selection::Rust then identifies candidate.
    #[serde(default)]
    accepted: Option<SignedRecord>,
    // Obsolete signed slot retained until verified cleanup. A crash after
    // removal is resumable because this slot is never selected.
    #[serde(default)]
    retired: Option<SignedRecord>,
    selection: Selection,
    trial_scope: Option<(std::path::PathBuf, u64, u64)>,
    #[serde(default)]
    trial_boot_id: Option<String>,
}

impl Installation {
    fn require_channel(&self, experimental: bool, owner_managed: bool) -> io::Result<()> {
        if self.experimental != experimental
            || self.owner_managed != owner_managed
            || (experimental && owner_managed)
            || self.previous.owner_approval.is_some() != owner_managed
            || self.previous.experimental.is_some()
            || [&self.candidate, &self.accepted, &self.retired]
                .into_iter()
                .flatten()
                .any(|release| {
                    release.experimental.is_some() != experimental
                        || release.owner_approval.is_some() != owner_managed
                })
        {
            return Err(invalid("WORKER_RELEASE_CHANNEL_MISMATCH"));
        }
        if owner_managed {
            for release in std::iter::once(&self.previous).chain(
                [&self.candidate, &self.accepted, &self.retired]
                    .into_iter()
                    .flatten(),
            ) {
                release.owner_metadata(&self.key_pin)?.bind_enrollment(
                    &self.worker_id,
                    &self.config_sha256,
                    &self.public_key_sha256,
                )?;
            }
        }
        Ok(())
    }

    fn accepted_rust(&self) -> Option<&SignedRecord> {
        self.accepted.as_ref().or_else(|| {
            if self.selection == Selection::Rust {
                self.candidate.as_ref()
            } else {
                None
            }
        })
    }

    fn selected_slot(&self) -> io::Result<String> {
        match self.selection {
            Selection::Go => Ok(PREVIOUS.into()),
            Selection::Trial(_) => self
                .candidate
                .as_ref()
                .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?
                .rust_slot(),
            Selection::Rust => self
                .accepted_rust()
                .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?
                .rust_slot(),
        }
    }

    fn fallback(&self) -> io::Result<(&SignedRecord, String)> {
        if let Some(accepted) = &self.accepted {
            Ok((accepted, accepted.rust_slot()?))
        } else {
            Ok((&self.previous, PREVIOUS.into()))
        }
    }

    fn remove_retired(&mut self, root: &Root) -> io::Result<()> {
        if let Some(retired) = &self.retired {
            let slot = retired.rust_slot()?;
            if exists(root, &slot)? {
                retired.verify(
                    &self.key_pin,
                    &root.read_release_executable(&slot)?,
                    Some(&self.previous),
                )?;
                root.remove_release_executable(&slot, &retired.binary_sha256)?;
            }
            self.retired = None;
        }
        Ok(())
    }

    fn finish_rollback(&mut self) {
        self.selection = if self.accepted.is_some() {
            Selection::Rust
        } else {
            Selection::Go
        };
        self.trial_scope = None;
        self.trial_boot_id = None;
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrialProof {
    trial: String,
    binary_sha256: String,
    receipt: ReceiptFields,
}

fn invalid(code: &'static str) -> io::Error {
    io::Error::other(code)
}

fn decode<T: serde::de::DeserializeOwned>(root: &Root, name: &str) -> io::Result<T> {
    serde_json::from_slice(&root.read_private(name, RECORD_LIMIT)?)
        .map_err(|_| invalid("WORKER_DEV_TRUST_INVALID"))
}

fn persist<T: Serialize>(root: &Root, name: &str, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid("WORKER_DEV_TRUST_INVALID"))?;
    if bytes.len() > RECORD_LIMIT {
        return Err(invalid("WORKER_DEV_TRUST_INVALID"));
    }
    root.write(Path::new(name), &bytes, false, &Cancellation::default())
}

fn exists(root: &Root, name: &str) -> io::Result<bool> {
    Ok(root.inspect_entry(Path::new(name))?.is_some())
}

fn read_record(root: &Root, snapshot: &LoadedState) -> io::Result<Installation> {
    read_record_for_recovery(root, snapshot, false, false)
}

fn read_record_for_recovery(
    root: &Root,
    snapshot: &LoadedState,
    recover_stage: bool,
    rollback_trial: bool,
) -> io::Result<Installation> {
    let record: Installation = decode(root, RECORD)?;
    record.require_channel(record.experimental, record.owner_managed)?;
    if record.worker_id != snapshot.worker_id()
        || record.config_sha256 != snapshot.config_hash()
        || record.public_key_sha256 != snapshot.public_key_hash()
    {
        return Err(invalid("WORKER_DEV_ENROLLMENT_CHANGED"));
    }
    record.previous.verify(
        &record.key_pin,
        &root.read_release_executable(PREVIOUS)?,
        None,
    )?;
    if let Some(candidate) = &record.candidate {
        let selected = match record.selection {
            Selection::Go => false,
            Selection::Rust => record.accepted_rust() == Some(candidate),
            Selection::Trial(_) => !rollback_trial,
        };
        if selected {
            candidate.verify(
                &record.key_pin,
                &root.read_release_executable(&candidate.rust_slot()?)?,
                Some(&record.previous),
            )?;
        } else {
            candidate.verify_inactive(&record.key_pin, &record.previous)?;
        }
    } else if record.selection != Selection::Go || (!recover_stage && exists(root, CANDIDATE)?) {
        return Err(invalid("WORKER_DEV_TRUST_INVALID"));
    }
    if let Some(accepted) = &record.accepted {
        let candidate = record
            .candidate
            .as_ref()
            .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?;
        accepted.verify(
            &record.key_pin,
            &root.read_release_executable(&accepted.rust_slot()?)?,
            Some(&record.previous),
        )?;
        candidate.require_updater_successor(accepted)?;
        let order = crate::release::compare_versions(&candidate.version, &accepted.version)?;
        if record.selection == Selection::Go
            || order.is_lt()
            || (order.is_eq()
                && (candidate != accepted || matches!(record.selection, Selection::Trial(_))))
        {
            return Err(invalid("WORKER_DEV_TRUST_INVALID"));
        }
    }
    if let Some(retired) = &record.retired {
        let candidate = record
            .candidate
            .as_ref()
            .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?;
        let slot = retired.rust_slot()?;
        if !crate::release::compare_versions(&retired.version, &candidate.version)?.is_lt()
            || record
                .accepted_rust()
                .is_some_and(|accepted| accepted.version == retired.version)
        {
            return Err(invalid("WORKER_DEV_TRUST_INVALID"));
        }
        if exists(root, &slot)? {
            retired.verify(
                &record.key_pin,
                &root.read_release_executable(&slot)?,
                Some(&record.previous),
            )?;
        }
    }
    if record.trial_scope.is_some() != record.trial_boot_id.is_some()
        || (!matches!(record.selection, Selection::Trial(_)) && record.trial_scope.is_some())
    {
        return Err(invalid("WORKER_DEV_TRUST_INVALID"));
    }
    Ok(record)
}

fn check_home(home: &Path, snapshot: &LoadedState, root: &Root) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    crate::private_state::validate_origin(&snapshot.config().server_url)?;
    if snapshot.config().tmux_created_by_worker
        || !snapshot.config().tmux_session.is_empty()
        || snapshot
            .config()
            .allowed_roots
            .as_ref()
            .is_none_or(|roots| {
                roots.is_empty()
                    || roots
                        .iter()
                        .any(|path| home.starts_with(path) || Path::new(path).starts_with(home))
            })
    {
        return Err(invalid("WORKER_DEV_INSTALL_SCOPE_REQUIRED"));
    }
    for name in [
        "release-version",
        "release-commit",
        "release-key-sha256",
        "release-manifest-sha256",
        "release-public-key.pem",
        "service-mode",
        "install-root",
        "bin-path",
        "local-dev-install",
        ".personal-update.lock",
        "worker.pid",
    ] {
        if exists(root, name)? {
            return Err(invalid("WORKER_DEV_INSTALL_CONFLICT"));
        }
    }
    Ok(())
}

fn bundle(
    path: &Path,
    pins: &ReleasePins<'_>,
    binary_pin: &str,
) -> io::Result<(SignedRecord, zeroize::Zeroizing<Vec<u8>>)> {
    let root = Root::open(path)?;
    let info = root.directory(Path::new("."))?.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err(invalid("WORKER_DEV_BUNDLE_UNSAFE"));
    }
    let text = |name, limit| -> io::Result<String> {
        String::from_utf8(root.read_private(name, limit)?.to_vec())
            .map_err(|_| invalid("WORKER_DEV_BUNDLE_INVALID"))
    };
    let binary = root.read_private("binary", MAX_RELEASE_ARTIFACT)?;
    let signed = SignedRecord {
        experimental: None,
        owner_approval: None,
        version: pins.version.into(),
        commit: pins.commit.into(),
        manifest_sha256: pins.manifest_sha256.into(),
        binary_sha256: binary_pin.into(),
        public_key_pem: text("public.pem", 16384)?,
        manifest: text("manifest", 4096)?,
        signature: STANDARD.encode(&*root.read_private("signature", 8192)?),
        metadata: text("metadata", 512)?,
    };
    Ok((signed, binary))
}

/// Owner approval comes from the protected OS-owner record, never the bundle.
fn owner_bundle(
    path: &Path,
    approval_ref: ApprovalRef,
    snapshot: &LoadedState,
) -> io::Result<(SignedRecord, zeroize::Zeroizing<Vec<u8>>)> {
    let approval = approval_ref.load()?;
    if approval.maintenance_origin.is_some() {
        return Err(invalid("WORKER_MAINTENANCE_APPROVAL_ROLE_MISMATCH"));
    }
    approval.bind_enrollment(
        snapshot.worker_id(),
        snapshot.config_hash(),
        snapshot.public_key_hash(),
    )?;
    let root = Root::open(path)?;
    let info = root.directory(Path::new("."))?.metadata()?;
    if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err(invalid("WORKER_DEV_BUNDLE_UNSAFE"));
    }
    let binary = root.read_private("binary", MAX_RELEASE_ARTIFACT)?;
    let manifest = String::from_utf8(root.read_private("manifest", 4096)?.to_vec())
        .map_err(|_| invalid("WORKER_DEV_BUNDLE_INVALID"))?;
    let metadata = String::from_utf8(root.read_private("metadata", 16384)?.to_vec())
        .map_err(|_| invalid("WORKER_DEV_BUNDLE_INVALID"))?;
    approval.verify_metadata(manifest.as_bytes(), metadata.as_bytes())?;
    approval.verify_binary(&binary)?;
    Ok((
        SignedRecord {
            experimental: None,
            owner_approval: Some(approval_ref),
            version: approval.version,
            commit: approval.commit,
            manifest_sha256: approval.manifest_sha256,
            binary_sha256: approval.binary_sha256,
            public_key_pem: String::new(),
            signature: String::new(),
            manifest,
            metadata,
        },
        binary,
    ))
}

/// Execute an already verified executable in a dedicated bounded scope.
fn probe_output(
    root: &Root,
    slot: &str,
    expected_hash: &str,
    argument: &str,
    scopes: &DelegatedScopes,
) -> io::Result<Vec<u8>> {
    let anchored = root
        .inspect_entry(Path::new(slot))?
        .ok_or_else(|| invalid("WORKER_DEV_BINARY_CHANGED"))?;
    let before = anchored.metadata()?;
    if hash(&root.read_release_executable(slot)?) != expected_hash {
        return Err(invalid("WORKER_DEV_BINARY_CHANGED"));
    }
    let mut scope = scopes.create()?;
    let mut command = Command::new(format!("/proc/self/fd/{}", anchored.as_raw_fd()));
    command
        .arg(argument)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    scope.attach(&mut command)?;
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    scope.kill()?;
    while !scope.drain()? {
        std::thread::sleep(Duration::from_millis(5));
    }
    // Kernel drain is confirmed, so wait and pipe EOF cannot depend on descendants.
    child.wait()?;
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| invalid("WORKER_DEV_RUNTIME_INVALID"))?
        .take(513)
        .read_to_end(&mut output)?;
    let named = root
        .inspect_entry(Path::new(slot))?
        .ok_or_else(|| invalid("WORKER_DEV_BINARY_CHANGED"))?
        .metadata()?;
    if !status.is_some_and(|status| status.success())
        || (before.dev(), before.ino()) != (named.dev(), named.ino())
        || hash(&root.read_release_executable(slot)?) != expected_hash
    {
        return Err(invalid("WORKER_DEV_RUNTIME_INVALID"));
    }
    Ok(output)
}

fn probe(
    root: &Root,
    slot: &str,
    expected: &SignedRecord,
    scopes: &DelegatedScopes,
) -> io::Result<()> {
    let canonical =
        expected.experimental.is_some() || (expected.owner_approval.is_some() && slot != PREVIOUS);
    let output = probe_output(
        root,
        slot,
        &expected.binary_sha256,
        if slot == PREVIOUS || canonical {
            "version"
        } else {
            "dev-version"
        },
        scopes,
    )?;
    if canonical {
        return crate::release::verify_runtime_output(&expected.pins(), &output, &output);
    }
    let identity = if slot == PREVIOUS {
        format!("worker_mcp 2.4.5 commit={GO_COMMIT} runtime=go1.26.10 linux/amd64\n")
    } else {
        format!("worker_mcp {} DEV linux/amd64\n", expected.version)
    };
    if output != identity.as_bytes() {
        return Err(invalid("WORKER_DEV_RUNTIME_INVALID"));
    }
    Ok(())
}

// Owner provisions the independently approved tools before an update.
// No tool download, replacement, or service management in this function.
fn qualify_experimental_tools(
    candidate: &SignedRecord,
    key_pin: &str,
    binary: &[u8],
    tools_dir: &Path,
    scopes: &DelegatedScopes,
) -> io::Result<()> {
    if !tools_dir.is_absolute() {
        return Err(invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"));
    }
    let tools = Root::open(tools_dir)?;
    let info = tools.directory(Path::new("."))?.metadata()?;
    if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err(invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"));
    }
    let helper = tools.read_release_executable("worker-maintenance")?;
    let updater = tools.read_release_executable("updater")?;
    let signature = STANDARD
        .decode(&candidate.signature)
        .map_err(|_| invalid("WORKER_DEV_SIGNATURE_INVALID"))?;
    let pins = candidate
        .experimental_pins()
        .ok_or_else(|| invalid("WORKER_RELEASE_CHANNEL_MISMATCH"))?;
    let bytes = ExperimentalBytes {
        worker: ReleaseBytes {
            public_key_pem: &candidate.public_key_pem,
            manifest: candidate.manifest.as_bytes(),
            signature: &signature,
            metadata: candidate.metadata.as_bytes(),
            linux_amd64: binary,
        },
        updater: &updater,
        maintenance: &helper,
    };
    crate::release::verify_experimental_bundle(key_pin, &pins, &bytes)?;
    if hash(binary) != candidate.binary_sha256 {
        return Err(invalid("WORKER_DEV_BINARY_CHANGED"));
    }
    let helper_hash = hash(&helper);
    let updater_hash = hash(&updater);
    let helper_identity = probe_output(
        &tools,
        "worker-maintenance",
        &helper_hash,
        "version",
        scopes,
    )?;
    let updater_identity =
        probe_output(&tools, "updater", &updater_hash, "release-version", scopes)?;
    // The staged Worker is checked by probe() after its exact signed bytes
    // are written; the helper is already byte-identical to those bytes.
    crate::release::verify_experimental_identities(
        &pins,
        &helper_identity,
        &updater_identity,
        &helper_identity,
    )
}

fn qualify_owner_tools(
    candidate: &SignedRecord,
    binary: &[u8],
    tools_dir: &Path,
    scopes: &DelegatedScopes,
) -> io::Result<()> {
    let approval = candidate.owner_metadata("")?;
    let updater_pin = approval
        .updater
        .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
    let tools = Root::open(tools_dir)?;
    let info = tools.directory(Path::new("."))?.metadata()?;
    if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err(invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"));
    }
    let helper = tools.read_release_executable("worker-maintenance")?;
    let updater = tools.read_release_executable("updater")?;
    if helper.as_slice() != binary
        || hash(&updater) != updater_pin.binary_sha256
        || !updater.starts_with(b"\x7fELF")
    {
        return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
    }
    let helper_identity = probe_output(
        &tools,
        "worker-maintenance",
        &candidate.binary_sha256,
        "version",
        scopes,
    )?;
    let updater_identity = probe_output(
        &tools,
        "updater",
        &updater_pin.binary_sha256,
        "release-version",
        scopes,
    )?;
    crate::release::verify_experimental_identities(
        &ExperimentalPins {
            worker: candidate.pins(),
            updater_version: &updater_pin.version,
            updater_commit: &updater_pin.commit,
        },
        &helper_identity,
        &updater_identity,
        &helper_identity,
    )
}

fn token() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| invalid("WORKER_RANDOM_UNAVAILABLE"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn maintenance(args: &[std::ffi::OsString]) -> io::Result<()> {
    let operation = args
        .first()
        .and_then(|value| value.to_str())
        .ok_or_else(|| invalid("CLI_ARGUMENT_INVALID"))?;
    // Experimental uses the same transaction engine but never adopts DEV trust.
    let experimental = operation.starts_with("experimental-");
    let owner_managed = operation.starts_with("owner-managed-");
    let mapped;
    let operation = if let Some(suffix) = operation
        .strip_prefix("experimental-")
        .or_else(|| operation.strip_prefix("owner-managed-"))
    {
        crate::release::build_identity()?;
        mapped = format!("dev-{suffix}");
        mapped.as_str()
    } else {
        operation
    };
    let recover_install = operation == "dev-recover-install";
    let recover_stage = operation == "dev-recover-stage";
    let recover_trial = operation == "dev-recover-trial";
    let uninstall = operation == "dev-uninstall";
    let unit = operation == "dev-unit";
    let initial = operation == "dev-install" || recover_install;
    let update = operation == "dev-update" || recover_stage;
    let selection_only = matches!(operation, "dev-rollback" | "dev-accept" | "dev-selected")
        || recover_trial
        || uninstall
        || unit;
    if (initial && args.len() != if owner_managed { 5 } else { 8 })
        || (update
            && args.len()
                != if owner_managed {
                    6
                } else if experimental {
                    10
                } else {
                    7
                })
        || (selection_only && args.len() != 2)
        || !(initial || update || selection_only)
    {
        return Err(invalid("CLI_ARGUMENT_INVALID"));
    }
    let home = Path::new(&args[1]);
    let scopes = DelegatedScopes::current(1)?;
    // Existing lock required: do not create one on an unknown installation.
    let root = Root::open(home)?;
    if !exists(&root, ".worker-log-owner.lock")? {
        return Err(invalid("WORKER_DEV_OWNER_REQUIRED"));
    }
    let mut lifecycle = NativeLifecycle::acquire(home)?;
    lifecycle.revalidate()?;
    crate::native_recovery::require_clear(&lifecycle)?;
    let root = lifecycle.maintenance_root();
    check_home(home, lifecycle.snapshot(), root)?;
    if !recover_trial && exists(root, "connection-receipt.json")? {
        return Err(invalid("WORKER_DEV_OWNER_RUNNING"));
    }
    if uninstall {
        return uninstall_slots(&mut lifecycle, &scopes, experimental, owner_managed);
    }
    if exists(root, UNINSTALLED)? {
        return Err(invalid("WORKER_DEV_UNINSTALLED"));
    }
    let arg = |index: usize| {
        args[index]
            .to_str()
            .ok_or_else(|| invalid("CLI_ARGUMENT_INVALID"))
    };
    let mut record = if initial {
        for name in [RECORD, PREVIOUS, CANDIDATE, PROOF] {
            if exists(root, name)? && !(recover_install && name == PREVIOUS) {
                return Err(invalid("WORKER_DEV_INSTALL_EXISTING"));
            }
        }
        let (previous, binary, key_pin) = if owner_managed {
            let (previous, binary) = owner_bundle(
                Path::new(&args[2]),
                ApprovalRef {
                    path: Path::new(&args[3]).into(),
                    sha256: arg(4)?.into(),
                },
                lifecycle.snapshot(),
            )?;
            (previous, binary, "")
        } else {
            let pins = ReleasePins {
                version: arg(3)?,
                commit: arg(4)?,
                manifest_sha256: arg(5)?,
            };
            let (previous, binary) = bundle(Path::new(&args[2]), &pins, arg(6)?)?;
            (previous, binary, arg(7)?)
        };
        previous.verify(key_pin, &binary, None)?;
        if recover_install {
            previous.verify(key_pin, &root.read_release_executable(PREVIOUS)?, None)?;
        } else {
            root.write_release_executable(PREVIOUS, &binary, &Cancellation::default())?;
        }
        probe(root, PREVIOUS, &previous, &scopes)?;
        Installation {
            experimental,
            owner_managed,
            worker_id: lifecycle.snapshot().worker_id().into(),
            config_sha256: lifecycle.snapshot().config_hash().into(),
            public_key_sha256: lifecycle.snapshot().public_key_hash().into(),
            key_pin: key_pin.into(),
            previous,
            candidate: None,
            accepted: None,
            retired: None,
            selection: Selection::Go,
            trial_scope: None,
            trial_boot_id: None,
        }
    } else {
        read_record_for_recovery(
            root,
            lifecycle.snapshot(),
            recover_stage,
            recover_trial || operation == "dev-rollback",
        )?
    };
    record.require_channel(experimental, owner_managed)?;
    if unit {
        if record.selection != Selection::Rust {
            return Err(invalid("WORKER_DEV_UPDATE_STATE"));
        }
        crate::native_recovery::validate_dev_scope()?;
        let home_text = home
            .to_str()
            .ok_or_else(|| invalid("WORKER_DEV_UNIT_PATH_INVALID"))?;
        // Unit directives are not shell syntax; reject escaping/specifiers and
        // all whitespace rather than accepting arbitrary systemd syntax.
        if !home.is_absolute()
            || !home_text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        {
            return Err(invalid("WORKER_DEV_UNIT_PATH_INVALID"));
        }
        lifecycle.revalidate()?;
        let origin = &lifecycle.snapshot().config().server_url;
        crate::private_state::validate_origin(origin)?;
        let selected_slot = record.selected_slot()?;
        print!(
            "[Unit]\nDescription=Rust Worker isolated DEV\n[Service]\nType=exec\nUser=rust-worker-dev\nGroup=rust-worker-dev\nSlice=rust-worker-dev.slice\nDelegate=yes\nDelegateSubgroup=controller\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\nIPAddressDeny=any\nIPAddressAllow=localhost\nKillMode=mixed\nRestart=no\nTimeoutStopSec=12s\nExecStart={home_text}/{selected_slot} run {home_text} {origin}\n[Install]\nWantedBy=multi-user.target\n"
        );
        return Ok(());
    }
    if update {
        if matches!(record.selection, Selection::Trial(_)) {
            return Err(invalid("WORKER_DEV_UPDATE_STATE"));
        }
        let (mut candidate, binary) = if owner_managed {
            owner_bundle(
                Path::new(&args[2]),
                ApprovalRef {
                    path: Path::new(&args[3]).into(),
                    sha256: arg(4)?.into(),
                },
                lifecycle.snapshot(),
            )?
        } else {
            let pins = ReleasePins {
                version: arg(3)?,
                commit: arg(4)?,
                manifest_sha256: arg(5)?,
            };
            bundle(Path::new(&args[2]), &pins, arg(6)?)?
        };
        if experimental {
            candidate.experimental = Some(ExperimentalIdentity {
                updater_version: arg(7)?.into(),
                updater_commit: arg(8)?.into(),
            });
            // Verify version floor and retained artifact pins before probing any tool.
        }
        let accepted = record.accepted_rust().cloned();
        let floor = accepted.as_ref().unwrap_or(&record.previous);
        if crate::release::compare_versions(&candidate.version, &floor.version)?.is_eq() {
            return Err(invalid("WORKER_DEV_UPDATE_STATE"));
        }
        candidate.verify(&record.key_pin, &binary, Some(floor))?;
        let slot = candidate.rust_slot()?;
        let retained = record.candidate.as_ref();
        if let Some(retained) = retained {
            candidate.require_updater_successor(retained)?;
            let order = crate::release::compare_versions(&candidate.version, &retained.version)?;
            if order.is_lt() || (order.is_eq() && retained != &candidate) {
                return Err(invalid("WORKER_DEV_CANDIDATE_CHANGED"));
            }
        }
        if experimental || owner_managed {
            let tools_dir = Path::new(&args[if owner_managed { 5 } else { 9 }]);
            let canonical = std::fs::canonicalize(tools_dir)?;
            if canonical != tools_dir
                || !tools_dir.is_absolute()
                || canonical.starts_with(home)
                || home.starts_with(&canonical)
            {
                return Err(invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"));
            }
            let roots = lifecycle
                .snapshot()
                .config()
                .allowed_roots
                .as_ref()
                .ok_or_else(|| invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"))?;
            for allowed in roots {
                let allowed = std::fs::canonicalize(allowed)?;
                if allowed.starts_with(&canonical) || canonical.starts_with(&allowed) {
                    return Err(invalid("WORKER_EXPERIMENTAL_TOOLS_INVALID"));
                }
            }
            if owner_managed {
                qualify_owner_tools(&candidate, &binary, tools_dir, &scopes)?;
            } else {
                qualify_experimental_tools(
                    &candidate,
                    &record.key_pin,
                    &binary,
                    tools_dir,
                    &scopes,
                )?;
            }
        }
        // An inactive damaged file is evidence, not an executable to adopt
        // or overwrite. A missing exact retained slot may be restaged.
        if let Some(retained) = retained {
            let retained_slot = retained.rust_slot()?;
            if retained != &candidate && exists(root, &retained_slot)? {
                retained.verify(
                    &record.key_pin,
                    &root.read_release_executable(&retained_slot)?,
                    Some(&record.previous),
                )?;
            }
        }
        if recover_stage {
            if retained == Some(&candidate) {
                return Err(invalid("WORKER_DEV_UPDATE_STATE"));
            }
            candidate.verify(
                &record.key_pin,
                &root.read_release_executable(&slot)?,
                Some(floor),
            )?;
        } else if retained != Some(&candidate) || !exists(root, &slot)? {
            root.write_release_executable(&slot, &binary, &Cancellation::default())?;
        }
        probe(root, &slot, &candidate, &scopes)?;
        if retained != Some(&candidate) {
            let obsolete = retained
                .filter(|old| Some(*old) != accepted.as_ref())
                .cloned();
            record.remove_retired(root)?;
            record.retired = obsolete;
        }
        record.accepted = accepted;
        record.candidate = Some(candidate);
        if !recover_stage {
            record.selection = Selection::Trial(token()?);
            // Staging does not assign runtime ownership to the updater service.
            record.trial_scope = None;
            record.trial_boot_id = None;
        }
    } else if recover_trial {
        if !matches!(record.selection, Selection::Trial(_)) {
            return Err(invalid("WORKER_DEV_RECOVERY_SCOPE_REQUIRED"));
        }
        check_trial_scope(&record)?;
        if exists(root, "connection-receipt.json")? {
            let receipt: ReceiptFields = decode(root, "connection-receipt.json")?;
            if record.trial_scope.is_none()
                || receipt.pid <= 1
                || receipt.worker_id != record.worker_id
                || receipt.config_sha256 != record.config_sha256
                || crate::receipt::utc_key(&receipt.received_at).is_err()
                || crate::receipt::utc_key(&receipt.server_time).is_err()
            {
                return Err(invalid("WORKER_DEV_RECEIPT_REQUIRED"));
            }
            // Refuse a live or reused PID, including one outside our service.
            match std::fs::symlink_metadata(format!("/proc/{}", receipt.pid)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(invalid("WORKER_DEV_OWNER_RUNNING")),
            }
        }
        let (fallback, slot) = record.fallback()?;
        probe(root, &slot, fallback, &scopes)?;
        check_trial_scope(&record)?;
        root.remove_private(PROOF, RECORD_LIMIT)?;
        root.remove_private("connection-receipt.json", 4096)?;
        record.finish_rollback();
    } else if operation == "dev-rollback" {
        if !matches!(record.selection, Selection::Trial(_)) {
            return Err(invalid("WORKER_DEV_ROLLBACK_FORBIDDEN"));
        }
        check_trial_scope(&record)?;
        let (fallback, slot) = record.fallback()?;
        probe(root, &slot, fallback, &scopes)?;
        record.finish_rollback();
    } else if operation == "dev-accept" {
        let Selection::Trial(trial) = &record.selection else {
            return Err(invalid("WORKER_DEV_UPDATE_STATE"));
        };
        check_trial_scope(&record)?;
        if record.trial_scope.is_none() || !exists(root, PROOF)? {
            return Err(invalid("WORKER_DEV_RECEIPT_REQUIRED"));
        }
        let proof: TrialProof = decode(root, PROOF)?;
        let candidate = record
            .candidate
            .as_ref()
            .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?;
        if record.trial_scope.is_none()
            || proof.trial != *trial
            || proof.binary_sha256 != candidate.binary_sha256
            || proof.receipt.worker_id != record.worker_id
            || proof.receipt.config_sha256 != record.config_sha256
            || proof.receipt.pid <= 1
            || crate::receipt::utc_key(&proof.receipt.received_at).is_err()
            || crate::receipt::utc_key(&proof.receipt.server_time).is_err()
        {
            return Err(invalid("WORKER_DEV_RECEIPT_REQUIRED"));
        }
        let promoted = candidate.clone();
        let obsolete = record.accepted.clone();
        record.remove_retired(root)?;
        record.retired = obsolete;
        record.accepted = Some(promoted);
        record.selection = Selection::Rust;
        record.trial_scope = None;
        record.trial_boot_id = None;
    }
    lifecycle.revalidate()?;
    scopes.check()?;
    let root = lifecycle.maintenance_root();
    if operation != "dev-selected" {
        persist(root, RECORD, &record)?;
        let observed = read_record(root, lifecycle.snapshot())?;
        if observed.selection != record.selection {
            return Err(invalid("WORKER_DEV_OUTCOME_UNKNOWN"));
        }
    }
    println!("{}", home.join(record.selected_slot()?).display());
    Ok(())
}

/// Remove only verified installed slots. Preserve enrollment, logs, lock and
/// durable trust. The tombstone is written first, so interrupted uninstall
/// cannot silently turn into an unsigned first install.
fn uninstall_slots(
    lifecycle: &mut NativeLifecycle,
    scopes: &DelegatedScopes,
    experimental: bool,
    owner_managed: bool,
) -> io::Result<()> {
    let root = lifecycle.maintenance_root();
    let record_bytes = root.read_private(RECORD, RECORD_LIMIT)?;
    let record_hash = hash(&record_bytes);
    let record: Installation =
        serde_json::from_slice(&record_bytes).map_err(|_| invalid("WORKER_DEV_TRUST_INVALID"))?;
    record.require_channel(experimental, owner_managed)?;
    if record.worker_id != lifecycle.snapshot().worker_id()
        || record.config_sha256 != lifecycle.snapshot().config_hash()
        || record.public_key_sha256 != lifecycle.snapshot().public_key_hash()
        || matches!(record.selection, Selection::Trial(_))
        || record.trial_scope.is_some()
        || record.trial_boot_id.is_some()
    {
        return Err(invalid("WORKER_DEV_UNINSTALL_STATE"));
    }
    if exists(root, UNINSTALLED)? {
        let pinned: String = decode(root, UNINSTALLED)?;
        if pinned != record_hash {
            return Err(invalid("WORKER_DEV_TRUST_INVALID"));
        }
    } else {
        read_record(root, lifecycle.snapshot())?;
        scopes.recovery_identity()?;
        persist(root, UNINSTALLED, &record_hash)?;
    }
    if exists(root, PREVIOUS)? {
        record.previous.verify(
            &record.key_pin,
            &root.read_release_executable(PREVIOUS)?,
            None,
        )?;
    }
    for candidate in [&record.candidate, &record.accepted, &record.retired]
        .into_iter()
        .flatten()
    {
        let slot = candidate.rust_slot()?;
        if exists(root, &slot)? {
            candidate.verify(
                &record.key_pin,
                &root.read_release_executable(&slot)?,
                Some(&record.previous),
            )?;
        }
    }
    lifecycle.revalidate()?;
    scopes.recovery_identity()?;
    let root = lifecycle.maintenance_root();
    if hash(&root.read_private(RECORD, RECORD_LIMIT)?) != record_hash {
        return Err(invalid("WORKER_DEV_TRUST_INVALID"));
    }
    root.remove_release_executable(PREVIOUS, &record.previous.binary_sha256)?;
    for candidate in [&record.candidate, &record.accepted, &record.retired]
        .into_iter()
        .flatten()
    {
        root.remove_release_executable(&candidate.rust_slot()?, &candidate.binary_sha256)?;
    }
    root.remove_private(PROOF, RECORD_LIMIT)?;
    println!("WORKER_DEV_UNINSTALLED");
    Ok(())
}

fn check_trial_scope(record: &Installation) -> io::Result<()> {
    match (&record.trial_scope, &record.trial_boot_id) {
        (Some(scope), Some(boot)) => crate::native_recovery::require_retired_scope(scope, boot),
        (None, None) => Ok(()),
        _ => Err(invalid("WORKER_DEV_RECOVERY_SCOPE_REQUIRED")),
    }
}

/// Compatibility startup is a separate owner-approved executable, not a
/// way to bypass a recorded native installation or its recovery state.
pub(crate) fn require_no_dev_installation(root: &Root) -> io::Result<()> {
    for name in [RECORD, PREVIOUS, CANDIDATE, PROOF, UNINSTALLED] {
        if exists(root, name)? {
            return Err(invalid("WORKER_DEV_INSTALL_CONFLICT"));
        }
    }
    Ok(())
}

/// A native installed daemon can only start from its selected, verified slot.
/// A partial install with no trust record is not silently treated as uninstalled.
pub(crate) fn startup(
    home: &Path,
    lifecycle: &NativeLifecycle,
    require_installed: bool,
) -> io::Result<Option<String>> {
    let root = lifecycle.maintenance_root();
    if exists(root, UNINSTALLED)? {
        return Err(invalid("WORKER_DEV_UNINSTALLED"));
    }
    if !exists(root, RECORD)? {
        if exists(root, PREVIOUS)? || exists(root, CANDIDATE)? || exists(root, PROOF)? {
            return Err(invalid("WORKER_DEV_INSTALL_INCOMPLETE"));
        }
        if require_installed {
            return Err(invalid("WORKER_DEV_INSTALL_REQUIRED"));
        }
        return Ok(None);
    }
    check_home(home, lifecycle.snapshot(), root)?;
    let mut record = read_record(root, lifecycle.snapshot())?;
    if record.selection == Selection::Go {
        return Err(invalid("WORKER_DEV_BINARY_NOT_SELECTED"));
    }
    let slot = record.selected_slot()?;
    if record.experimental || record.owner_managed {
        if !require_installed {
            return Err(invalid("WORKER_RELEASE_CHANNEL_MISMATCH"));
        }
        let selected = match record.selection {
            Selection::Trial(_) => record.candidate.as_ref(),
            Selection::Rust => record.accepted_rust(),
            Selection::Go => None,
        }
        .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?;
        let identity = crate::release::version_output()?;
        crate::release::verify_runtime_output(
            &selected.pins(),
            identity.as_bytes(),
            identity.as_bytes(),
        )?;
    }
    let named = root
        .inspect_entry(Path::new(&slot))?
        .ok_or_else(|| invalid("WORKER_DEV_BINARY_CHANGED"))?
        .metadata()?;
    let running = std::fs::metadata("/proc/self/exe")?;
    if (named.dev(), named.ino()) != (running.dev(), running.ino()) {
        return Err(invalid("WORKER_DEV_BINARY_NOT_SELECTED"));
    }
    Ok(match record.selection.clone() {
        Selection::Trial(trial) => {
            if exists(root, "connection-receipt.json")? {
                return Err(invalid("WORKER_DEV_RECOVERY_SCOPE_REQUIRED"));
            }
            // Bind the first actual start, not the service that staged it.
            let scope = crate::native_recovery::dev_scope()?;
            let boot = crate::native_recovery::boot_id()?;
            if record.trial_scope.is_none() {
                record.trial_scope = Some(scope);
                record.trial_boot_id = Some(boot);
                persist(root, RECORD, &record)?;
                read_record(root, lifecycle.snapshot())?;
            } else if record.trial_scope.as_ref() != Some(&scope)
                || record.trial_boot_id.as_ref() != Some(&boot)
            {
                return Err(invalid("WORKER_DEV_RECOVERY_SCOPE_REQUIRED"));
            }
            // A new start invalidates evidence from an earlier stopped run.
            root.remove_private(PROOF, RECORD_LIMIT)?;
            Some(trial)
        }
        _ => None,
    })
}

pub(crate) fn record_ack(
    lifecycle: &NativeLifecycle,
    trial: &str,
    receipt: ReceiptFields,
) -> io::Result<()> {
    let root = lifecycle.maintenance_root();
    let record = read_record(root, lifecycle.snapshot())?;
    if record.selection != Selection::Trial(trial.into())
        || record.trial_scope.as_ref() != Some(&crate::native_recovery::dev_scope()?)
        || record.trial_boot_id.as_ref() != Some(&crate::native_recovery::boot_id()?)
    {
        return Err(invalid("WORKER_DEV_UPDATE_STATE"));
    }
    let candidate = record
        .candidate
        .ok_or_else(|| invalid("WORKER_DEV_TRUST_INVALID"))?;
    persist(
        root,
        PROOF,
        &TrialProof {
            trial: trial.into(),
            binary_sha256: candidate.binary_sha256,
            receipt,
        },
    )
}

#[cfg(test)]
mod inactive_release_tests {
    use super::*;

    #[test]
    fn inactive_candidate_requires_authenticated_pin_without_executable() {
        // Reuse the pre-existing signed fixture; no signing in this test.
        let fixture = SignedRecord {
            experimental: None,
            owner_approval: None,
            version: "3.0.0".into(),
            commit: DEV_COMMIT.into(),
            manifest_sha256: include_str!("../tests/fixtures/offline-release/manifest.sha256")
                .trim()
                .into(),
            binary_sha256: hash(include_bytes!(
                "../tests/fixtures/offline-release/artifact.txt"
            )),
            public_key_pem: include_str!("../tests/fixtures/offline-release/public.pem").into(),
            manifest: include_str!("../tests/fixtures/offline-release/manifest.txt").into(),
            signature: STANDARD.encode(include_bytes!(
                "../tests/fixtures/offline-release/signature.bin"
            )),
            metadata: include_str!("../tests/fixtures/offline-release/metadata.txt").into(),
        };
        let mut previous = fixture.clone();
        previous.version = "2.4.5".into();
        let pin = include_str!("../tests/fixtures/offline-release/key.sha256").trim();
        assert!(fixture.verify_inactive(pin, &previous).is_ok());
        assert!(fixture.verify(pin, b"", Some(&previous)).is_err());
        let mut damaged_record = fixture.clone();
        damaged_record.binary_sha256 = "0".repeat(64);
        assert!(damaged_record.verify_inactive(pin, &previous).is_err());
        damaged_record = fixture.clone();
        damaged_record.signature = STANDARD.encode([0; 256]);
        assert!(damaged_record.verify_inactive(pin, &previous).is_err());
        previous.version = "3.0.0".into();
        assert!(fixture.verify_inactive(pin, &previous).is_err());

        // The same fixture cannot be relabeled as an Experimental release.
        let mut relabeled = fixture.clone();
        relabeled.experimental = Some(ExperimentalIdentity {
            updater_version: "0.1.0".into(),
            updater_commit: "a".repeat(40),
        });
        assert!(relabeled.rust_slot().is_err());
        let mut record = Installation {
            experimental: false,
            owner_managed: false,
            worker_id: String::new(),
            config_sha256: String::new(),
            public_key_sha256: String::new(),
            key_pin: pin.into(),
            previous,
            candidate: Some(fixture),
            accepted: None,
            retired: None,
            selection: Selection::Go,
            trial_scope: None,
            trial_boot_id: None,
        };
        assert!(record.require_channel(false, false).is_ok());
        assert!(record.require_channel(true, false).is_err());
        assert!(record.require_channel(false, true).is_err());
        record.experimental = true;
        assert!(record.require_channel(true, false).is_err());
    }

    #[test]
    fn experimental_updater_version_cannot_be_reused_or_downgraded() {
        // Exercise the post-authentication ordering predicate only.
        let previous = SignedRecord {
            owner_approval: None,
            experimental: Some(ExperimentalIdentity {
                updater_version: "0.1.0".into(),
                updater_commit: "a".repeat(40),
            }),
            version: "3.0.0".into(),
            commit: "b".repeat(40),
            manifest_sha256: String::new(),
            binary_sha256: String::new(),
            public_key_pem: String::new(),
            manifest: "metadata\nold-updater-hash\n".into(),
            signature: String::new(),
            metadata: String::new(),
        };
        let mut next = previous.clone();
        next.version = "3.0.1".into();
        assert!(next.require_updater_successor(&previous).is_ok());
        next.manifest = "metadata\nchanged-updater-hash\n".into();
        assert!(next.require_updater_successor(&previous).is_err());
        next.experimental.as_mut().unwrap().updater_version = "0.0.9".into();
        assert!(next.require_updater_successor(&previous).is_err());
        next.experimental.as_mut().unwrap().updater_version = "0.1.1".into();
        assert!(next.require_updater_successor(&previous).is_ok());
    }
}
