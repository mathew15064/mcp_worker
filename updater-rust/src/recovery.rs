//! Local transaction core. The first integration is a private disposable
//! installation. Real installations require an independently reviewed adapter.
use std::fs::{self, File};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use ring::digest;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::config::installed_trust;
use crate::journal::{Journal, Phase};
use crate::lifecycle::{Lifecycle, verify_version};
use crate::release::{ReleasePin, VerifiedArtifact, valid_hex};
use crate::staging::{MAX_ARTIFACT_BYTES, copy_verified};

const RECORDS: [&str; 7] = [
    "release-version", "release-commit", "release-manifest-sha256",
    "release-key-sha256", "release-public-key.pem", "config.json", "state.json",
];
const RECORD_LIMIT: u64 = 16 * 1024;
#[cfg(windows)]
const BINARIES: [&str; 3] = ["worker.exe", "previous.exe", "candidate.exe"];
#[cfg(not(windows))]
const BINARIES: [&str; 3] = ["worker", "previous", "candidate"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    transaction_id: String,
    previous: ReleasePin,
    target: ReleasePin,
    previous_sha256: String,
    target_sha256: String,
    fingerprint: String,
    record_hashes: Vec<String>,
    platform: String,
    lifecycle_binding: String,
}

/// Diagnostic classification only; none of these values grants acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustState {
    Previous,
    Target,
    Partial,
    Unexpected,
}

/// A native OS file lock is held for all operations on this directory. The
/// lock file persists after process death; the OS releases the lock itself.
pub struct Transaction {
    root: PathBuf,
    _lock: File,
    #[cfg(unix)]
    root_identity: (u64, u64),
    #[cfg(windows)]
    pinned: Vec<File>,
}

impl Transaction {
    #[cfg(unix)]
    pub fn open(root: &Path) -> io::Result<Self> {

        use std::os::unix::fs::OpenOptionsExt;
        let root_identity = fixture_root_identity(root)?;
        let lock = OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW)
            .open(root.join("update.lock"))?;
        verify_metadata(&lock.metadata()?)?;
        lock.try_lock().map_err(io::Error::other)?;
        let transaction = Self { root: root.to_owned(), _lock: lock, root_identity };
        transaction.require_locked_root()?;
        Ok(transaction)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn open(root: &Path) -> io::Result<Self> {
        let pinned = crate::lifecycle::windows::pin_root(root)?;
        let lock = crate::lifecycle::windows::open_lock(root, true)?;
        lock.try_lock().map_err(io::Error::other)?;
        let transaction = Self { root: root.to_owned(), _lock: lock, pinned };
        transaction.require_locked_root()?;
        Ok(transaction)
    }

    #[cfg(not(any(unix, all(windows, target_arch = "x86_64"))))]
    pub fn open(_root: &Path) -> io::Result<Self> {

        Err(io::Error::new(ErrorKind::Unsupported, "native ACL-bound installation not qualified"))
    }

    /// The approved old binary hash is supplied independently by the local
    /// installation adapter. Never learn the recovery pin from unknown bytes.
    pub fn prepare(
        &self,
        artifact: &VerifiedArtifact,
        staged: NamedTempFile,
        previous_sha256: &str,
        transaction_id: &str,
        platform: &str,
        lifecycle: &mut impl Lifecycle,
    ) -> io::Result<()> {

        self.require_locked_root()?;
        if platform != native_platform()? || !valid_hex(transaction_id, 32) || !valid_hex(previous_sha256, 64)
            || artifact.filename() != platform_artifact(platform)?
        {
            return Err(invalid("invalid recovery binding"));
        }
        for name in ["recovery.json", "journal.json", BINARIES[1], BINARIES[2]] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) => return Err(invalid("existing recovery evidence")),
                Err(error) => return Err(error),
            }
        }
        self.validate_trust(artifact.previous(), artifact.fingerprint())?;
        let record = Recovery {
            transaction_id: transaction_id.to_owned(),
            previous: artifact.previous().clone(),
            target: artifact.release().clone(),
            previous_sha256: previous_sha256.to_owned(),
            target_sha256: artifact.sha256().to_owned(),
            fingerprint: artifact.fingerprint().to_owned(),
            record_hashes: self.record_hashes()?,
            platform: platform.to_owned(),
            lifecycle_binding: lifecycle.binding(),
        };
        let live = self.root.join(BINARIES[0]);
        self.require_hash(&live, previous_sha256)?;
        lifecycle.require_idle(&live)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&live)?.permissions().mode() & 0o7777 != 0o700 {
                return Err(invalid("fixture executable must have mode 0700"));
            }
        }
        // Both recovery copies are placed on the installation filesystem and
        // made durable before the phase record can arm a mutation.
        self.copy_binary(&live, BINARIES[1], previous_sha256, false)?;
        // Close the staging file before reopening it with restrictive sharing
        // on Windows. TempPath still removes only this staging file on drop.
        #[cfg(windows)]
        let staged = staged.into_temp_path();
        #[cfg(windows)]
        self.copy_binary(staged.as_ref(), BINARIES[2], artifact.sha256(), false)?;
        #[cfg(not(windows))]
        self.copy_binary(staged.path(), BINARIES[2], artifact.sha256(), false)?;
        verify_version(&live, &record.previous, platform)?;
        verify_version(&self.root.join(BINARIES[2]), &record.target, platform)?;
        self.require_hash(&live, previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]), artifact.sha256())?;
        self.require_unchanged(&record)?;
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid("recovery record exceeds bound"));
        }
        let mut file = NamedTempFile::new_in(&self.root)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        #[cfg(windows)]
        crate::lifecycle::windows::private_acl(file.as_file(), false)?;
        file.persist_noclobber(self.root.join("recovery.json")).map_err(|error| error.error)?;
        sync_directory(&self.root)?;
        Journal { transaction_id: record.transaction_id, target: record.target, phase: Phase::Staged,
            recovery_sha256: Some(crate::release::sha256(&bytes)) }
            .create(&self.root.join("journal.json"))
    }

    /// Leave a healthy candidate in Verifying, not Accepted. Gateway proof and
    /// final trust-record commit belong to the next batch.
    pub fn apply(&self, lifecycle: &mut impl Lifecycle) -> io::Result<()> {

        let (record, mut journal) = self.load()?;
        if lifecycle.binding() != record.lifecycle_binding || journal.phase != Phase::Staged {
            return Err(invalid("transaction not staged"));
        }
        let live = self.root.join(BINARIES[0]);
        self.require_unchanged(&record)?;
        self.require_hash(&live, &record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[1]), &record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]), &record.target_sha256)?;
        lifecycle.require_idle(&live)?;
        journal.advance(&self.root.join("journal.json"), Phase::Applying)?;
        let result = (|| {
            lifecycle.stop(&live)?;
            self.require_unchanged(&record)?;
            self.require_hash(&live, &record.previous_sha256)?;
            self.copy_binary(&self.root.join(BINARIES[2]), BINARIES[0], &record.target_sha256, true)?;
            lifecycle.start(&live)?;
            lifecycle.require_running(&live)?;
            self.require_hash(&live, &record.target_sha256)?;
            verify_version(&live, &record.target, &record.platform)?;
            self.require_unchanged(&record)?;
            journal.advance(&self.root.join("journal.json"), Phase::Verifying)
        })();
        if let Err(error) = result {
            self.recover(lifecycle).map_err(|recovery| io::Error::other(format!("update failed; recovery unresolved: {recovery}")))?;
            return Err(error);
        }
        Ok(())
    }

    /// Check local acceptance prerequisites against independently verified
    /// release evidence. This is not Gateway acknowledgement or permission to
    /// commit trust. The existing journal and trust records remain unchanged.
    pub fn validate_local_acceptance(
        &self,
        transaction_id: &str,
        artifact: &VerifiedArtifact,
        lifecycle: &mut impl Lifecycle,
    ) -> io::Result<()> {

        let (record, journal) = self.load()?;
        if journal.phase != Phase::Verifying || record.transaction_id != transaction_id
            || lifecycle.binding() != record.lifecycle_binding
            || artifact.previous() != &record.previous || artifact.release() != &record.target
            || artifact.sha256() != record.target_sha256 || artifact.fingerprint() != record.fingerprint
            || artifact.filename() != platform_artifact(&record.platform)?
        {
            return Err(invalid("local acceptance evidence differs"));
        }
        self.require_unchanged(&record)?;
        let live = self.root.join(BINARIES[0]);
        self.require_hash(&live, &record.target_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]), &record.target_sha256)?;
        self.require_hash(&self.root.join(BINARIES[1]), &record.previous_sha256)?;
        lifecycle.require_running(&live)?;
        verify_version(&live, &record.target, &record.platform)?;
        self.require_hash(&live, &record.target_sha256)?;
        self.require_unchanged(&record)?;
        if Journal::load(&self.root.join("journal.json"))? != journal {
            return Err(invalid("journal changed during local verification"));
        }
        Ok(())
    }

    /// Inspect only a fully validated, locked local fixture transaction.
    pub fn status(&self) -> io::Result<Journal> {
        let (record, journal) = self.load()?;
        self.require_unchanged(&record)?;
        Ok(journal)
    }

    /// Classify exact local trust bytes under the existing transaction lock.
    /// Target bytes are diagnostic expectations, not authorization to write.
    pub fn classify_trust_state(&self, transaction_id: &str) -> io::Result<TrustState> {

        let (record, journal) = self.load()?;
        if record.transaction_id != transaction_id {
            return Err(invalid("trust classification transaction differs"));
        }
        let hashes = self.record_hashes()?;
        if Journal::load(&self.root.join("journal.json"))? != journal {
            return Err(invalid("journal changed during trust classification"));
        }
        // The signing key, fingerprint, configuration and identity state must
        // remain byte-identical even if a future release commit is interrupted.
        if hashes[3..] != record.record_hashes[3..] {
            return Ok(TrustState::Unexpected);
        }
        let previous_values = [&record.previous.version, &record.previous.commit, &record.previous.manifest_sha256];
        let target_values = [&record.target.version, &record.target.commit, &record.target.manifest_sha256];
        let mut previous_fields = 0;
        let mut target_fields = 0;
        for index in 0..previous_values.len() {
            if previous_values[index] == target_values[index] {
                // Shared fields must retain their original bytes. They do not
                // count as evidence of progress in either direction.
                if hashes[index] != record.record_hashes[index] {
                    return Ok(TrustState::Unexpected);
                }
            } else if hashes[index] == record.record_hashes[index] {
                previous_fields += 1;
            } else if hashes[index] == crate::release::sha256(target_values[index].as_bytes()) {
                target_fields += 1;
            } else {
                return Ok(TrustState::Unexpected);
            }
        }
        if target_fields == 0 {
            self.validate_trust(&record.previous, &record.fingerprint)?;
            return Ok(TrustState::Previous);
        }
        if previous_fields == 0 {
            self.validate_trust(&record.target, &record.fingerprint)?;
            return Ok(TrustState::Target);
        }
        Ok(TrustState::Partial)
    }

    /// Recovery after a crash or failed activation. Refuse unknown state;
    /// never perform an arbitrary downgrade or overwrite changed trust records.
    pub fn recover(&self, lifecycle: &mut impl Lifecycle) -> io::Result<()> {

        let (record, mut journal) = self.load()?;
        if lifecycle.binding() != record.lifecycle_binding || !matches!(journal.phase, Phase::Staged | Phase::Applying | Phase::Verifying) {
            return Err(invalid("transaction not armed for recovery"));
        }
        self.require_unchanged(&record)?;
        let live = self.root.join(BINARIES[0]);
        if journal.phase == Phase::Staged {
            // No activation was armed. Preserve a healthy old process. If it
            // exited meanwhile, restart only after independent stopped evidence.
            self.require_hash(&live, &record.previous_sha256)?;
            self.require_hash(&self.root.join(BINARIES[1]), &record.previous_sha256)?;
            if lifecycle.require_running(&live).is_err() {
                lifecycle.require_stopped(&live)?;
                verify_version(&live, &record.previous, &record.platform)?;
                self.require_hash(&live, &record.previous_sha256)?;
                self.require_unchanged(&record)?;
                lifecycle.start(&live)?;
                lifecycle.require_running(&live)?;
            }
            self.require_unchanged(&record)?;
            return journal.advance(&self.root.join("journal.json"), Phase::RolledBack);
        }
        let hash = file_hash(&live, MAX_ARTIFACT_BYTES)?;
        if hash != record.previous_sha256 && hash != record.target_sha256 {
            return Err(invalid("unknown current executable; retain recovery"));
        }
        self.require_hash(&self.root.join(BINARIES[1]), &record.previous_sha256)?;
        lifecycle.stop(&live)?;
        if hash == record.target_sha256 {
            self.copy_binary(&self.root.join(BINARIES[1]), BINARIES[0], &record.previous_sha256, true)?;
        }
        self.require_hash(&live, &record.previous_sha256)?;
        verify_version(&live, &record.previous, &record.platform)?;
        lifecycle.start(&live)?;
        lifecycle.require_running(&live)?;
        self.require_unchanged(&record)?;
        journal.advance(&self.root.join("journal.json"), Phase::RolledBack)
    }

    fn require_locked_root(&self) -> io::Result<()> {

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fixture_root_identity(&self.root)? != self.root_identity {
                return Err(invalid("locked fixture root differs"));
            }
            let lock = fs::symlink_metadata(self.root.join("update.lock"))?;
            verify_metadata(&lock)?;
            let held = self._lock.metadata()?;
            verify_metadata(&held)?;
            if (lock.dev(), lock.ino()) != (held.dev(), held.ino()) {
                return Err(invalid("fixture transaction lock differs"));
            }
        }
        #[cfg(windows)]
        {
            use crate::lifecycle::windows::{identity, open_lock, pin_root, private_acl};
            let pinned = pin_root(&self.root)?;
            let current = pinned.last().ok_or_else(|| invalid("missing pinned fixture root"))?;
            let held = self.pinned.last().ok_or_else(|| invalid("missing pinned fixture root"))?;
            if identity(current, true)? != identity(held, true)? {
                return Err(invalid("locked fixture root differs"));
            }
            let lock = open_lock(&self.root, false)?;
            private_acl(&self._lock, false)?;
            if identity(&lock, false)? != identity(&self._lock, false)? {
                return Err(invalid("fixture transaction lock differs"));
            }
        }
        #[cfg(not(any(unix, windows)))]
        return Err(io::Error::new(ErrorKind::Unsupported, "native installation binding not qualified"));
        #[cfg(any(unix, windows))]
        Ok(())
    }

    fn load(&self) -> io::Result<(Recovery, Journal)> {

        self.require_locked_root()?;
        let bytes = read_record(&self.root.join("recovery.json"))?;
        let record: Recovery = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let journal_path = self.root.join("journal.json");
        open_regular(&journal_path)?;
        let journal = Journal::load(&journal_path)?;
        record.previous.validate()?;
        record.target.validate()?;
        if journal.recovery_sha256.as_deref() != Some(crate::release::sha256(&bytes).as_str())
            || journal.transaction_id != record.transaction_id || journal.target != record.target
            || crate::release::compare_versions(&record.target.version, &record.previous.version)? != std::cmp::Ordering::Greater
            || !valid_hex(&record.previous_sha256, 64) || !valid_hex(&record.target_sha256, 64)
            || !valid_hex(&record.fingerprint, 64) || record.record_hashes.len() != RECORDS.len()
            || record.record_hashes.iter().any(|hash| !valid_hex(hash, 64))
        {
            return Err(invalid("recovery record differs"));
        }
        if record.platform != native_platform()? {
            return Err(invalid("recovery platform differs"));
        }
        platform_artifact(&record.platform)?;
        Ok((record, journal))
    }

    fn validate_trust(&self, pin: &ReleasePin, fingerprint: &str) -> io::Result<()> {

        for (name, expected) in RECORDS[..4].iter().zip([&pin.version, &pin.commit, &pin.manifest_sha256, fingerprint]) {
            let value = String::from_utf8(read_record(&self.root.join(name))?).map_err(io::Error::other)?;
            if value.trim() != expected {
                return Err(invalid("installed trust record differs"));
            }
        }
        let pem = String::from_utf8(read_record(&self.root.join(RECORDS[4]))?).map_err(io::Error::other)?;
        installed_trust(pin.clone(), &pem, fingerprint)?;
        Ok(())
    }

    fn record_hashes(&self) -> io::Result<Vec<String>> {

        RECORDS.iter().map(|name| file_hash(&self.root.join(name), RECORD_LIMIT)).collect()
    }

    fn require_unchanged(&self, record: &Recovery) -> io::Result<()> {

        self.validate_trust(&record.previous, &record.fingerprint)?;
        if self.record_hashes()? != record.record_hashes {
            return Err(invalid("identity or trust records changed"));
        }
        Ok(())
    }

    fn require_hash(&self, path: &Path, expected: &str) -> io::Result<()> {

        if file_hash(path, MAX_ARTIFACT_BYTES)? != expected {
            return Err(invalid("executable hash differs"));
        }
        Ok(())
    }

    fn copy_binary(&self, source: &Path, name: &str, expected: &str, replace: bool) -> io::Result<()> {

        let input = open_regular(source)?;
        let mut output = NamedTempFile::new_in(&self.root)?;
        copy_verified(input, output.as_file_mut(), expected, MAX_ARTIFACT_BYTES)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            output.as_file().set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        output.as_file().sync_all()?;
        #[cfg(windows)]
        crate::lifecycle::windows::private_acl(output.as_file(), false)?;
        #[cfg(windows)]
        self.require_locked_root()?;
        let destination = self.root.join(name);
        if replace {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
                // The independently verified previous/candidate copies and
                // Applying journal already exist. Never ignore ACL errors.
                open_regular(&destination)?;
                let staged = output.into_temp_path();
                let wide = |path: &Path| path.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
                let from = wide(staged.as_ref());
                let to = wide(&destination);
                if unsafe { ReplaceFileW(to.as_ptr(), from.as_ptr(), std::ptr::null(), 0,
                    std::ptr::null(), std::ptr::null()) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                self.require_hash(&destination, expected)?;
            }
            #[cfg(not(windows))]
            output.persist(destination).map_err(|error| error.error)?;
        } else {
            output.persist_noclobber(destination).map_err(|error| error.error)?;
        }
        sync_directory(&self.root)
    }
}

fn native_platform() -> io::Result<&'static str> {

    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux/amd64"),
        ("linux", "aarch64") => Ok("linux/arm64"),
        ("windows", "x86_64") => Ok("windows/amd64"),
        ("windows", "aarch64") => Ok("windows/arm64"),
        _ => Err(invalid("unsupported native platform")),
    }
}

fn platform_artifact(platform: &str) -> io::Result<&'static str> {

    match platform {
        "linux/amd64" => Ok("worker_mcp-linux-amd64"),
        "linux/arm64" => Ok("worker_mcp-linux-arm64"),
        "windows/amd64" => Ok("worker_mcp-windows-amd64.exe"),
        "windows/arm64" => Ok("worker_mcp-windows-arm64.exe"),
        _ => Err(invalid("unsupported lifecycle platform")),
    }
}

fn invalid(message: &'static str) -> io::Error {

    io::Error::new(ErrorKind::InvalidData, message)
}

/// Shared fixture boundary; inspecting it never opens a service or changes files.
#[cfg(unix)]
pub(crate) fn fixture_root_identity(root: &Path) -> io::Result<(u64, u64)> {

    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(root)?;
    if !root.is_absolute() || fs::canonicalize(root)? != root || !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0
    {
        return Err(invalid("installation directory is not private"));
    }
    if read_record(&root.join("fixture-only"))? != b"mcp-updater-disposable-fixture\n" {
        return Err(invalid("fixture marker missing or invalid"));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(windows))]
pub(crate) fn verify_metadata(meta: &fs::Metadata) -> io::Result<()> {

    if !meta.is_file() {
        return Err(invalid("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.nlink() != 1 || meta.mode() & 0o022 != 0 {
            return Err(invalid("unsafe file owner, mode or links"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn open_regular(path: &Path) -> io::Result<File> {
    crate::lifecycle::windows::open_regular(path)
}

#[cfg(not(windows))]
fn open_regular(path: &Path) -> io::Result<File> {

    verify_metadata(&fs::symlink_metadata(path)?)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    verify_metadata(&file.metadata()?)?;
    Ok(file)
}

fn read_record(path: &Path) -> io::Result<Vec<u8>> {

    let mut bytes = Vec::new();
    open_regular(path)?.take(RECORD_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > RECORD_LIMIT {
        return Err(invalid("oversized recovery record"));
    }
    Ok(bytes)
}

fn file_hash(path: &Path, limit: u64) -> io::Result<String> {

    let mut source = open_regular(path)?.take(limit + 1);
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = [0u8; 32 * 1024];
    let mut total = 0;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > limit {
            return Err(invalid("file exceeds hash bound"));
        }
        hash.update(&buffer[..count]);
    }
    Ok(hex::encode(hash.finish().as_ref()))
}

fn sync_directory(root: &Path) -> io::Result<()> {

    #[cfg(unix)]
    File::open(root)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}
