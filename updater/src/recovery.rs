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

use crate::config::installed_component_trust;
use crate::journal::{Journal, Phase};
use crate::lifecycle::{Lifecycle, verify_component_version};
use crate::release::{ReleasePin, ReleaseComponent, VerifiedArtifact, valid_hex, UPDATER_ARTIFACT};
use crate::staging::{MAX_ARTIFACT_BYTES, copy_verified};

const RECORDS: [&str; 7] = [
    "release-version", "release-commit", "release-manifest-sha256",
    "release-key-sha256", "release-public-key.pem", "config.json", "state.json",
];
const UPDATER_RECORDS:[&str;7]=[
    "updater-release-version","updater-release-commit","updater-release-manifest-sha256",
    "updater-release-key-sha256","updater-release-public-key.pem","config.json","state.json",
];
const RECORD_LIMIT: u64 = 16 * 1024;
#[cfg(windows)]
const BINARIES: [&str; 3] = ["worker.exe", "previous.exe", "candidate.exe"];
#[cfg(not(windows))]
const BINARIES: [&str; 3] = ["worker", "previous", "candidate"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    #[serde(default,skip_serializing_if="ReleaseComponent::is_worker")]
    component:ReleaseComponent,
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

// A durable pre-commit record contains only public receipt evidence and the
// exact previous trust bytes. Its digest is bound to the final journal.
#[cfg(target_os="linux")]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCommitRecord {
    receipt:crate::fixture_transport::SignedAcceptance,
    recovery_sha256:String,
    previous_fields:[Vec<u8>;3],
}

// Validate the marker's structure and journal binding even for callers that
// only load a journal. Full trust/image verification remains in Transaction.
#[cfg(target_os="linux")]
pub(crate) fn validate_acceptance_marker(bytes:&[u8],journal:&Journal)->io::Result<()> {
    let proof:SignedCommitRecord=serde_json::from_slice(bytes).map_err(io::Error::other)?;
    let receipt=&proof.receipt;
    if receipt.transaction.replace('-', "")!=journal.transaction_id
        || receipt.release!=journal.target
        || journal.recovery_sha256.as_deref()!=Some(proof.recovery_sha256.as_str())
        || receipt.target_id==receipt.peer_id
        || !valid_hex(&receipt.approval_sha256,64)
        || !valid_hex(&receipt.artifact_sha256,64)
        || !valid_hex(&receipt.key_sha256,64) {
        return Err(invalid("acceptance marker journal binding differs"));
    }
    Ok(())
}

// Separate owner-approved DEV component evidence. Never construct a signed
// VerifiedArtifact from this record or use it to change release trust.
#[cfg(target_os = "linux")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerDevRecovery {
    transaction_id: String,
    target: ReleasePin,
    approval_sha256: String,
    target_id: String,
    peer_id: String,
    previous_sha256: String,
    target_sha256: String,
    peer_sha256: String,
    previous_version: String,
    target_records: Vec<String>,
    peer_records: Vec<String>,
    target_binding: String,
    peer_binding: String,
}

#[cfg(target_os = "linux")]
impl OwnerDevRecovery {
    fn matches(&self, approved: &crate::protocol::ApprovedFixture) -> bool {
        self.transaction_id == approved.transaction().replace('-', "")
            && self.target == *approved.release()
            && self.approval_sha256 == approved.approval_sha256()
            && self.target_id == approved.target_id() && self.peer_id == approved.peer_id()
            && self.previous_sha256 == approved.previous_sha256()
            && self.target_sha256 == approved.artifact_sha256()
            && self.peer_sha256 == approved.peer_sha256()
    }
}

#[cfg(target_os="linux")]
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Retirement {
    transaction_id:String,
    recovery_sha256:String,
    files:std::collections::BTreeMap<String,String>,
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
    component:ReleaseComponent,
    _lock: File,
    #[cfg(unix)]
    root_identity: (u64, u64),
    #[cfg(windows)]
    pinned: Vec<File>,
}

/// The independently locked peer and its approved image/lifecycle.
#[cfg(target_os = "linux")]
pub struct PairedFixturePeer<'a, P: Lifecycle> {
    pub transaction: &'a Transaction,
    pub sha256: &'a str,
    pub lifecycle: &'a mut P,
}

impl Transaction {
    fn detect_component(root:&Path)->io::Result<ReleaseComponent> {
        fn present(root:&Path, names:&[&str])->io::Result<bool> {
            let mut found=false;
            for name in names {
                match fs::symlink_metadata(root.join(name)) {
                    Ok(_)=>found=true,
                    Err(e) if e.kind()==ErrorKind::NotFound=>{},
                    Err(e)=>return Err(e),
                }
            }
            Ok(found)
        }
        if present(root,&UPDATER_RECORDS[..5])? {
            if present(root,&RECORDS[..5])? {
                return Err(invalid("mixed Worker and Updater trust domains"));
            }
            Ok(ReleaseComponent::Updater)
        } else {Ok(ReleaseComponent::Worker)}
    }

    fn records(&self)->&'static [&'static str;7] {
        if self.component.is_worker() {&RECORDS} else {&UPDATER_RECORDS}
    }

    fn artifact_name(&self,platform:&str)->io::Result<&'static str> {
        if self.component.is_worker() {platform_artifact(platform)}
        else if platform=="linux/amd64" {Ok(UPDATER_ARTIFACT)}
        else {Err(invalid("signed Updater platform not qualified"))}
    }

    #[cfg(unix)]
    pub fn open(root: &Path) -> io::Result<Self> {

        use std::os::unix::fs::OpenOptionsExt;
        let root_identity = fixture_root_identity(root)?;
        let lock = OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW)
            .open(root.join("update.lock"))?;
        verify_metadata(&lock.metadata()?)?;
        lock.try_lock().map_err(io::Error::other)?;
        let transaction = Self { root: root.to_owned(), component:Self::detect_component(root)?, _lock: lock, root_identity };
        transaction.require_locked_root()?;
        Ok(transaction)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn open(root: &Path) -> io::Result<Self> {
        let pinned = crate::lifecycle::windows::pin_root(root)?;
        let lock = crate::lifecycle::windows::open_lock(root, true)?;
        lock.try_lock().map_err(io::Error::other)?;
        let transaction = Self { root: root.to_owned(), component:ReleaseComponent::Worker, _lock: lock, pinned };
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
            || artifact.filename() != self.artifact_name(platform)?
        {
            return Err(invalid("invalid recovery binding"));
        }
        #[cfg(target_os="linux")]
        self.require_fresh_transaction_id(transaction_id)?;
        for name in ["retiring.json", "recovery.json", "journal.json", "signed-acceptance.json", "owner-dev-recovery.json", "owner-dev-journal.json", BINARIES[1], BINARIES[2]] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) => return Err(invalid("existing recovery evidence")),
                Err(error) => return Err(error),
            }
        }
        self.validate_trust(artifact.previous(), artifact.fingerprint())?;
        let record = Recovery {
            component:self.component,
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
        // Persist the pinned intent before any named recovery copy. If
        // preparation is interrupted, the old image is still authoritative.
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
        verify_component_version(&live, &record.previous, platform,self.component)?;
        verify_component_version(&self.root.join(BINARIES[2]), &record.target, platform,self.component)?;
        self.require_hash(&live, previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]), artifact.sha256())?;
        self.require_unchanged(&record)?;
        Journal { transaction_id: record.transaction_id, target: record.target, phase: Phase::Staged,
            recovery_sha256: Some(crate::release::sha256(&bytes)), acceptance_sha256:None }
            .create(&self.root.join("journal.json"))
    }

    /// Leave a healthy candidate in Verifying, not Accepted. Only the explicit
    /// authenticated signed acceptance path may commit trust.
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
            lifecycle.require_stopped(&live)?;
            self.require_unchanged(&record)?;
            self.require_hash(&live, &record.previous_sha256)?;
            self.copy_binary(&self.root.join(BINARIES[2]), BINARIES[0], &record.target_sha256, true)?;
            lifecycle.start(&live)?;
            lifecycle.require_running(&live)?;
            self.require_hash(&live, &record.target_sha256)?;
            verify_component_version(&live, &record.target, &record.platform,self.component)?;
            self.require_unchanged(&record)?;
            journal.advance(&self.root.join("journal.json"), Phase::Verifying)
        })();
        if let Err(error) = result {
            self.recover(lifecycle).map_err(|recovery| io::Error::other(format!("update failed; recovery unresolved: {recovery}")))?;
            return Err(error);
        }
        Ok(())
    }

    // The signed Worker path above is unchanged. Owner-managed DEV images
    // use the same private locks, durable copies, journal and recovery rules,
    // but their approval is not a signed distribution manifest.
    #[cfg(target_os = "linux")]
    fn owner_dev_records(&self) -> io::Result<Vec<String>> {
        self.require_locked_root()?;
        let mut hashes = ["config.json","state.json","ca.pem"].iter()
            .map(|name|file_hash(&self.root.join(name),RECORD_LIMIT)).collect::<io::Result<Vec<_>>>()?;
        match fs::symlink_metadata(self.root.join("worker-maintenance")) {
            Ok(_) => hashes.push(file_hash(&self.root.join("worker-maintenance"),MAX_ARTIFACT_BYTES)?),
            Err(error) if error.kind()==ErrorKind::NotFound => {},
            Err(error) => return Err(error),
        }
        Ok(hashes)
    }

    #[cfg(target_os = "linux")]
    fn owner_dev_id(&self) -> io::Result<String> {
        #[derive(Deserialize)]
        struct Identity { worker_id: String }
        let state: Identity = serde_json::from_slice(&read_record(&self.root.join("state.json"))?)
            .map_err(io::Error::other)?;
        Ok(state.worker_id)
    }

    /// The local owner executor authenticates as its locked TARGET only.
    /// Never open or copy the live peer's private enrollment key.
    #[cfg(target_os = "linux")]
    pub(crate) fn owner_dev_executor_key(
        &self, approved: &crate::protocol::ApprovedFixture,
    ) -> io::Result<ring::signature::Ed25519KeyPair> {
        let (record,journal)=self.load_owner_dev(approved)?;
        if journal.phase!=Phase::Staged || self.owner_dev_records()?!=record.target_records
            || self.owner_dev_id()?!=approved.target_id() {
            return Err(invalid("target executor binding changed"));
        }
        self.executor_key(approved.target_id(),&record.target_records[1])
    }

    #[cfg(target_os="linux")]
    pub(crate) fn signed_executor_key(
        &self,approved:&crate::protocol::ApprovedFixture,
    )->io::Result<ring::signature::Ed25519KeyPair> {
        let (record,journal)=self.load()?;
        if journal.phase!=Phase::Staged || record.transaction_id!=approved.transaction().replace('-', "")
            || record.target!=*approved.release() || record.target_sha256!=approved.artifact_sha256()
            || record.previous_sha256!=approved.previous_sha256() || self.owner_dev_id()?!=approved.target_id() {
            return Err(invalid("signed target executor binding changed"));
        }
        self.require_unchanged(&record)?;
        self.executor_key(approved.target_id(),&record.record_hashes[6])
    }

    #[cfg(target_os="linux")]
    fn executor_key(&self,target_id:&str,expected_state_sha256:&str)->io::Result<ring::signature::Ed25519KeyPair> {
        use base64::{Engine,engine::general_purpose::STANDARD};
        use ring::signature::{Ed25519KeyPair,KeyPair};
        use std::os::unix::fs::MetadataExt;
        use zeroize::{Zeroize,Zeroizing};

        #[derive(Deserialize)]
        struct Enrollment {
            worker_id: String,
            private_key: String,
            public_key: String,
        }
        impl Drop for Enrollment {
            fn drop(&mut self) { self.private_key.zeroize(); }
        }
        fn pem(text: &str,label: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            let mut lines=text.trim_end().lines();
            if lines.next()!=Some(format!("-----BEGIN {label}-----").as_str()) {
                return Err(invalid("target enrollment key format differs"));
            }
            let mut encoded=Zeroizing::new(String::new());
            let end=format!("-----END {label}-----");
            while let Some(line)=lines.next() {
                if line==end {
                    if lines.next().is_some() { return Err(invalid("extra target enrollment data")); }
                    return STANDARD.decode(encoded.as_bytes()).map(Zeroizing::new)
                        .map_err(|_|invalid("target enrollment key format differs"));
                }
                encoded.push_str(line);
            }
            Err(invalid("target enrollment key format differs"))
        }

        self.require_locked_root()?;
        let file=open_regular(&self.root.join("state.json"))?;
        if file.metadata()?.mode() & 0o7777!=0o600 {
            return Err(invalid("target enrollment mode differs"));
        }
        let mut bytes=Zeroizing::new(Vec::new());
        file.take(RECORD_LIMIT+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64>RECORD_LIMIT
            || crate::release::sha256(&bytes)!=expected_state_sha256 {
            return Err(invalid("target enrollment differs"));
        }
        let state:Enrollment=serde_json::from_slice(&bytes)
            .map_err(|_|invalid("target enrollment invalid"))?;
        if state.worker_id!=target_id { return Err(invalid("target enrollment identity differs")); }
        let private=pem(&state.private_key,"PRIVATE KEY")?;
        let public=pem(&state.public_key,"PUBLIC KEY")?;
        let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&private)
            .map_err(|_|invalid("target enrollment private key invalid"))?;
        let prefix=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
        if public.len()!=44 || public[..12]!=prefix || &public[12..]!=key.public_key().as_ref() {
            return Err(invalid("target enrollment public key differs"));
        }
        self.require_locked_root()?;
        Ok(key)
    }

    #[cfg(target_os = "linux")]
    fn require_unused_dev_trial(&self) -> io::Result<()> {
        for name in ["retiring.json","recovery.json","journal.json","signed-acceptance.json","owner-dev-recovery.json","owner-dev-journal.json",BINARIES[1],BINARIES[2]] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(error) if error.kind()==ErrorKind::NotFound => {},
                Ok(_) => return Err(invalid("existing transaction evidence")),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn check_owner_dev_peer(
        &self, peer: &Transaction, record: &OwnerDevRecovery,
        peer_lifecycle: &mut crate::lifecycle::linux::DevPeer,
    ) -> io::Result<()> {
        self.require_locked_root()?;
        peer.require_locked_root()?;
        if self.root_identity == peer.root_identity || self.root.starts_with(&peer.root)
            || peer.root.starts_with(&self.root) || peer_lifecycle.binding()!=record.peer_binding
            || self.owner_dev_id()?!=record.target_id || peer.owner_dev_id()?!=record.peer_id
            || peer.owner_dev_records()?!=record.peer_records {
            return Err(invalid("owner DEV pair differs"));
        }
        peer.require_hash(&peer.root.join(BINARIES[0]),&record.peer_sha256)?;
        peer_lifecycle.require_running(&peer.root.join(BINARIES[0]))
    }

    /// Stage an independently approved owner-managed DEV image (Worker or
    /// actual Updater). This cannot arm a signed update or commit trust.
    #[cfg(target_os = "linux")]
    pub fn prepare_owner_dev(
        &self, peer: &Transaction, approved: &crate::protocol::ApprovedFixture,
        candidate: &Path, lifecycle: &mut crate::lifecycle::linux::OwnedDevAgent,
        peer_lifecycle: &mut crate::lifecycle::linux::DevPeer,
    ) -> io::Result<()> {
        self.require_locked_root()?;
        peer.require_locked_root()?;
        self.require_unused_dev_trial()?;
        // No concurrent or unresolved transaction on the peer.
        peer.require_unused_dev_trial()?;
        if native_platform()?!="linux/amd64" || fs::canonicalize(candidate)?!=candidate
            || self.root_identity==peer.root_identity || self.root.starts_with(&peer.root)
            || peer.root.starts_with(&self.root) || approved.target_id()==approved.peer_id()
            || self.owner_dev_id()?!=approved.target_id() || peer.owner_dev_id()?!=approved.peer_id() {
            return Err(invalid("owner DEV stage binding differs"));
        }
        let live = self.root.join(BINARIES[0]);
        self.require_hash(&live,approved.previous_sha256())?;
        lifecycle.require_idle(&live)?;
        let previous_version = lifecycle.version(&live)?;
        let record = OwnerDevRecovery {
            transaction_id:approved.transaction().replace('-',""),target:approved.release().clone(),
            approval_sha256:approved.approval_sha256().into(),target_id:approved.target_id().into(),
            peer_id:approved.peer_id().into(),previous_sha256:approved.previous_sha256().into(),
            target_sha256:approved.artifact_sha256().into(),peer_sha256:approved.peer_sha256().into(),
            previous_version,target_records:self.owner_dev_records()?,peer_records:peer.owner_dev_records()?,
            target_binding:lifecycle.binding(),peer_binding:peer_lifecycle.binding(),
        };
        self.check_owner_dev_peer(peer,&record,peer_lifecycle)?;
        self.copy_binary(&live,BINARIES[1],&record.previous_sha256,false)?;
        self.copy_binary(candidate,BINARIES[2],&record.target_sha256,false)?;
        let version = lifecycle.version(&self.root.join(BINARIES[2]))?;
        // A DEV rebuild can retain its version but must have different bytes.
        if version!=record.target.version || crate::release::compare_versions(&version,&record.previous_version)?.is_lt() {
            return Err(invalid("owner DEV candidate version differs"));
        }
        self.require_owner_dev_unchanged(&record,lifecycle)?;
        self.require_hash(&live,&record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]),&record.target_sha256)?;
        self.check_owner_dev_peer(peer,&record,peer_lifecycle)?;
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if bytes.len() as u64>RECORD_LIMIT { return Err(invalid("owner DEV record exceeds bound")); }
        let mut file = NamedTempFile::new_in(&self.root)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(self.root.join("owner-dev-recovery.json")).map_err(|error|error.error)?;
        sync_directory(&self.root)?;
        Journal {transaction_id:record.transaction_id,target:record.target,phase:Phase::Staged,
            recovery_sha256:Some(crate::release::sha256(&bytes)),acceptance_sha256:None}
            .create(&self.root.join("owner-dev-journal.json"))
    }

    #[cfg(target_os = "linux")]
    fn load_owner_dev(&self, approved: &crate::protocol::ApprovedFixture) -> io::Result<(OwnerDevRecovery,Journal)> {
        self.require_locked_root()?;
        let bytes = read_record(&self.root.join("owner-dev-recovery.json"))?;
        let record: OwnerDevRecovery = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let path = self.root.join("owner-dev-journal.json");
        open_regular(&path)?;
        let journal = Journal::load(&path)?;
        if journal.phase==Phase::Accepted || !record.matches(approved) || journal.transaction_id!=record.transaction_id
            || journal.target!=record.target || journal.recovery_sha256.as_deref()!=Some(crate::release::sha256(&bytes).as_str())
            || crate::release::compare_versions(&record.target.version,&record.previous_version)?.is_lt() {
            return Err(invalid("owner DEV recovery evidence differs"));
        }
        Ok((record,journal))
    }

    #[cfg(target_os = "linux")]
    fn require_owner_dev_unchanged(
        &self, record:&OwnerDevRecovery, lifecycle:&crate::lifecycle::linux::OwnedDevAgent,
    ) -> io::Result<()> {
        if lifecycle.binding()!=record.target_binding || self.owner_dev_id()?!=record.target_id
            || self.owner_dev_records()?!=record.target_records {
            return Err(invalid("owner DEV target identity or binding changed"));
        }
        Ok(())
    }

    /// Called only by the authenticated loopback grant path. The peer adapter
    /// cannot stop or start anything; all mutation is on the owned child.
    #[cfg(target_os = "linux")]
    pub(crate) fn apply_owner_dev(
        &self, peer:&Transaction, approved:&crate::protocol::ApprovedFixture,
        lifecycle:&mut crate::lifecycle::linux::OwnedDevAgent,
        peer_lifecycle:&mut crate::lifecycle::linux::DevPeer,
        verify_reconnect:impl FnOnce()->io::Result<()>,
    ) -> io::Result<()> {
        let (record,mut journal)=self.load_owner_dev(approved)?;
        if journal.phase!=Phase::Staged { return Err(invalid("owner DEV trial not staged")); }
        peer.require_unused_dev_trial()?;
        self.require_owner_dev_unchanged(&record,lifecycle)?;
        self.check_owner_dev_peer(peer,&record,peer_lifecycle)?;
        let live=self.root.join(BINARIES[0]);
        self.require_hash(&live,&record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[1]),&record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]),&record.target_sha256)?;
        lifecycle.require_idle(&live)?;
        let path=self.root.join("owner-dev-journal.json");
        journal.advance(&path,Phase::Applying)?;
        let outcome=(|| {
            lifecycle.stop(&live)?;
            lifecycle.require_stopped(&live)?;
            self.require_owner_dev_unchanged(&record,lifecycle)?;
            self.require_hash(&live,&record.previous_sha256)?;
            self.check_owner_dev_peer(peer,&record,peer_lifecycle)?;
            self.copy_binary(&self.root.join(BINARIES[2]),BINARIES[0],&record.target_sha256,true)?;
            lifecycle.start(&live)?;
            lifecycle.wait_connected(&live)?;
            self.require_hash(&live,&record.target_sha256)?;
            self.require_owner_dev_unchanged(&record,lifecycle)?;
            journal.advance(&path,Phase::Verifying)?;
            verify_reconnect()?;
            lifecycle.require_running(&live)?;
            self.require_hash(&live,&record.target_sha256)?;
            self.require_owner_dev_unchanged(&record,lifecycle)?;
            self.check_owner_dev_peer(peer,&record,peer_lifecycle)
        })();
        if let Err(error)=outcome {
            self.recover_owner_dev(approved,lifecycle).map_err(|recovery|
                io::Error::other(format!("owner DEV trial failed; recovery unresolved: {recovery}")))?;
            return Err(error);
        }
        Ok(())
    }

    /// Independently restore only the pinned previous DEV image. Recovery
    /// does not depend on the peer or on a still-live Gateway connection.
    #[cfg(target_os = "linux")]
    pub fn recover_owner_dev(
        &self, approved:&crate::protocol::ApprovedFixture,
        lifecycle:&mut crate::lifecycle::linux::OwnedDevAgent,
    ) -> io::Result<()> {
        let (record,mut journal)=self.load_owner_dev(approved)?;
        if !matches!(journal.phase,Phase::Staged|Phase::Applying|Phase::Verifying) {
            return Err(invalid("owner DEV trial not armed"));
        }
        self.require_owner_dev_unchanged(&record,lifecycle)?;
        let live=self.root.join(BINARIES[0]);
        let hash=file_hash(&live,MAX_ARTIFACT_BYTES)?;
        if hash!=record.previous_sha256 && hash!=record.target_sha256 {
            return Err(invalid("unknown owner DEV executable; retain recovery"));
        }
        self.require_hash(&self.root.join(BINARIES[1]),&record.previous_sha256)?;
        if journal.phase==Phase::Staged {
            self.require_hash(&live,&record.previous_sha256)?;
            if lifecycle.require_running(&live).is_err() {
                lifecycle.require_stopped(&live)?;
                lifecycle.start(&live)?;
            }
        } else {
            lifecycle.stop(&live)?;
            lifecycle.require_stopped(&live)?;
            if hash==record.target_sha256 {
                self.copy_binary(&self.root.join(BINARIES[1]),BINARIES[0],&record.previous_sha256,true)?;
            }
            self.require_hash(&live,&record.previous_sha256)?;
            if lifecycle.version(&live)?!=record.previous_version {
                return Err(invalid("previous DEV version differs"));
            }
            lifecycle.start(&live)?;
        }
        lifecycle.wait_connected(&live)?;
        self.require_owner_dev_unchanged(&record,lifecycle)?;
        journal.advance(&self.root.join("owner-dev-journal.json"),Phase::RolledBack)
    }

    #[cfg(target_os = "linux")]
    pub fn owner_dev_status(&self, approved:&crate::protocol::ApprovedFixture) -> io::Result<Journal> {
        let (_,journal)=self.load_owner_dev(approved)?;
        Ok(journal)
    }

    /// Bind the signed pair grant to the independently staged local recovery
    /// record and both locked enrollment identities before any mutation.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_pair_binding(
        &self, peer: &Transaction, transaction_id: &str,
        target_id: &str, peer_id: &str, previous_sha256: &str,
    ) -> io::Result<()> {
        #[derive(Deserialize)]
        struct Identity { worker_id: String }
        let (record, journal) = self.load()?;
        peer.require_locked_root()?;
        let target: Identity = serde_json::from_slice(&read_record(&self.root.join("state.json"))?)
            .map_err(io::Error::other)?;
        let other: Identity = serde_json::from_slice(&read_record(&peer.root.join("state.json"))?)
            .map_err(io::Error::other)?;
        if journal.phase != Phase::Staged || record.transaction_id != transaction_id
            || record.previous_sha256 != previous_sha256
            || target.worker_id != target_id || other.worker_id != peer_id || target_id == peer_id {
            return Err(invalid("local pair identity or approval differs"));
        }
        self.require_unchanged(&record)
    }

    /// Bind the separately pinned local approval to the exact locked pair,
    /// staged artifact and lifecycle before the existing DEV trial runs.
    /// The caller still needs its authenticated grant; this method creates
    /// neither a network receipt nor OS authority.
    #[cfg(target_os = "linux")]
    pub fn apply_approved_paired_fixture<P: Lifecycle, T: Lifecycle>(
        &self,
        peer: PairedFixturePeer<'_, P>,
        approved: &crate::protocol::ApprovedFixture,
        artifact: &VerifiedArtifact,
        lifecycle: &mut T,
        verify_reconnect: impl FnOnce(&ReleasePin, &str, &mut T) -> io::Result<()>,
    ) -> io::Result<()> {

        if approved.release()!=artifact.release()
            || approved.artifact_sha256()!=artifact.sha256()
            || approved.peer_sha256()!=peer.sha256 {
            return Err(invalid("approved paired artifact differs"));
        }
        let id=approved.transaction().replace('-', "");
        self.validate_pair_binding(peer.transaction,&id,approved.target_id(),
            approved.peer_id(),approved.previous_sha256())?;
        self.apply_paired_fixture(peer,&id,artifact,lifecycle,verify_reconnect)
    }

    /// Paired DEV trial: both private installation locks must be held by
    /// the local fixture controller. Only the target lifecycle is mutated.
    /// The reconnect check is supplied by that controller, not a remote job.
    /// Success deliberately remains Verifying; no trust commit or remote
    /// activation authority is granted by this fixture interface.
    #[cfg(target_os = "linux")]
    pub fn apply_paired_fixture<P: Lifecycle, T: Lifecycle>(
        &self,
        peer: PairedFixturePeer<'_, P>,
        transaction_id: &str,
        artifact: &VerifiedArtifact,
        target_lifecycle: &mut T,
        verify_reconnect: impl FnOnce(&ReleasePin, &str, &mut T) -> io::Result<()>,
    ) -> io::Result<()> {
        let PairedFixturePeer { transaction: peer, sha256: peer_sha256, lifecycle: peer_lifecycle } = peer;
        self.require_locked_root()?;
        peer.require_locked_root()?;
        if self.root_identity == peer.root_identity
            || self.root.starts_with(&peer.root)
            || peer.root.starts_with(&self.root)
            || target_lifecycle.binding() == peer_lifecycle.binding()
            || !valid_hex(peer_sha256, 64)
        {
            return Err(invalid("paired fixture binding differs"));
        }
        let (record, journal) = self.load()?;
        if journal.phase != Phase::Staged
            || record.transaction_id != transaction_id
            || target_lifecycle.binding() != record.lifecycle_binding
            || artifact.previous() != &record.previous
            || artifact.release() != &record.target
            || artifact.sha256() != record.target_sha256
            || artifact.fingerprint() != record.fingerprint
            || artifact.filename() != self.artifact_name(&record.platform)?
        {
            return Err(invalid("paired fixture approval differs"));
        }
        // No overlapping or uncertain peer update. An already rolled-back
        // peer may participate only after its existing record is validated.
        match fs::symlink_metadata(peer.root.join("journal.json")) {
            Ok(_) => {
                let (peer_record, peer_journal) = peer.load()?;
                peer.require_unchanged(&peer_record)?;
                if peer_journal.phase != Phase::RolledBack
                    || peer_record.previous_sha256 != peer_sha256
                {
                    return Err(invalid("peer transaction not settled"));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                for name in ["retiring.json", "recovery.json", "signed-acceptance.json", "owner-dev-recovery.json", "owner-dev-journal.json", BINARIES[1], BINARIES[2]] {
                    match fs::symlink_metadata(peer.root.join(name)) {
                        Err(error) if error.kind() == ErrorKind::NotFound => {}
                        Ok(_) => return Err(invalid("peer recovery evidence incomplete")),
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) => return Err(error),
        }
        let peer_live = peer.root.join(BINARIES[0]);
        let peer_records = peer.record_hashes()?;
        let peer_binding = peer_lifecycle.binding();
        let check_peer = |lifecycle: &mut P| -> io::Result<()> {
            peer.require_locked_root()?;
            peer.require_hash(&peer_live, peer_sha256)?;
            if peer.record_hashes()? != peer_records {
                return Err(invalid("peer identity or trust changed"));
            }
            if lifecycle.binding() != peer_binding {
                return Err(invalid("peer lifecycle changed"));
            }
            lifecycle.require_running(&peer_live)?;
            Ok(())
        };
        check_peer(peer_lifecycle)?;
        self.apply(target_lifecycle)?;
        let verified = (|| {
            check_peer(peer_lifecycle)?;
            self.validate_local_acceptance(transaction_id, artifact, target_lifecycle)?;
            verify_reconnect(&record.target, &record.target_sha256, target_lifecycle)?;
            self.validate_local_acceptance(transaction_id, artifact, target_lifecycle)?;
            check_peer(peer_lifecycle)
        })();
        if let Err(error) = verified {
            // Recovery must remain available even if the peer check fails.
            // The existing transaction refuses unknown bytes or trust changes.
            self.recover(target_lifecycle).map_err(|recovery| {
                io::Error::other(format!("paired trial failed; recovery unresolved: {recovery}"))
            })?;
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
            || artifact.filename() != self.artifact_name(&record.platform)?
        {
            return Err(invalid("local acceptance evidence differs"));
        }
        self.require_unchanged(&record)?;
        let live = self.root.join(BINARIES[0]);
        self.require_hash(&live, &record.target_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]), &record.target_sha256)?;
        self.require_hash(&self.root.join(BINARIES[1]), &record.previous_sha256)?;
        lifecycle.require_running(&live)?;
        verify_component_version(&live, &record.target, &record.platform,self.component)?;
        self.require_hash(&live, &record.target_sha256)?;
        self.require_unchanged(&record)?;
        if Journal::load(&self.root.join("journal.json"))? != journal {
            return Err(invalid("journal changed during local verification"));
        }
        Ok(())
    }

    #[cfg(target_os="linux")]
    fn read_signed_commit(&self,record:&Recovery,journal:&Journal)->io::Result<(SignedCommitRecord,String)> {
        self.read_signed_commit_at(&self.root,record,journal)
    }

    #[cfg(target_os="linux")]
    fn read_signed_commit_at(&self,directory:&Path,record:&Recovery,journal:&Journal)->io::Result<(SignedCommitRecord,String)> {
        let bytes=read_record(&directory.join("signed-acceptance.json"))?;
        let pin=crate::release::sha256(&bytes);
        let proof:SignedCommitRecord=serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let receipt=&proof.receipt;
        let id=self.owner_dev_id()?;
        if journal.recovery_sha256.as_deref()!=Some(proof.recovery_sha256.as_str())
            || journal.acceptance_sha256.as_ref().is_some_and(|hash|hash!=&pin)
            || receipt.transaction.replace('-', "")!=record.transaction_id
            || receipt.target_id!=id || receipt.peer_id==id
            || !valid_hex(&receipt.approval_sha256,64)
            || receipt.artifact_sha256!=record.target_sha256 || receipt.release!=record.target
            || receipt.key_sha256!=record.fingerprint || receipt.component!=record.component
            || proof.previous_fields.iter().zip(&record.record_hashes[..3]).any(|(bytes,hash)|
                crate::release::sha256(bytes)!=*hash) {
            return Err(invalid("signed commit evidence differs"));
        }
        Ok((proof,pin))
    }

    #[cfg(target_os="linux")]
    fn replace_trust_field(&self,index:usize,bytes:&[u8])->io::Result<()> {
        self.require_locked_root()?;
        let path=self.root.join(self.records()[index]);
        open_regular(&path)?;
        let mut temporary=NamedTempFile::new_in(&self.root)?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist(&path).map_err(|error|error.error)?;
        sync_directory(&self.root)
    }

    #[cfg(target_os="linux")]
    fn require_signed_commit_state(&self,record:&Recovery,proof:&SignedCommitRecord,committed:bool)->io::Result<()> {
        let hashes=self.record_hashes()?;
        if hashes[3..]!=record.record_hashes[3..] {
            return Err(invalid("signed commit identity differs"));
        }
        let prior=[&record.previous.version,&record.previous.commit,&record.previous.manifest_sha256];
        let next=[&record.target.version,&record.target.commit,&record.target.manifest_sha256];
        for index in 0..3 {
            let old=crate::release::sha256(&proof.previous_fields[index]);
            let new=if prior[index]==next[index] {old.clone()} else {crate::release::sha256(next[index].as_bytes())};
            if hashes[index]!=new && (committed || hashes[index]!=old) {
                return Err(invalid("unexpected trust commit bytes"));
            }
        }
        if committed { self.validate_trust(&record.target,&record.fingerprint)?; }
        Ok(())
    }

    /// Only called after separate authenticated acceptance of an independently
    /// verified signed artifact. Persist prior bytes before changing any trust
    /// field, and publish Accepted only after all target fields are durable.
    #[cfg(target_os="linux")]
    pub(crate) fn commit_signed_acceptance(
        &self,id:&str,artifact:&VerifiedArtifact,lifecycle:&mut impl Lifecycle,
        receipt:crate::fixture_transport::SignedAcceptance,
    )->io::Result<()> {
        let result=(|| {
            self.validate_local_acceptance(id,artifact,lifecycle)?;
            let (record,mut journal)=self.load()?;
            if receipt.transaction.replace('-', "")!=id || receipt.target_id!=self.owner_dev_id()?
                || receipt.peer_id==receipt.target_id || receipt.release!=record.target
                || receipt.artifact_sha256!=record.target_sha256 || receipt.key_sha256!=record.fingerprint
                || !valid_hex(&receipt.approval_sha256,64) {
                return Err(invalid("signed receipt binding differs"));
            }
            let proof=SignedCommitRecord {
                receipt,recovery_sha256:journal.recovery_sha256.clone().ok_or_else(||invalid("missing recovery digest"))?,
                previous_fields:[read_record(&self.root.join(self.records()[0]))?,
                    read_record(&self.root.join(self.records()[1]))?,read_record(&self.root.join(self.records()[2]))?],
            };
            let bytes=serde_json::to_vec(&proof).map_err(io::Error::other)?;
            if bytes.len() as u64>RECORD_LIMIT {return Err(invalid("acceptance record exceeds bound"));}
            self.require_unchanged(&record)?;
            let mut temporary=NamedTempFile::new_in(&self.root)?;
            temporary.write_all(&bytes)?;
            temporary.as_file().sync_all()?;
            temporary.persist_noclobber(self.root.join("signed-acceptance.json")).map_err(|error|error.error)?;
            sync_directory(&self.root)?;
            self.require_signed_commit_state(&record,&proof,false)?;
            let prior=[&record.previous.version,&record.previous.commit,&record.previous.manifest_sha256];
            let next=[&record.target.version,&record.target.commit,&record.target.manifest_sha256];
            for index in 0..3 {
                if prior[index]!=next[index] {
                    self.replace_trust_field(index,next[index].as_bytes())?;
                }
            }
            self.require_signed_commit_state(&record,&proof,true)?;
            self.require_hash(&self.root.join(BINARIES[0]),&record.target_sha256)?;
            lifecycle.require_running(&self.root.join(BINARIES[0]))?;
            journal.commit_accepted(&self.root.join("journal.json"),&crate::release::sha256(&bytes))
        })();
        if let Err(error)=result {
            // If final publication may already have succeeded, never undo an
            // accepted release. Otherwise restore known prior trust and image.
            let current=Journal::load(&self.root.join("journal.json"))?;
            if current.phase==Phase::Verifying {
                self.recover(lifecycle).map_err(|recovery|io::Error::other(
                    format!("signed commit failed; recovery unresolved: {recovery}")))?;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Inspect only a fully validated, locked local fixture transaction.
    pub fn status(&self) -> io::Result<Journal> {
        let (record, journal) = self.load()?;
        if journal.phase!=Phase::Accepted { self.require_unchanged(&record)?; }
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

        let (record,journal)=self.load()?;
        if lifecycle.binding()!=record.lifecycle_binding {
            return Err(invalid("transaction lifecycle binding differs"));
        }
        self.recover_bound(record,journal,lifecycle)
    }

    fn recover_bound(&self,record:Recovery,mut journal:Journal,lifecycle:&mut impl Lifecycle)->io::Result<()> {
        if !matches!(journal.phase,Phase::Staged|Phase::Applying|Phase::Verifying) {
            return Err(invalid("transaction not armed for recovery"));
        }
        #[cfg(target_os="linux")]
        if journal.phase==Phase::Verifying {
            match fs::symlink_metadata(self.root.join("signed-acceptance.json")) {
                Ok(_) => {
                    // A pre-commit crash may leave only expected old/target
                    // bytes. Never restore over unknown bytes or an Accepted
                    // journal. The marker remains as recovery evidence.
                    let (proof,_)=self.read_signed_commit(&record,&journal)?;
                    self.require_signed_commit_state(&record,&proof,false)?;
                    self.require_hash(&self.root.join(BINARIES[1]),&record.previous_sha256)?;
                    let live_hash=file_hash(&self.root.join(BINARIES[0]),MAX_ARTIFACT_BYTES)?;
                    if live_hash!=record.target_sha256 && live_hash!=record.previous_sha256 {
                        return Err(invalid("unknown live image during trust recovery"));
                    }
                    for index in 0..3 {
                        if file_hash(&self.root.join(self.records()[index]),RECORD_LIMIT)?!=record.record_hashes[index] {
                            self.replace_trust_field(index,&proof.previous_fields[index])?;
                        }
                    }
                }
                Err(error) if error.kind()==ErrorKind::NotFound=>{},
                Err(error)=>return Err(error),
            }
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
                verify_component_version(&live, &record.previous, &record.platform,self.component)?;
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
        lifecycle.require_stopped(&live)?;
        if hash == record.target_sha256 {
            self.copy_binary(&self.root.join(BINARIES[1]), BINARIES[0], &record.previous_sha256, true)?;
        }
        self.require_hash(&live, &record.previous_sha256)?;
        verify_component_version(&live, &record.previous, &record.platform,self.component)?;
        lifecycle.start(&live)?;
        lifecycle.require_running(&live)?;
        self.require_unchanged(&record)?;
        journal.advance(&self.root.join("journal.json"), Phase::RolledBack)
    }

    fn require_locked_root(&self) -> io::Result<()> {
        if Self::detect_component(&self.root)?!=self.component {return Err(invalid("trust domain changed"));}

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

        self.load_at(&self.root)
    }

    fn load_at(&self,directory:&Path)->io::Result<(Recovery,Journal)> {
        self.require_locked_root()?;
        let bytes = read_record(&directory.join("recovery.json"))?;
        let record: Recovery = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let journal_path = directory.join("journal.json");
        open_regular(&journal_path)?;
        let journal = Journal::load(&journal_path)?;
        self.validate_recovery_record(&record)?;
        if journal.recovery_sha256.as_deref() != Some(crate::release::sha256(&bytes).as_str())
            || journal.transaction_id != record.transaction_id || journal.target != record.target {
            return Err(invalid("recovery journal differs"));
        }
        if journal.phase==Phase::Accepted {
            #[cfg(target_os="linux")]
            {
                let (proof,_)=self.read_signed_commit_at(directory,&record,&journal)?;
                self.require_signed_commit_state(&record,&proof,true)?;
                self.require_hash(&self.root.join(BINARIES[0]),&record.target_sha256)?;
            }
            #[cfg(not(target_os="linux"))]
            return Err(invalid("signed acceptance not qualified on this platform"));
        }
        Ok((record, journal))
    }

    fn validate_recovery_record(&self,record:&Recovery)->io::Result<()> {
        record.previous.validate()?;
        record.target.validate()?;
        if !valid_hex(&record.transaction_id,32)
            || crate::release::compare_versions(&record.target.version, &record.previous.version)? != std::cmp::Ordering::Greater
            || !valid_hex(&record.previous_sha256, 64) || !valid_hex(&record.target_sha256, 64)
            || !valid_hex(&record.fingerprint, 64) || record.record_hashes.len() != if self.component.is_worker() {RECORDS.len()} else {RECORDS.len()+2}
            || record.record_hashes.iter().any(|hash| !valid_hex(hash, 64))
        {
            return Err(invalid("recovery record differs"));
        }
        if record.platform != native_platform()? {
            return Err(invalid("recovery platform differs"));
        }
        if record.component!=self.component {return Err(invalid("recovery component differs"));}
        self.artifact_name(&record.platform)?;
        Ok(())
    }

    #[cfg(target_os="linux")]
    fn history_path(&self,id:&str)->io::Result<PathBuf> {
        if !valid_hex(id,32) {return Err(invalid("invalid history transaction id"));}
        Ok(self.root.join(format!("history-{id}")))
    }

    #[cfg(target_os="linux")]
    fn require_fresh_transaction_id(&self,id:&str)->io::Result<()> {
        match fs::symlink_metadata(self.root.join(format!("preparation-abort-{id}.json"))) {
            Err(e) if e.kind()==ErrorKind::NotFound=>{},
            Err(e)=>return Err(e),
            Ok(_)=>return Err(invalid("transaction id already aborted")),
        }
        match fs::symlink_metadata(self.history_path(id)?) {
            Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),
            Err(e)=>Err(e),
            Ok(_)=>Err(invalid("transaction id already archived")),
        }
    }

    #[cfg(target_os="linux")]
    fn private_history(&self,path:&Path)->io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta=fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.uid()!=unsafe{libc::geteuid()} || meta.mode()&0o077!=0
            || fs::canonicalize(path)?!=path {
            return Err(invalid("unsafe transaction history directory"));
        }
        Ok(())
    }

    #[cfg(target_os="linux")]
    fn settled_record(&self,directory:&Path,id:&str,pin:&str)->io::Result<(Recovery,Journal)> {
        let (record,journal)=self.load_at(directory)?;
        if journal.transaction_id!=id || journal.recovery_sha256.as_deref()!=Some(pin)
            || !matches!(journal.phase,Phase::Accepted|Phase::RolledBack) {
            return Err(invalid("transaction not settled or owner pin differs"));
        }
        let live=self.root.join(BINARIES[0]);
        self.require_hash(&directory.join(BINARIES[1]),&record.previous_sha256)?;
        self.require_hash(&directory.join(BINARIES[2]),&record.target_sha256)?;
        if journal.phase==Phase::RolledBack {
            self.require_unchanged(&record)?;
            self.require_hash(&live,&record.previous_sha256)?;
            if directory.join("signed-acceptance.json").try_exists()? {
                self.read_signed_commit_at(directory,&record,&journal)?;
            }
        }
        Ok((record,journal))
    }

    /// Archive exact settled evidence before rearming. First publish a fully
    /// synced private copy; then move the identical originals into it. A
    /// durable retirement marker permits resuming an interrupted move.
    #[cfg(target_os="linux")]
    pub fn archive_settled(&self,id:&str,pin:&str,lifecycle:&mut impl Lifecycle)->io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.require_locked_root()?;
        if !valid_hex(pin,64) {return Err(invalid("independent recovery pin required"));}
        lifecycle.require_stopped(&self.root.join(BINARIES[0]))?;
        for name in ["owner-dev-journal.json","owner-dev-recovery.json"] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e),
                Ok(_)=>return Err(invalid("owner-managed evidence cannot be archived as signed")),
            }
        }
        let destination=self.history_path(id)?;
        let marker_path=self.root.join("retiring.json");
        let marker=match read_record(&marker_path) {
            Ok(bytes)=>serde_json::from_slice::<Retirement>(&bytes).map_err(io::Error::other)?,
            Err(e) if e.kind()==ErrorKind::NotFound=>{
                self.settled_record(&self.root,id,pin)?;
                let mut files=std::collections::BTreeMap::new();
                let mut names=vec!["journal.json","recovery.json",BINARIES[1],BINARIES[2]];
                match fs::symlink_metadata(self.root.join("signed-acceptance.json")) {
                    Ok(_)=>names.push("signed-acceptance.json"),
                    Err(e) if e.kind()==ErrorKind::NotFound=>{},
                    Err(e)=>return Err(e),
                }
                for name in names {
                    files.insert(name.to_owned(),file_hash(&self.root.join(name),MAX_ARTIFACT_BYTES)?);
                }
                let marker=Retirement{transaction_id:id.into(),recovery_sha256:pin.into(),files};
                match fs::symlink_metadata(&destination) {
                    Err(e) if e.kind()==ErrorKind::NotFound=>{
                        let temporary=tempfile::tempdir_in(&self.root)?;
                        fs::set_permissions(temporary.path(),fs::Permissions::from_mode(0o700))?;
                        self.private_history(temporary.path())?;
                        for (name,hash) in &marker.files {
                            let mut out=File::options().write(true).create_new(true).open(temporary.path().join(name))?;
                            copy_verified(open_regular(&self.root.join(name))?,&mut out,hash,MAX_ARTIFACT_BYTES)?;
                            out.set_permissions(fs::Permissions::from_mode(0o600))?;
                            out.sync_all()?;
                        }
                        sync_directory(temporary.path())?;
                        // The exclusive installation lock serializes publication.
                        fs::rename(temporary.path(),&destination)?;
                        sync_directory(&self.root)?;
                    }
                    Err(e)=>return Err(e),
                    Ok(_)=>{},
                }
                self.private_history(&destination)?;
                self.validate_retirement(&destination,&marker,id,pin)?;
                if destination.join("retired.json").try_exists()? {return Err(invalid("transaction already retired"));}
                let bytes=serde_json::to_vec(&marker).map_err(io::Error::other)?;
                let mut output=NamedTempFile::new_in(&self.root)?;
                output.write_all(&bytes)?;
                output.as_file().sync_all()?;
                output.persist_noclobber(&marker_path).map_err(|e|e.error)?;
                sync_directory(&self.root)?;
                marker
            }
            Err(e)=>return Err(e),
        };
        self.private_history(&destination)?;
        self.validate_retirement(&destination,&marker,id,pin)?;
        // Before moving anything, verify every remaining original is an exact
        // duplicate of its durable archived counterpart.
        for (name,hash) in &marker.files {
            match fs::symlink_metadata(self.root.join(name)) {
                Ok(_)=>self.require_hash(&self.root.join(name),hash)?,
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e),
            }
        }
        for name in marker.files.keys() {
            match fs::symlink_metadata(self.root.join(name)) {
                Ok(_)=>{
                    fs::rename(self.root.join(name),destination.join(name))?;
                    sync_directory(&destination)?;
                    sync_directory(&self.root)?;
                }
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e),
            }
        }
        self.validate_retirement(&destination,&marker,id,pin)?;
        if destination.join("retired.json").try_exists()? {return Err(invalid("retirement marker collision"));}
        fs::rename(&marker_path,destination.join("retired.json"))?;
        sync_directory(&destination)?;
        sync_directory(&self.root)
    }

    #[cfg(target_os="linux")]
    fn validate_retirement(&self,directory:&Path,marker:&Retirement,id:&str,pin:&str)->io::Result<()> {
        if marker.transaction_id!=id || marker.recovery_sha256!=pin
            || !["journal.json","recovery.json",BINARIES[1],BINARIES[2]].iter().all(|name|marker.files.contains_key(*name))
            || marker.files.keys().any(|name|!matches!(name.as_str(),"journal.json"|"recovery.json"|"signed-acceptance.json"|"previous"|"candidate"))
            || marker.files.contains_key("signed-acceptance.json")!=directory.join("signed-acceptance.json").try_exists()? {
            return Err(invalid("retirement binding differs"));
        }
        for (name,hash) in &marker.files {self.require_hash(&directory.join(name),hash)?;}
        self.settled_record(directory,id,pin)?;
        Ok(())
    }

    /// Recover only a pre-journal intent, under the independent owner pin.
    /// Existing copies are never overwritten; missing copies are reconstructed
    /// from the exact prior live image and retained, hash-pinned candidate.
    #[cfg(target_os="linux")]
    fn preparation_intent(&self,id:&str,pin:&str)->io::Result<Recovery> {
        self.require_locked_root()?;
        self.require_fresh_transaction_id(id)?;
        for name in ["journal.json","signed-acceptance.json","retiring.json","owner-dev-journal.json","owner-dev-recovery.json"] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e),
                Ok(_)=>return Err(invalid("preparation recovery not applicable")),
            }
        }
        let bytes=read_record(&self.root.join("recovery.json"))?;
        if !valid_hex(pin,64) || crate::release::sha256(&bytes)!=pin {
            return Err(invalid("preparation recovery digest differs"));
        }
        let record:Recovery=serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        self.validate_recovery_record(&record)?;
        if record.transaction_id!=id {return Err(invalid("preparation transaction differs"));}
        self.require_unchanged(&record)?;
        self.require_hash(&self.root.join(BINARIES[0]),&record.previous_sha256)?;
        Ok(record)
    }

    #[cfg(target_os="linux")]
    fn complete_preparation(&self,record:&Recovery,pin:&str,lifecycle:&mut impl Lifecycle)->io::Result<Journal> {
        let live=self.root.join(BINARIES[0]);
        lifecycle.require_stopped(&live)?;
        self.require_unchanged(record)?;
        self.require_hash(&live,&record.previous_sha256)?;
        // Verify all available evidence before creating either missing copy.
        let candidate_input=self.root.join("candidate-input");
        let copies=[(BINARIES[1],live.as_path(),record.previous_sha256.as_str()),
            (BINARIES[2],candidate_input.as_path(),record.target_sha256.as_str())];
        for (name,source,hash) in copies {
            match fs::symlink_metadata(self.root.join(name)) {
                Ok(_)=>self.require_hash(&self.root.join(name),hash)?,
                Err(e) if e.kind()==ErrorKind::NotFound=>self.require_hash(source,hash)?,
                Err(e)=>return Err(e),
            }
        }
        for (name,source,hash) in copies {
            match fs::symlink_metadata(self.root.join(name)) {
                Ok(_)=>self.require_hash(&self.root.join(name),hash)?,
                Err(e) if e.kind()==ErrorKind::NotFound=>self.copy_binary(source,name,hash,false)?,
                Err(e)=>return Err(e),
            }
        }
        self.require_unchanged(record)?;
        self.require_hash(&live,&record.previous_sha256)?;
        let journal=Journal {transaction_id:record.transaction_id.clone(),target:record.target.clone(),
            phase:Phase::Staged,recovery_sha256:Some(pin.into()),acceptance_sha256:None};
        journal.create(&self.root.join("journal.json"))?;
        Ok(journal)
    }

    /// Same-owner recovery for an interrupted preparation without an armed journal.
    #[cfg(target_os="linux")]
    pub fn recover_preparation(&self,id:&str,pin:&str,lifecycle:&mut impl Lifecycle)->io::Result<()> {
        let record=self.preparation_intent(id,pin)?;
        if lifecycle.binding()!=record.lifecycle_binding {return Err(invalid("preparation lifecycle differs"));}
        let journal=self.complete_preparation(&record,pin,lifecycle)?;
        self.recover_bound(record,journal,lifecycle)
    }

    #[cfg(target_os="linux")]
    pub fn recover_interrupted(&self,id:&str,pin:&str,lifecycle:&mut crate::lifecycle::linux::OwnedDevAgent)->io::Result<()> {
        match fs::symlink_metadata(self.root.join("journal.json")) {
            Err(e) if e.kind()==ErrorKind::NotFound=>{
                let record=self.preparation_intent(id,pin)?;
                let live=self.root.join(BINARIES[0]);
                lifecycle.require_retired_executor(&record.lifecycle_binding,&live)?;
                lifecycle.recover_retired_runtime(&live)?;
                let journal=self.complete_preparation(&record,pin,lifecycle)?;
                return self.recover_bound(record,journal,lifecycle);
            }
            Err(e)=>return Err(e),
            Ok(_)=>{},
        }
        let (record,journal)=self.load()?;
        if journal.transaction_id!=id || journal.recovery_sha256.as_deref()!=Some(pin)
            || !matches!(journal.phase,Phase::Staged|Phase::Applying|Phase::Verifying) {
            return Err(invalid("interrupted transaction owner pin or phase differs"));
        }
        let live=self.root.join(BINARIES[0]);
        lifecycle.require_retired_executor(&record.lifecycle_binding,&live)?;
        self.require_hash(&self.root.join(BINARIES[1]),&record.previous_sha256)?;
        self.require_hash(&self.root.join(BINARIES[2]),&record.target_sha256)?;
        let hash=file_hash(&live,MAX_ARTIFACT_BYTES)?;
        if hash!=record.previous_sha256 && hash!=record.target_sha256 {
            return Err(invalid("unknown live image during interrupted recovery"));
        }
        if journal.phase==Phase::Verifying && self.root.join("signed-acceptance.json").try_exists()? {
            let (proof,_)=self.read_signed_commit(&record,&journal)?;
            self.require_signed_commit_state(&record,&proof,false)?;
        } else {self.require_unchanged(&record)?;}
        lifecycle.recover_retired_runtime(&live)?;
        self.recover_bound(record,journal,lifecycle)
    }

    /// No signed artifact has been admitted locally. Preserve a separate
    /// immutable owner-abort witness, never fabricate an armed journal.
    #[cfg(target_os="linux")]
    fn abort_preparation(&self,approved:&crate::protocol::ApprovedFixture,lifecycle:&mut impl Lifecycle)->io::Result<()> {
        self.require_locked_root()?;
        self.require_unused_dev_trial()?;
        let id=approved.transaction().replace('-', "");
        self.require_fresh_transaction_id(&id)?;
        let live=self.root.join(BINARIES[0]);
        self.require_hash(&live,approved.previous_sha256())?;
        lifecycle.require_idle(&live)?;
        if self.owner_dev_id()?!=approved.target_id() {return Err(invalid("abort identity differs"));}
        let read=|name:&str|String::from_utf8(read_record(&self.root.join(name))?)
            .map(|v|v.trim().to_owned()).map_err(io::Error::other);
        let names=self.records();
        let previous=ReleasePin{version:read(names[0])?,commit:read(names[1])?,manifest_sha256:read(names[2])?};
        let fingerprint=read(names[3])?;
        self.validate_trust(&previous,&fingerprint)?;
        verify_component_version(&live,&previous,"linux/amd64",self.component)?;
        let hashes=self.record_hashes()?;
        let bytes=serde_json::to_vec(&serde_json::json!({
            "transaction_id":id,"target_id":approved.target_id(),"approval_sha256":approved.approval_sha256(),
            "component":self.component,"platform":"linux/amd64","previous":previous,
            "previous_sha256":approved.previous_sha256(),"fingerprint":fingerprint,"record_hashes":hashes
        })).map_err(io::Error::other)?;
        self.require_hash(&live,approved.previous_sha256())?;
        lifecycle.require_running(&live)?;
        if self.record_hashes()?!=hashes {return Err(invalid("abort trust changed"));}
        let mut temporary=NamedTempFile::new_in(&self.root)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(self.root.join(format!("preparation-abort-{id}.json"))).map_err(|e|e.error)?;
        sync_directory(&self.root)
    }

    fn validate_trust(&self, pin: &ReleasePin, fingerprint: &str) -> io::Result<()> {

        for (name, expected) in self.records()[..4].iter().zip([&pin.version, &pin.commit, &pin.manifest_sha256, fingerprint]) {
            let value = String::from_utf8(read_record(&self.root.join(name))?).map_err(io::Error::other)?;
            if value.trim() != expected {
                return Err(invalid("installed trust record differs"));
            }
        }
        let pem = String::from_utf8(read_record(&self.root.join(self.records()[4]))?).map_err(io::Error::other)?;
        installed_component_trust(pin.clone(), &pem, fingerprint,self.component)?;
        Ok(())
    }

    fn record_hashes(&self) -> io::Result<Vec<String>> {

        let mut hashes=self.records().iter().map(|name| file_hash(&self.root.join(name), RECORD_LIMIT)).collect::<io::Result<Vec<_>>>()?;
        if !self.component.is_worker() {
            hashes.push(file_hash(&self.root.join("worker-maintenance"),MAX_ARTIFACT_BYTES)?);
            hashes.push(file_hash(&self.root.join("ca.pem"),RECORD_LIMIT)?);
        }
        Ok(hashes)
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

/// Local-only recovery and archival entrypoint. The owner supplies the
/// exact previously retained recovery digest; no Gateway job can invoke it.
#[cfg(target_os="linux")]
pub fn execute_settled_or_recovery(args:&[std::ffi::OsString],recover:bool,stop:impl Fn()->bool)->io::Result<()> {
    use crate::lifecycle::linux::{DevComponent,OwnedDevAgent};
    let usage=||invalid("dev-pair-archive / dev-pair-recover ROOT COMPONENT HELPER_SHA_OR_DASH TRANSACTION_ID RECOVERY_SHA256");
    if args.len()!=5 {return Err(usage());}
    let value=|index:usize|args[index].to_str().ok_or_else(usage);
    let root=Path::new(&args[0]);
    let component=match (value(1)?,value(2)?) {
        ("signed-worker","-")=>DevComponent::Worker,
        ("signed-updater",pin) if valid_hex(pin,64)=>DevComponent::Updater{helper_sha256:pin.into()},
        _=>return Err(usage()),
    };
    let transaction=Transaction::open(root)?;
    if transaction.component.is_worker()!=(value(1)?=="signed-worker") {return Err(usage());}
    let mut lifecycle=OwnedDevAgent::new(root,component)?;
    let id=value(3)?;
    let pin=value(4)?;
    if !valid_hex(id,32)||!valid_hex(pin,64)||stop() {return Err(usage());}
    if !recover {
        transaction.archive_settled(id,pin,&mut lifecycle)?;
        println!("DEV_PAIR_ARCHIVED transaction={id}");
        return Ok(());
    }
    lifecycle.fence_signed_transaction(id)?;
    transaction.recover_interrupted(id,pin,&mut lifecycle)?;
    let live=root.join(BINARIES[0]);
    println!("DEV_PAIR_RECOVERED pid={}",lifecycle.pid().ok_or_else(usage)?);
    while !stop() {
        lifecycle.require_running(&live)?;
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    lifecycle.stop(&live)
}

/// Shared fixture boundary; inspecting it never opens a service or changes files.
/// Explicit local owner entrypoint for one native DEV trial. The executor
/// is the foreground owner of the target child, not a remote service manager.
/// Owner-managed trials stay Verifying; the explicit signed-worker path
/// requires separate authenticated acceptance before committing trust.
#[cfg(target_os = "linux")]
pub fn execute_owner_dev(args: &[std::ffi::OsString], stop: impl Fn()->bool) -> io::Result<()> {
    use crate::{config::UpdateOrigin,fixture_transport::FixtureSocket,
        lifecycle::linux::{DevComponent,DevPeer,OwnedDevAgent},protocol::ApprovedFixture};
    use rustls::pki_types::{CertificateDer,pem::PemObject};
    use std::time::Duration;
    let usage=||invalid("dev-pair-trial TARGET PEER PEER_PID COMPONENT HELPER_SHA_OR_DASH APPROVAL APPROVAL_SHA VERSION COMMIT MANIFEST_SHA TRIAL_ORIGIN");
    if args.len()!=11 { return Err(usage()); }
    let value=|index:usize|args[index].to_str().ok_or_else(usage);
    let target_root=Path::new(&args[0]);
    let peer_root=Path::new(&args[1]);
    let peer_pid=value(2)?.parse::<u32>().map_err(|_|usage())?;
    let signed=matches!(value(3)?,"signed-worker"|"signed-updater");
    let signed_component=if value(3)?=="signed-updater" {ReleaseComponent::Updater} else {ReleaseComponent::Worker};
    let component=match (value(3)?,value(4)?) {
        ("worker"|"signed-worker","-")=>DevComponent::Worker,
        ("updater"|"signed-updater",pin) if valid_hex(pin,64)=>DevComponent::Updater{helper_sha256:pin.into()},
        _=>return Err(usage()),
    };
    let release=ReleasePin{version:value(7)?.into(),commit:value(8)?.into(),manifest_sha256:value(9)?.into()};
    let approved=ApprovedFixture::from_owner_approval(Path::new(&args[5]),value(6)?,&release)?;
    let origin=UpdateOrigin::new(value(10)?)?;
    let mut lifecycle=OwnedDevAgent::new(target_root,component)?;
    let mut observer=DevPeer::new(peer_root,peer_pid)?;
    if target_root.starts_with(peer_root) || peer_root.starts_with(target_root) {
        return Err(invalid("independent owner DEV roots required"));
    }
    let target=Transaction::open(target_root)?;
    let peer=Transaction::open(peer_root)?;
    if signed && target.component!=signed_component {return Err(invalid("signed component trust domain differs"));}
    target.require_fresh_transaction_id(&approved.transaction().replace('-', ""))?;
    target.require_unused_dev_trial()?;
    peer.require_unused_dev_trial()?;
    if target.owner_dev_id()?!=approved.target_id() || peer.owner_dev_id()?!=approved.peer_id() {
        return Err(invalid("owner DEV enrollment identities differ"));
    }
    let live=target_root.join(BINARIES[0]);
    target.require_hash(&live,approved.previous_sha256())?;
    peer.require_hash(&peer_root.join(BINARIES[0]),approved.peer_sha256())?;
    observer.require_running(&peer_root.join(BINARIES[0]))?;
    let mut roots=rustls::RootCertStore::empty();
    let ca=read_record(&target_root.join("ca.pem"))?;
    roots.add(CertificateDer::from_pem_slice(&ca).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    if stop() { return Ok(()); }
    if signed { lifecycle.fence_signed_transaction(&approved.transaction().replace('-', ""))?; }
    lifecycle.start(&live)?;
    lifecycle.wait_connected(&live)?;
    println!("DEV_PAIR_TARGET_READY pid={}",lifecycle.pid().ok_or_else(usage)?);
    let (result,phase)=if signed {
        // Each signed component uses its own installed trust and inventory.
        let prepared=(||->io::Result<VerifiedArtifact> {
        let records=target.records();
        let read_text=|name:&str|String::from_utf8(read_record(&target_root.join(name))?)
            .map(|text|text.trim().to_owned()).map_err(io::Error::other);
        let previous=ReleasePin{version:read_text(records[0])?,commit:read_text(records[1])?,
            manifest_sha256:read_text(records[2])?};
        let fingerprint=read_text(records[3])?;
        let pem=String::from_utf8(read_record(&target_root.join(records[4]))?).map_err(io::Error::other)?;
        let trust=installed_component_trust(previous,&pem,&fingerprint,signed_component)?;
        let manifest=read_record(&target_root.join("signed-manifest"))?;
        let signature=read_record(&target_root.join("signed-manifest.sig"))?;
        let metadata=read_record(&target_root.join("signed-metadata"))?;
        let artifact=if signed_component.is_worker() {
            trust.verify(&release,&manifest,&signature,&metadata,"worker_mcp-linux-amd64")?
        } else {trust.verify_updater(&release,&manifest,&signature,&metadata)?};
        if artifact.sha256()!=approved.artifact_sha256() {return Err(invalid("signed approval artifact differs"));}
        let staged=crate::staging::stage(&artifact,open_regular(&target_root.join("candidate-input"))?,target_root)?;
        let id=approved.transaction().replace('-', "");
        target.prepare(&artifact,staged,approved.previous_sha256(),&id,"linux/amd64",&mut lifecycle)?;
        Ok(artifact)
        })();
        let id=approved.transaction().replace('-', "");
        let artifact=match prepared {
            Ok(artifact)=>artifact,
            Err(error)=>{
                // Only an entirely unarmed preparation may abort. A
                // persisted recovery intent must follow normal recovery.
                if target.abort_preparation(&approved,&mut lifecycle).is_ok() {
                    eprintln!("DEV_PAIR_PREPARATION_ABORTED transaction={id}");
                    while !stop() {
                        lifecycle.require_running(&live)?;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    lifecycle.stop(&live)?;
                }
                return Err(error);
            }
        };
        if stop() {
            target.recover(&mut lifecycle)?;
            lifecycle.stop(&live)?;
            return Err(invalid("staged signed DEV trial interrupted"));
        }
        let socket=FixtureSocket::connect_signed_dev(&origin,roots,&approved,&target)?;
        let result=socket.apply_signed_pair_and_accept(&target,&peer,approved.peer_sha256(),&mut observer,&artifact,&mut lifecycle);
        let phase=target.status()?.phase;
        (result,phase)
    } else {
        target.prepare_owner_dev(&peer,&approved,&target_root.join("candidate-input"),&mut lifecycle,&mut observer)?;
        if stop() {
            lifecycle.stop(&live)?;
            return Err(invalid("staged owner DEV trial interrupted; recovery evidence retained"));
        }
        let socket=FixtureSocket::connect_owner_dev(&origin,roots,&approved,&target)?;
        let result=socket.apply_owner_dev_trial(&target,&peer,&approved,&mut lifecycle,&mut observer);
        let phase=target.owner_dev_status(&approved)?.phase;
        (result,phase)
    };
    match (&result,phase) {
        (Ok(()),Phase::Verifying) if !signed=>println!("DEV_PAIR_VERIFYING pid={}",lifecycle.pid().ok_or_else(usage)?),
        (Ok(()),Phase::Accepted) if signed=>println!("DEV_PAIR_ACCEPTED pid={}",lifecycle.pid().ok_or_else(usage)?),
        (Err(_),Phase::RolledBack)=>eprintln!("DEV_PAIR_ROLLED_BACK pid={}",lifecycle.pid().ok_or_else(usage)?),
        _=>return Err(result.err().unwrap_or_else(||invalid("unexpected owner DEV phase"))),
    }
    // Keep the selected child alive under its existing owner. Neither a
    // successful observation nor a rollback restarts another service.
    while !stop() {
        lifecycle.require_running(&live)?;
        std::thread::sleep(Duration::from_millis(100));
    }
    lifecycle.stop(&live)?;
    result
}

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
