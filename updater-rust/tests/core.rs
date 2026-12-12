use std::cmp::Ordering;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

use mcp_worker_updater::config::{UpdateOrigin, installed_trust};
use mcp_worker_updater::journal::{Journal, Phase};
use mcp_worker_updater::release::{ReleasePin, TrustedRelease, compare_versions, sha256};
use mcp_worker_updater::staging::stage;
use tempfile::TempDir;

const FILES: [&str; 9] = [
    "worker_mcp-darwin-amd64", "worker_mcp-darwin-arm64",
    "worker_mcp-linux-386", "worker_mcp-linux-amd64",
    "worker_mcp-linux-arm64", "worker_mcp-linux-armv7",
    "worker_mcp-windows-amd64.exe", "worker_mcp-windows-arm64.exe",
    "WORKER_RELEASE",
];
const ARTIFACT: &[u8] = b"synthetic worker bytes, not executable";
const TARGET: &str = "worker_mcp-linux-amd64";

fn pin(version: &str) -> ReleasePin {
    ReleasePin {
        version: version.into(),
        commit: "a".repeat(40),
        manifest_sha256: "b".repeat(64),
    }
}

fn openssl(directory: &Path, args: &[&str]) {
    let output = Command::new("openssl").args(args).current_dir(directory).output().unwrap();
    assert!(output.status.success(), "synthetic OpenSSL fixture failed: {}", output.status);
}

struct Fixture {
    directory: TempDir,
    trust: TrustedRelease,
    target: ReleasePin,
    manifest: Vec<u8>,
    metadata: Vec<u8>,
    signature: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_artifact(ARTIFACT)
    }

    fn with_artifact(artifact: &[u8]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        openssl(directory.path(), &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "fixture.key"]);
        openssl(directory.path(), &["pkey", "-in", "fixture.key", "-pubout", "-out", "public.pem"]);
        openssl(directory.path(), &["pkey", "-in", "fixture.key", "-pubout", "-outform", "DER", "-out", "public.der"]);
        let der = fs::read(directory.path().join("public.der")).unwrap();
        let pem = fs::read_to_string(directory.path().join("public.pem")).unwrap();
        let fingerprint = sha256(&der);
        let trust = installed_trust(pin("2.4.5"), &pem, &fingerprint).unwrap();
        let mut target = pin("2.4.6");
        let metadata = format!("version={}\ncommit={}\n", target.version, target.commit).into_bytes();
        let mut manifest = String::new();
        for name in FILES {
            let data = if name == "WORKER_RELEASE" { &metadata[..] } else { artifact };
            manifest.push_str(&format!("{}  {name}\n", sha256(data)));
        }
        let manifest = manifest.into_bytes();
        target.manifest_sha256 = sha256(&manifest);
        let signature = sign(directory.path(), &manifest);
        Self { directory, trust, target, manifest, metadata, signature }
    }
}

fn sign(directory: &Path, manifest: &[u8]) -> Vec<u8> {
    fs::write(directory.join("manifest"), manifest).unwrap();
    openssl(directory, &["dgst", "-sha256", "-sign", "fixture.key", "-out", "signature", "manifest"]);
    fs::read(directory.join("signature")).unwrap()
}

#[test]
fn canonical_versions_and_origin() {
    assert_eq!(compare_versions("2.4.10", "2.4.9").unwrap(), Ordering::Greater);
    assert_eq!(compare_versions("999999999999999999999999999.0.0", "3.0.0").unwrap(), Ordering::Greater);
    for invalid in ["02.4.5", "2.4", "2.4.5-rc.1", "2.4.5\n", "2.4.５"] {
        assert!(compare_versions(invalid, "2.4.5").is_err());
    }
    assert_eq!(UpdateOrigin::new("https://example.invalid").unwrap().as_str(), "https://example.invalid/");
    for invalid in ["http://example.invalid", "https://user@example.invalid", "https://example.invalid/a", "https://example.invalid/?x=1", "https://example.invalid/#x", "https://example.invalid/a/..", "https://example.invalid:443"] {
        assert!(UpdateOrigin::new(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn signed_release_and_streaming_stage() {
    let fixture = Fixture::new();
    let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
    assert_eq!(artifact.filename(), TARGET);
    assert_eq!(artifact.release(), &fixture.target);
    assert_eq!(artifact.sha256(), sha256(ARTIFACT));
    let directory = tempfile::tempdir().unwrap();
    let staged = stage(&artifact, ARTIFACT, directory.path()).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), ARTIFACT);
    drop(staged);
    assert!(stage(&artifact, &b"tampered"[..], directory.path()).is_err());
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("synthetic failure"))
        }
    }
    assert!(stage(&artifact, BrokenReader, directory.path()).is_err());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

    let windows = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature,
        &fixture.metadata, "worker_mcp-windows-amd64.exe").unwrap();
    assert_eq!(windows.filename(), "worker_mcp-windows-amd64.exe");
    let staged = stage(&windows, ARTIFACT, directory.path()).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), ARTIFACT);
    assert!(stage(&windows, &b"tampered"[..], directory.path()).is_err());
}

#[test]
fn rejects_tamper_wrong_key_and_downgrade() {
    let fixture = Fixture::new();
    let mut tampered = fixture.signature.clone();
    tampered[0] ^= 1;
    assert!(fixture.trust.verify(&fixture.target, &fixture.manifest, &tampered, &fixture.metadata, TARGET).is_err());
    let mut target = fixture.target.clone();
    target.manifest_sha256 = "0".repeat(64);
    assert!(fixture.trust.verify(&target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).is_err());
    for version in ["2.4.5", "2.4.4"] {
        target = fixture.target.clone();
        target.version = version.into();
        assert!(fixture.trust.verify(&target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).is_err());
    }
    let mut metadata = fixture.metadata.clone();
    metadata.push(b'\n');
    assert!(fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &metadata, TARGET).is_err());
    assert!(fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, "../worker").is_err());
    let other = Fixture::new();
    assert!(other.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).is_err());
    let der = fs::read(fixture.directory.path().join("public.der")).unwrap();
    assert!(TrustedRelease::new(pin("2.4.5"), &der, &"0".repeat(64)).is_err());
    let mut trailing = der;
    trailing.push(0);
    assert!(TrustedRelease::new(pin("2.4.5"), &trailing, &sha256(&trailing)).is_err());
}

#[test]
fn rejects_resigned_noncanonical_inventory() {
    let fixture = Fixture::new();
    let mut lines: Vec<_> = std::str::from_utf8(&fixture.manifest).unwrap().lines().collect();
    lines.swap(0, 1);
    let reordered = format!("{}\n", lines.join("\n"));
    let crlf = std::str::from_utf8(&fixture.manifest).unwrap().replace('\n', "\r\n");
    let extra = format!("{}\n", std::str::from_utf8(&fixture.manifest).unwrap());
    let missing = format!("{}\n", lines[..8].join("\n"));
    for invalid in [reordered, crlf, extra, missing] {
        let signature = sign(fixture.directory.path(), invalid.as_bytes());
        let mut target = fixture.target.clone();
        target.manifest_sha256 = sha256(invalid.as_bytes());
        assert!(fixture.trust.verify(&target, invalid.as_bytes(), &signature, &fixture.metadata, TARGET).is_err());
    }
}

#[test]
fn journal_transitions_and_no_clobber() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal { transaction_id: "c".repeat(32), target: pin("2.4.6"), phase: Phase::Staged, recovery_sha256: None };
    journal.create(&path).unwrap();
    assert!(journal.create(&path).is_err());
    assert_eq!(Journal::load(&path).unwrap(), journal);
    assert!(journal.advance(&path, Phase::Accepted).is_err());
    let mut stale = journal.clone();
    journal.advance(&path, Phase::Applying).unwrap();
    assert!(stale.advance(&path, Phase::RolledBack).is_err());
    journal = Journal::load(&path).unwrap();
    journal.advance(&path, Phase::Verifying).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(journal.advance(&path, Phase::Accepted).is_err());
    assert_eq!(journal.phase, Phase::Verifying);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(Journal::load(&path).unwrap(), journal);
    journal.advance(&path, Phase::RolledBack).unwrap();
    assert_eq!(Journal::load(&path).unwrap().phase, Phase::RolledBack);
    assert!(journal.advance(&path, Phase::Applying).is_err());
    fs::write(&path, b"{").unwrap();
    assert!(Journal::load(&path).is_err());
    assert!(stale.create(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"{");
}

#[test]
fn journal_rejects_unproven_persisted_acceptance() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let journal = Journal { transaction_id: "c".repeat(32), target: pin("2.4.6"), phase: Phase::Accepted, recovery_sha256: Some("d".repeat(64)) };
    let bytes = serde_json::to_vec(&journal).unwrap();
    fs::write(&path, &bytes).unwrap();
    assert!(Journal::load(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn journal_rollback_and_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal { transaction_id: "d".repeat(32), target: pin("2.4.6"), phase: Phase::Staged, recovery_sha256: None };
    journal.create(&path).unwrap();
    journal.advance(&path, Phase::Applying).unwrap();
    journal.advance(&path, Phase::RolledBack).unwrap();
    assert_eq!(Journal::load(&path).unwrap().phase, Phase::RolledBack);
    assert!(journal.advance(&path, Phase::Applying).is_err());
    fs::write(&path, vec![b'x'; 4097]).unwrap();
    assert!(Journal::load(&path).is_err());
    #[cfg(unix)]
    {
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Journal::load(&link).is_err());
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod recovery_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Stdio};
    use mcp_worker_updater::lifecycle::Lifecycle;
    use mcp_worker_updater::recovery::Transaction;

    // Compile tiny local fixtures, never run a production artifact.
    fn executable(directory: &Path, name: &str, version: &str, fails: bool) -> Vec<u8> {
        let program = format!(
            "#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\nint main(int argc,char**argv){{if(argc==2 && strcmp(argv[1],\"version\")==0){{puts(\"worker_mcp {version} commit={} runtime=go1.26.10 linux/amd64\");return 0;}} {} }}\n",
            "a".repeat(40), if fails { "return 1;" } else { "for(;;) pause();" }
        );
        let source = directory.join(format!("{name}.c"));
        let binary = directory.join(name);
        fs::write(&source, program).unwrap();
        assert!(Command::new("cc").arg(&source).arg("-o").arg(&binary).status().unwrap().success());
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        fs::read(binary).unwrap()
    }

    struct ChildFixture {
        child: Option<Child>,
        refuse_idle: bool,
    }

    impl Lifecycle for ChildFixture {
        fn binding(&self) -> String {
            "owned-native-child-fixture".into()
        }

        fn require_idle(&mut self, executable: &Path) -> io::Result<()> {
            if self.refuse_idle {
                return Err(io::Error::other("synthetic active workload"));
            }
            self.require_running(executable)
        }

        fn stop(&mut self, _: &Path) -> io::Result<()> {
            if let Some(mut child) = self.child.take() {
                if child.try_wait()?.is_none() {
                    child.kill()?;
                }
                child.wait()?;
            }
            Ok(())
        }

        fn require_stopped(&mut self, _: &Path) -> io::Result<()> {
            if let Some(child) = self.child.as_mut() {
                if child.try_wait()?.is_none() {
                    return Err(io::Error::other("fixture child still running"));
                }
                self.child.take();
            }
            Ok(())
        }

        fn start(&mut self, executable: &Path) -> io::Result<()> {
            if self.child.is_some() {
                return Err(io::Error::other("duplicate fixture child"));
            }
            self.child = Some(Command::new(executable).stdin(Stdio::null())
                .stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
            std::thread::sleep(std::time::Duration::from_millis(100));
            self.require_running(executable)
        }

        fn require_running(&mut self, executable: &Path) -> io::Result<()> {
            let child = self.child.as_mut().ok_or_else(|| io::Error::other("missing child"))?;
            if child.try_wait()?.is_some() || fs::read_link(format!("/proc/{}/exe", child.id()))? != executable {
                return Err(io::Error::other("fixture process not running"));
            }
            Ok(())
        }
    }

    impl Drop for ChildFixture {
        fn drop(&mut self) {
            let _ = self.stop(Path::new(""));
        }
    }

    fn installation(root: &Path, fixture: &Fixture) {
        fs::write(root.join("fixture-only"), b"mcp-updater-disposable-fixture\n").unwrap();
        let old = pin("2.4.5");
        let der = fs::read(fixture.directory.path().join("public.der")).unwrap();
        for (name, value) in [
            ("release-version", old.version), ("release-commit", old.commit),
            ("release-manifest-sha256", old.manifest_sha256), ("release-key-sha256", sha256(&der)),
            ("config.json", "{}".into()), ("state.json", "{}".into()),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        fs::copy(fixture.directory.path().join("public.pem"), root.join("release-public-key.pem")).unwrap();
    }

    fn run_transaction(fails: bool, change_record: bool) {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", fails);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let transaction = Transaction::open(&root).unwrap();
        assert!(Transaction::open(&root).is_err());
        assert!(transaction.prepare(&artifact, staged, &sha256(&previous), &"e".repeat(32), "linux/amd64", &mut lifecycle).is_ok());
        lifecycle.refuse_idle = true;
        assert!(transaction.apply(&mut lifecycle).is_err());
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::Staged);
        assert_eq!(fs::read(&live).unwrap(), previous);
        lifecycle.refuse_idle = false;
        if change_record {
            fs::write(root.join("state.json"), b"changed").unwrap();
            assert!(transaction.apply(&mut lifecycle).is_err());
            assert_eq!(fs::read(&live).unwrap(), previous);
            return;
        }
        let result = transaction.apply(&mut lifecycle);
        if fails {
            assert!(result.is_err());
        } else {
            result.unwrap();
            assert_eq!(fs::read(&live).unwrap(), candidate);
            assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::Verifying);
            // Release the OS lock to simulate a process restart, then recover
            // from durable records rather than an in-memory journal.
            drop(transaction);
            let reopened = Transaction::open(&root).unwrap();
            reopened.recover(&mut lifecycle).unwrap();
            assert!(reopened.recover(&mut lifecycle).is_err());
        }
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(fs::read(root.join("previous")).unwrap(), previous);
        assert_eq!(fs::read(root.join("release-version")).unwrap(), b"2.4.5");
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::RolledBack);
        lifecycle.require_running(&live).unwrap();
    }

    #[test]
    fn staged_recovery_preserves_running_process() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let pid = lifecycle.child.as_ref().unwrap().id();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &"e".repeat(32), "linux/amd64", &mut lifecycle).unwrap();
        fs::write(root.join("state.json"), b"changed").unwrap();
        assert!(transaction.recover(&mut lifecycle).is_err());
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::Staged);
        fs::write(root.join("state.json"), b"{}").unwrap();
        transaction.recover(&mut lifecycle).unwrap();
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::RolledBack);
        assert_eq!(lifecycle.child.as_ref().unwrap().id(), pid);
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(fs::read(root.join("release-version")).unwrap(), b"2.4.5");
        lifecycle.require_running(&live).unwrap();
        assert!(transaction.apply(&mut lifecycle).is_err());
        assert!(transaction.recover(&mut lifecycle).is_err());
    }

    #[test]
    fn staged_recovery_restarts_verified_previous_after_child_exit() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let previous_pid = lifecycle.child.as_ref().unwrap().id();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &"e".repeat(32), "linux/amd64", &mut lifecycle).unwrap();
        assert_eq!(transaction.status().unwrap().phase, Phase::Staged);
        drop(transaction);
        let child = lifecycle.child.as_mut().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let reopened = Transaction::open(&root).unwrap();
        reopened.recover(&mut lifecycle).unwrap();
        assert_eq!(reopened.status().unwrap().phase, Phase::RolledBack);
        assert_ne!(lifecycle.child.as_ref().unwrap().id(), previous_pid);
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(fs::read(root.join("release-version")).unwrap(), b"2.4.5");
        lifecycle.require_running(&live).unwrap();
    }

    #[test]
    fn local_acceptance_checks_preserve_trust_and_rollback() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let transaction_id = "e".repeat(32);
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &transaction_id, "linux/amd64", &mut lifecycle).unwrap();
        assert!(transaction.validate_local_acceptance(&transaction_id, &artifact, &mut lifecycle).is_err());
        transaction.apply(&mut lifecycle).unwrap();
        let journal_path = root.join("journal.json");
        let journal_bytes = fs::read(&journal_path).unwrap();
        let pid = lifecycle.child.as_ref().unwrap().id();
        transaction.validate_local_acceptance(&transaction_id, &artifact, &mut lifecycle).unwrap();
        assert!(transaction.validate_local_acceptance(&"f".repeat(32), &artifact, &mut lifecycle).is_err());
        let other = Fixture::new();
        let other_artifact = other.trust.verify(&other.target, &other.manifest, &other.signature, &other.metadata, TARGET).unwrap();
        assert!(transaction.validate_local_acceptance(&transaction_id, &other_artifact, &mut lifecycle).is_err());
        for (name, replacement) in [("release-version", b"2.4.6".as_slice()), ("state.json", b"changed".as_slice()), ("previous", b"tampered".as_slice()), ("candidate", b"tampered".as_slice())] {
            let path = root.join(name);
            let original = fs::read(&path).unwrap();
            fs::write(&path, replacement).unwrap();
            assert!(transaction.validate_local_acceptance(&transaction_id, &artifact, &mut lifecycle).is_err());
            assert_eq!(fs::read(&path).unwrap(), replacement);
            fs::write(&path, original).unwrap();
        }
        assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);
        assert_eq!(fs::read(root.join("release-version")).unwrap(), b"2.4.5");
        assert_eq!(lifecycle.child.as_ref().unwrap().id(), pid);
        let mut journal = Journal::load(&journal_path).unwrap();
        assert!(journal.advance(&journal_path, Phase::Accepted).is_err());
        assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);
        transaction.recover(&mut lifecycle).unwrap();
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(Journal::load(&journal_path).unwrap().phase, Phase::RolledBack);
        assert!(transaction.validate_local_acceptance(&transaction_id, &artifact, &mut lifecycle).is_err());
    }

    #[test]
    fn trust_state_classification_never_authorizes_commit() {
        use mcp_worker_updater::recovery::TrustState;

        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let transaction_id = "e".repeat(32);
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &transaction_id, "linux/amd64", &mut lifecycle).unwrap();
        transaction.apply(&mut lifecycle).unwrap();
        drop(transaction);
        let transaction = Transaction::open(&root).unwrap();
        let journal_path = root.join("journal.json");
        let journal_bytes = fs::read(&journal_path).unwrap();
        let recovery_path = root.join("recovery.json");
        let recovery_bytes = fs::read(&recovery_path).unwrap();
        let pid = lifecycle.child.as_ref().unwrap().id();
        let version_path = root.join("release-version");
        let manifest_path = root.join("release-manifest-sha256");
        let previous_version = fs::read(&version_path).unwrap();
        let previous_manifest = fs::read(&manifest_path).unwrap();
        assert_eq!(transaction.classify_trust_state(&transaction_id).unwrap(), TrustState::Previous);
        assert!(transaction.classify_trust_state(&"f".repeat(32)).is_err());
        for (version, manifest, expected) in [
            (fixture.target.version.as_bytes(), previous_manifest.as_slice(), TrustState::Partial),
            (previous_version.as_slice(), fixture.target.manifest_sha256.as_bytes(), TrustState::Partial),
            (fixture.target.version.as_bytes(), fixture.target.manifest_sha256.as_bytes(), TrustState::Target),
            (b"2.4.7".as_slice(), fixture.target.manifest_sha256.as_bytes(), TrustState::Unexpected),
            (b"2.4.6\n".as_slice(), fixture.target.manifest_sha256.as_bytes(), TrustState::Unexpected),
        ] {
            // Only the disposable fixture simulates an interrupted writer.
            fs::write(&version_path, version).unwrap();
            fs::write(&manifest_path, manifest).unwrap();
            assert_eq!(transaction.classify_trust_state(&transaction_id).unwrap(), expected);
            assert!(transaction.validate_local_acceptance(&transaction_id, &artifact, &mut lifecycle).is_err());
            assert!(transaction.recover(&mut lifecycle).is_err());
            assert_eq!(fs::read(&version_path).unwrap(), version);
            assert_eq!(fs::read(&manifest_path).unwrap(), manifest);
            assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);
            assert_eq!(lifecycle.child.as_ref().unwrap().id(), pid);
        }
        fs::write(&version_path, previous_version).unwrap();
        fs::write(&manifest_path, previous_manifest).unwrap();
        // The commit is shared by both fixture releases; its original bytes
        // are mandatory, just like the immutable trust and identity records.
        for name in ["release-commit", "release-key-sha256", "release-public-key.pem", "config.json", "state.json"] {
            let path = root.join(name);
            let original = fs::read(&path).unwrap();
            let mut modified = original.clone();
            modified.push(b'\n');
            fs::write(&path, &modified).unwrap();
            assert_eq!(transaction.classify_trust_state(&transaction_id).unwrap(), TrustState::Unexpected);
            assert_eq!(fs::read(&path).unwrap(), modified);
            fs::write(&path, original).unwrap();
        }
        fs::write(&recovery_path, b"{}").unwrap();
        assert!(transaction.classify_trust_state(&transaction_id).is_err());
        fs::write(&recovery_path, &recovery_bytes).unwrap();
        let mut journal = Journal::load(&journal_path).unwrap();
        assert!(journal.advance(&journal_path, Phase::Accepted).is_err());
        journal.phase = Phase::Accepted;
        let forged = serde_json::to_vec(&journal).unwrap();
        fs::write(&journal_path, &forged).unwrap();
        assert!(transaction.classify_trust_state(&transaction_id).is_err());
        assert_eq!(fs::read(&journal_path).unwrap(), forged);
        fs::write(&journal_path, &journal_bytes).unwrap();
        assert_eq!(transaction.classify_trust_state(&transaction_id).unwrap(), TrustState::Previous);
        assert_eq!(fs::read(&recovery_path).unwrap(), recovery_bytes);
        assert_eq!(lifecycle.child.as_ref().unwrap().id(), pid);
        transaction.recover(&mut lifecycle).unwrap();
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(Journal::load(&journal_path).unwrap().phase, Phase::RolledBack);
    }

    #[test]
    fn interrupted_applying_and_tampered_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let mut lifecycle = ChildFixture { child: None, refuse_idle: false };
        let live = root.join("worker");
        lifecycle.start(&live).unwrap();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &"f".repeat(32), "linux/amd64", &mut lifecycle).unwrap();
        let journal_path = root.join("journal.json");
        let mut journal = Journal::load(&journal_path).unwrap();
        journal.advance(&journal_path, Phase::Applying).unwrap();
        lifecycle.stop(&live).unwrap();
        fs::copy(root.join("candidate"), &live).unwrap();
        drop(transaction);
        let reopened = Transaction::open(&root).unwrap();
        let record_path = root.join("recovery.json");
        let original = fs::read(&record_path).unwrap();
        let mut changed = original.clone();
        changed.push(b' ');
        fs::write(&record_path, changed).unwrap();
        assert!(reopened.recover(&mut lifecycle).is_err());
        assert_eq!(fs::read(&live).unwrap(), candidate);
        fs::write(&record_path, original).unwrap();
        reopened.recover(&mut lifecycle).unwrap();
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(Journal::load(&journal_path).unwrap().phase, Phase::RolledBack);
        lifecycle.require_running(&live).unwrap();
    }

    #[test]
    fn real_process_replace_and_reopened_recovery() {
        run_transaction(false, false);
    }

    #[test]
    fn failed_start_restores_previous_process() {
        run_transaction(true, false);
    }

    #[test]
    fn changed_identity_refuses_before_stop() {
        run_transaction(false, true);
    }

    #[test]
    fn linux_installation_binding_is_read_only_and_fixture_only() {
        use mcp_worker_updater::lifecycle::linux::FixtureSystemd;

        let directory = tempfile::tempdir().unwrap();
        let parent = fs::canonicalize(directory.path()).unwrap();
        let root = parent.join("installation");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let unit = "mcp-updater-fixture-binding-test.service";
        assert!(FixtureSystemd::new(unit, &root).is_err());
        let marker = root.join("fixture-only");
        fs::write(&marker, b"mcp-updater-disposable-fixture\n").unwrap();
        assert!(FixtureSystemd::new("worker_mcp.service", &root).is_err());
        assert!(FixtureSystemd::new("mcp-updater-fixture-.service", &root).is_err());
        let live = root.join("worker");
        fs::write(&live, b"synthetic executable bytes").unwrap();
        fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let adapter = FixtureSystemd::new(unit, &root).unwrap();
        let binding = adapter.binding();
        assert_eq!(FixtureSystemd::new(unit, &root).unwrap().binding(), binding);
        assert_ne!(FixtureSystemd::new("mcp-updater-fixture-other.service", &root).unwrap().binding(), binding);
        adapter.validate_installation(&live).unwrap();
        assert!(!root.join("update.lock").exists());
        let other = root.join("other");
        fs::write(&other, b"unrelated fixture bytes").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(adapter.validate_installation(&other).is_err());
        fs::set_permissions(&live, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(adapter.validate_installation(&live).is_err());
        fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.join("alias");
        fs::hard_link(&live, &link).unwrap();
        assert!(adapter.validate_installation(&live).is_err());
        fs::remove_file(&link).unwrap();
        fs::rename(&live, &link).unwrap();
        std::os::unix::fs::symlink(&link, &live).unwrap();
        assert!(adapter.validate_installation(&live).is_err());
        fs::remove_file(&live).unwrap();
        fs::rename(&link, &live).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(adapter.validate_installation(&live).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        adapter.validate_installation(&live).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"synthetic executable bytes");
        assert_eq!(fs::read(&other).unwrap(), b"unrelated fixture bytes");

        let transaction = Transaction::open(&root).unwrap();
        assert!(Transaction::open(&root).is_err());
        let lock = root.join("update.lock");
        let held_lock = root.join("held.lock");
        fs::rename(&lock, &held_lock).unwrap();
        fs::write(&lock, b"replacement lock").unwrap();
        let error = transaction.classify_trust_state(&"e".repeat(32)).unwrap_err();
        assert_eq!(error.to_string(), "fixture transaction lock differs");
        assert_eq!(fs::read(&lock).unwrap(), b"replacement lock");
        fs::remove_file(&lock).unwrap();
        fs::rename(&held_lock, &lock).unwrap();

        let old_root = parent.join("original-installation");
        fs::rename(&root, &old_root).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&marker, b"mcp-updater-disposable-fixture\n").unwrap();
        fs::write(&live, b"replacement bytes").unwrap();
        fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(adapter.validate_installation(&live).is_err());
        assert_ne!(FixtureSystemd::new(unit, &root).unwrap().binding(), binding);
        let error = transaction.classify_trust_state(&"e".repeat(32)).unwrap_err();
        assert_eq!(error.to_string(), "locked fixture root differs");
        assert_eq!(fs::read(&live).unwrap(), b"replacement bytes");
        assert_eq!(fs::read(old_root.join("worker")).unwrap(), b"synthetic executable bytes");
    }

    // Explicit opt-in on a disposable development host only. The unit lives
    // under /run, uses a unique name, and never reloads the global manager.
    #[test]
    #[ignore = "requires native development systemd and permission for a disposable runtime unit"]
    fn native_systemd_fixture_transaction() {
        use mcp_worker_updater::lifecycle::linux::FixtureSystemd;
        use std::fs::OpenOptions;
        use std::io::Write;
        struct UnitGuard {
            name: String,
            path: std::path::PathBuf,
        }
        impl Drop for UnitGuard {
            fn drop(&mut self) {
                let _ = Command::new("/usr/bin/systemctl").args(["stop", &self.name]).status();
                let _ = fs::remove_file(&self.path);
            }
        }
        assert_eq!(unsafe { libc::geteuid() }, 0, "fixture requires existing dev privileges");
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let previous = executable(&root, "worker", "2.4.5", false);
        let candidate = executable(&root, "fixture-new", "2.4.6", false);
        let fixture = Fixture::with_artifact(&candidate);
        installation(&root, &fixture);
        let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap();
        let staged = stage(&artifact, &candidate[..], &root).unwrap();
        let id = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new()).unwrap().expose();
        let name = format!("mcp-updater-fixture-{}.service", hex::encode(id));
        let path = Path::new("/run/systemd/system").join(&name);
        let live = root.join("worker");
        let mut unit = OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        let guard = UnitGuard { name: name.clone(), path };
        writeln!(unit, "[Unit]\nDescription=Disposable MCP updater fixture\n[Service]\nType=simple\nExecStart={}\nRestart=no\nKillMode=control-group\nTimeoutStopSec=5", live.display()).unwrap();
        unit.sync_all().unwrap();
        drop(unit);
        assert!(Command::new("/usr/bin/systemctl").args(["start", &name]).status().unwrap().success());
        let mut lifecycle = FixtureSystemd::new(&name, &root).unwrap();
        let transaction = Transaction::open(&root).unwrap();
        transaction.prepare(&artifact, staged, &sha256(&previous), &hex::encode(id), "linux/amd64", &mut lifecycle).unwrap();
        transaction.apply(&mut lifecycle).unwrap();
        assert_eq!(fs::read(&live).unwrap(), candidate);
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::Verifying);
        drop(transaction);
        Transaction::open(&root).unwrap().recover(&mut lifecycle).unwrap();
        assert_eq!(fs::read(&live).unwrap(), previous);
        assert_eq!(Journal::load(&root.join("journal.json")).unwrap().phase, Phase::RolledBack);
        lifecycle.require_running(&live).unwrap();
        drop(guard);
    }

    #[test]
    fn rejects_unmarked_and_symlinked_lock() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Transaction::open(&root).is_err());
        fs::write(root.join("fixture-only"), b"mcp-updater-disposable-fixture\n").unwrap();
        fs::write(root.join("unrelated"), b"untouched").unwrap();
        std::os::unix::fs::symlink(root.join("unrelated"), root.join("update.lock")).unwrap();
        assert!(Transaction::open(&root).is_err());
        assert_eq!(fs::read(root.join("unrelated")).unwrap(), b"untouched");
    }
}

#[cfg(unix)]
mod https_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use mcp_worker_updater::download::ReleaseDownloader;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    struct Server {
        _directory: TempDir,
        origin: String,
        roots: RootCertStore,
        thread: JoinHandle<Vec<String>>,
    }

    impl Server {
        #[allow(deprecated)]
        fn new(responses: Vec<(u16, Vec<u8>)>) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path();
            openssl(root, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Updater synthetic CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", "ca.key", "-out", "ca.pem"]);
            openssl(root, &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                "-keyout", "server.key", "-out", "server.csr"]);
            fs::write(root.join("extensions"), b"basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n").unwrap();
            openssl(root, &["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", "extensions", "-out", "server.pem"]);
            for (input, output) in [("ca.pem", "ca.der"), ("server.pem", "server.der")] {
                openssl(root, &["x509", "-in", input, "-outform", "DER", "-out", output]);
            }
            openssl(root, &["pkcs8", "-topk8", "-nocrypt", "-in", "server.key", "-outform", "DER", "-out", "server.der.key"]);
            let ca = CertificateDer::from(fs::read(root.join("ca.der")).unwrap());
            let cert = CertificateDer::from(fs::read(root.join("server.der")).unwrap());
            let key = PrivateKeyDer::try_from(fs::read(root.join("server.der.key")).unwrap()).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ca).unwrap();
            let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
                .with_single_cert(vec![cert], key).unwrap();
            let config = Arc::new(config);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let origin = format!("https://{}", listener.local_addr().unwrap());
            let thread = thread::spawn(move || {
                let mut paths = Vec::new();
                for (status, body) in responses {
                    let socket = accept(&listener);
                    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    let connection = ServerConnection::new(config.clone()).unwrap();
                    let mut stream = StreamOwned::new(connection, socket);
                    let mut request = String::new();
                    {
                        let mut reader = BufReader::new(&mut stream);
                        if reader.read_line(&mut request).is_err() || request.is_empty() {
                            return paths;
                        }
                        loop {
                            let mut header = String::new();
                            reader.read_line(&mut header).unwrap();
                            if header == "\r\n" || header.is_empty() {
                                break;
                            }
                        }
                    }
                    paths.push(request.split_whitespace().nth(1).unwrap().to_owned());
                    let location = if status == 302 { "Location: http://127.0.0.1:1/unsafe\r\n" } else { "" };
                    write!(stream, "HTTP/1.1 {status} fixture\r\nContent-Length: {}\r\n{location}Connection: close\r\n\r\n", body.len()).unwrap();
                    stream.write_all(&body).unwrap();
                    stream.flush().unwrap();
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
                paths
            });
            Self { _directory: directory, origin, roots, thread }
        }

        fn client(&self) -> ReleaseDownloader {
            ReleaseDownloader::with_roots(UpdateOrigin::new(&self.origin).unwrap(), self.roots.clone()).unwrap()
        }
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((socket, _)) => return socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        }
    }

    #[test]
    fn actual_tls_download_verifies_before_artifact() {
        let fixture = Fixture::new();
        let server = Server::new(vec![(200, fixture.manifest.clone()), (200, fixture.signature.clone()),
            (200, fixture.metadata.clone()), (200, ARTIFACT.to_vec())]);
        let directory = tempfile::tempdir().unwrap();
        let (artifact, staged) = server.client().download(&fixture.trust, &fixture.target, TARGET, directory.path()).unwrap();
        assert_eq!(artifact.sha256(), sha256(ARTIFACT));
        assert_eq!(fs::read(staged.path()).unwrap(), ARTIFACT);
        assert_eq!(server.thread.join().unwrap(), [
            "/worker/dist/SHA256SUMS", "/worker/dist/SHA256SUMS.sig",
            "/worker/dist/WORKER_RELEASE", "/worker/dist/worker_mcp-linux-amd64"]);
    }

    #[test]
    fn tls_redirect_and_503_fail_closed() {
        let fixture = Fixture::new();
        let directory = tempfile::tempdir().unwrap();
        for status in [302, 503] {
            let server = Server::new(vec![(status, Vec::new())]);
            assert!(server.client().download(&fixture.trust, &fixture.target, TARGET, directory.path()).is_err());
            assert_eq!(server.thread.join().unwrap(), ["/worker/dist/SHA256SUMS"]);
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn tls_unknown_ca_and_oversized_manifest_refused() {
        let fixture = Fixture::new();
        let directory = tempfile::tempdir().unwrap();
        let server = Server::new(vec![(200, fixture.manifest.clone())]);
        let wrong_ca = Server::new(vec![]);
        let client = ReleaseDownloader::with_roots(UpdateOrigin::new(&server.origin).unwrap(), wrong_ca.roots.clone()).unwrap();
        assert!(client.download(&fixture.trust, &fixture.target, TARGET, directory.path()).is_err());
        assert!(server.thread.join().unwrap().is_empty());
        assert!(wrong_ca.thread.join().unwrap().is_empty());
        let server = Server::new(vec![(200, vec![b'x'; 4097])]);
        assert!(server.client().download(&fixture.trust, &fixture.target, TARGET, directory.path()).is_err());
        assert_eq!(server.thread.join().unwrap(), ["/worker/dist/SHA256SUMS"]);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn tls_bad_signature_stops_before_binary() {
        let fixture = Fixture::new();
        let mut signature = fixture.signature.clone();
        signature[0] ^= 1;
        let server = Server::new(vec![(200, fixture.manifest.clone()), (200, signature), (200, fixture.metadata.clone())]);
        let directory = tempfile::tempdir().unwrap();
        assert!(server.client().download(&fixture.trust, &fixture.target, TARGET, directory.path()).is_err());
        assert_eq!(server.thread.join().unwrap(), [
            "/worker/dist/SHA256SUMS", "/worker/dist/SHA256SUMS.sig", "/worker/dist/WORKER_RELEASE"]);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
