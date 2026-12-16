use std::cmp::Ordering;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

use mcp_worker_updater::config::{UpdateOrigin, installed_trust,installed_updater_trust};
use mcp_worker_updater::journal::{Journal, Phase};
use mcp_worker_updater::release::{ReleasePin, ReleaseComponent, UPDATER_ARTIFACT, TrustedRelease, compare_versions, sha256};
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
fn independent_updater_inventory_and_trust_domain() {
    let f=Fixture::new();
    let pem=fs::read_to_string(f.directory.path().join("public.pem")).unwrap();
    let fingerprint=sha256(&fs::read(f.directory.path().join("public.der")).unwrap());
    let trust=installed_updater_trust(pin("0.1.4"),&pem,&fingerprint).unwrap();
    let mut target=pin("0.1.5");
    let metadata=format!("component=updater\nversion={}\ncommit={}\n",target.version,target.commit);
    let manifest=format!("{}  {UPDATER_ARTIFACT}\n{}  UPDATER_RELEASE\n",sha256(ARTIFACT),sha256(metadata.as_bytes()));
    target.manifest_sha256=sha256(manifest.as_bytes());
    let signature=sign(f.directory.path(),manifest.as_bytes());
    let verify=|trust:&TrustedRelease,target:&ReleasePin|trust.verify_updater(target,manifest.as_bytes(),&signature,metadata.as_bytes());
    let artifact=verify(&trust,&target).unwrap();
    assert_eq!(artifact.component(),ReleaseComponent::Updater);
    assert_eq!(artifact.sha256(),sha256(ARTIFACT));
    let worker_trust=installed_trust(pin("0.1.4"),&pem,&fingerprint).unwrap();
    assert!(verify(&worker_trust,&target).is_err());
    assert!(trust.verify(&f.target,&f.manifest,&f.signature,&f.metadata,TARGET).is_err());
    assert!(trust.verify_updater(&f.target,&f.manifest,&f.signature,&f.metadata).is_err());
    for version in ["0.1.4","0.1.3"] {
        let stale=installed_updater_trust(pin("0.1.5"),&pem,&fingerprint).unwrap();
        let mut old=target.clone();old.version=version.into();
        assert!(verify(&stale,&old).is_err());
    }
    let accepted=installed_updater_trust(target.clone(),&pem,&fingerprint).unwrap();
    assert!(verify(&accepted,&target).is_err());
    let other=Fixture::new();
    let other_pem=fs::read_to_string(other.directory.path().join("public.pem")).unwrap();
    let other_fingerprint=sha256(&fs::read(other.directory.path().join("public.der")).unwrap());
    let wrong=installed_updater_trust(pin("0.1.4"),&other_pem,&other_fingerprint).unwrap();
    assert!(verify(&wrong,&target).is_err());
    let mut bad=signature.clone();bad[0]^=1;
    assert!(trust.verify_updater(&target,manifest.as_bytes(),&bad,metadata.as_bytes()).is_err());
    let mut extra=manifest.clone();extra.push_str(&format!("{}  worker-maintenance-linux-amd64\n",sha256(ARTIFACT)));
    let mut extra_pin=target.clone();extra_pin.manifest_sha256=sha256(extra.as_bytes());
    assert!(trust.verify_updater(&extra_pin,extra.as_bytes(),&sign(f.directory.path(),extra.as_bytes()),metadata.as_bytes()).is_err());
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
    let mut journal = Journal { transaction_id: "c".repeat(32), target: pin("2.4.6"), phase: Phase::Staged, recovery_sha256: None, acceptance_sha256:None };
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
    let journal = Journal { transaction_id: "c".repeat(32), target: pin("2.4.6"), phase: Phase::Accepted, recovery_sha256: Some("d".repeat(64)), acceptance_sha256:None };
    let bytes = serde_json::to_vec(&journal).unwrap();
    fs::write(&path, &bytes).unwrap();
    assert!(Journal::load(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let mut forged=journal;
    fs::write(directory.path().join("signed-acceptance.json"),b"{}").unwrap();
    forged.acceptance_sha256=Some(mcp_worker_updater::release::sha256(b"{}"));
    fs::write(&path,serde_json::to_vec(&forged).unwrap()).unwrap();
    assert!(Journal::load(&path).is_err());
}

#[test]
fn journal_rollback_and_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.json");
    let mut journal = Journal { transaction_id: "d".repeat(32), target: pin("2.4.6"), phase: Phase::Staged, recovery_sha256: None, acceptance_sha256:None };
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
    use mcp_worker_updater::recovery::{Transaction,TrustState};

    #[test]
    #[ignore = "requires the existing unprivileged DEV controller service and disposable native enrollment"]
    fn native_owned_dev_agent_lifecycle() {
        use mcp_worker_updater::lifecycle::linux::{DevComponent, OwnedDevAgent};
        let root = std::path::PathBuf::from(std::env::var_os("MCP_TEST_DEV_AGENT_ROOT").expect("explicit disposable root"));
        let component = match std::env::var("MCP_TEST_DEV_AGENT_COMPONENT").unwrap().as_str() {
            "worker" => DevComponent::Worker,
            "updater" => DevComponent::Updater { helper_sha256: std::env::var("MCP_TEST_DEV_HELPER_SHA256").unwrap() },
            _ => panic!("unsupported DEV component"),
        };
        let image = root.join("worker");
        let mut lifecycle = OwnedDevAgent::new(&root, component).unwrap();
        let binding = lifecycle.binding();
        let state = fs::read(root.join("state.json")).unwrap();
        let config = fs::read(root.join("config.json")).unwrap();
        let mut old_pid = None;
        for _ in 0..2 {
            lifecycle.start(&image).unwrap();
            let pid = lifecycle.pid().unwrap();
            assert_ne!(old_pid, Some(pid));
            let deadline = std::time::Instant::now()+std::time::Duration::from_secs(8);
            while !root.join("connection-receipt.json").exists() {
                assert!(std::time::Instant::now()<deadline,"native reconnect receipt missing");
                lifecycle.require_running(&image).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            lifecycle.require_idle(&image).unwrap();
            assert!(lifecycle.require_stopped(&image).is_err());
            assert_eq!(lifecycle.binding(),binding);
            lifecycle.stop(&image).unwrap();
            lifecycle.require_stopped(&image).unwrap();
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            assert_eq!(fs::read(root.join("state.json")).unwrap(),state);
            assert_eq!(fs::read(root.join("config.json")).unwrap(),config);
            println!("OWNED_DEV_LIFECYCLE_OK pid={pid}");
            old_pid=Some(pid);
        }
    }

    #[test]
    #[ignore = "requires independent native DEV agent services and disposable Gateway"]
    fn native_owner_dev_pair_trial() {
        use mcp_worker_updater::{fixture_transport::FixtureSocket,protocol::ApprovedFixture,
            lifecycle::linux::{DevComponent,OwnedDevAgent,DevPeer}};
        let root=std::path::PathBuf::from(std::env::var_os("MCP_TEST_NATIVE_PAIR_ROOT").unwrap()).canonicalize().unwrap();
        assert_eq!(fs::read_to_string(root.join("fixture-only")).unwrap(),"native-owner-pair-dev\n");
        let target=root.join("target");
        let peer=root.join("peer");
        let component=match std::env::var("MCP_TEST_DEV_AGENT_COMPONENT").unwrap().as_str() {
            "worker"=>DevComponent::Worker,
            "updater"=>DevComponent::Updater{helper_sha256:std::env::var("MCP_TEST_DEV_HELPER_SHA256").unwrap()},
            _=>panic!("unsupported DEV component"),
        };
        let image=target.join("worker");
        let approval_path=root.join("approval.json");
        let bytes=fs::read(&approval_path).unwrap();
        let approval:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        let approval_pin=sha256(&bytes);
        let release=ReleasePin{version:approval["version"].as_str().unwrap().to_owned(),
            commit:"1".repeat(40),manifest_sha256:approval_pin.clone()};
        let approved=ApprovedFixture::from_owner_approval(&approval_path,&approval_pin,&release).unwrap();
        let fail=std::env::var("MCP_TEST_NATIVE_PAIR_REJECT").unwrap()=="1";
        let wait_file=|name:&str| {
            let path=root.join(name);
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(30);
            while !path.exists() {
                assert!(std::time::Instant::now()<deadline,"missing {name}");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            path
        };
        let mut lifecycle=OwnedDevAgent::new(&target,component).unwrap();
        lifecycle.start(&image).unwrap();
        lifecycle.wait_connected(&image).unwrap();
        let old_pid=lifecycle.pid().unwrap();
        wait_file("gateway-ready");
        let peer_pid=fs::read_to_string(root.join("peer-pid")).unwrap().parse().unwrap();
        let mut observer=DevPeer::new(&peer,peer_pid).unwrap();
        let transaction=Transaction::open(&target).unwrap();
        let peer_transaction=Transaction::open(&peer).unwrap();
        transaction.prepare_owner_dev(&peer_transaction,&approved,&target.join("candidate-input"),
            &mut lifecycle,&mut observer).unwrap();
        let mut roots=rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(fs::read(root.join("ca-cert.der")).unwrap())).unwrap();
        // Both proof keys now come from their actual native enrollments.
        let origin=UpdateOrigin::new(fs::read_to_string(root.join("trial-origin")).unwrap().trim()).unwrap();
        let socket=FixtureSocket::connect_owner_dev(&origin,roots,&approved,&transaction).unwrap();
        if fail {
            // Revoke the synthetic owner approval after the valid grant. The
            // real Gateway must not produce a reconnect receipt.
            fs::set_permissions(&approval_path,fs::Permissions::from_mode(0o644)).unwrap();
        }
        let result=socket.apply_owner_dev_trial(&transaction,&peer_transaction,&approved,&mut lifecycle,&mut observer);
        if fail {
            assert!(result.is_err(),"revoked trial must fail");
            assert_eq!(transaction.owner_dev_status(&approved).unwrap().phase,Phase::RolledBack);
            fs::set_permissions(&approval_path,fs::Permissions::from_mode(0o444)).unwrap();
            println!("NATIVE_AUTO_ROLLBACK_OK {:?}",result.unwrap_err());
        } else {
            result.unwrap();
            assert_eq!(transaction.owner_dev_status(&approved).unwrap().phase,Phase::Verifying);
            assert_eq!(sha256(&fs::read(&image).unwrap()),approved.artifact_sha256());
            assert_ne!(lifecycle.pid().unwrap(),old_pid);
            wait_file("gateway-result");
            println!("NATIVE_TRIAL_OK candidate_pid={:?}",lifecycle.pid());
            // DEV observation is not release acceptance. Restore for cleanup.
            transaction.recover_owner_dev(&approved,&mut lifecycle).unwrap();
        }
        assert_eq!(transaction.owner_dev_status(&approved).unwrap().phase,Phase::RolledBack);
        assert_eq!(sha256(&fs::read(&image).unwrap()),approved.previous_sha256());
        assert_ne!(lifecycle.pid().unwrap(),old_pid);
        observer.require_running(&peer.join("worker")).unwrap();
        wait_file("gateway-restored");
        println!("NATIVE_PAIR_OK old_pid={old_pid} restored_pid={:?} peer_pid={peer_pid} reject={fail}",lifecycle.pid());
        lifecycle.stop(&image).unwrap();
        fs::write(root.join("target-done"),b"done").unwrap();
    }

    // Compile tiny local fixtures, never run a production artifact.
    fn executable(directory: &Path, name: &str, version: &str, fails: bool) -> Vec<u8> {
        component_executable(directory,name,version,fails,false)
    }

    fn component_executable(directory:&Path,name:&str,version:&str,fails:bool,updater:bool)->Vec<u8> {
        let (command,identity,runtime)=if updater {("release-version","mcp-worker-updater","rustc1.100.1")} else {("version","worker_mcp","go1.26.10")};
        let program = format!(
            "#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\nint main(int argc,char**argv){{if(argc==2 && strcmp(argv[1],\"{command}\")==0){{puts(\"{identity} {version} commit={} runtime={runtime} linux/amd64\");return 0;}} {} }}\n",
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
        // An incomplete owner-managed transaction must also fence signed preparation.
        let orphan=root.join("owner-dev-journal.json");
        fs::write(&orphan,b"{}").unwrap();
        let refused_stage=stage(&artifact,&candidate[..],&root).unwrap();
        assert!(transaction.prepare(&artifact,refused_stage,&sha256(&previous),&"e".repeat(32),"linux/amd64",&mut lifecycle).is_err());
        assert!(!root.join("recovery.json").exists());
        assert_eq!(fs::read(&live).unwrap(),previous);
        fs::remove_file(orphan).unwrap();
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
    fn preparation_recovery_preserves_all_known_evidence() {
        // Reproduce each durable prefix of prepare(), on both trust domains.
        for updater in [false,true] {
            for copies in 0..=2 {
                let directory=tempfile::tempdir().unwrap();
                let root=fs::canonicalize(directory.path()).unwrap();
                fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
                let previous=component_executable(&root,"worker","2.4.5",false,updater);
                let candidate=component_executable(&root,"candidate-input","2.4.6",false,updater);
                let mut fixture=Fixture::with_artifact(&candidate);
                installation(&root,&fixture);
                if updater {
                    for suffix in ["version","commit","manifest-sha256","key-sha256","public-key.pem"] {
                        fs::rename(root.join(format!("release-{suffix}")),root.join(format!("updater-release-{suffix}"))).unwrap();
                    }
                    fs::write(root.join("worker-maintenance"),b"synthetic helper").unwrap();
                    fs::write(root.join("ca.pem"),b"synthetic CA").unwrap();
                    let pem=fs::read_to_string(root.join("updater-release-public-key.pem")).unwrap();
                    let fingerprint=fs::read_to_string(root.join("updater-release-key-sha256")).unwrap();
                    fixture.trust=installed_updater_trust(pin("2.4.5"),&pem,&fingerprint).unwrap();
                    fixture.metadata=format!("component=updater\nversion={}\ncommit={}\n",fixture.target.version,fixture.target.commit).into_bytes();
                    fixture.manifest=format!("{}  {UPDATER_ARTIFACT}\n{}  UPDATER_RELEASE\n",sha256(&candidate),sha256(&fixture.metadata)).into_bytes();
                    fixture.target.manifest_sha256=sha256(&fixture.manifest);
                    fixture.signature=sign(fixture.directory.path(),&fixture.manifest);
                }
                let artifact=if updater {
                    fixture.trust.verify_updater(&fixture.target,&fixture.manifest,&fixture.signature,&fixture.metadata).unwrap()
                } else { fixture.trust.verify(&fixture.target,&fixture.manifest,&fixture.signature,&fixture.metadata,TARGET).unwrap() };
                let live=root.join("worker");
                let mut lifecycle=ChildFixture{child:None,refuse_idle:false};
                lifecycle.start(&live).unwrap();
                let transaction=Transaction::open(&root).unwrap();
                let id="e".repeat(32);
                transaction.prepare(&artifact,stage(&artifact,&candidate[..],&root).unwrap(),&sha256(&previous),&id,"linux/amd64",&mut lifecycle).unwrap();
                let record=fs::read(root.join("recovery.json")).unwrap();
                let digest=sha256(&record);
                // Test-only fault injection recreates the persisted prefix.
                fs::remove_file(root.join("journal.json")).unwrap();
                if copies<2 {fs::remove_file(root.join("candidate")).unwrap();}
                if copies<1 {fs::remove_file(root.join("previous")).unwrap();}
                assert!(transaction.recover_preparation(&id,&digest,&mut lifecycle).is_err());
                lifecycle.stop(&live).unwrap();
                assert!(transaction.recover_preparation(&id,&"0".repeat(64),&mut lifecycle).is_err());
                assert!(!root.join("journal.json").exists());
                if copies<2 {
                    fs::write(root.join("candidate-input"),b"tampered").unwrap();
                    assert!(transaction.recover_preparation(&id,&digest,&mut lifecycle).is_err());
                    assert!(!root.join("journal.json").exists());
                    if copies==0 {assert!(!root.join("previous").exists());}
                    fs::write(root.join("candidate-input"),&candidate).unwrap();
                }
                transaction.recover_preparation(&id,&digest,&mut lifecycle).unwrap();
                assert_eq!(transaction.status().unwrap().phase,Phase::RolledBack);
                assert_eq!(fs::read(root.join("recovery.json")).unwrap(),record);
                assert_eq!(fs::read(root.join("previous")).unwrap(),previous);
                assert_eq!(fs::read(root.join("candidate")).unwrap(),candidate);
                assert_eq!(fs::read(&live).unwrap(),previous);
                lifecycle.require_running(&live).unwrap();
            }
        }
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

    // XU-01D: in-memory service state only. The existing recovery engine
    // performs the real journal and disposable binary-copy operations.
    // No systemd, signals, remote proof generation or service authority.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SyntheticPhase { Previous, Stopped, Candidate }

    struct SyntheticService<'a> {
        root: &'a Path,
        approval: &'a mcp_worker_updater::protocol::ApprovedFixture,
        peer: bool,
        phase: SyntheticPhase,
        generation: u64,
        drain_generation: Option<u64>,
        fenced: bool,
        active_jobs: usize,
        fail_candidate: bool,
        unconfirmed_stop: Option<SyntheticPhase>,
        stops: usize,
        starts: usize,
    }

    impl<'a> SyntheticService<'a> {
        fn bind(root: &'a Path, approval: &'a mcp_worker_updater::protocol::ApprovedFixture,
            peer: bool) -> io::Result<Self> {

            let denied = || io::Error::new(io::ErrorKind::PermissionDenied, "synthetic approval binding differs");
            if fs::read(root.join("fixture-only"))? != b"mcp-updater-disposable-fixture\n" {
                return Err(denied());
            }
            let state: serde_json::Value = serde_json::from_slice(&fs::read(root.join("state.json"))?)
                .map_err(io::Error::other)?;
            let (id, digest) = if peer {
                (approval.peer_id(), approval.peer_sha256())
            } else {
                (approval.target_id(), approval.previous_sha256())
            };
            if state["worker_id"].as_str() != Some(id)
                || sha256(&fs::read(root.join("worker"))?) != digest {
                return Err(denied());
            }
            Ok(Self { root, approval, peer, phase: SyntheticPhase::Previous,
                generation: 1, drain_generation: None, fenced: false,
                active_jobs: 0, fail_candidate: false, unconfirmed_stop: None, stops: 0, starts: 0 })
        }

        fn image(&self, path: &Path) -> io::Result<SyntheticPhase> {

            if path != self.root.join("worker") {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic path differs"));
            }
            let digest = sha256(&fs::read(path)?);
            if digest == if self.peer { self.approval.peer_sha256() } else { self.approval.previous_sha256() } {
                Ok(SyntheticPhase::Previous)
            } else if !self.peer && digest == self.approval.artifact_sha256() {
                Ok(SyntheticPhase::Candidate)
            } else {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic image not approved"))
            }
        }

        fn require_drain(&self) -> io::Result<()> {

            if self.peer || !self.fenced || self.active_jobs != 0
                || self.drain_generation != Some(self.generation) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic drain not current"));
            }
            Ok(())
        }
    }

    impl Lifecycle for SyntheticService<'_> {
        fn binding(&self) -> String {

            format!("synthetic-only:{}:{}:{}", self.root.display(), self.peer, self.approval.approval_sha256())
        }

        fn require_idle(&mut self, path: &Path) -> io::Result<()> {

            self.require_running(path)?;
            self.require_drain()
        }

        fn stop(&mut self, path: &Path) -> io::Result<()> {

            let image = self.image(path)?;
            if self.peer {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic peer read-only"));
            }
            if self.phase == SyntheticPhase::Stopped {
                return Ok(());
            }
            if self.phase != image {
                return Err(io::Error::other("synthetic running image differs"));
            }
            // The candidate has not been admitted for work; rollback is
            // possible with the same fence, even without a new drain receipt.
            if self.phase == SyntheticPhase::Previous {
                self.require_drain()?;
            } else if !self.fenced || self.active_jobs != 0 {
                return Err(io::Error::other("synthetic candidate not fenced"));
            }
            if self.unconfirmed_stop == Some(self.phase) {
                // A successful request is not proof that the service stopped.
                return Ok(());
            }
            self.phase = SyntheticPhase::Stopped;
            self.stops += 1;
            Ok(())
        }

        fn start(&mut self, path: &Path) -> io::Result<()> {

            let image = self.image(path)?;
            if self.peer || self.phase != SyntheticPhase::Stopped || !self.fenced {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic start not authorized"));
            }
            if image == SyntheticPhase::Candidate && self.fail_candidate {
                return Err(io::Error::other("synthetic candidate start failed"));
            }
            self.phase = image;
            self.generation += 1;
            self.starts += 1;
            Ok(())
        }

        fn require_running(&mut self, path: &Path) -> io::Result<()> {

            if self.phase != self.image(path)? {
                return Err(io::Error::other("synthetic service not running"));
            }
            Ok(())
        }

        fn require_stopped(&mut self, path: &Path) -> io::Result<()> {

            self.image(path)?;
            if self.phase != SyntheticPhase::Stopped {
                return Err(io::Error::other("synthetic service not stopped"));
            }
            Ok(())
        }
    }

    #[test]
    fn xu01d_synthetic_authorization_drain_and_recovery() {

        use mcp_worker_updater::{protocol::ApprovedFixture, recovery::PairedFixturePeer};
        for failure in ["stop", "start", "reconnect", "rollback-stop", "none"] {
            let directory = tempfile::tempdir().unwrap();
            let parent = fs::canonicalize(directory.path()).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let target_root = parent.join("target");
            let peer_root = parent.join("peer");
            for root in [&target_root, &peer_root] {
                fs::create_dir(root).unwrap();
                fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let previous = executable(&target_root, "worker", "2.4.5", false);
            let candidate = executable(&target_root, "fixture-new", "2.4.6", false);
            let peer_bytes = executable(&peer_root, "worker", "2.4.5", false);
            let fixture = Fixture::with_artifact(&candidate);
            installation(&target_root, &fixture);
            installation(&peer_root, &fixture);
            let target_id = "11111111-1111-4111-8111-111111111111";
            let peer_id = "22222222-2222-4222-8222-222222222222";
            for (root, id) in [(&target_root, target_id), (&peer_root, peer_id)] {
                fs::write(root.join("state.json"), serde_json::to_vec(&serde_json::json!({"worker_id":id})).unwrap()).unwrap();
            }
            let artifact = fixture.trust.verify(&fixture.target, &fixture.manifest,
                &fixture.signature, &fixture.metadata, TARGET).unwrap();
            let previous_pin = sha256(&previous);
            let peer_pin = sha256(&peer_bytes);
            let approval_bytes = serde_json::to_vec(&serde_json::json!({
                "transaction":"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "target":target_id,"peer":peer_id,"previous_sha256":previous_pin,
                "peer_sha256":peer_pin,"version":artifact.release().version,
                "artifact_sha256":artifact.sha256()
            })).unwrap();
            let approval_path = parent.join("approval.json");
            fs::write(&approval_path, &approval_bytes).unwrap();
            fs::set_permissions(&approval_path, fs::Permissions::from_mode(0o444)).unwrap();
            assert!(ApprovedFixture::from_owner_approval(&approval_path, &"0".repeat(64), artifact.release()).is_err());
            let approval = ApprovedFixture::from_owner_approval(&approval_path,
                &sha256(&approval_bytes), artifact.release()).unwrap();
            assert!(SyntheticService::bind(&peer_root, &approval, false).is_err());
            let mut target = SyntheticService::bind(&target_root, &approval, false).unwrap();
            let mut peer = SyntheticService::bind(&peer_root, &approval, true).unwrap();
            let live = target_root.join("worker");
            let peer_live = peer_root.join("worker");
            assert!(target.stop(&live).is_err());
            assert!(peer.stop(&peer_live).is_err());
            assert!(target.start(&peer_live).is_err());
            let transaction = Transaction::open(&target_root).unwrap();
            let peer_tx = Transaction::open(&peer_root).unwrap();
            let id = approval.transaction().replace('-', "");
            let staged = stage(&artifact, &candidate[..], &target_root).unwrap();
            assert!(transaction.prepare(&artifact, staged, &previous_pin, &id, "linux/amd64", &mut target).is_err());
            assert!(!target_root.join("recovery.json").exists());
            target.fenced = true;
            target.drain_generation = Some(target.generation);
            let staged = stage(&artifact, &candidate[..], &target_root).unwrap();
            transaction.prepare(&artifact, staged, &previous_pin, &id, "linux/amd64", &mut target).unwrap();
            let wrong_path=parent.join("wrong-approval.json");
            let mut wrong:serde_json::Value=serde_json::from_slice(&approval_bytes).unwrap();
            wrong["peer"]=serde_json::json!("33333333-3333-4333-8333-333333333333");
            let wrong_bytes=serde_json::to_vec(&wrong).unwrap();
            fs::write(&wrong_path,&wrong_bytes).unwrap();
            fs::set_permissions(&wrong_path,fs::Permissions::from_mode(0o444)).unwrap();
            let wrong_approval=ApprovedFixture::from_owner_approval(&wrong_path,&sha256(&wrong_bytes),artifact.release()).unwrap();
            assert!(transaction.apply_approved_paired_fixture(PairedFixturePeer {
                transaction:&peer_tx,sha256:&peer_pin,lifecycle:&mut peer
            },&wrong_approval,&artifact,&mut target,|_,_,_|panic!("wrong peer identity must not activate")).is_err());
            assert_eq!(target.stops,0);
            assert_eq!(transaction.status().unwrap().phase,Phase::Staged);
            // A stale drain and an active job must each refuse activation.
            for (generation, jobs) in [(0, 0), (target.generation, 1)] {
                target.drain_generation = Some(generation);
                target.active_jobs = jobs;
                assert!(transaction.apply_approved_paired_fixture(PairedFixturePeer {
                    transaction: &peer_tx, sha256: &peer_pin, lifecycle: &mut peer
                }, &approval, &artifact, &mut target, |_, _, _| panic!("undrained service must not activate")).is_err());
                assert_eq!(transaction.status().unwrap().phase, Phase::Staged);
                assert_eq!(target.stops, 0);
                assert_eq!(target.starts, 0);
                assert_eq!(fs::read(&live).unwrap(), previous);
            }
            target.active_jobs = 0;
            target.drain_generation = Some(target.generation);
            target.fail_candidate = failure == "start";
            target.unconfirmed_stop = match failure {
                "stop"=>Some(SyntheticPhase::Previous),
                "rollback-stop"=>Some(SyntheticPhase::Candidate),
                _=>None,
            };
            let result = transaction.apply_approved_paired_fixture(PairedFixturePeer {
                transaction: &peer_tx, sha256: &peer_pin, lifecycle: &mut peer
            }, &approval, &artifact, &mut target, |_, digest, service| {
                assert_eq!(digest, approval.artifact_sha256());
                assert_eq!(service.phase, SyntheticPhase::Candidate);
                if matches!(failure,"reconnect"|"rollback-stop") {
                    return Err(io::Error::other("synthetic reconnect rejected"));
                }
                Ok(())
            });
            if matches!(failure,"stop"|"rollback-stop") {
                assert!(result.is_err());
                if failure=="stop" {
                    assert_eq!(transaction.status().unwrap().phase,Phase::Applying);
                    assert_eq!(fs::read(&live).unwrap(),previous);
                    assert_eq!(target.starts,0);
                } else {
                    assert_eq!(transaction.status().unwrap().phase,Phase::Verifying);
                    assert_eq!(fs::read(&live).unwrap(),candidate);
                }
                // Recovery cannot claim success while the target is still
                // running. Retain the journal and image until proof is possible.
                target.unconfirmed_stop=None;
                transaction.recover(&mut target).unwrap();
            } else if failure == "none" {
                result.unwrap();
                assert_eq!(transaction.status().unwrap().phase, Phase::Verifying);
                transaction.recover(&mut target).unwrap();
            } else {
                assert!(result.is_err());
            }
            assert_eq!(transaction.status().unwrap().phase, Phase::RolledBack);
            assert_eq!(target.phase, SyntheticPhase::Previous);
            assert_eq!(fs::read(&live).unwrap(), previous);
            assert_eq!(fs::read(target_root.join("release-version")).unwrap(), b"2.4.5");
            assert_eq!(fs::read(&peer_live).unwrap(), peer_bytes);
            assert_eq!((peer.stops, peer.starts, peer.generation), (0, 0, 1));
            assert_eq!(peer.phase, SyntheticPhase::Previous);
            assert!(transaction.recover(&mut target).is_err());
        }
    }

    #[test]
    fn paired_fixture_trial_preserves_peer_and_rolls_back_failed_reconnect() {
        // Independently exercise the signed transaction and interrupted
        // trust commit for both component inventories. These are synthetic
        // executable fixtures, not published release artifacts.
        for (target_name, receipt_kind) in [
            ("primary", "observed"),
            ("maintenance", "observed"),
            ("primary", "wrong_transaction"),
            ("maintenance", "unexpected_acceptance"),
            ("maintenance", "disconnect"),
            ("primary", "signed_accepted"),
            ("maintenance", "signed_accepted"),
            ("primary", "signed_wrong_release"),
            ("maintenance", "signed_interrupted"),
            ("updater", "signed_accepted"),
            ("updater", "signed_wrong_component"),
            ("updater", "signed_interrupted"),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let target_root = parent.path().join(target_name);
            let peer_root = parent.path().join(if target_name == "primary" { "maintenance" } else { "primary" });
            for root in [&target_root, &peer_root] {
                fs::create_dir(root).unwrap();
                fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let updater=target_name=="updater";
            let previous = component_executable(&target_root, "worker", "2.4.5", false,updater);
            let candidate = component_executable(&target_root, "fixture-new", "2.4.6", false,updater);
            let peer_bytes = executable(&peer_root, "worker", "2.4.5", false);
            let mut fixture = Fixture::with_artifact(&candidate);
            installation(&target_root, &fixture);
            installation(&peer_root, &fixture);
            let trust_name=|suffix:&str|format!("{}release-{suffix}",if updater {"updater-"}else{""});
            if updater {
                for suffix in ["version","commit","manifest-sha256","key-sha256","public-key.pem"] {
                    fs::rename(target_root.join(format!("release-{suffix}")),target_root.join(trust_name(suffix))).unwrap();
                }
                fs::write(target_root.join("worker-maintenance"),b"synthetic independently pinned helper").unwrap();
                fs::write(target_root.join("ca.pem"),b"synthetic local CA").unwrap();
                // No implicit adoption of Worker trust or ambiguous roots.
                fs::write(target_root.join("release-version"),b"2.4.5").unwrap();
                assert!(Transaction::open(&target_root).is_err());
                fs::remove_file(target_root.join("release-version")).unwrap();
                let pem=fs::read_to_string(target_root.join(trust_name("public-key.pem"))).unwrap();
                let fingerprint=fs::read_to_string(target_root.join(trust_name("key-sha256"))).unwrap();
                fixture.trust=installed_updater_trust(pin("2.4.5"),&pem,&fingerprint).unwrap();
                fixture.metadata=format!("component=updater\nversion={}\ncommit={}\n",fixture.target.version,fixture.target.commit).into_bytes();
                fixture.manifest=format!("{}  {UPDATER_ARTIFACT}\n{}  UPDATER_RELEASE\n",sha256(&candidate),sha256(&fixture.metadata)).into_bytes();
                fixture.target.manifest_sha256=sha256(&fixture.manifest);
                fixture.signature=sign(fixture.directory.path(),&fixture.manifest);
            }
            let primary = "11111111-1111-4111-8111-111111111111";
            let maintenance = "22222222-2222-4222-8222-222222222222";
            let (target_id, peer_id) = if target_name == "primary" { (primary, maintenance) } else { (maintenance, primary) };
            for (root, id) in [(&target_root, target_id), (&peer_root, peer_id)] {
                fs::write(root.join("state.json"), serde_json::to_vec(&serde_json::json!({"worker_id":id})).unwrap()).unwrap();
            }
            let artifact = if updater {
                fixture.trust.verify_updater(&fixture.target,&fixture.manifest,&fixture.signature,&fixture.metadata).unwrap()
            } else {
                fixture.trust.verify(&fixture.target, &fixture.manifest, &fixture.signature, &fixture.metadata, TARGET).unwrap()
            };
            let staged = stage(&artifact, &candidate[..], &target_root).unwrap();
            let mut target = ChildFixture { child: None, refuse_idle: false };
            let mut peer = ChildFixture { child: None, refuse_idle: false };
            let target_live = target_root.join("worker");
            let peer_live = peer_root.join("worker");
            target.start(&target_live).unwrap();
            peer.start(&peer_live).unwrap();
            let target_pid = target.child.as_ref().unwrap().id();
            let peer_pid = peer.child.as_ref().unwrap().id();
            let transaction = Transaction::open(&target_root).unwrap();
            let peer_tx = Transaction::open(&peer_root).unwrap();
            // This existing fixture adapter has a constant binding. Wrap only
            // the fixture lifecycle with its unique locally selected root.
            struct BoundChild<'a> { inner: &'a mut ChildFixture, root: &'a Path }
            impl Lifecycle for BoundChild<'_> {
                fn binding(&self) -> String { format!("owned-child:{}", self.root.display()) }
                fn require_idle(&mut self, path: &Path) -> io::Result<()> { self.inner.require_idle(path) }
                fn stop(&mut self, path: &Path) -> io::Result<()> { self.inner.stop(path) }
                fn start(&mut self, path: &Path) -> io::Result<()> { self.inner.start(path) }
                fn require_running(&mut self, path: &Path) -> io::Result<()> { self.inner.require_running(path) }
                fn require_stopped(&mut self, path: &Path) -> io::Result<()> { self.inner.require_stopped(path) }
            }
            let mut target = BoundChild { inner: &mut target, root: &target_root };
            let mut peer = BoundChild { inner: &mut peer, root: &peer_root };
            let id = "e".repeat(32);
            let peer_pin = sha256(&peer_bytes);
            transaction.prepare(&artifact, staged, &sha256(&previous), &id, "linux/amd64", &mut target).unwrap();
            assert!(Transaction::open(&peer_root).is_err());
            assert!(transaction.apply_paired_fixture(mcp_worker_updater::recovery::PairedFixturePeer {transaction:&peer_tx,sha256:&"0".repeat(64),lifecycle:&mut peer}, &id, &artifact, &mut target, |_, _, _| panic!("bad peer must not activate")).is_err());
            assert!(transaction.apply_paired_fixture(mcp_worker_updater::recovery::PairedFixturePeer {transaction:&peer_tx,sha256:&peer_pin,lifecycle:&mut peer}, &"f".repeat(32), &artifact, &mut target, |_, _, _| panic!("wrong approval must not activate")).is_err());
            target.inner.refuse_idle = true;
            assert!(transaction.apply_paired_fixture(mcp_worker_updater::recovery::PairedFixturePeer {transaction:&peer_tx,sha256:&peer_pin,lifecycle:&mut peer}, &id, &artifact, &mut target, |_, _, _| panic!("busy target must not activate")).is_err());
            target.inner.refuse_idle = false;
            assert_eq!(transaction.status().unwrap().phase, Phase::Staged);
            assert_eq!(target.inner.child.as_ref().unwrap().id(), target_pid);
            assert_eq!(peer.inner.child.as_ref().unwrap().id(), peer_pid);
            assert_eq!(fs::read(&target_live).unwrap(), previous);
            let approval = serde_json::to_vec(&serde_json::json!({
                "transaction":"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "target":target_id,"peer":peer_id,"previous_sha256":sha256(&previous),
                "peer_sha256":peer_pin,"version":artifact.release().version,
                "artifact_sha256":artifact.sha256()
            })).unwrap();
            fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let approval_path = fs::canonicalize(parent.path()).unwrap().join("approval.json");
            fs::write(&approval_path, &approval).unwrap();
            fs::set_permissions(&approval_path, fs::Permissions::from_mode(0o444)).unwrap();
            let approved = mcp_worker_updater::protocol::ApprovedFixture::from_owner_approval(
                &approval_path, &sha256(&approval), artifact.release()).unwrap();
            let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
            let (socket, server, _tls_fixture) = super::https_tests::paired_wss(&approved, &key, receipt_kind,artifact.fingerprint(),artifact.component());
            let signed=receipt_kind.starts_with("signed_");
            let reconnect_fails = !matches!(receipt_kind,"observed"|"signed_accepted"|"signed_interrupted");
            let result = if signed {
                socket.apply_signed_pair_and_accept(&transaction,&peer_tx,&peer_pin,&mut peer,&artifact,&mut target)
            } else {
                socket.apply_paired_trial(&transaction, &peer_tx, &peer_pin, &mut peer, &artifact, &mut target)
            };
            server.join().unwrap();
            assert_eq!(peer.inner.child.as_ref().unwrap().id(), peer_pid);
            peer.require_running(&peer_live).unwrap();
            assert_eq!(fs::read(&peer_live).unwrap(), peer_bytes);
            if signed && !reconnect_fails {
                result.unwrap();
                let journal=transaction.status().unwrap();
                assert_eq!(journal.phase,Phase::Accepted);
                assert_eq!(transaction.classify_trust_state(&id).unwrap(),TrustState::Target);
                assert_eq!(fs::read(&target_live).unwrap(),candidate);
                assert_eq!(fs::read(target_root.join(trust_name("version"))).unwrap(),b"2.4.6");
                assert_eq!(fs::read(peer_root.join("release-version")).unwrap(),b"2.4.5");
                let pem=fs::read_to_string(target_root.join(trust_name("public-key.pem"))).unwrap();
                if updater {
                    let new_trust=installed_updater_trust(artifact.release().clone(),&pem,artifact.fingerprint()).unwrap();
                    assert!(new_trust.verify_updater(&fixture.target,&fixture.manifest,&fixture.signature,&fixture.metadata).is_err());
                } else {
                    let new_trust=installed_trust(artifact.release().clone(),&pem,artifact.fingerprint()).unwrap();
                    assert!(new_trust.verify(&fixture.target,&fixture.manifest,&fixture.signature,&fixture.metadata,TARGET).is_err());
                }
                drop(transaction);
                let reopened=Transaction::open(&target_root).unwrap();
                assert_eq!(reopened.status().unwrap().phase,Phase::Accepted);
                assert!(reopened.recover(&mut target).is_err());
                // A genuinely newer signed successor still cannot overwrite
                // the previous settled transaction's durable evidence.
                let mut successor=artifact.release().clone();
                successor.version="2.4.7".into();
                let successor_bytes=component_executable(&target_root,"next-candidate","2.4.7",false,updater);
                let successor_metadata=if updater {
                    format!("component=updater\nversion={}\ncommit={}\n",successor.version,successor.commit)
                } else {format!("version={}\ncommit={}\n",successor.version,successor.commit)};
                let mut successor_manifest=String::new();
                let names:&[&str]=if updater {&[UPDATER_ARTIFACT,"UPDATER_RELEASE"]} else {&FILES};
                for name in names {
                    let digest=if matches!(*name,"WORKER_RELEASE"|"UPDATER_RELEASE") {sha256(successor_metadata.as_bytes())} else {sha256(&successor_bytes)};
                    successor_manifest.push_str(&format!("{digest}  {name}\n"));
                }
                successor.manifest_sha256=sha256(successor_manifest.as_bytes());
                let signature=sign(fixture.directory.path(),successor_manifest.as_bytes());
                let verified=if updater {
                    installed_updater_trust(artifact.release().clone(),&pem,artifact.fingerprint()).unwrap()
                        .verify_updater(&successor,successor_manifest.as_bytes(),&signature,successor_metadata.as_bytes()).unwrap()
                } else {
                    installed_trust(artifact.release().clone(),&pem,artifact.fingerprint()).unwrap()
                        .verify(&successor,successor_manifest.as_bytes(),&signature,successor_metadata.as_bytes(),TARGET).unwrap()
                };
                let staged=stage(&verified,&successor_bytes[..],&target_root).unwrap();
                let pid=target.inner.child.as_ref().unwrap().id();
                let old_journal=fs::read(target_root.join("journal.json")).unwrap();
                let old_marker=fs::read(target_root.join("signed-acceptance.json")).unwrap();
                let error=reopened.prepare(&verified,staged,artifact.sha256(),&"f".repeat(32),"linux/amd64",&mut target).unwrap_err();
                assert!(error.to_string().contains("existing recovery evidence"));
                assert_eq!(target.inner.child.as_ref().unwrap().id(),pid);
                assert_eq!(fs::read(target_root.join("journal.json")).unwrap(),old_journal);
                assert_eq!(fs::read(target_root.join("signed-acceptance.json")).unwrap(),old_marker);
                assert_eq!(fs::read(&target_live).unwrap(),candidate);
                assert_eq!(reopened.status().unwrap().phase,Phase::Accepted);
                if receipt_kind=="signed_interrupted" {
                    // Simulate a power interruption BEFORE final journal
                    // publication on this disposable fixture, not rollback of
                    // an actually accepted release through a public API.
                    let mut before_commit=journal;
                    before_commit.phase=Phase::Verifying;
                    before_commit.acceptance_sha256=None;
                    fs::write(target_root.join("journal.json"),serde_json::to_vec(&before_commit).unwrap()).unwrap();
                    fs::write(target_root.join(trust_name("manifest-sha256")),artifact.previous().manifest_sha256.as_bytes()).unwrap();
                    assert_eq!(reopened.classify_trust_state(&id).unwrap(),TrustState::Partial);
                    reopened.recover(&mut target).unwrap();
                    assert_eq!(reopened.status().unwrap().phase,Phase::RolledBack);
                    assert_eq!(fs::read(&target_live).unwrap(),previous);
                    assert_eq!(fs::read(target_root.join(trust_name("version"))).unwrap(),b"2.4.5");
                } else {
                    // Corrupting evidence after restart must not authorize a
                    // downgrade or masquerade as a valid accepted journal.
                    let marker=target_root.join("signed-acceptance.json");
                    let original=fs::read(&marker).unwrap();
                    fs::write(&marker,b"{}").unwrap();
                    assert!(reopened.status().is_err());
                    assert!(reopened.recover(&mut target).is_err());
                    fs::write(&marker,original).unwrap();
                    assert_eq!(reopened.status().unwrap().phase,Phase::Accepted);
                }
                assert_ne!(target.inner.child.as_ref().unwrap().id(),target_pid);
                target.require_running(&target_live).unwrap();
                let settled=reopened.status().unwrap();
                let pin=settled.recovery_sha256.as_deref().unwrap();
                assert!(reopened.archive_settled(&id,pin,&mut target).is_err());
                target.stop(&target_live).unwrap();
                assert!(reopened.archive_settled(&id,&"0".repeat(64),&mut target).is_err());
                let evidence=["journal.json","recovery.json","previous","candidate","signed-acceptance.json"]
                    .into_iter().map(|name|(name,fs::read(target_root.join(name)).unwrap())).collect::<Vec<_>>();
                reopened.archive_settled(&id,pin,&mut target).unwrap();
                let history=target_root.join(format!("history-{id}"));
                for (name,bytes) in &evidence {
                    assert_eq!(fs::read(history.join(name)).unwrap(),*bytes);
                    assert!(!target_root.join(name).exists());
                }
                // Reproduce a durable retirement marker with one original
                // remaining after the complete history copy was published.
                fs::rename(history.join("retired.json"),target_root.join("retiring.json")).unwrap();
                fs::copy(history.join("journal.json"),target_root.join("journal.json")).unwrap();
                let archived_candidate=fs::read(history.join("candidate")).unwrap();
                fs::write(history.join("candidate"),b"tampered").unwrap();
                assert!(reopened.archive_settled(&id,pin,&mut target).is_err());
                assert!(target_root.join("journal.json").exists());
                fs::write(history.join("candidate"),archived_candidate).unwrap();
                reopened.archive_settled(&id,pin,&mut target).unwrap();
                assert!(!target_root.join("retiring.json").exists());
                assert!(history.join("retired.json").exists());
                for (name,bytes) in &evidence {
                    assert_eq!(fs::read(history.join(name)).unwrap(),*bytes);
                }
                if settled.phase==Phase::Accepted {
                    target.start(&target_live).unwrap();
                    let staged=stage(&verified,&successor_bytes[..],&target_root).unwrap();
                    let error=reopened.prepare(&verified,staged,artifact.sha256(),&id,"linux/amd64",&mut target).unwrap_err();
                    assert!(error.to_string().contains("transaction id already archived"));
                    let staged=stage(&verified,&successor_bytes[..],&target_root).unwrap();
                    reopened.prepare(&verified,staged,artifact.sha256(),&"f".repeat(32),"linux/amd64",&mut target).unwrap();
                    reopened.recover(&mut target).unwrap();
                    assert_eq!(reopened.status().unwrap().phase,Phase::RolledBack);
                    for (name,bytes) in &evidence {
                        assert_eq!(fs::read(history.join(name)).unwrap(),*bytes);
                    }
                }
                continue;
            }
            if reconnect_fails {
                assert!(result.is_err());
                assert_eq!(transaction.status().unwrap().phase, Phase::RolledBack);
                assert_eq!(fs::read(&target_live).unwrap(), previous);
            } else {
                result.unwrap();
                assert_eq!(transaction.status().unwrap().phase, Phase::Verifying);
                assert_eq!(fs::read(&target_live).unwrap(), candidate);
                transaction.recover(&mut target).unwrap();
                assert_eq!(transaction.status().unwrap().phase, Phase::RolledBack);
            }
            assert_ne!(target.inner.child.as_ref().unwrap().id(), target_pid);
            target.require_running(&target_live).unwrap();
            assert_eq!(fs::read(&target_live).unwrap(), previous);
            assert_eq!(fs::read(target_root.join(trust_name("version"))).unwrap(), b"2.4.5");
        }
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

    #[allow(deprecated)]
    fn tls_fixture() -> (TempDir, RootCertStore, Arc<ServerConfig>) {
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
        (directory, roots, config)
    }

    impl Server {
        #[allow(deprecated)]
        fn new(responses: Vec<(u16, Vec<u8>)>) -> Self {
            let (directory, roots, config) = tls_fixture();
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

    // Actual TLS/WSS protocol, with a synthetic control-plane receipt.
    // This does not emulate a native target reconnect or authorize release.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn paired_wss(
        approved: &mcp_worker_updater::protocol::ApprovedFixture,
        key: &ring::signature::Ed25519KeyPair,
        receipt_kind: &str,
        key_sha256:&str,
        component:ReleaseComponent,
    ) -> (mcp_worker_updater::fixture_transport::FixtureSocket, JoinHandle<()>, TempDir) {
        use ring::signature::{ED25519, KeyPair, UnparsedPublicKey};
        use tungstenite::Message;
        let (directory, roots, config) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let transaction = approved.transaction().to_owned();
        let challenge = format!("mcp-pair-trial-v1\n{}\n{}\n{}\n44444444-4444-4444-8444-444444444444\n55555555-5555-4555-8555-555555555555\n{}\n66666666-6666-4666-8666-666666666666\n",
            transaction, approved.target_id(), approved.peer_id(), approved.approval_sha256());
        let public = key.public_key().as_ref().to_vec();
        let expected_sha = approved.artifact_sha256().to_owned();
        let receipt_kind = receipt_kind.to_owned();
        let mut expected_acceptance=serde_json::json!({
            "transaction":transaction,"target_id":approved.target_id(),"peer_id":approved.peer_id(),
            "approval_sha256":approved.approval_sha256(),"artifact_sha256":approved.artifact_sha256(),
            "release":approved.release(),"key_sha256":key_sha256,
        });
        if component==ReleaseComponent::Updater {expected_acceptance["component"]=serde_json::json!("updater");}
        let thread = thread::spawn(move || {
            let socket = accept(&listener);
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
            let mut ws = tungstenite::accept_hdr(stream, |request: &tungstenite::handshake::server::Request, response: tungstenite::handshake::server::Response| {
                assert_eq!(request.uri().path(), "/fixture/updater/connect");
                Ok(response)
            }).unwrap();
            ws.send(Message::Text(serde_json::json!({"type":"challenge","message":challenge}).to_string().into())).unwrap();
            let proof: serde_json::Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
            let signature = hex::decode(proof["signature"].as_str().unwrap()).unwrap();
            UnparsedPublicKey::new(&ED25519, public).verify(challenge.as_bytes(), &signature).unwrap();
            ws.send(Message::Text(serde_json::json!({"type":"maintenance_granted","transaction":transaction}).to_string().into())).unwrap();
            let report: serde_json::Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(report, serde_json::json!({"transaction":transaction,"artifact_sha256":expected_sha}));
            if receipt_kind == "disconnect" {
                return;
            }
            let accepted = receipt_kind == "unexpected_acceptance";
            let transaction = if receipt_kind == "wrong_transaction" { "ffffffff-ffff-ffff-ffff-ffffffffffff" } else { transaction.as_str() };
            ws.send(Message::Text(serde_json::json!({"type":"reconnect_observed","transaction":transaction,"accepted":accepted}).to_string().into())).unwrap();
            if receipt_kind.starts_with("signed_") {
                let request:serde_json::Value=serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
                assert_eq!(request,serde_json::json!({"type":"accept_signed_release","evidence":expected_acceptance}));
                let mut evidence=expected_acceptance;
                if receipt_kind=="signed_wrong_release" { evidence["release"]["commit"]=serde_json::json!("f".repeat(40)); }
                if receipt_kind=="signed_wrong_component" { evidence["component"]=serde_json::json!("worker"); }
                ws.send(Message::Text(serde_json::json!({"type":"release_accepted","accepted":true,"evidence":evidence}).to_string().into())).unwrap();
            }
        });
        let socket = mcp_worker_updater::fixture_transport::FixtureSocket::connect(
            &UpdateOrigin::new(&origin).unwrap(), roots, approved, key,
        ).unwrap();
        (socket, thread, directory)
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
