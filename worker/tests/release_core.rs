use std::cmp::Ordering;
use worker_rust::release::{
    InstalledTrust, ReleaseBytes, ReleasePins, compare_versions, verify_linux_amd64,
};

const FINGERPRINT: &str = include_str!("fixtures/offline-release/key.sha256");
const MANIFEST_PIN: &str = include_str!("fixtures/offline-release/manifest.sha256");
const COMMIT: &str = "1111111111111111111111111111111111111111";
const OLD_COMMIT: &str = "2222222222222222222222222222222222222222";
const OLD_MANIFEST: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn installed() -> InstalledTrust<'static> {
    InstalledTrust {
        release: ReleasePins {
            version: "2.4.5",
            commit: OLD_COMMIT,
            manifest_sha256: OLD_MANIFEST,
        },
        public_key_sha256: FINGERPRINT.trim(),
    }
}
fn approved() -> ReleasePins<'static> {
    ReleasePins {
        version: "3.0.0",
        commit: COMMIT,
        manifest_sha256: MANIFEST_PIN.trim(),
    }
}
fn fixture() -> ReleaseBytes<'static> {
    ReleaseBytes {
        public_key_pem: include_str!("fixtures/offline-release/public.pem"),
        manifest: include_bytes!("fixtures/offline-release/manifest.txt"),
        signature: include_bytes!("fixtures/offline-release/signature.bin"),
        metadata: include_bytes!("fixtures/offline-release/metadata.txt"),
        linux_amd64: include_bytes!("fixtures/offline-release/artifact.txt"),
    }
}
fn check(
    installed: &InstalledTrust<'_>,
    approved: &ReleasePins<'_>,
    bytes: &ReleaseBytes<'_>,
    code: &str,
) {
    assert_eq!(
        verify_linux_amd64(installed, approved, bytes)
            .expect_err("rejected")
            .to_string(),
        code
    );
}

#[test]
fn exact_version_ordering_without_integer_overflow() {
    assert_eq!(
        compare_versions("3.0.0", "2.4.5").expect("version"),
        Ordering::Greater
    );
    assert_eq!(
        compare_versions("2.10.0", "2.9.99").expect("version"),
        Ordering::Greater
    );
    assert_eq!(
        compare_versions("99999999999999999999999.0.0", "99999999999999999999998.0.0")
            .expect("version"),
        Ordering::Greater
    );
    for invalid in ["01.0.0", "1.0", "1.0.0-rc1", "1.0.0 ", "1.0.0.0", "-1.0.0"] {
        assert!(compare_versions(invalid, "1.0.0").is_err());
    }
}

#[test]
fn synthetic_signed_manifest_and_exact_pins() {
    assert!(verify_linux_amd64(&installed(), &approved(), &fixture()).is_ok());
    check(
        &installed(),
        &ReleasePins {
            version: "2.4.5",
            ..approved()
        },
        &fixture(),
        "WORKER_UPDATE_DOWNGRADE",
    );
    check(
        &installed(),
        &ReleasePins {
            manifest_sha256: "bad",
            ..approved()
        },
        &fixture(),
        "WORKER_UPDATE_APPROVAL_REQUIRED",
    );
    check(
        &installed(),
        &ReleasePins {
            manifest_sha256: OLD_MANIFEST,
            ..approved()
        },
        &fixture(),
        "WORKER_UPDATE_MANIFEST_MISMATCH",
    );
    check(
        &InstalledTrust {
            public_key_sha256: OLD_MANIFEST,
            ..installed()
        },
        &approved(),
        &fixture(),
        "WORKER_UPDATE_TRUST_INVALID",
    );
    check(
        &installed(),
        &ReleasePins {
            commit: OLD_COMMIT,
            ..approved()
        },
        &fixture(),
        "WORKER_UPDATE_METADATA_INVALID",
    );
}

#[test]
fn altered_manifest_signature_metadata_and_bytes_rejected() {
    use ring::digest::{SHA256, digest};
    let original = fixture();
    let mut changed = original.manifest.to_vec();
    changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
    let pin: String = digest(&SHA256, &changed)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    check(
        &installed(),
        &ReleasePins {
            manifest_sha256: &pin,
            ..approved()
        },
        &ReleaseBytes {
            manifest: &changed,
            ..fixture()
        },
        "WORKER_UPDATE_SIGNATURE_INVALID",
    );
    let bad_inventory = String::from_utf8(original.manifest.to_vec())
        .expect("fixture")
        .replace("worker_mcp-linux-386", "unexpected");
    let pin: String = digest(&SHA256, bad_inventory.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    check(
        &installed(),
        &ReleasePins {
            manifest_sha256: &pin,
            ..approved()
        },
        &ReleaseBytes {
            manifest: bad_inventory.as_bytes(),
            ..fixture()
        },
        "WORKER_RELEASE_MANIFEST_INVALID",
    );
    check(
        &installed(),
        &approved(),
        &ReleaseBytes {
            signature: &[0; 256],
            ..fixture()
        },
        "WORKER_UPDATE_SIGNATURE_INVALID",
    );
    check(
        &installed(),
        &approved(),
        &ReleaseBytes {
            metadata: b"changed",
            ..fixture()
        },
        "WORKER_UPDATE_METADATA_INVALID",
    );
    check(
        &installed(),
        &approved(),
        &ReleaseBytes {
            linux_amd64: b"changed",
            ..fixture()
        },
        "WORKER_UPDATE_BINARY_INVALID",
    );
    check(
        &installed(),
        &approved(),
        &ReleaseBytes {
            public_key_pem: "invalid",
            ..fixture()
        },
        "WORKER_UPDATE_TRUST_INVALID",
    );
}

#[test]
fn staged_and_final_version_output_must_match() {
    use worker_rust::release::verify_runtime_output;
    let output = format!("worker_mcp 3.0.0 commit={COMMIT} runtime=rustc1.100.1 linux/amd64\n");
    assert!(verify_runtime_output(&approved(), output.as_bytes(), output.as_bytes()).is_ok());
    assert!(verify_runtime_output(&approved(), output.as_bytes(), b"changed").is_err());
    let wrong = output.replace("linux/amd64", "linux/arm64");
    assert!(verify_runtime_output(&approved(), wrong.as_bytes(), wrong.as_bytes()).is_err());
    for runtime in [
        "go1.26.10",
        "rust",
        "rustc",
        "rustc1.100",
        "rustc01.100.1",
        "rustc1.100.1-nightly",
        "unknown",
    ] {
        let wrong = output.replace("rustc1.100.1", runtime);
        assert!(
            verify_runtime_output(&approved(), wrong.as_bytes(), wrong.as_bytes()).is_err(),
            "{runtime}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn synthetic_atomic_replacement_and_explicit_rollback() {
    use ring::digest::{SHA256, digest};
    use std::{fs, os::unix::fs::PermissionsExt};
    use worker_rust::{
        native_fixture::{FixtureReplacement, ReplacementState},
        resource::Cancellation,
    };
    let previous = b"old synthetic artifact\n";
    let pin: String = digest(&SHA256, previous)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let cancel = Cancellation::default();
    let mut transaction = FixtureReplacement::prepare(
        previous,
        &pin,
        &installed(),
        &approved(),
        &fixture(),
        &cancel,
    )
    .expect("prepare");
    let path = transaction.path().to_owned();
    let current = path.join("synthetic-current.data");
    let recovery = path.join("synthetic-recovery.data");
    assert_eq!(fs::read(&current).expect("old"), previous);
    assert_eq!(
        fs::metadata(&current).expect("mode").permissions().mode() & 0o777,
        0o600
    );
    transaction.replace(&cancel).expect("replace");
    assert_eq!(transaction.state(), ReplacementState::Replaced);
    assert_eq!(fs::read(&current).expect("new"), fixture().linux_amd64);
    assert_eq!(fs::read(&recovery).expect("recovery"), previous);
    assert!(transaction.replace(&cancel).is_err());
    transaction.rollback(&cancel).expect("rollback");
    assert_eq!(transaction.state(), ReplacementState::Restored);
    assert_eq!(fs::read(&current).expect("restored"), previous);
    transaction.finish().expect("teardown");
    assert!(!path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn unknown_current_bytes_quarantine_without_overwriting_recovery() {
    use ring::digest::{SHA256, digest};
    use std::fs;
    use worker_rust::{
        native_fixture::{FixtureReplacement, ReplacementState},
        resource::Cancellation,
    };
    let previous = b"old synthetic artifact\n";
    let pin: String = digest(&SHA256, previous)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let cancel = Cancellation::default();
    let mut transaction = FixtureReplacement::prepare(
        previous,
        &pin,
        &installed(),
        &approved(),
        &fixture(),
        &cancel,
    )
    .expect("prepare");
    let path = transaction.path().to_owned();
    transaction.replace(&cancel).expect("replace");
    let current = path.join("synthetic-current.data");
    let recovery = path.join("synthetic-recovery.data");
    fs::write(&current, b"unrecognized fixture bytes").expect("fault injection");
    assert!(transaction.rollback(&cancel).is_err());
    assert_eq!(transaction.state(), ReplacementState::Quarantined);
    assert_eq!(
        fs::read(&current).expect("retained"),
        b"unrecognized fixture bytes"
    );
    assert_eq!(fs::read(&recovery).expect("retained recovery"), previous);
    assert!(transaction.finish().is_err());
    assert!(recovery.exists());
    // Explicit test-only disposal of these known synthetic files.
    for name in [
        "synthetic-current.data",
        "synthetic-candidate.data",
        "synthetic-recovery.data",
    ] {
        fs::remove_file(path.join(name)).expect("dispose fixture");
    }
    fs::remove_dir(path).expect("dispose directory");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires checksum-pinned real DEV binaries and an ephemeral test signing key"]
fn actual_release_sized_artifact_replacement() {
    use ring::digest::{SHA256, digest};
    use std::{fs, path::PathBuf};
    use worker_rust::{
        native_fixture::{FixtureReplacement, ReplacementState},
        resource::Cancellation,
    };

    fn sha(bytes: &[u8]) -> String {
        digest(&SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    let directory = PathBuf::from(
        std::env::var_os("WORKER_DEV_RELEASE_INPUTS").expect("explicit disposable input directory"),
    );
    let previous = fs::read(directory.join("previous")).expect("pinned Go artifact");
    let binary = fs::read(directory.join("candidate")).expect("pinned Rust artifact");
    assert_eq!(
        sha(&previous),
        "626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba"
    );
    assert!(previous.starts_with(b"\x7fELF") && binary.starts_with(b"\x7fELF"));
    assert!(previous.len() > 2 * 1024 * 1024 && binary.len() > 2 * 1024 * 1024);
    let manifest = fs::read(directory.join("manifest")).expect("DEV manifest");
    let signature = fs::read(directory.join("signature")).expect("DEV signature");
    let metadata = fs::read(directory.join("metadata")).expect("DEV metadata");
    let pem = fs::read_to_string(directory.join("public.pem")).expect("DEV public key");
    let key_pin = sha(&fs::read(directory.join("public.der")).expect("DEV SPKI"));
    let manifest_pin = sha(&manifest);
    let installed = InstalledTrust {
        public_key_sha256: &key_pin,
        ..installed()
    };
    let approved = ReleasePins {
        manifest_sha256: &manifest_pin,
        ..approved()
    };
    let bytes = ReleaseBytes {
        public_key_pem: &pem,
        manifest: &manifest,
        signature: &signature,
        metadata: &metadata,
        linux_amd64: &binary,
    };
    verify_linux_amd64(&installed, &approved, &bytes)
        .expect("test signature and real artifact digest");
    let mut damaged = binary.clone();
    damaged[0] ^= 1;
    check(
        &installed,
        &approved,
        &ReleaseBytes {
            linux_amd64: &damaged,
            ..bytes
        },
        "WORKER_UPDATE_BINARY_INVALID",
    );
    let cancel = Cancellation::default();
    let mut replacement = FixtureReplacement::prepare(
        &previous,
        &sha(&previous),
        &installed,
        &approved,
        &bytes,
        &cancel,
    )
    .expect("prepare full-sized artifact");
    let current = replacement.path().join("synthetic-current.data");
    replacement.replace(&cancel).expect("atomic replacement");
    assert_eq!(replacement.state(), ReplacementState::Replaced);
    assert_eq!(
        sha(&fs::read(&current).expect("replaced bytes")),
        sha(&binary)
    );
    replacement.rollback(&cancel).expect("explicit rollback");
    assert_eq!(replacement.state(), ReplacementState::Restored);
    assert_eq!(
        sha(&fs::read(&current).expect("restored bytes")),
        sha(&previous)
    );
    replacement.finish().expect("cleanup");
    println!(
        "actual signed DEV artifact bytes: {} -> {} -> {} bytes; tampered candidate rejected",
        previous.len(),
        binary.len(),
        previous.len()
    );
}
