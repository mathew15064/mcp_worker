//! Pure signed-release validation for supplied bytes. Does not download,
//! install, run, replace or trust an artifact; no live key discovery.
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    digest::{SHA256, digest},
    signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
};
use std::{cmp::Ordering, io};

pub(crate) const MAX_RELEASE_ARTIFACT: usize = 150 * 1024 * 1024;

const INVENTORY: [&str; 9] = [
    "worker_mcp-darwin-amd64",
    "worker_mcp-darwin-arm64",
    "worker_mcp-linux-386",
    "worker_mcp-linux-amd64",
    "worker_mcp-linux-arm64",
    "worker_mcp-linux-armv7",
    "worker_mcp-windows-amd64.exe",
    "worker_mcp-windows-arm64.exe",
    "WORKER_RELEASE",
];

// Separate exact inventory; never accepted by the nine-entry verifier.
const EXPERIMENTAL_INVENTORY: [&str; 4] = [
    "EXPERIMENTAL_RELEASE",
    "mcp-worker-updater-linux-amd64",
    "worker-maintenance-linux-amd64",
    "worker_mcp-linux-amd64",
];

pub struct ExperimentalPins<'a> {
    pub worker: ReleasePins<'a>,
    pub updater_version: &'a str,
    pub updater_commit: &'a str,
}

pub struct ExperimentalBytes<'a> {
    pub worker: ReleaseBytes<'a>,
    pub updater: &'a [u8],
    pub maintenance: &'a [u8],
}

pub struct ReleasePins<'a> {
    pub version: &'a str,
    pub commit: &'a str,
    pub manifest_sha256: &'a str,
}

pub struct InstalledTrust<'a> {
    pub release: ReleasePins<'a>,
    pub public_key_sha256: &'a str,
}

pub struct ReleaseBytes<'a> {
    pub public_key_pem: &'a str,
    pub manifest: &'a [u8],
    pub signature: &'a [u8],
    pub metadata: &'a [u8],
    pub linux_amd64: &'a [u8],
}

fn invalid(code: &'static str) -> io::Error {
    io::Error::other(code)
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub(crate) fn hash(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn version_parts(value: &str) -> io::Result<[&str; 3]> {
    let mut parts = value.split('.');
    let mut result = [""; 3];
    for part in &mut result {
        *part = parts
            .next()
            .ok_or_else(|| invalid("WORKER_RELEASE_VERSION_INVALID"))?;
        if part.is_empty()
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(invalid("WORKER_RELEASE_VERSION_INVALID"));
        }
    }
    if parts.next().is_some() {
        return Err(invalid("WORKER_RELEASE_VERSION_INVALID"));
    }
    Ok(result)
}

pub fn compare_versions(left: &str, right: &str) -> io::Result<Ordering> {
    let left = version_parts(left)?;
    let right = version_parts(right)?;
    for (a, b) in left.into_iter().zip(right) {
        let order = a.len().cmp(&b.len()).then_with(|| a.cmp(b));
        if order != Ordering::Equal {
            return Ok(order);
        }
    }
    Ok(Ordering::Equal)
}

fn valid_pins(pins: &ReleasePins<'_>) -> bool {
    version_parts(pins.version).is_ok() && hex(pins.commit, 40) && hex(pins.manifest_sha256, 64)
}

fn manifest_hashes<'a, const N: usize>(
    bytes: &'a [u8],
    inventory: &[&str; N],
) -> io::Result<[&'a str; N]> {
    let error = || invalid("WORKER_RELEASE_MANIFEST_INVALID");
    if bytes.len() > 4096 {
        return Err(error());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| error())?;
    let body = text.strip_suffix('\n').ok_or_else(error)?;
    let mut lines = body.split('\n');
    let mut hashes = [""; N];
    for (i, name) in inventory.iter().enumerate() {
        let line = lines.next().ok_or_else(error)?;
        let (checksum, filename) = line.split_once("  ").ok_or_else(error)?;
        if filename != *name || !hex(checksum, 64) {
            return Err(error());
        }
        hashes[i] = checksum;
    }
    if lines.next().is_some() {
        return Err(error());
    }
    Ok(hashes)
}

// Ring expects DER RSAPublicKey (PKCS#1); Go pins the enclosing PKIX/SPKI
// DER. Accept only canonical rsaEncryption SPKI and bind the extracted
// key to those exact pinned bytes, rather than accepting two independent keys.
fn der_value<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual, remaining) = input.split_first()?;
    if actual != tag {
        return None;
    }
    let (&first, mut rest) = remaining.split_first()?;
    let length = if first < 128 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return None;
        }
        let (length_bytes, tail) = rest.split_at_checked(count)?;
        if length_bytes.first() == Some(&0) {
            return None;
        }
        rest = tail;
        let mut length = 0_usize;
        for byte in length_bytes {
            length = length.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        if length < 128 {
            return None;
        }
        length
    };
    let (value, tail) = rest.split_at_checked(length)?;
    *input = tail;
    Some(value)
}

fn rsa_key(spki: &[u8]) -> Option<&[u8]> {
    const RSA_ALGORITHM: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut outer = spki;
    let mut sequence = der_value(&mut outer, 0x30)?;
    if !outer.is_empty() || der_value(&mut sequence, 0x30)? != RSA_ALGORITHM {
        return None;
    }
    let bits = der_value(&mut sequence, 0x03)?;
    if !sequence.is_empty() {
        return None;
    }
    let (&unused, key) = bits.split_first()?;
    if unused != 0 || key.is_empty() {
        return None;
    }
    Some(key)
}

fn decode_pinned_key(pem: &str, pin: &str) -> io::Result<Vec<u8>> {
    let error = || invalid("WORKER_UPDATE_TRUST_INVALID");
    if pem.len() > 16384 || !hex(pin, 64) {
        return Err(error());
    }
    let mut lines = pem.trim().lines();
    if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
        return Err(error());
    }
    let mut encoded = String::new();
    let mut ended = false;
    for line in lines {
        if ended {
            return Err(error());
        }
        if line == "-----END PUBLIC KEY-----" {
            ended = true;
        } else {
            encoded.push_str(line);
        }
    }
    if !ended {
        return Err(error());
    }
    let spki = STANDARD.decode(encoded).map_err(|_| error())?;
    if hash(&spki) != pin || rsa_key(&spki).is_none() {
        return Err(error());
    }
    Ok(spki)
}

/// Validate exact approval and existing trust, canonical nine-entry inventory,
/// RSA/SHA256 signature, metadata and the Linux amd64 artifact bytes.
/// Only validation: callers still need verified installed ownership, stopped
/// service, staging/rollback and actual artifact identity qualification.
pub fn verify_linux_amd64(
    installed: &InstalledTrust<'_>,
    approved: &ReleasePins<'_>,
    bytes: &ReleaseBytes<'_>,
) -> io::Result<()> {
    if !valid_pins(approved) {
        return Err(invalid("WORKER_UPDATE_APPROVAL_REQUIRED"));
    }
    if !valid_pins(&installed.release) {
        return Err(invalid("WORKER_UPDATE_TRUST_INVALID"));
    }
    if compare_versions(approved.version, installed.release.version)? != Ordering::Greater {
        return Err(invalid("WORKER_UPDATE_DOWNGRADE"));
    }
    verify_release_bytes(installed.public_key_sha256, approved, bytes)
}

/// Verify a separately pinned release, including first-install bytes.
pub(crate) fn verify_release_bytes(
    key_pin: &str,
    approved: &ReleasePins<'_>,
    bytes: &ReleaseBytes<'_>,
) -> io::Result<()> {
    let binary_hash = verified_binary_hash(key_pin, approved, bytes)?;
    if bytes.linux_amd64.is_empty()
        || bytes.linux_amd64.len() > MAX_RELEASE_ARTIFACT
        || hash(bytes.linux_amd64) != binary_hash
    {
        return Err(invalid("WORKER_UPDATE_BINARY_INVALID"));
    }
    Ok(())
}

/// Authenticate the retained release pin even when its unselected executable
/// is missing or damaged. This never authorizes execution of that executable.
pub(crate) fn verified_binary_hash<'a>(
    key_pin: &str,
    approved: &ReleasePins<'_>,
    bytes: &ReleaseBytes<'a>,
) -> io::Result<&'a str> {
    if !valid_pins(approved) {
        return Err(invalid("WORKER_UPDATE_APPROVAL_REQUIRED"));
    }
    if bytes.manifest.len() > 4096 || hash(bytes.manifest) != approved.manifest_sha256 {
        return Err(invalid("WORKER_UPDATE_MANIFEST_MISMATCH"));
    }
    let hashes = manifest_hashes(bytes.manifest, &INVENTORY)?;
    verify_manifest_signature(key_pin, bytes)?;
    if bytes.metadata.len() > 512
        || hash(bytes.metadata) != hashes[8]
        || bytes.metadata
            != format!("version={}\ncommit={}\n", approved.version, approved.commit).as_bytes()
    {
        return Err(invalid("WORKER_UPDATE_METADATA_INVALID"));
    }
    Ok(hashes[3])
}

fn verify_manifest_signature(key_pin: &str, bytes: &ReleaseBytes<'_>) -> io::Result<()> {
    let spki = decode_pinned_key(bytes.public_key_pem, key_pin)?;
    let key = rsa_key(&spki).ok_or_else(|| invalid("WORKER_UPDATE_TRUST_INVALID"))?;
    if bytes.signature.len() > 8192
        || UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key)
            .verify(bytes.manifest, bytes.signature)
            .is_err()
    {
        return Err(invalid("WORKER_UPDATE_SIGNATURE_INVALID"));
    }
    Ok(())
}

pub(crate) fn source_commit(commit: &str) -> bool {
    hex(commit, 40)
        && commit != "0000000000000000000000000000000000000000"
        && commit != "1111111111111111111111111111111111111111"
}

/// Pure verification of the independently pinned Experimental bundle.
/// No installation, key rotation, service start, or permission to publish.
/// The owner must separately verify immutable Git source and native identities.
pub fn verify_experimental_bundle(
    key_pin: &str,
    approved: &ExperimentalPins<'_>,
    bytes: &ExperimentalBytes<'_>,
) -> io::Result<()> {
    let worker = &bytes.worker;
    let hashes = verified_experimental_hashes(key_pin, approved, worker)?;
    for (artifact, expected) in [bytes.updater, bytes.maintenance, worker.linux_amd64]
        .into_iter()
        .zip(&hashes[1..])
    {
        if artifact.len() > MAX_RELEASE_ARTIFACT
            || !artifact.starts_with(b"\x7fELF")
            || hash(artifact) != *expected
        {
            return Err(invalid("WORKER_UPDATE_BINARY_INVALID"));
        }
    }
    if bytes.maintenance != worker.linux_amd64 {
        return Err(invalid("WORKER_EXPERIMENTAL_HELPER_MISMATCH"));
    }
    Ok(())
}

/// Verify durable signed metadata without adopting an inactive executable.
/// All three executable bytes must additionally be verified at staging.
pub(crate) fn verified_experimental_hashes<'a>(
    key_pin: &str,
    approved: &ExperimentalPins<'_>,
    worker: &ReleaseBytes<'a>,
) -> io::Result<[&'a str; 4]> {
    if !valid_pins(&approved.worker)
        || !source_commit(approved.worker.commit)
        || !source_commit(approved.updater_commit)
        || version_parts(approved.updater_version).is_err()
        || compare_versions(approved.worker.version, "3.0.0")?.is_lt()
    {
        return Err(invalid("WORKER_EXPERIMENTAL_APPROVAL_REQUIRED"));
    }
    if worker.manifest.len() > 4096 || hash(worker.manifest) != approved.worker.manifest_sha256 {
        return Err(invalid("WORKER_UPDATE_MANIFEST_MISMATCH"));
    }
    let hashes = manifest_hashes(worker.manifest, &EXPERIMENTAL_INVENTORY)?;
    verify_manifest_signature(key_pin, worker)?;
    let metadata = format!(
        "channel=experimental\nplatform=linux/amd64\nworker_version={}\nworker_commit={}\nupdater_version={}\nupdater_commit={}\n",
        approved.worker.version,
        approved.worker.commit,
        approved.updater_version,
        approved.updater_commit
    );
    if worker.metadata.len() > 512
        || worker.metadata != metadata.as_bytes()
        || hash(worker.metadata) != hashes[0]
    {
        return Err(invalid("WORKER_UPDATE_METADATA_INVALID"));
    }
    if hashes[2] != hashes[3] {
        return Err(invalid("WORKER_EXPERIMENTAL_HELPER_MISMATCH"));
    }
    Ok(hashes)
}

/// Validate output captured from the exact hash-pinned bundle executables.
/// This is not a substitute for executing them or verifying signed bytes.
pub fn verify_experimental_identities(
    approved: &ExperimentalPins<'_>,
    worker: &[u8],
    updater: &[u8],
    maintenance: &[u8],
) -> io::Result<()> {
    if !source_commit(approved.worker.commit)
        || !source_commit(approved.updater_commit)
        || version_parts(approved.updater_version).is_err()
    {
        return Err(invalid("WORKER_EXPERIMENTAL_APPROVAL_REQUIRED"));
    }
    verify_runtime_output(&approved.worker, worker, maintenance)?;
    let error = || invalid("WORKER_EXPERIMENTAL_UPDATER_IDENTITY_INVALID");
    if updater.len() > 512 {
        return Err(error());
    }
    let text = std::str::from_utf8(updater).map_err(|_| error())?;
    let prefix = format!(
        "mcp-worker-updater {} commit={} runtime=rustc",
        approved.updater_version, approved.updater_commit
    );
    let compiler = text
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix(" linux/amd64\n"))
        .ok_or_else(error)?;
    if compiler.len() > 32 || version_parts(compiler).is_err() {
        return Err(error());
    }
    Ok(())
}

/// The version command and authenticated heartbeat must report the same
/// build-time identity. DEV builds without provenance remain unversioned
/// with respect to the source commit; these labels never grant signed trust.
pub(crate) fn build_identity() -> io::Result<(&'static str, &'static str)> {
    let commit = option_env!("WORKER_RELEASE_COMMIT")
        .ok_or_else(|| invalid("WORKER_RELEASE_PROVENANCE_REQUIRED"))?;
    let compiler = option_env!("WORKER_RELEASE_RUSTC_VERSION")
        .ok_or_else(|| invalid("WORKER_RELEASE_PROVENANCE_REQUIRED"))?;
    if !cfg!(all(
        any(target_os = "linux", windows),
        target_arch = "x86_64"
    )) || !source_commit(commit)
        || version_parts(compiler).is_err()
        || compiler.len() > 32
    {
        return Err(invalid("WORKER_RELEASE_PROVENANCE_REQUIRED"));
    }
    Ok((commit, compiler))
}

/// Format only the validated, embedded build identity.
pub fn version_output() -> io::Result<String> {
    let (commit, compiler) = build_identity()?;
    let platform = if cfg!(windows) {
        "windows/amd64"
    } else {
        "linux/amd64"
    };
    Ok(format!(
        "worker_mcp {} commit={commit} runtime=rustc{compiler} {platform}\n",
        env!("CARGO_PKG_VERSION")
    ))
}

/// Validate supplied staged/final version output only. Does not execute binaries.
pub fn verify_runtime_output(
    approved: &ReleasePins<'_>,
    staged: &[u8],
    final_output: &[u8],
) -> io::Result<()> {
    let error = || invalid("WORKER_UPDATE_RUNTIME_INVALID");
    if !valid_pins(approved) || staged != final_output || staged.len() > 512 {
        return Err(error());
    }
    let text = std::str::from_utf8(staged).map_err(|_| error())?;
    let prefix = format!(
        "worker_mcp {} commit={} runtime=",
        approved.version, approved.commit
    );
    let runtime = text
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix(" linux/amd64\n"))
        .ok_or_else(error)?;
    // The candidate is Rust Worker, not the retained Go rollback binary.
    // Stable compiler versions use the same canonical numeric triple parser.
    let compiler_version = runtime.strip_prefix("rustc").ok_or_else(error)?;
    version_parts(compiler_version).map_err(|_| error())?;
    Ok(())
}

#[cfg(test)]
mod experimental_tests {
    use super::*;

    #[test]
    fn experimental_inventory_is_separate_and_signature_is_mandatory() {
        let manifest = EXPERIMENTAL_INVENTORY
            .iter()
            .map(|name| format!("{}  {name}\n", "a".repeat(64)))
            .collect::<String>();
        assert!(manifest_hashes(manifest.as_bytes(), &EXPERIMENTAL_INVENTORY).is_ok());
        assert!(manifest_hashes(manifest.as_bytes(), &INVENTORY).is_err());
        assert!(manifest_hashes(manifest.trim_end().as_bytes(), &EXPERIMENTAL_INVENTORY).is_err());
        let legacy = include_bytes!("../tests/fixtures/offline-release/manifest.txt");
        assert!(manifest_hashes(legacy, &EXPERIMENTAL_INVENTORY).is_err());
        let manifest_pin = hash(manifest.as_bytes());
        // Test-only pin syntax; no compiled or signed source provenance.
        let worker_commit = "a".repeat(40);
        let updater_commit = "b".repeat(40);
        let pins = ExperimentalPins {
            worker: ReleasePins {
                version: "3.0.0",
                commit: &worker_commit,
                manifest_sha256: &manifest_pin,
            },
            updater_version: "0.1.0",
            updater_commit: &updater_commit,
        };
        let bytes = ExperimentalBytes {
            worker: ReleaseBytes {
                public_key_pem: include_str!("../tests/fixtures/offline-release/public.pem"),
                manifest: manifest.as_bytes(),
                signature: include_bytes!("../tests/fixtures/offline-release/signature.bin"),
                metadata: b"",
                linux_amd64: b"",
            },
            updater: b"",
            maintenance: b"",
        };
        let key_pin = include_str!("../tests/fixtures/offline-release/key.sha256").trim();
        assert_eq!(
            verify_experimental_bundle(key_pin, &pins, &bytes)
                .unwrap_err()
                .to_string(),
            "WORKER_UPDATE_SIGNATURE_INVALID"
        );
        let worker_identity =
            format!("worker_mcp 3.0.0 commit={worker_commit} runtime=rustc1.100.1 linux/amd64\n");
        let updater_identity = format!(
            "mcp-worker-updater 0.1.0 commit={updater_commit} runtime=rustc1.100.1 linux/amd64\n"
        );
        assert!(
            verify_experimental_identities(
                &pins,
                worker_identity.as_bytes(),
                updater_identity.as_bytes(),
                worker_identity.as_bytes()
            )
            .is_ok()
        );
        assert!(
            verify_experimental_identities(
                &pins,
                worker_identity.as_bytes(),
                b"mcp-worker-updater 0.1.0\n",
                worker_identity.as_bytes()
            )
            .is_err()
        );
        assert!(
            verify_experimental_identities(
                &pins,
                b"worker_mcp 3.0.0 DEV linux/amd64\n",
                updater_identity.as_bytes(),
                worker_identity.as_bytes()
            )
            .is_err()
        );
    }
}
