use std::cmp::Ordering;
use std::io::{self, ErrorKind};

use ring::{digest, signature};

const RELEASE_FILES: [&str; 9] = [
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

pub const UPDATER_ARTIFACT: &str = "mcp-worker-updater-linux-amd64";
const UPDATER_FILES: [&str;2] = [UPDATER_ARTIFACT,"UPDATER_RELEASE"];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all="snake_case")]
pub enum ReleaseComponent {
    #[default]
    Worker,
    Updater,
}

impl ReleaseComponent {
    pub fn is_worker(&self)->bool { *self==Self::Worker }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePin {
    pub version: String,
    pub commit: String,
    pub manifest_sha256: String,
}

pub struct TrustedRelease {
    component:ReleaseComponent,
    installed: ReleasePin,
    public_key_pkcs1: Vec<u8>,
    fingerprint: String,
}

pub struct VerifiedArtifact {
    filename: &'static str,
    sha256: String,
    release: ReleasePin,
    previous: ReleasePin,
    fingerprint: String,
}

impl VerifiedArtifact {
    pub fn component(&self)->ReleaseComponent {
        if self.filename==UPDATER_ARTIFACT {ReleaseComponent::Updater} else {ReleaseComponent::Worker}
    }

    pub fn filename(&self) -> &'static str {
        self.filename
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn previous(&self) -> &ReleasePin {
        &self.previous
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn release(&self) -> &ReleasePin {
        &self.release
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

pub(crate) fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

/// Compare decimal components without integer overflow or leading-zero aliases.
pub fn compare_versions(left: &str, right: &str) -> io::Result<Ordering> {
    fn components(version: &str) -> io::Result<Vec<&str>> {
        let parts: Vec<_> = version.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|part| {
            part.is_empty()
                || !part.bytes().all(|byte| byte.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
        }) {
            return Err(invalid("invalid canonical release version"));
        }
        Ok(parts)
    }

    let left = components(left)?;
    let right = components(right)?;
    for (left, right) in left.iter().zip(right) {
        let ordering = left.len().cmp(&right.len()).then_with(|| left.cmp(&right));
        if ordering != Ordering::Equal {
            return Ok(ordering);
        }
    }
    Ok(Ordering::Equal)
}

impl ReleasePin {
    pub(crate) fn validate(&self) -> io::Result<()> {
        compare_versions(&self.version, &self.version)?;
        if !valid_hex(&self.commit, 40) || !valid_hex(&self.manifest_sha256, 64) {
            return Err(invalid("invalid release pin"));
        }
        Ok(())
    }
}

/// Accept an independently installed SPKI fingerprint, never a key from the release.
/// Ring verifies the inner PKCS#1 RSA key and enforces the supported modulus size.
impl TrustedRelease {
    pub fn new(installed: ReleasePin, spki: &[u8], fingerprint: &str) -> io::Result<Self> {
        Self::new_for_component(installed,spki,fingerprint,ReleaseComponent::Worker)
    }

    pub(crate) fn new_for_component(installed:ReleasePin,spki:&[u8],fingerprint:&str,component:ReleaseComponent)->io::Result<Self> {
        installed.validate()?;
        if spki.len() > 8192 || !valid_hex(fingerprint, 64) || sha256(spki) != fingerprint {
            return Err(invalid("untrusted release key"));
        }
        let mut outer = spki;
        let mut sequence = der_value(&mut outer, 0x30)?;
        if !outer.is_empty() {
            return Err(invalid("trailing SPKI bytes"));
        }
        // rsaEncryption OID with canonical NULL parameters.
        let algorithm = der_value(&mut sequence, 0x30)?;
        if algorithm != [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00] {
            return Err(invalid("unsupported SPKI algorithm"));
        }
        let bits = der_value(&mut sequence, 0x03)?;
        if !sequence.is_empty() || bits.first() != Some(&0) || bits.len() < 2 {
            return Err(invalid("invalid SPKI bit string"));
        }
        Ok(Self { component, installed, public_key_pkcs1: bits[1..].to_vec(), fingerprint: fingerprint.to_owned() })
    }

    pub fn verify(
        &self,
        target: &ReleasePin,
        manifest: &[u8],
        signed_manifest: &[u8],
        metadata: &[u8],
        filename: &'static str,
    ) -> io::Result<VerifiedArtifact> {
        if !self.component.is_worker() {return Err(invalid("Worker trust domain required"));}
        self.verify_inventory(target,manifest,signed_manifest,metadata,filename)
    }

    /// Independent DEV Updater inventory. Public Worker verification cannot
    /// accept this inventory, even under the same RSA key.
    pub fn verify_updater(&self,target:&ReleasePin,manifest:&[u8],signed_manifest:&[u8],metadata:&[u8])->io::Result<VerifiedArtifact> {
        if self.component!=ReleaseComponent::Updater {return Err(invalid("Updater trust domain required"));}
        self.verify_inventory(target,manifest,signed_manifest,metadata,UPDATER_ARTIFACT)
    }

    fn verify_inventory(
        &self,target:&ReleasePin,manifest:&[u8],signed_manifest:&[u8],metadata:&[u8],
        filename:&'static str,
    )->io::Result<VerifiedArtifact> {
        // Inventory and metadata format must follow the established trust domain.
        let updater = self.component == ReleaseComponent::Updater;
        let inventory: &[&str] = if updater { &UPDATER_FILES } else { &RELEASE_FILES };
        target.validate()?;
        if compare_versions(&target.version, &self.installed.version)? != Ordering::Greater {
            return Err(invalid("release must be strictly newer"));
        }
        if manifest.len() > 4096 || signed_manifest.len() > 8192 || metadata.len() > 512
            || sha256(manifest) != target.manifest_sha256 {
            return Err(invalid("release size or manifest pin mismatch"));
        }
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &self.public_key_pkcs1)
            .verify(manifest, signed_manifest)
            .map_err(|_| invalid("invalid release signature"))?;
        let hashes = parse_manifest(manifest,inventory)?;
        let expected_metadata = if updater {
            format!("component=updater\nversion={}\ncommit={}\n",target.version,target.commit)
        } else { format!("version={}\ncommit={}\n",target.version,target.commit) };
        if metadata != expected_metadata.as_bytes() || sha256(metadata) != hashes[inventory.len()-1] {
            return Err(invalid("invalid signed release metadata"));
        }
        let index = inventory[..inventory.len()-1].iter().position(|name| *name == filename)
            .ok_or_else(|| invalid("unsupported artifact"))?;
        Ok(VerifiedArtifact {
            filename,
            sha256: hashes[index].to_owned(),
            release: target.clone(),
            previous: self.installed.clone(),
            fingerprint: self.fingerprint.clone(),
        })
    }
}

fn parse_manifest<'a>(manifest: &'a [u8],inventory:&[&str]) -> io::Result<Vec<&'a str>> {
    let text = std::str::from_utf8(manifest).map_err(|_| invalid("invalid manifest encoding"))?;
    let text = text.strip_suffix('\n').ok_or_else(|| invalid("missing manifest newline"))?;
    let lines: Vec<_> = text.split('\n').collect();
    if lines.len() != inventory.len() {
        return Err(invalid("invalid manifest inventory"));
    }
    let mut hashes = Vec::new();
    for (line, expected) in lines.iter().zip(inventory.iter().copied()) {
        let (hash, name) = line.split_once("  ").ok_or_else(|| invalid("invalid manifest line"))?;
        if name != expected || !valid_hex(hash, 64) {
            return Err(invalid("noncanonical manifest entry"));
        }
        hashes.push(hash);
    }
    Ok(hashes)
}

/// Read a bounded, definite-length DER value; reject nonminimal lengths.
fn der_value<'a>(input: &mut &'a [u8], tag: u8) -> io::Result<&'a [u8]> {
    if input.len() < 2 || input[0] != tag {
        return Err(invalid("invalid DER tag"));
    }
    let first = input[1];
    let mut offset = 2;
    let length = if first < 128 {
        usize::from(first)
    } else {
        let count = usize::from(first & 127);
        if count == 0 || count > 2 || input.len() < 2 + count || input[2] == 0 {
            return Err(invalid("invalid DER length"));
        }
        let mut length = 0usize;
        for byte in &input[2..2 + count] {
            length = length * 256 + usize::from(*byte);
        }
        if length < 128 {
            return Err(invalid("nonminimal DER length"));
        }
        offset += count;
        length
    };
    if length > input.len() - offset {
        return Err(invalid("truncated DER"));
    }
    let value = &input[offset..offset + length];
    *input = &input[offset + length..];
    Ok(value)
}
