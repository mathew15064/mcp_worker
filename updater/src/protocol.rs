//! Domain-separated proof for the local owner-approved pair trial.
//! The same exact approval bytes are pinned independently on both endpoints.
use std::io::{self, ErrorKind};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use crate::release::{ReleasePin, sha256, valid_hex};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    #[serde(rename = "type")]
    kind: String,
    message: String,
}

#[derive(Serialize)]
pub struct Proof {
    signature: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairApproval {
    transaction: String,
    target: String,
    peer: String,
    previous_sha256: String,
    peer_sha256: String,
    version: String,
    artifact_sha256: String,
}

#[derive(Clone)]
pub struct ApprovedFixture {
    approval: PairApproval,
    pin: String,
    release: ReleasePin,
}

impl ApprovedFixture {
    /// The invoking owner supplies the fixed local file and independent pin.
    /// Network messages never supply either one.
    #[cfg(target_os = "linux")]
    pub fn from_owner_approval(path: &std::path::Path, pin: &str, release: &ReleasePin) -> io::Result<Self> {
        use std::{fs::{self, OpenOptions}, io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}};
        let parent = path.parent().ok_or_else(invalid)?;
        let uid = unsafe { libc::geteuid() };
        if !path.is_absolute() || fs::canonicalize(path)? != path {
            return Err(invalid());
        }
        let directory = fs::symlink_metadata(parent)?;
        if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o7777 != 0o700 {
            return Err(invalid());
        }
        let mut file = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
        let info = file.metadata()?;
        if !info.is_file() || info.uid() != uid || info.nlink() != 1
            || info.mode() & 0o7777 != 0o444 || info.len() > 4096 {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        (&mut file).take(4097).read_to_end(&mut bytes)?;
        let named = fs::symlink_metadata(path)?;
        let after = fs::symlink_metadata(parent)?;
        if bytes.len() as u64 != info.len() || bytes.len() > 4096
            || (info.dev(), info.ino(), info.uid(), info.mode(), info.nlink()) !=
                (named.dev(), named.ino(), named.uid(), named.mode(), named.nlink())
            || (directory.dev(), directory.ino(), directory.uid(), directory.mode()) !=
                (after.dev(), after.ino(), after.uid(), after.mode()) {
            return Err(invalid());
        }
        Self::from_bytes(&bytes, pin, release)
    }

    fn from_bytes(bytes: &[u8], pin: &str, release: &ReleasePin) -> io::Result<Self> {
        release.validate()?;
        if bytes.len() > 4096 || !valid_hex(pin, 64) || sha256(bytes) != pin {
            return Err(invalid());
        }
        let approval: PairApproval = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if !canonical_uuid(&approval.transaction) || !canonical_uuid(&approval.target)
            || !canonical_uuid(&approval.peer) || approval.target == approval.peer
            || approval.version != release.version
            || !valid_hex(&approval.previous_sha256, 64) || !valid_hex(&approval.peer_sha256, 64)
            || !valid_hex(&approval.artifact_sha256, 64)
            || approval.previous_sha256 == approval.artifact_sha256 {
            return Err(invalid());
        }
        Ok(Self { approval, pin: pin.to_owned(), release: release.clone() })
    }

    pub fn transaction(&self) -> &str { &self.approval.transaction }
    pub fn target_id(&self) -> &str { &self.approval.target }
    pub fn peer_id(&self) -> &str { &self.approval.peer }
    pub fn artifact_sha256(&self) -> &str { &self.approval.artifact_sha256 }
    pub fn previous_sha256(&self) -> &str { &self.approval.previous_sha256 }
    pub fn peer_sha256(&self) -> &str { &self.approval.peer_sha256 }
    pub fn release(&self) -> &ReleasePin { &self.release }
    pub fn approval_sha256(&self) -> &str { &self.pin }

    pub fn prove(&self, challenge: &Challenge, key: &Ed25519KeyPair) -> io::Result<Proof> {
        if challenge.kind != "challenge" || challenge.message.len() > 4096 {
            return Err(invalid());
        }
        let fields: Vec<_> = challenge.message.split('\n').collect();
        if fields.len() != 9 || fields[0] != "mcp-pair-trial-v1"
            || fields[1] != self.transaction() || fields[2] != self.target_id()
            || fields[3] != self.peer_id()
            || !canonical_uuid(fields[4]) || !canonical_uuid(fields[5])
            || fields[4] == fields[5] || fields[6] != self.pin
            || !canonical_uuid(fields[7]) || !fields[8].is_empty() {
            return Err(invalid());
        }
        Ok(Proof { signature: hex::encode(key.sign(challenge.message.as_bytes()).as_ref()) })
    }
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "pair challenge or local approval differs")
}

pub(crate) fn canonical_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(index, byte)|
        if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' }
        else { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) })
        && value != "00000000-0000-0000-0000-000000000000"
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ED25519, KeyPair, UnparsedPublicKey};

    #[test]
    fn exact_local_tuple_only() {
        let release = ReleasePin { version: "2.4.6".into(), commit: "a".repeat(40), manifest_sha256: "b".repeat(64) };
        let bytes = serde_json::to_vec(&serde_json::json!({
            "transaction":"33333333-3333-4333-8333-333333333333",
            "target":"11111111-1111-4111-8111-111111111111",
            "peer":"22222222-2222-4222-8222-222222222222",
            "previous_sha256":"a".repeat(64), "peer_sha256":"b".repeat(64),
            "version":"2.4.6","artifact_sha256":"c".repeat(64)
        })).unwrap();
        let pin = sha256(&bytes);
        let local = ApprovedFixture::from_bytes(&bytes, &pin, &release).unwrap();
        assert!(ApprovedFixture::from_bytes(&bytes, &"0".repeat(64), &release).is_err());
        let message = format!("mcp-pair-trial-v1\n{}\n{}\n{}\n44444444-4444-4444-8444-444444444444\n55555555-5555-4555-8555-555555555555\n{}\n66666666-6666-4666-8666-666666666666\n",
            local.transaction(), local.target_id(), local.peer_id(), pin);
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let proof = local.prove(&Challenge {kind:"challenge".into(), message:message.clone()}, &key).unwrap();
        UnparsedPublicKey::new(&ED25519, key.public_key()).verify(message.as_bytes(), &hex::decode(proof.signature).unwrap()).unwrap();
        for wrong in [message.replace(local.transaction(),"77777777-7777-4777-8777-777777777777"),
            message.replace(local.target_id(),local.peer_id()),
            message.replace(&pin,&"f".repeat(64)),
            message.replace("mcp-pair-trial-v1","worker-connect-v1"),format!("{message}\n")] {
            assert!(local.prove(&Challenge {kind:"challenge".into(),message:wrong}, &key).is_err());
        }
    }
}
