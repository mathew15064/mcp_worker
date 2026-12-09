//! Domain-separated proof for the explicitly isolated Gateway fixture.
//! The local approval tuple is independent of the server challenge.
use std::io::{self, ErrorKind};

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use crate::release::{ReleasePin, valid_hex};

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

pub struct ApprovedFixture {
    pub worker_id: String,
    pub updater_id: String,
    pub target: ReleasePin,
    pub artifact_sha256: String,
}

impl Challenge {
    pub(crate) fn transaction(&self) -> &str {

        self.message.split('\n').nth(3).unwrap_or("")
    }
}

impl ApprovedFixture {

    pub fn prove(&self, challenge: &Challenge, key: &Ed25519KeyPair) -> io::Result<Proof> {

        self.target.validate()?;
        let invalid = || io::Error::new(ErrorKind::InvalidData, "fixture challenge differs from local approval");
        if challenge.kind != "challenge" || challenge.message.len() > 4096 {
            return Err(invalid());
        }
        let fields: Vec<_> = challenge.message.split('\n').collect();
        if fields.len() != 10 || fields[0] != "mcp-updater-fixture-v1"
            || fields[1] != self.worker_id || fields[2] != self.updater_id
            || !canonical_uuid(fields[1]) || !canonical_uuid(fields[2]) || fields[1] == fields[2]
            || !canonical_uuid(fields[3]) || !valid_hex(fields[4], 64)
            || fields[5] != self.target.version || fields[6] != self.target.commit
            || fields[7] != self.target.manifest_sha256 || fields[8] != self.artifact_sha256
            || !valid_hex(fields[8], 64) || !fields[9].is_empty()
        {
            return Err(invalid());
        }
        Ok(Proof { signature: hex::encode(key.sign(challenge.message.as_bytes()).as_ref()) })
    }
}

fn canonical_uuid(value: &str) -> bool {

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
        let local = ApprovedFixture {
            worker_id: "11111111-1111-4111-8111-111111111111".into(),
            updater_id: "22222222-2222-4222-8222-222222222222".into(),
            target: ReleasePin { version: "2.4.6".into(), commit: "a".repeat(40), manifest_sha256: "b".repeat(64) },
            artifact_sha256: "c".repeat(64),
        };
        let message = format!("mcp-updater-fixture-v1\n{}\n{}\n33333333-3333-4333-8333-333333333333\n{}\n{}\n{}\n{}\n{}\n",
            local.worker_id, local.updater_id, "d".repeat(64), local.target.version,
            local.target.commit, local.target.manifest_sha256, local.artifact_sha256);
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let proof = local.prove(&Challenge {kind:"challenge".into(), message:message.clone()}, &key).unwrap();
        UnparsedPublicKey::new(&ED25519, key.public_key()).verify(message.as_bytes(), &hex::decode(proof.signature).unwrap()).unwrap();
        for wrong in [message.replace("2.4.6","2.4.7"),message.replace(&local.worker_id,&local.updater_id),
            message.replace("mcp-updater-fixture-v1","worker-connect-v1"),format!("{message}\n")] {
            assert!(local.prove(&Challenge {kind:"challenge".into(),message:wrong}, &key).is_err());
        }
    }
}
