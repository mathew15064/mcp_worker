//! Synthetic receipt envelope, never a Go daemon acceptance receipt.
//! No PID probing, socket, actual authenticated ACK, or live receipt path.
use crate::{
    lifecycle::{Connection, Phase, valid_gateway_time},
    private_state::{FixtureHome, LoadedState},
    resource::Cancellation,
};
use serde::{Deserialize, Serialize};
use std::io;

const MARKER: &str = "worker-rust-dev-synthetic-v1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptFields {
    pub pid: u32,
    pub worker_id: String,
    pub config_sha256: String,
    pub received_at: String,
    pub server_time: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SyntheticReceipt {
    fixture_kind: String,
    generation: u64,
    public_key_sha256: String,
    receipt: ReceiptFields,
}

fn invalid(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, code)
}

// Normalize UTC RFC3339 seconds and optional 1-9 fractional digits for comparison.
// Go writes ReceivedAt in UTC; offset forms are deliberately outside this fixture subset.
pub(crate) fn utc_key(value: &str) -> io::Result<String> {
    let error = || invalid("WORKER_RECEIPT_TIME_INVALID");
    let body = value.strip_suffix('Z').ok_or_else(error)?;
    let (base, fraction) = body.split_once('.').unwrap_or((body, ""));
    if base.len() != 19
        || fraction.len() > 9
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || (body.contains('.') && fraction.is_empty())
        || !valid_gateway_time(&format!("{base}.000Z"))
    {
        return Err(error());
    }
    Ok(format!("{base}.{fraction:0<9}Z"))
}

pub struct FixtureReceiptCheck<'a> {
    pub pid: u32,
    pub generation: u64,
    pub since: &'a str,
    pub now: &'a str,
}

impl FixtureHome {
    /// Only writes a distinct synthetic envelope after a modeled ACK.
    pub fn persist_synthetic_receipt(
        &self,
        connection: &mut Connection,
        enrolled: &LoadedState,
        check: &FixtureReceiptCheck<'_>,
        server_time: &str,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        cancellation.check()?;
        let loaded = self.load()?;
        if !enrolled.matches(&loaded) {
            return Err(invalid("WORKER_CONFIG_CHANGED"));
        }
        if check.pid <= 1
            || check.generation == 0
            || connection.generation() != check.generation
            || connection.phase() != Phase::Confirmed
            || connection.worker_id() != loaded.worker_id()
            || connection.confirmed_server_time() != Some(server_time)
        {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        if utc_key(check.now)? <= utc_key(check.since)? {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let receipt = SyntheticReceipt {
            fixture_kind: MARKER.into(),
            generation: check.generation,
            public_key_sha256: loaded.public_key_hash().into(),
            receipt: ReceiptFields {
                pid: check.pid,
                worker_id: loaded.worker_id().into(),
                config_sha256: loaded.config_hash().into(),
                received_at: check.now.into(),
                server_time: server_time.into(),
            },
        };
        let mut bytes =
            serde_json::to_vec_pretty(&receipt).map_err(|_| invalid("WORKER_RECEIPT_INVALID"))?;
        bytes.push(b'\n');
        if !connection.consume_receipt_ack(server_time) {
            return Err(invalid("WORKER_RECEIPT_ACK_CONSUMED"));
        }
        self.write_receipt(&bytes, cancellation)
    }

    pub fn verify_synthetic_receipt(
        &self,
        connection: &Connection,
        check: &FixtureReceiptCheck<'_>,
    ) -> io::Result<ReceiptFields> {
        let loaded = self.load()?;
        let bytes = self
            .read_receipt()
            .map_err(|_| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        let envelope: SyntheticReceipt =
            serde_json::from_slice(&bytes).map_err(|_| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        let receipt = envelope.receipt;
        if envelope.fixture_kind != MARKER
            || check.pid <= 1
            || check.generation == 0
            || connection.generation() != check.generation
            || connection.worker_id() != loaded.worker_id()
            || connection.confirmed_server_time() != Some(receipt.server_time.as_str())
            || envelope.generation != check.generation
            || receipt.pid != check.pid
            || receipt.worker_id != loaded.worker_id()
            || !valid_gateway_time(&receipt.server_time)
        {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let received = utc_key(&receipt.received_at)?;
        if received <= utc_key(check.since)? || received > utc_key(check.now)? {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        if receipt.config_sha256 != loaded.config_hash()
            || envelope.public_key_sha256 != loaded.public_key_hash()
        {
            return Err(invalid("WORKER_CONFIG_CHANGED"));
        }
        Ok(receipt)
    }
}
