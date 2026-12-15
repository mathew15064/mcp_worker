//! Pure transitions only. The eventual transport owns socket cancellation,
//! monotonic timers, workload cleanup and receipt persistence.
use crate::auth::valid_worker_id;
use crate::protocol::HEARTBEAT_INTERVAL_MS;

pub const DISABLE_CLEANUP_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnect {
    Transient { reset_backoff: bool },
    TemporarilyDisabled,
    Revoked,
    IdentityMismatch,
}

pub fn classify_close(code: u16, reason: &str) -> Disconnect {
    match (code, reason) {
        (4003, "worker-disabled") => Disconnect::TemporarilyDisabled,
        (4004, "worker-removed")
        | (
            4003,
            "owner-disabled"
            | "owner-status-unavailable"
            | "worker-status-unavailable"
            | "worker-capability-revoked"
            | "worker-identity-changed",
        ) => Disconnect::Revoked,
        _ => Disconnect::Transient {
            reset_backoff: true,
        },
    }
}

pub fn classify_handshake(status: u16, body: &[u8]) -> Disconnect {
    #[derive(serde::Deserialize)]
    struct Response {
        code: Option<String>,
    }
    let mut decoder = serde_json::Deserializer::from_slice(&body[..body.len().min(1024)]);
    let response: Option<Response> = serde::Deserialize::deserialize(&mut decoder).ok();
    let code = response
        .as_ref()
        .and_then(|response| response.code.as_deref());
    match (status, code) {
        (403, Some("WORKER_DISABLED")) => Disconnect::TemporarilyDisabled,
        (401 | 403, _) | (503, Some("WORKER_OWNER_UNAVAILABLE")) => Disconnect::Revoked,
        _ => Disconnect::Transient {
            reset_backoff: false,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Handshake,
    AwaitConnected,
    Connected,
    Confirmed,
    Cleanup(Disconnect),
    Backoff { delay_ms: u64 },
    Quarantined,
    Stopped,
}

pub struct Connection {
    worker_id: String,
    phase: Phase,
    generation: u64,
    attempts: u32,
    last_heartbeat_ms: Option<u64>,
    last_ack_server_time: Option<String>,
    receipt_consumed: bool,
}

impl Connection {
    pub fn new(worker_id: String) -> Option<Self> {
        if !valid_worker_id(&worker_id) {
            return None;
        }
        Some(Self {
            worker_id,
            phase: Phase::Ready,
            generation: 0,
            attempts: 0,
            last_heartbeat_ms: None,
            last_ack_server_time: None,
            receipt_consumed: false,
        })
    }

    pub(crate) fn worker_id(&self) -> &str {
        &self.worker_id
    }

    pub(crate) fn confirmed_server_time(&self) -> Option<&str> {
        if self.phase == Phase::Confirmed {
            self.last_ack_server_time.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn consume_receipt_ack(&mut self, server_time: &str) -> bool {
        if self.receipt_consumed || self.confirmed_server_time() != Some(server_time) {
            return false;
        }
        // Consume before the write: an uncertain atomic mutation must not retry.
        self.receipt_consumed = true;
        true
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn begin_attempt(&mut self) -> Option<u64> {
        if self.phase != Phase::Ready {
            return None;
        }
        self.generation = self.generation.checked_add(1)?;
        self.last_heartbeat_ms = None;
        self.last_ack_server_time = None;
        self.receipt_consumed = false;
        self.phase = Phase::Handshake;
        Some(self.generation)
    }

    pub fn upgraded(&mut self, generation: u64) -> bool {
        if self.generation != generation || self.phase != Phase::Handshake {
            return false;
        }
        self.phase = Phase::AwaitConnected;
        true
    }

    pub fn connected(&mut self, generation: u64, worker_id: &str) -> bool {
        if self.generation != generation
            || !matches!(
                self.phase,
                Phase::AwaitConnected | Phase::Connected | Phase::Confirmed
            )
        {
            return false;
        }
        if worker_id != self.worker_id {
            self.phase = Phase::Cleanup(Disconnect::IdentityMismatch);
            return false;
        }
        if self.phase == Phase::AwaitConnected {
            self.phase = Phase::Connected;
        }
        true
    }

    /// Initial heartbeat immediately after upgrade, then every 20 seconds.
    /// Only marks a due event; the caller owns monotonic time and actual writes.
    pub fn heartbeat_due(&mut self, generation: u64, monotonic_ms: u64) -> bool {
        if self.generation != generation
            || !matches!(
                self.phase,
                Phase::AwaitConnected | Phase::Connected | Phase::Confirmed
            )
        {
            return false;
        }
        if let Some(last_ms) = self.last_heartbeat_ms
            && monotonic_ms.saturating_sub(last_ms) < HEARTBEAT_INTERVAL_MS
        {
            return false;
        }
        self.last_heartbeat_ms = Some(monotonic_ms);
        true
    }

    /// Only the native caller uses this after an acknowledged heartbeat
    /// and a local maintenance state change. No extra outstanding ACK.
    pub(crate) fn request_heartbeat(&mut self) {
        self.last_heartbeat_ms=None;
    }

    // True permits the caller to record a receipt for this generation only.
    pub fn heartbeat_ack(&mut self, generation: u64, server_time: &str) -> bool {
        if self.generation != generation
            || !matches!(self.phase, Phase::Connected | Phase::Confirmed)
            || !valid_gateway_time(server_time)
        {
            return false;
        }
        if self
            .last_ack_server_time
            .as_deref()
            .is_some_and(|previous| server_time <= previous)
        {
            return false;
        }
        self.receipt_consumed = false;
        self.last_ack_server_time = Some(server_time.to_owned());
        self.phase = Phase::Confirmed;
        true
    }

    pub fn disconnect(&mut self, generation: u64, cause: Disconnect, _jitter_ms: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        // Authority loss supersedes a pending cleanup or backoff in this generation.
        if cause == Disconnect::Revoked
            && matches!(
                self.phase,
                Phase::Cleanup(_) | Phase::Backoff { .. } | Phase::Ready
            )
        {
            self.phase = Phase::Cleanup(Disconnect::Revoked);
            return true;
        }
        if !matches!(
            self.phase,
            Phase::Handshake | Phase::AwaitConnected | Phase::Connected | Phase::Confirmed
        ) {
            return false;
        }
        // Even transient loss must drain the old generation before backoff.
        self.phase = Phase::Cleanup(cause);
        true
    }

    // A timeout or failed cleanup must not lead to another attempt or daemon exit.
    pub fn cleanup_finished(&mut self, generation: u64, drained: bool, jitter_ms: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Phase::Cleanup(cause) = self.phase else {
            return false;
        };
        if !drained {
            self.phase = Phase::Quarantined;
        } else if cause == Disconnect::Revoked {
            self.phase = Phase::Stopped;
        } else {
            if matches!(
                cause,
                Disconnect::IdentityMismatch
                    | Disconnect::Transient {
                        reset_backoff: true
                    }
            ) {
                self.attempts = 0;
            }
            self.schedule_backoff(jitter_ms);
        }
        true
    }

    pub fn backoff_elapsed(&mut self, generation: u64, elapsed_ms: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Phase::Backoff { delay_ms } = self.phase else {
            return false;
        };
        if elapsed_ms < delay_ms {
            return false;
        }
        self.phase = Phase::Ready;
        true
    }

    pub fn stop(&mut self) {
        // Stop requests still require the runtime to drain; never clear quarantine.
        if !matches!(self.phase, Phase::Quarantined | Phase::Stopped) {
            self.phase = Phase::Cleanup(Disconnect::Revoked);
        }
    }

    fn schedule_backoff(&mut self, jitter_ms: u64) {
        let delay_ms = (1000 << self.attempts.min(5)) + jitter_ms.min(499);
        self.attempts = self.attempts.saturating_add(1);
        self.phase = Phase::Backoff { delay_ms };
    }
}

// Exact Gateway 4.1.2 wall_time format: UTC with three fractional digits.
pub(crate) fn valid_gateway_time(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 24 {
        return false;
    }
    for (index, byte) in bytes.iter().copied().enumerate() {
        let expected = match index {
            4 | 7 => b'-',
            10 => b'T',
            13 | 16 => b':',
            19 => b'.',
            23 => b'Z',
            _ => {
                if !byte.is_ascii_digit() {
                    return false;
                }
                continue;
            }
        };
        if byte != expected {
            return false;
        }
    }
    let number = |start: usize, end: usize| -> u32 {
        bytes[start..end]
            .iter()
            .fold(0, |total, digit| total * 10 + u32::from(*digit - b'0'))
    };
    let year = number(0, 4);
    let month = number(5, 7);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&number(8, 10))
        && number(11, 13) < 24
        && number(14, 16) < 60
        && number(17, 19) < 60
}
