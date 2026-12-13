use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use crate::protocol::MAX_CONCURRENT_JOBS;

pub const MEMORY_THRESHOLD_PERCENT: u64 = 98;
pub const MEMORY_SAMPLE_MS: u64 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl MemorySnapshot {
    pub fn emergency(self) -> bool {
        self.total_bytes != 0
            && u128::from(self.total_bytes.saturating_sub(self.available_bytes)) * 100
                >= u128::from(self.total_bytes) * u128::from(MEMORY_THRESHOLD_PERCENT)
    }
}

pub fn blocks_start(operation: &str, snapshot: Option<MemorySnapshot>) -> bool {
    matches!(
        operation,
        "workspace.exec" | "process.start" | "shell.send" | "tmux.send"
    ) && snapshot.is_some_and(MemorySnapshot::emergency)
}

#[derive(Default)]
pub struct MemoryGuard {
    last_sample_ms: Option<u64>,
    emergency: bool,
}

impl MemoryGuard {
    /// Caller supplies monotonic time and a snapshot. No polling or host mutation here.
    pub fn sample(&mut self, now_ms: u64, active: bool, snapshot: Option<MemorySnapshot>) -> bool {
        if let Some(last) = self.last_sample_ms
            && now_ms.saturating_sub(last) < MEMORY_SAMPLE_MS
        {
            return false;
        }
        self.last_sample_ms = Some(now_ms);
        if !active {
            self.emergency = false;
            return false;
        }
        let Some(snapshot) = snapshot.filter(|snapshot| snapshot.total_bytes != 0) else {
            return false;
        };
        let previous = self.emergency;
        self.emergency = snapshot.emergency();
        self.emergency && !previous
    }
}

#[derive(Clone, Default)]
pub struct Cancellation(
    Arc<AtomicBool>,
    Option<Arc<AtomicBool>>,
    Option<std::time::Instant>,
);

impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
            || self
                .1
                .as_ref()
                .is_some_and(|parent| parent.load(Ordering::Acquire))
            || self
                .2
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
    }

    /// Independent job cancellation plus the owning generation's root token.
    pub(crate) fn child(&self) -> Self {
        Self(
            Arc::new(AtomicBool::new(false)),
            Some(self.0.clone()),
            self.2,
        )
    }

    /// A job-local deadline must never shorten the persistent generation token.
    pub(crate) fn child_until(&self, deadline: std::time::Instant) -> Self {
        let mut child = self.child();
        child.2 = Some(self.2.map_or(deadline, |previous| previous.min(deadline)));
        child
    }

    pub fn check(&self) -> std::io::Result<()> {
        if self.cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "WORKER_JOB_TIMEOUT",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct JobLimit(Arc<AtomicUsize>);

pub struct JobPermit(Arc<AtomicUsize>);

impl JobLimit {
    pub fn acquire(&self) -> Option<JobPermit> {
        let mut count = self.0.load(Ordering::Acquire);
        loop {
            if count >= MAX_CONCURRENT_JOBS {
                return None;
            }
            match self.0.compare_exchange_weak(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => count = actual,
            }
        }
        Some(JobPermit(self.0.clone()))
    }
}

impl Drop for JobPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
pub fn memory_snapshot() -> std::io::Result<MemorySnapshot> {
    parse_meminfo(&std::fs::read_to_string("/proc/meminfo")?)
}

pub fn parse_meminfo(text: &str) -> std::io::Result<MemorySnapshot> {
    let mut values = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else { continue };
        let Some(value) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if fields.next() == Some("kB") {
            values.insert(key.trim_end_matches(':'), value.saturating_mul(1024));
        }
    }
    let total = values.get("MemTotal").copied().unwrap_or(0);
    if total == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "MemTotal unavailable",
        ));
    }
    let available = if let Some(available) = values.get("MemAvailable") {
        *available
    } else {
        ["MemFree", "Buffers", "Cached", "SReclaimable"]
            .iter()
            .fold(0_u64, |sum, key| {
                sum.saturating_add(values.get(key).copied().unwrap_or(0))
            })
    };
    Ok(MemorySnapshot {
        total_bytes: total,
        available_bytes: available,
    })
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    #[test]
    fn generation_cancellation_does_not_require_cancelling_other_jobs_individually() {
        let generation = Cancellation::default();
        let first = generation.child();
        let second = generation.child();
        first.cancel();
        assert!(first.cancelled());
        assert!(!second.cancelled());
        assert!(!generation.cancelled());
        generation.cancel();
        assert!(second.cancelled());
        assert!(generation.child().cancelled());
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn expired_job_token_does_not_cancel_persistent_generation() {
        let generation = Cancellation::default();
        let expired = generation.child_until(Instant::now() - Duration::from_millis(1));
        let other = generation.child_until(Instant::now() + Duration::from_secs(1));
        assert_eq!(
            expired.check().expect_err("expired").to_string(),
            "WORKER_JOB_TIMEOUT"
        );
        assert!(other.check().is_ok());
        assert!(generation.check().is_ok());
        generation.cancel();
        assert!(other.check().is_err());
    }
}
