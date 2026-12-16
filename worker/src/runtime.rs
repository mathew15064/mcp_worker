//! Offline, single-generation runtime driver. No socket or service entrypoint.
//! Local callers retain ownership on quarantine and explicitly consume output.
use crate::{
    agent::SyntheticSupervisor,
    containment::{DelegatedScopes, DrainEvidence},
    dispatch::Rejection,
    isolated::{IsolatedSupervisor, Outcome, Request},
    protocol::{
        MAX_MESSAGE_BYTES, ServerMessage, WorkerError, WorkerMessage, decode_server, encode_worker,
    },
    resource::{MEMORY_SAMPLE_MS, MemorySnapshot},
    workload::CleanupReason,
};
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_TRACKED_STREAMS: usize = 128;
const POLL_INTERVAL: Duration = Duration::from_millis(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeState {
    Running,
    Draining,
    DirectHandlesJoined,
    Quarantined,
}

/// Thread-safe stop request; no process-wide signal handler is installed here.
#[derive(Clone, Default)]
pub struct ShutdownRequest(Arc<AtomicBool>);
impl ShutdownRequest {
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

enum Offered {
    Job(String),
    Stream(String),
}

struct Staged {
    offered: Offered,
    frame: Vec<u8>,
    received_ms: u64,
    handoff_deadline: Instant,
}

/// Owns one isolated supervisor. One delivery batch at a time: at most a
/// wire-sized job result or the small state + replay pair from stream open.
pub struct LocalRuntime {
    owner: IsolatedSupervisor,
    scopes: Option<DelegatedScopes>,
    generation: u64,
    start: Instant,
    clock_base: u64,
    next_sample_ms: u64,
    snapshot: Option<MemorySnapshot>,
    memory_emergency: Option<(MemorySnapshot, crate::containment::OwnedWorkloads)>,
    offered: Option<Offered>,
    queued: Option<Staged>,
    delivery: VecDeque<Vec<u8>>,
    delivery_bytes: usize,
    streams: VecDeque<String>,
    prefer_stream: bool,
    prefer_delivery: bool,
    joined: bool,
    shutdown: ShutdownRequest,
}

impl LocalRuntime {
    pub fn new(supervisor: SyntheticSupervisor) -> io::Result<Self> {
        Self::with_shutdown(supervisor, ShutdownRequest::default())
    }

    pub(crate) fn with_shutdown(
        supervisor: SyntheticSupervisor,
        shutdown: ShutdownRequest,
    ) -> io::Result<Self> {
        let generation = supervisor.generation();
        if generation == 0 || !supervisor.confirmed() {
            return Err(io::Error::other("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let clock_base = supervisor.clock_ms();
        Ok(Self {
            scopes: supervisor.delegated_scopes(),
            owner: IsolatedSupervisor::new(supervisor)?,
            generation,
            start: Instant::now(),
            clock_base,
            next_sample_ms: 0,
            snapshot: None,
            memory_emergency: None,
            offered: None,
            queued: None,
            delivery: VecDeque::new(),
            delivery_bytes: 0,
            streams: VecDeque::new(),
            prefer_stream: false,
            prefer_delivery: false,
            joined: false,
            shutdown,
        })
    }

    pub fn state(&self) -> RuntimeState {
        if self.owner.evidence() == DrainEvidence::Quarantined {
            RuntimeState::Quarantined
        } else if self.joined {
            RuntimeState::DirectHandlesJoined
        } else if self.owner.closing() || self.shutdown.requested() {
            RuntimeState::Draining
        } else {
            RuntimeState::Running
        }
    }

    /// Preserve the existing native restart check, but revalidate the
    /// original pinned parent rather than adopting a new one after cleanup.
    pub(crate) fn revalidate_original_scope_parent(&self, generation: u64) -> io::Result<()> {
        if generation != self.generation
            || !self.joined
            || self.owner.evidence() != DrainEvidence::DirectHandlesOnly
        {
            return Err(io::Error::other("WORKER_SCOPE_DRAIN_UNCONFIRMED"));
        }
        self.scopes.as_ref()
            .ok_or_else(|| io::Error::other("WORKER_SCOPE_DRAIN_UNCONFIRMED"))?
            .recovery_identity()?;
        Ok(())
    }

    pub fn shutdown_request(&self) -> ShutdownRequest {
        self.shutdown.clone()
    }

    pub(crate) fn memory_emergency_pending(&self) -> bool {
        self.memory_emergency.is_some()
    }

    pub(crate) fn take_memory_emergency(
        &mut self,
    ) -> Option<(MemorySnapshot, crate::containment::OwnedWorkloads)> {
        self.memory_emergency.take()
    }

    /// Wake on a completed owner report rather than waiting a full socket
    /// polling interval. Idle revalidation remains bounded; all admission and
    /// delivery still use the native lifecycle's full authority checks.
    pub(crate) fn native_wait(&self) -> (Duration, Option<Arc<tokio::sync::Notify>>) {
        let jobs = self.owner.outstanding() != 0 || self.queued.is_some() || self.offered.is_some();
        let active = self.owner.last_accounting().active() != 0;
        if self.owner.in_flight() {
            // A stream with no new output must not spin on empty event reports.
            let wake = (self.streams.is_empty() || jobs).then(|| self.owner.notification());
            return (Duration::from_millis(20), wake);
        }
        if !self.delivery.is_empty() || self.queued.is_some() || self.owner.reply_ready() {
            return (Duration::ZERO, None);
        }
        if jobs || active || !self.streams.is_empty() {
            return (POLL_INTERVAL, None);
        }
        // Idle: wait until the next RAM sample, or an incoming WSS message.
        // Admission and delivery still revalidate immediately.
        let remaining_ms = self.next_sample_ms.saturating_sub(self.now_ms());
        (
            Duration::from_millis(remaining_ms.min(MEMORY_SAMPLE_MS)),
            None,
        )
    }

    pub fn delivery_bytes(&self) -> usize {
        self.delivery_bytes
    }

    pub fn offer(&mut self, generation: u64, frame: Vec<u8>) -> Result<(), Rejection> {
        if generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        if self.state() != RuntimeState::Running {
            return Err(Rejection::Closed);
        }
        // Do not release an additional admission slot while a result is
        // outstanding at this boundary. The caller retains unsent frames.
        if self.queued.is_some()
            || self.offered.is_some()
            || !self.delivery.is_empty()
            || self.owner.outstanding() >= crate::protocol::MAX_CONCURRENT_JOBS
        {
            return Err(Rejection::Busy);
        }
        if frame.len() > MAX_MESSAGE_BYTES {
            return Err(Rejection::InvalidEnvelope);
        }
        let message = decode_server(&frame).map_err(|_| Rejection::InvalidEnvelope)?;
        let offered = match message {
            ServerMessage::Job { job_id, .. } if valid_id(&job_id) => Offered::Job(job_id),
            ServerMessage::StreamOpen { stream_id, .. }
            | ServerMessage::StreamInput { stream_id, .. }
            | ServerMessage::StreamResize { stream_id, .. }
            | ServerMessage::StreamClose { stream_id }
                if valid_id(&stream_id) =>
            {
                if frame.len() > 256 * 1024 {
                    return Err(Rejection::InvalidEnvelope);
                }
                Offered::Stream(stream_id)
            }
            _ => return Err(Rejection::InvalidEnvelope),
        };
        self.queued = Some(Staged {
            offered,
            frame,
            received_ms: self.now_ms(),
            handoff_deadline: Instant::now()
                + Duration::from_millis(crate::lifecycle::DISABLE_CLEANUP_TIMEOUT_MS),
        });
        Ok(())
    }

    pub fn take_frame(&mut self, generation: u64) -> Result<Option<Vec<u8>>, Rejection> {
        if generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        if self.state() != RuntimeState::Running {
            return Err(Rejection::Closed);
        }
        let Some(frame) = self.delivery.pop_front() else {
            return Ok(None);
        };
        self.delivery_bytes -= frame.len();
        Ok(Some(frame))
    }

    pub fn begin_cleanup(
        &mut self,
        generation: u64,
        reason: CleanupReason,
    ) -> Result<(), Rejection> {
        self.begin_cleanup_by(
            generation,
            reason,
            Instant::now() + Duration::from_millis(crate::lifecycle::DISABLE_CLEANUP_TIMEOUT_MS),
        )
    }

    pub(crate) fn begin_cleanup_by(
        &mut self,
        generation: u64,
        reason: CleanupReason,
        deadline: Instant,
    ) -> Result<(), Rejection> {
        let result = self.owner.begin_cleanup_by(generation, reason, deadline);
        self.discard_delivery();
        result
    }

    pub(crate) fn quarantine(&mut self) {
        self.discard_delivery();
        self.owner.mark_quarantine();
    }

    /// A classified local disconnect is terminal for this owner. A future
    /// generation requires separately verified containment and authority.
    pub fn disconnect(
        &mut self,
        generation: u64,
        cause: crate::lifecycle::Disconnect,
    ) -> Result<(), Rejection> {
        let reason = match cause {
            crate::lifecycle::Disconnect::TemporarilyDisabled => CleanupReason::TemporaryDisabled,
            crate::lifecycle::Disconnect::Revoked
            | crate::lifecycle::Disconnect::IdentityMismatch => CleanupReason::AuthorityRevoked,
            crate::lifecycle::Disconnect::Transient { .. } => CleanupReason::Shutdown,
        };
        self.begin_cleanup(generation, reason)
    }

    /// Drive the existing owner with a real monotonic clock for a bounded
    /// interval. sample must be nonblocking and return only fixture data.
    /// Even when delivery is full, RAM sampling, deadlines and cleanup run.
    pub fn run_for(
        &mut self,
        duration: Duration,
        mut sample: impl FnMut() -> Option<MemorySnapshot>,
    ) -> io::Result<RuntimeState> {
        let deadline = Instant::now()
            .checked_add(duration)
            .ok_or_else(|| io::Error::other("invalid runtime duration"))?;
        loop {
            if self.joined {
                return Ok(self.state());
            }
            if self.shutdown.requested() && !self.owner.closing() {
                self.begin_cleanup(self.generation, CleanupReason::Shutdown)
                    .map_err(|error| io::Error::other(error.code()))?;
            }
            let now_ms = self.now_ms();
            let fresh = if now_ms >= self.next_sample_ms {
                self.next_sample_ms = now_ms.saturating_add(MEMORY_SAMPLE_MS);
                self.snapshot = sample();
                self.snapshot
            } else {
                None
            };
            if self.shutdown.requested() && !self.owner.closing() {
                self.begin_cleanup(self.generation, CleanupReason::Shutdown)
                    .map_err(|error| io::Error::other(error.code()))?;
            }
            let was_closing = self.owner.closing();
            let observed = self.owner.last_accounting();
            let outcome = self.owner.drive(self.generation, now_ms, fresh);
            if !was_closing
                && self.owner.closing()
                && let Some(snapshot) = fresh.filter(|value| value.emergency())
                && self.owner.evidence() != DrainEvidence::Quarantined
            {
                self.memory_emergency = Some((snapshot, observed));
            }
            if self.owner.closing() {
                self.discard_delivery();
            }
            if let Err(error) = outcome {
                let _ = self.begin_cleanup(self.generation, CleanupReason::Shutdown);
                return Err(error);
            }
            if let Some(outcome) = outcome?
                && !self.owner.closing()
                && let Err(error) = self.handle(outcome)
            {
                let _ = self.begin_cleanup(self.generation, CleanupReason::Shutdown);
                return Err(error);
            }
            if self.owner.evidence() == DrainEvidence::DirectHandlesOnly {
                self.owner.close_drained()?;
                if self.owner.try_join()? {
                    self.joined = true;
                    return Ok(self.state());
                }
            } else if !self.owner.closing()
                && !self.owner.in_flight()
                && self.delivery.is_empty()
                && let Err(error) = self.pull_next()
            {
                let _ = self.begin_cleanup(self.generation, CleanupReason::Shutdown);
                return Err(error);
            }
            // Quarantine is terminal admission state. The runtime is retained
            // by the caller; subsequent bounded runs can still poll the owner.
            if Instant::now() >= deadline {
                return Ok(self.state());
            }
            let pause = if self.owner.in_flight()
                || self.owner.outstanding() != 0
                || !self.streams.is_empty()
                || self.queued.is_some()
                || self.owner.closing()
            {
                POLL_INTERVAL
            } else {
                Duration::from_millis(20)
            };
            std::thread::sleep(pause.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    fn now_ms(&self) -> u64 {
        self.clock_base
            .saturating_add(self.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
    }

    fn discard_delivery(&mut self) {
        self.offered = None;
        self.queued = None;
        self.delivery.clear();
        self.delivery_bytes = 0;
        self.streams.clear();
    }

    fn pull_next(&mut self) -> io::Result<()> {
        let jobs = self.owner.reply_ready();
        if (!self.prefer_delivery || (!jobs && self.streams.is_empty()))
            && let Some(staged) = self.queued.take()
        {
            let Staged {
                offered,
                frame,
                received_ms,
                handoff_deadline,
            } = staged;
            let request = match &offered {
                Offered::Job(_) => Request::Submit {
                    now_ms: self.now_ms(),
                    received_ms,
                    frame,
                },
                Offered::Stream(_) => Request::StreamControl {
                    frame,
                    snapshot: self.snapshot,
                },
            };
            let result = if Instant::now() >= handoff_deadline {
                Err(Rejection::JobTimeout)
            } else {
                self.owner.request(self.generation, request)
            };
            match result {
                Ok(()) => self.offered = Some(offered),
                Err(error) => match offered {
                    Offered::Job(job_id) => self.emit(&WorkerMessage::Result {
                        job_id,
                        ok: false,
                        result: None,
                        error: Some(worker_error(error)),
                    })?,
                    Offered::Stream(stream_id) => self.emit(&WorkerMessage::StreamError {
                        stream_id,
                        error: worker_error(error),
                    })?,
                },
            }
            self.prefer_delivery = true;
            return Ok(());
        }
        self.prefer_delivery = false;
        if !self.streams.is_empty() && (self.prefer_stream || !jobs) {
            let Some(stream_id) = self.streams.pop_front() else {
                return Ok(());
            };
            let result = self.owner.request(
                self.generation,
                Request::StreamEvent {
                    stream_id: stream_id.clone(),
                },
            );
            self.streams.push_back(stream_id);
            self.prefer_stream = false;
            result.map_err(|error| io::Error::other(error.code()))
        } else if jobs {
            self.prefer_stream = true;
            self.owner
                .request(self.generation, Request::TakeReply)
                .map_err(|error| io::Error::other(error.code()))
        } else {
            Ok(())
        }
    }

    fn handle(&mut self, outcome: Outcome) -> io::Result<()> {
        match outcome {
            Outcome::Submitted(result) => {
                let Some(Offered::Job(job_id)) = self.offered.take() else {
                    return Err(io::Error::other("unexpected job response"));
                };
                if let Err(error) = result {
                    self.emit(&WorkerMessage::Result {
                        job_id,
                        ok: false,
                        result: None,
                        error: Some(worker_error(error)),
                    })?;
                }
            }
            Outcome::StreamControl(result) => {
                let Some(Offered::Stream(stream_id)) = self.offered.take() else {
                    return Err(io::Error::other("unexpected stream response"));
                };
                match result {
                    Ok(messages) => {
                        for message in messages {
                            if let WorkerMessage::StreamState { stream_id, .. } = &message
                                && !self.streams.contains(stream_id)
                            {
                                if self.streams.len() >= MAX_TRACKED_STREAMS {
                                    return Err(io::Error::other("stream limit"));
                                }
                                self.streams.push_back(stream_id.clone());
                            }
                            self.emit(&message)?;
                        }
                    }
                    Err(error) => self.emit(&WorkerMessage::StreamError {
                        stream_id,
                        error: worker_error(error),
                    })?,
                }
            }
            Outcome::Reply(Ok(Some(bytes))) => self.retain_frame(bytes)?,
            Outcome::StreamEvent(Ok(Some(event))) => {
                if event.history_lost {
                    let stream_id = match &event.message {
                        WorkerMessage::StreamOutput { stream_id, .. }
                        | WorkerMessage::StreamClosed { stream_id, .. } => stream_id.clone(),
                        _ => return Err(io::Error::other("unexpected history-loss event")),
                    };
                    self.emit(&WorkerMessage::StreamError {
                        stream_id,
                        error: WorkerError {
                            code: "SHELL_HISTORY_LOST".into(),
                            message: "Buffered shell output was discarded before delivery.".into(),
                        },
                    })?;
                }
                if let WorkerMessage::StreamClosed { stream_id, .. } = &event.message {
                    self.streams.retain(|id| id != stream_id);
                }
                self.emit(&event.message)?;
            }
            Outcome::Ticked(result) => result?,
            Outcome::Reply(Ok(None)) | Outcome::StreamEvent(Ok(None)) => {}
            Outcome::StreamEvent(Err(Rejection::Busy)) => {}
            Outcome::Reply(Err(error)) | Outcome::StreamEvent(Err(error)) => {
                return Err(io::Error::other(error.code()));
            }
            Outcome::Suppressed => return Err(io::Error::other("unexpected suppressed response")),
        }
        Ok(())
    }

    fn emit(&mut self, message: &WorkerMessage) -> io::Result<()> {
        let frame =
            encode_worker(message).map_err(|_| io::Error::other("WORKER_RESULT_TOO_LARGE"))?;
        self.retain_frame(frame)
    }

    fn retain_frame(&mut self, frame: Vec<u8>) -> io::Result<()> {
        if self.delivery.len() >= 2 || frame.len() > MAX_MESSAGE_BYTES - self.delivery_bytes {
            return Err(io::Error::other("WORKER_OUTPUT_BACKPRESSURE"));
        }
        self.delivery_bytes += frame.len();
        self.delivery.push_back(frame);
        Ok(())
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && !id.chars().any(char::is_control)
}

fn worker_error(error: Rejection) -> WorkerError {
    WorkerError {
        code: error.code().into(),
        message: error.code().into(),
    }
}

#[cfg(test)]
mod delivery_tests {
    use super::*;
    use crate::{
        dispatch::Policy, files::Roots, lifecycle::Connection, private_state::FixtureHome,
        process_log::LogDirectory, pty::StreamEvent, workload::Workloads,
    };
    #[test]
    fn history_loss_is_reported_before_remaining_output() {
        let home = FixtureHome::create().expect("fixture");
        let roots = Roots::open(&[home.path().to_owned()], home.path()).expect("roots");
        let logs = LogDirectory::open(home.path()).expect("logs");
        let mut connection =
            Connection::new("11111111-2222-4333-8444-555555555555".into()).expect("model");
        let generation = connection.begin_attempt().expect("generation");
        assert!(connection.upgraded(generation));
        assert!(connection.connected(generation, "11111111-2222-4333-8444-555555555555"));
        assert!(connection.heartbeat_ack(generation, "2026-12-08T12:00:00.123Z"));
        let mut runtime = LocalRuntime::new(SyntheticSupervisor::new(
            Workloads::new(roots, logs),
            Policy::new([], false, 1000),
            connection,
        ))
        .expect("runtime");
        runtime
            .handle(Outcome::StreamEvent(Ok(Some(Box::new(StreamEvent {
                message: WorkerMessage::StreamOutput {
                    stream_id: "fixture".into(),
                    data: "YQ==".into(),
                },
                history_lost: true,
            })))))
            .expect("delivery");
        assert!(runtime.delivery_bytes() <= MAX_MESSAGE_BYTES);
        let first: serde_json::Value =
            serde_json::from_slice(&runtime.take_frame(1).expect("generation").expect("error"))
                .expect("JSON");
        let second: serde_json::Value =
            serde_json::from_slice(&runtime.take_frame(1).expect("generation").expect("output"))
                .expect("JSON");
        assert_eq!(first["error"]["code"], "SHELL_HISTORY_LOST");
        assert_eq!(second["data"], "YQ==");
        assert_eq!(runtime.delivery_bytes(), 0);
        runtime
            .begin_cleanup(1, CleanupReason::Shutdown)
            .expect("cleanup");
        assert_eq!(
            runtime
                .run_for(Duration::from_secs(2), || None)
                .expect("drain"),
            RuntimeState::DirectHandlesJoined
        );
        assert!(runtime.revalidate_original_scope_parent(generation).is_err());
    }
}
