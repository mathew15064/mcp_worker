//! One dedicated local owner thread, one outstanding mailbox request.
//! Controller never holds the control mutex over filesystem/process I/O.
//! A stuck owner is quarantined, not abandoned and not replaced.
use crate::{
    agent::SyntheticSupervisor,
    containment::{DrainEvidence, OwnedWorkloads},
    dispatch::{MAX_JOB_FRAME, Rejection},
    lifecycle::DISABLE_CLEANUP_TIMEOUT_MS,
    resource::{Cancellation, MemorySnapshot},
    workload::{CleanupReason, RegistryState},
};
use std::{
    io,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const OWNER_TIMEOUT: Duration = Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS);

pub enum Request {
    Submit {
        now_ms: u64,
        received_ms: u64,
        frame: Vec<u8>,
    },
    Tick {
        now_ms: u64,
        snapshot: Option<MemorySnapshot>,
    },
    TakeReply,
    StreamControl {
        frame: Vec<u8>,
        snapshot: Option<MemorySnapshot>,
    },
    StreamEvent {
        stream_id: String,
    },
    #[cfg(test)]
    BlockRead(std::os::unix::net::UnixStream, SyncSender<()>),
}

#[derive(Debug)]
pub enum Outcome {
    Submitted(Result<(), Rejection>),
    Ticked(io::Result<()>),
    Reply(Result<Option<Vec<u8>>, Rejection>),
    StreamControl(Result<Vec<crate::protocol::WorkerMessage>, Rejection>),
    StreamEvent(Result<Option<Box<crate::pty::StreamEvent>>, Rejection>),
    Suppressed,
}

struct Report {
    outcome: Outcome,
    accounting: OwnedWorkloads,
    registry: RegistryState,
    completed_at: Instant,
    next_tick_ms: u64,
    outstanding: usize,
    reply_ready: bool,
}

#[derive(Clone, Copy)]
struct Stop {
    reason: CleanupReason,
    deadline: Instant,
    quarantine: bool,
}

pub struct IsolatedSupervisor {
    generation: u64,
    cancellation: Cancellation,
    stop: Arc<Mutex<Option<Stop>>>,
    sender: Option<SyncSender<Request>>,
    receiver: Receiver<Report>,
    notification: Arc<tokio::sync::Notify>,
    owner: Option<JoinHandle<()>>,
    pending: Option<Instant>,
    pending_mutation: bool,
    evidence: DrainEvidence,
    accounting: OwnedWorkloads,
    outstanding: usize,
    reply_ready: bool,
    memory_blocked: bool,
    drive_clock_ms: Option<u64>,
    next_tick_at_ms: u64,
    cadence_ms: u64,
}

impl IsolatedSupervisor {
    pub fn new(supervisor: SyntheticSupervisor) -> io::Result<Self> {
        let generation = supervisor.generation();
        let cancellation = supervisor.cancellation();
        let accounting = supervisor.accounting();
        let outstanding = supervisor.outstanding();
        let reply_ready = supervisor.outbound_bytes() != 0;
        let cadence_ms = supervisor.next_tick_ms();
        let clock_ms = supervisor.clock_ms();
        let stop = Arc::new(Mutex::new(None));
        let (sender, requests) = mpsc::sync_channel(1);
        let (reports, receiver) = mpsc::sync_channel(1);
        let owner_stop = stop.clone();
        let notification = Arc::new(tokio::sync::Notify::new());
        let owner_notification = notification.clone();
        let owner = thread::Builder::new()
            .name("worker-dev-owner".into())
            .spawn(move || {
                run_owner(
                    supervisor,
                    requests,
                    reports,
                    owner_stop,
                    owner_notification,
                );
            })?;
        Ok(Self {
            generation,
            cancellation,
            stop,
            sender: Some(sender),
            receiver,
            notification,
            owner: Some(owner),
            pending: None,
            pending_mutation: false,
            evidence: DrainEvidence::Pending,
            accounting,
            outstanding,
            reply_ready,
            memory_blocked: false,
            drive_clock_ms: Some(clock_ms),
            next_tick_at_ms: 0,
            cadence_ms,
        })
    }

    /// Last reported counts, not a live measurement during a blocked request.
    pub fn last_accounting(&self) -> OwnedWorkloads {
        self.accounting
    }
    pub fn evidence(&self) -> DrainEvidence {
        self.evidence
    }
    pub(crate) fn closing(&self) -> bool {
        self.cancellation.cancelled()
    }

    pub(crate) fn outstanding(&self) -> usize {
        self.outstanding
    }

    pub(crate) fn reply_ready(&self) -> bool {
        self.reply_ready
    }

    pub(crate) fn notification(&self) -> Arc<tokio::sync::Notify> {
        self.notification.clone()
    }

    pub fn in_flight(&self) -> bool {
        self.pending.is_some()
    }

    pub fn request(&mut self, generation: u64, request: Request) -> Result<(), Rejection> {
        if generation == 0 || generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        self.check_deadline();
        if self.evidence == DrainEvidence::DirectHandlesOnly {
            return Err(Rejection::Closed);
        }
        if self.cancellation.cancelled() && !matches!(request, Request::Tick { .. }) {
            return Err(Rejection::Closed);
        }
        if self.memory_blocked
            && matches!(
                request,
                Request::Submit { .. } | Request::StreamControl { .. }
            )
        {
            return Err(Rejection::MemoryEmergency);
        }
        if self.pending.is_some() {
            return Err(Rejection::Busy);
        }
        if let Request::Submit { frame, .. } = &request
            && frame.len() > MAX_JOB_FRAME
        {
            return Err(Rejection::InvalidEnvelope);
        }
        if let Request::StreamControl { frame, .. } = &request
            && frame.len() > 256 * 1024
        {
            return Err(Rejection::InvalidEnvelope);
        }
        if let Request::StreamEvent { stream_id } = &request
            && stream_id.len() > 128
        {
            return Err(Rejection::InvalidPayload);
        }
        let request_clock = match &request {
            Request::Submit { now_ms, .. } | Request::Tick { now_ms, .. } => Some(*now_ms),
            _ => None,
        };
        if let Some(now_ms) = request_clock
            && self.drive_clock_ms.is_some_and(|last| now_ms < last)
        {
            return Err(Rejection::ClockReversed);
        }
        let sender = self.sender.as_ref().ok_or(Rejection::Closed)?;
        let mutation = !matches!(
            &request,
            Request::Tick { .. } | Request::TakeReply | Request::StreamEvent { .. }
        );
        sender.try_send(request).map_err(|_| Rejection::Closed)?;
        self.pending_mutation = mutation;
        self.pending = Some(Instant::now() + OWNER_TIMEOUT);
        if let Some(now_ms) = request_clock {
            self.drive_clock_ms = Some(now_ms);
        }
        Ok(())
    }

    /// One local event-loop step. Caller supplies elapsed monotonic time and
    /// samples; controller checks RAM before attempting to schedule owner I/O.
    pub fn drive(
        &mut self,
        generation: u64,
        now_ms: u64,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<Option<Outcome>> {
        if generation == 0 || generation != self.generation {
            return Err(io::Error::other("STALE_CONNECTION_GENERATION"));
        }
        if self.drive_clock_ms.is_some_and(|last| now_ms < last) {
            return Err(io::Error::other("WORKER_CLOCK_REVERSED"));
        }
        self.drive_clock_ms = Some(now_ms);
        self.observe_memory(generation, snapshot)
            .map_err(|error| io::Error::other(error.code()))?;
        let outcome = self.poll()?;
        // Yield the mailbox once after a successful active tick. A slow
        // controller otherwise schedules ticks forever before it can submit
        // a job or pull a result. Cleanup always retains priority.
        let yield_to_caller =
            matches!(&outcome, Some(Outcome::Ticked(Ok(())))) && !self.cancellation.cancelled();
        if !self.in_flight()
            && self.evidence != DrainEvidence::DirectHandlesOnly
            && !yield_to_caller
            && (now_ms >= self.next_tick_at_ms || self.cancellation.cancelled())
        {
            self.request(generation, Request::Tick { now_ms, snapshot })
                .map_err(|error| io::Error::other(error.code()))?;
            self.next_tick_at_ms = now_ms.saturating_add(self.cadence_ms);
        }
        Ok(outcome)
    }

    /// Called by the independent controller even when the owner mailbox is busy.
    /// A high sample freezes the entire synthetic generation conservatively.
    pub fn observe_memory(
        &mut self,
        generation: u64,
        snapshot: Option<MemorySnapshot>,
    ) -> Result<bool, Rejection> {
        if generation == 0 || generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        let Some(snapshot) = snapshot.filter(|snapshot| snapshot.total_bytes != 0) else {
            return Ok(self.memory_blocked);
        };
        self.memory_blocked = snapshot.emergency();
        if !self.memory_blocked {
            return Ok(false);
        }
        // Idle stays idle; an in-flight owner may have started a task since
        // the last report, so freeze conservatively if its state is unknown.
        if self.evidence != DrainEvidence::DirectHandlesOnly
            && (self.pending_mutation || self.accounting.active() != 0 || self.outstanding != 0)
        {
            self.begin_cleanup(generation, CleanupReason::MemoryEmergency)?;
        }
        Ok(true)
    }

    /// Stop starts at the controller, including time spent waiting on blocked I/O.
    /// The owner observes this request before accepting another mutation.
    pub fn begin_cleanup(
        &mut self,
        generation: u64,
        reason: CleanupReason,
    ) -> Result<(), Rejection> {
        self.begin_cleanup_by(generation, reason, Instant::now() + OWNER_TIMEOUT)
    }

    pub(crate) fn begin_cleanup_by(
        &mut self,
        generation: u64,
        reason: CleanupReason,
        deadline: Instant,
    ) -> Result<(), Rejection> {
        if generation == 0 || generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        self.cancellation.cancel();
        let deadline = deadline.min(Instant::now() + OWNER_TIMEOUT);
        let mut stop = self.stop.lock().map_err(|_| Rejection::Closed)?;
        if let Some(existing) = stop.as_mut() {
            existing.deadline = existing.deadline.min(deadline);
            if !matches!(
                existing.reason,
                CleanupReason::AuthorityRevoked | CleanupReason::Shutdown
            ) && matches!(
                reason,
                CleanupReason::AuthorityRevoked | CleanupReason::Shutdown
            ) {
                existing.reason = reason;
            }
        } else {
            *stop = Some(Stop {
                reason,
                deadline,
                quarantine: false,
            });
        }
        Ok(())
    }

    /// Nonblocking poll; only timely reports can establish direct-handle drain.
    pub fn poll(&mut self) -> io::Result<Option<Outcome>> {
        match self.receiver.try_recv() {
            Ok(report) => {
                self.pending_mutation = false;
                let late = self
                    .pending
                    .take()
                    .is_some_and(|deadline| report.completed_at >= deadline);
                self.accounting = report.accounting;
                self.outstanding = report.outstanding;
                self.reply_ready = report.reply_ready;
                self.cadence_ms = report.next_tick_ms;
                if matches!(&report.outcome, Outcome::Submitted(Ok(()))) {
                    // A newly accepted job is immediately eligible to dispatch.
                    self.next_tick_at_ms = self.drive_clock_ms.unwrap_or(0);
                } else if self.cadence_ms == crate::agent::ACTIVE_TICK_MS {
                    self.next_tick_at_ms = self.next_tick_at_ms.min(
                        self.drive_clock_ms
                            .unwrap_or(0)
                            .saturating_add(self.cadence_ms),
                    );
                }
                let stop = *self
                    .stop
                    .lock()
                    .map_err(|_| io::Error::other("owner control poisoned"))?;
                if late
                    || matches!(&report.outcome, Outcome::Ticked(Err(_)))
                    || (self.cancellation.cancelled() && stop.is_none())
                    || report.registry == RegistryState::Quarantined
                    || stop
                        .is_some_and(|stop| stop.quarantine || report.completed_at >= stop.deadline)
                {
                    self.mark_quarantine();
                } else if self.evidence != DrainEvidence::Quarantined
                    && stop.is_some()
                    && report.registry == RegistryState::Stopped
                    && report.accounting.active() == 0
                {
                    self.evidence = DrainEvidence::DirectHandlesOnly;
                }
                if self.cancellation.cancelled() {
                    return Ok(Some(Outcome::Suppressed));
                }
                Ok(Some(report.outcome))
            }
            Err(TryRecvError::Empty) => {
                self.check_deadline();
                Ok(None)
            }
            Err(TryRecvError::Disconnected) => {
                if self.evidence != DrainEvidence::DirectHandlesOnly || self.pending.is_some() {
                    self.mark_quarantine();
                    return Err(io::Error::other("WORKER_OWNER_LOST"));
                }
                Ok(None)
            }
        }
    }

    /// After observed drain, close the mailbox. Joining is never a blocking wait.
    /// Quarantined owners remain in the caller's possession for investigation.
    pub fn close_drained(&mut self) -> io::Result<()> {
        if self.pending.is_some() || self.evidence != DrainEvidence::DirectHandlesOnly {
            return Err(io::Error::other("WORKER_CLEANUP_UNCONFIRMED"));
        }
        self.sender.take();
        Ok(())
    }

    pub fn try_join(&mut self) -> io::Result<bool> {
        if self.sender.is_some() {
            return Ok(false);
        }
        if let Some(owner) = self.owner.as_ref()
            && !owner.is_finished()
        {
            return Ok(false);
        }
        if let Some(owner) = self.owner.take()
            && owner.join().is_err()
        {
            self.mark_quarantine();
            return Err(io::Error::other("WORKER_OWNER_PANICKED"));
        }
        Ok(true)
    }

    fn check_deadline(&mut self) {
        if self.evidence == DrainEvidence::Quarantined
            || self.evidence == DrainEvidence::DirectHandlesOnly
        {
            return;
        }
        let now = Instant::now();
        let stop = self.stop.lock().ok().and_then(|stop| *stop);
        if self.pending.is_some_and(|deadline| now >= deadline)
            || stop.is_some_and(|stop| now >= stop.deadline)
        {
            self.mark_quarantine();
        }
    }

    pub(crate) fn mark_quarantine(&mut self) {
        self.evidence = DrainEvidence::Quarantined;
        self.cancellation.cancel();
        if let Ok(mut stop) = self.stop.lock() {
            if let Some(existing) = stop.as_mut() {
                existing.quarantine = true;
            } else {
                *stop = Some(Stop {
                    reason: CleanupReason::Shutdown,
                    deadline: Instant::now(),
                    quarantine: true,
                });
            }
        }
    }
}

impl Drop for IsolatedSupervisor {
    fn drop(&mut self) {
        // DEV best effort only: close admission/mailbox. The thread still owns
        // handles until it returns from I/O. Do not block Drop or start a replacement.
        let _ = self.begin_cleanup(self.generation, CleanupReason::Shutdown);
        self.sender.take();
    }
}

fn apply_stop(supervisor: &mut SyntheticSupervisor, stop: &Mutex<Option<Stop>>) -> bool {
    let request = match stop.lock() {
        Ok(stop) => *stop,
        Err(_) => {
            supervisor.quarantine();
            return true;
        }
    };
    let Some(request) = request else {
        return false;
    };
    if request.quarantine
        || (Instant::now() >= request.deadline
            && supervisor.registry_state() != RegistryState::Stopped)
    {
        supervisor.quarantine();
    } else if supervisor.registry_state() != RegistryState::Quarantined {
        let _ = supervisor.cancel_generation_by(
            supervisor.generation(),
            request.reason,
            request.deadline,
        );
    }
    true
}

fn run_owner(
    mut supervisor: SyntheticSupervisor,
    requests: Receiver<Request>,
    reports: SyncSender<Report>,
    stop: Arc<Mutex<Option<Stop>>>,
    notification: Arc<tokio::sync::Notify>,
) {
    while let Ok(request) = requests.recv() {
        let closing = apply_stop(&mut supervisor, &stop);
        let outcome = match request {
            Request::Tick { now_ms, snapshot } => {
                Outcome::Ticked(supervisor.tick(now_ms, snapshot))
            }
            Request::Submit {
                now_ms,
                received_ms,
                frame,
            } if !closing => Outcome::Submitted(supervisor.submit_received(
                supervisor.generation(),
                now_ms,
                received_ms,
                &frame,
            )),
            Request::StreamControl { frame, snapshot } if !closing => Outcome::StreamControl(
                supervisor.stream_control(supervisor.generation(), &frame, snapshot),
            ),
            Request::StreamEvent { stream_id } if !closing => Outcome::StreamEvent(
                supervisor.next_stream_event(supervisor.generation(), &stream_id)
                    .map(|event| event.map(Box::new)),
            ),
            Request::TakeReply if !closing => {
                Outcome::Reply(supervisor.take_reply(supervisor.generation()))
            }
            #[cfg(test)]
            Request::BlockRead(mut socket, entered) => {
                use std::io::Read;
                let _ = entered.send(());
                let _ = socket.read_exact(&mut [0_u8; 1]);
                Outcome::Suppressed
            }
            _ => Outcome::Suppressed,
        };
        let closing = apply_stop(&mut supervisor, &stop);
        // If cancellation arrived during I/O, drive cleanup once before reporting.
        if closing && supervisor.registry_state() != RegistryState::Stopped {
            let _ = supervisor.tick(supervisor.clock_ms(), None);
        }
        let report = Report {
            outcome: if closing {
                Outcome::Suppressed
            } else {
                outcome
            },
            accounting: supervisor.accounting(),
            registry: supervisor.registry_state(),
            completed_at: Instant::now(),
            next_tick_ms: supervisor.next_tick_ms(),
            outstanding: supervisor.outstanding(),
            reply_ready: supervisor.outbound_bytes() != 0,
        };
        if reports.send(report).is_err() {
            break;
        }
        notification.notify_one();
    }
    // Controller disappearance is not successful cleanup; retain best-effort
    // ownership until the shared deadline, then existing registry Drop applies.
    let _ = apply_stop(&mut supervisor, &stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dispatch::{Operation, Policy},
        files::Roots,
        lifecycle::Connection,
        process_log::LogDirectory,
        workload::Workloads,
    };
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

    #[test]
    fn blocked_owner_deadline_is_terminal_even_after_late_report() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!("brw-owner-stall-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("fixture");
        {
            let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
            let logs = LogDirectory::open(&directory).expect("logs");
            let id = "11111111-2222-4333-8444-555555555555";
            let mut connection = Connection::new(id.into()).expect("connection");
            let generation = connection.begin_attempt().expect("generation");
            assert!(connection.upgraded(generation));
            assert!(connection.connected(generation, id));
            assert!(connection.heartbeat_ack(generation, "2026-12-08T12:00:00.123Z"));
            let supervisor = SyntheticSupervisor::new(
                Workloads::new(roots, logs),
                Policy::new([Operation::WorkspaceExec], true, 1000),
                connection,
            );
            let mut owner = IsolatedSupervisor::new(supervisor).expect("owner");
            let (mut release, blocked) =
                std::os::unix::net::UnixStream::pair().expect("socket pair");
            let (entered, ready) = mpsc::sync_channel(1);
            owner
                .request(generation, Request::BlockRead(blocked, entered))
                .expect("injected blocking socket read");
            ready
                .recv_timeout(Duration::from_secs(1))
                .expect("owner entered blocking read");
            assert!(
                owner
                    .observe_memory(
                        generation,
                        Some(MemorySnapshot {
                            total_bytes: 100,
                            available_bytes: 2
                        })
                    )
                    .expect("independent freeze")
            );
            assert!(owner.cancellation.cancelled());
            assert_eq!(
                owner.request(generation, Request::TakeReply),
                Err(Rejection::Closed)
            );
            let deadline = owner.stop.lock().expect("control").expect("stop").deadline;
            owner
                .begin_cleanup(generation, CleanupReason::AuthorityRevoked)
                .expect("supersede");
            assert_eq!(
                owner.stop.lock().expect("control").expect("stop").deadline,
                deadline
            );
            // Hold the owner blocked through the real 10-second deadline.
            // This is real interruptible socket I/O, not a kernel D-state claim.
            while Instant::now() < deadline {
                assert!(owner.poll().expect("nonblocking poll").is_none());
                assert_ne!(owner.evidence(), DrainEvidence::DirectHandlesOnly);
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(owner.poll().expect("nonblocking poll").is_none());
            assert!(Instant::now().saturating_duration_since(deadline) < Duration::from_secs(1));
            assert_eq!(owner.evidence(), DrainEvidence::Quarantined);
            assert_eq!(
                owner.request(generation, Request::TakeReply),
                Err(Rejection::Closed)
            );
            assert!(owner.close_drained().is_err());
            use std::io::Write;
            release.write_all(&[1]).expect("release blocked socket");
            let start = Instant::now();
            while owner.poll().expect("late report").is_none() {
                assert!(start.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(owner.evidence(), DrainEvidence::Quarantined);
            assert_eq!(owner.last_accounting().active(), 0);
            assert!(owner.close_drained().is_err());
            // Test-only teardown after explicit release: no actual owner remains stuck.
            owner.sender.take();
            while !owner.try_join().expect("join") {
                assert!(start.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        std::fs::remove_dir(directory).expect("fixture cleanup");
    }
}
