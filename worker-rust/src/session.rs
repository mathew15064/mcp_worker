//! Transport-independent synthetic session orchestration. No network, live
//! credentials, actual receipt, service operation, or reconnect entrypoint.
use crate::{
    agent::SyntheticSupervisor,
    dispatch::{Operation, Policy, Rejection},
    lifecycle::{Connection, Disconnect, Phase, valid_gateway_time},
    private_state::{FixtureHome, LoadedState},
    protocol::{HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, ServerMessage, decode_server},
    receipt::{FixtureReceiptCheck, utc_key},
    resource::{Cancellation, MemorySnapshot},
    runtime::{LocalRuntime, RuntimeState, ShutdownRequest},
    workload::{CleanupReason, Workloads},
};
use std::{
    fs::File,
    io,
    time::{Duration, Instant},
};

fn invalid(code: &'static str) -> io::Error {
    io::Error::other(code)
}

#[derive(Clone, Copy)]
enum ReceiptInvalidation {
    Pending,
    Complete,
    Failed,
}

/// Owns fixture identity, lifecycle model and (after confirmation) the runtime.
/// An explicit fixture clock is used for protocol events. No real ACK is implied.
pub struct FixtureSession {
    // Drop runtime before fixture home/lock. A quarantined session must be
    // retained by its caller; Drop cannot prove a blocked owner has drained.
    runtime: Option<LocalRuntime>,
    home: FixtureHome,
    _lock: File,
    enrolled: LoadedState,
    connection: Connection,
    now_ms: u64,
    confirmation_deadline: u64,
    pending_ack: Option<u64>,
    receipt_stamp: Option<(u32, String, String)>,
    shutdown: ShutdownRequest,
    invalidation: ReceiptInvalidation,
}

impl FixtureSession {
    pub fn new(home: FixtureHome, now_ms: u64) -> io::Result<Self> {
        let lock = home.acquire_owner()?;
        let enrolled = home.load()?;
        // A new daemon generation cannot use a stale receipt.
        home.invalidate_synthetic_receipt()?;
        let mut connection = Connection::new(enrolled.worker_id().into())
            .ok_or_else(|| invalid("WORKER_IDENTITY_INVALID"))?;
        connection
            .begin_attempt()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        Ok(Self {
            runtime: None,
            home,
            _lock: lock,
            enrolled,
            connection,
            now_ms,
            confirmation_deadline: now_ms.saturating_add(HANDSHAKE_TIMEOUT_MS),
            pending_ack: None,
            receipt_stamp: None,
            shutdown: ShutdownRequest::default(),
            invalidation: ReceiptInvalidation::Pending,
        })
    }

    pub fn generation(&self) -> u64 {
        self.connection.generation()
    }
    pub fn phase(&self) -> Phase {
        self.connection.phase()
    }
    pub fn shutdown_request(&self) -> ShutdownRequest {
        self.shutdown.clone()
    }

    fn advance(&mut self, generation: u64, now_ms: u64) -> io::Result<()> {
        if generation != self.generation() {
            return Err(invalid("STALE_CONNECTION_GENERATION"));
        }
        if now_ms < self.now_ms {
            return Err(invalid("WORKER_CLOCK_REVERSED"));
        }
        self.now_ms = now_ms;
        if self.shutdown.requested() {
            self.shutdown()?;
            return Err(invalid("WORKER_SHUTTING_DOWN"));
        }
        if matches!(
            self.connection.phase(),
            Phase::Handshake | Phase::AwaitConnected | Phase::Connected
        ) && now_ms >= self.confirmation_deadline
        {
            self.disconnect(
                generation,
                Disconnect::Transient {
                    reset_backoff: false,
                },
            )?;
            return Err(invalid("WORKER_CONFIRMATION_TIMEOUT"));
        }
        if matches!(
            self.connection.phase(),
            Phase::Cleanup(_)
                | Phase::Quarantined
                | Phase::Stopped
                | Phase::Backoff { .. }
                | Phase::Ready
        ) {
            return Err(invalid("WORKER_SHUTTING_DOWN"));
        }
        if self.phase() == Phase::Confirmed && self.pending_ack.is_some_and(|due| now_ms >= due) {
            self.disconnect(
                generation,
                Disconnect::Transient {
                    reset_backoff: true,
                },
            )?;
            return Err(invalid("WORKER_HEARTBEAT_TIMEOUT"));
        }
        Ok(())
    }

    /// Advance the protocol clock without admitting a frame or sending data.
    pub fn tick_protocol(&mut self, generation: u64, now_ms: u64) -> io::Result<()> {
        self.advance(generation, now_ms)
    }

    pub fn modeled_upgrade(&mut self, generation: u64, now_ms: u64) -> io::Result<()> {
        self.advance(generation, now_ms)?;
        if !self.connection.upgraded(generation) {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(())
    }

    /// Marks a modeled heartbeat due. No capability advertisement or actual send.
    pub fn heartbeat_due(&mut self, generation: u64, now_ms: u64) -> io::Result<bool> {
        self.advance(generation, now_ms)?;
        if !self.connection.heartbeat_due(generation, now_ms) {
            return Ok(false);
        }
        self.pending_ack = Some(now_ms.saturating_add(HEARTBEAT_INTERVAL_MS));
        Ok(true)
    }

    /// Only control frames enter here; jobs go through the bounded runtime.
    pub fn receive_control(
        &mut self,
        generation: u64,
        now_ms: u64,
        frame: &[u8],
        check: Option<&FixtureReceiptCheck<'_>>,
    ) -> io::Result<()> {
        self.advance(generation, now_ms)?;
        let message = decode_server(frame).map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
        match message {
            ServerMessage::Connected {
                worker_id,
                server_time,
            } if valid_gateway_time(&server_time) => {
                if !self.connection.connected(generation, &worker_id) {
                    if matches!(self.phase(), Phase::Cleanup(Disconnect::IdentityMismatch)) {
                        self.disconnect(generation, Disconnect::IdentityMismatch)?;
                    }
                    return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
                }
            }
            ServerMessage::HeartbeatAck { server_time } if self.pending_ack.is_some() => {
                let Some(check) = check else {
                    return Err(invalid("WORKER_RECEIPT_INVALID"));
                };
                if let Some((pid, since, last_received)) = &self.receipt_stamp
                    && (check.pid != *pid
                        || utc_key(check.since)? != utc_key(since)?
                        || utc_key(check.now)? <= utc_key(last_received)?)
                {
                    return Err(invalid("WORKER_RECEIPT_TIME_INVALID"));
                }
                if !self.connection.heartbeat_ack(generation, &server_time) {
                    return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
                }
                self.pending_ack = None;
                // The synthetic check is supplied by the fixture, not a real PID or clock.
                if let Err(error) = self.home.persist_synthetic_receipt(
                    &mut self.connection,
                    &self.enrolled,
                    check,
                    &server_time,
                    &Cancellation::default(),
                ) {
                    // Do not retry uncertain persistence; close admission immediately.
                    let _ = self.shutdown();
                    return Err(error);
                }
                self.receipt_stamp = Some((check.pid, check.since.into(), check.now.into()));
            }
            ServerMessage::Unknown => {}
            _ => return Err(invalid("WORKER_PROTOCOL_INVALID")),
        }
        Ok(())
    }

    /// Revalidate the original fixture identity and the exact last receipt at
    /// local admission boundaries. This is not an atomic live-state monitor.
    fn check_enrolled_receipt(&self) -> io::Result<()> {
        let current = self.home.load()?;
        if !self.enrolled.matches(&current) {
            return Err(invalid("WORKER_CONFIG_CHANGED"));
        }
        let (pid, since, now) = self
            .receipt_stamp
            .as_ref()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        let receipt = self.home.verify_synthetic_receipt(
            &self.connection,
            &FixtureReceiptCheck {
                pid: *pid,
                generation: self.generation(),
                since,
                now,
            },
        )?;
        if utc_key(&receipt.received_at)? != utc_key(now)? {
            return Err(invalid("WORKER_RECEIPT_TIME_INVALID"));
        }
        Ok(())
    }

    fn require_enrolled_receipt(&mut self) -> io::Result<()> {
        if let Err(error) = self.check_enrolled_receipt() {
            // Admission stays closed even if invalidation itself fails.
            let _ = self.shutdown();
            return Err(error);
        }
        Ok(())
    }

    pub fn start_runtime(
        &mut self,
        workloads: Workloads,
        grants: impl IntoIterator<Item = Operation>,
    ) -> io::Result<()> {
        if self.shutdown.requested() || self.runtime.is_some() || self.phase() != Phase::Confirmed {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let prepare = (|| -> io::Result<LocalRuntime> {
            if workloads.accounting() != crate::containment::OwnedWorkloads::default() {
                return Err(invalid("WORKER_FIXTURE_OWNER_BUSY"));
            }
            self.check_enrolled_receipt()?;
            let roots = self
                .enrolled
                .config()
                .allowed_roots
                .as_deref()
                .ok_or_else(|| invalid("WORKER_PATH_DENIED"))?;
            if !workloads
                .roots()
                .matches_fixture_config(roots, self.home.path())
            {
                return Err(invalid("WORKER_PATH_DENIED"));
            }
            let policy = Policy::new(
                grants,
                self.enrolled.config().allow_shell,
                self.enrolled.config().max_job_ms(),
            );
            LocalRuntime::with_shutdown(
                SyntheticSupervisor::from_connection(workloads, policy, &self.connection),
                self.shutdown.clone(),
            )
        })();
        match prepare {
            Ok(runtime) => self.runtime = Some(runtime),
            Err(error) => {
                let _ = self.shutdown();
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn offer(&mut self, generation: u64, frame: Vec<u8>) -> Result<(), Rejection> {
        if generation != self.generation() {
            return Err(Rejection::StaleGeneration);
        }
        if self.shutdown.requested() || self.phase() != Phase::Confirmed {
            return Err(Rejection::Closed);
        }
        if self.runtime.is_none() {
            return Err(Rejection::NotConfirmed);
        }
        self.require_enrolled_receipt()
            .map_err(|_| Rejection::Closed)?;
        self.runtime
            .as_mut()
            .ok_or(Rejection::NotConfirmed)?
            .offer(generation, frame)
    }
    pub fn take_frame(&mut self, generation: u64) -> Result<Option<Vec<u8>>, Rejection> {
        if generation != self.generation() {
            return Err(Rejection::StaleGeneration);
        }
        if self.shutdown.requested() || self.phase() != Phase::Confirmed {
            return Err(Rejection::Closed);
        }
        if self.runtime.is_none() {
            return Err(Rejection::NotConfirmed);
        }
        self.require_enrolled_receipt()
            .map_err(|_| Rejection::Closed)?;
        self.runtime
            .as_mut()
            .ok_or(Rejection::NotConfirmed)?
            .take_frame(generation)
    }

    pub fn verify_receipt(
        &self,
        check: &FixtureReceiptCheck<'_>,
    ) -> io::Result<crate::receipt::ReceiptFields> {
        if self.shutdown.requested() {
            return Err(invalid("WORKER_SHUTTING_DOWN"));
        }
        self.home.verify_synthetic_receipt(&self.connection, check)
    }

    pub fn disconnect(&mut self, generation: u64, cause: Disconnect) -> io::Result<()> {
        if generation != self.generation() {
            return Err(invalid("STALE_CONNECTION_GENERATION"));
        }
        self.connection.disconnect(generation, cause, 0);
        self.pending_ack = None;
        self.shutdown.request();
        let cleanup = self.runtime.as_mut().map_or(Ok(()), |runtime| {
            runtime
                .disconnect(generation, cause)
                .map_err(|error| invalid(error.code()))
        });
        let invalidation = self.invalidate();
        cleanup.and(invalidation)
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        self.shutdown.request();
        self.connection.stop();
        self.pending_ack = None;
        let generation = self.generation();
        let cleanup = self.runtime.as_mut().map_or(Ok(()), |runtime| {
            runtime
                .begin_cleanup(generation, CleanupReason::Shutdown)
                .map_err(|error| invalid(error.code()))
        });
        let invalidation = self.invalidate();
        cleanup.and(invalidation)
    }

    fn invalidate(&mut self) -> io::Result<()> {
        match self.invalidation {
            ReceiptInvalidation::Complete => Ok(()),
            ReceiptInvalidation::Failed => Err(invalid("WORKER_RECEIPT_INVALIDATION_FAILED")),
            ReceiptInvalidation::Pending => {
                // Mark attempted even on error: no repeat of uncertain mutation,
                // and no later successful report for the failed invalidation.
                self.invalidation = ReceiptInvalidation::Failed;
                self.home.invalidate_synthetic_receipt()?;
                self.invalidation = ReceiptInvalidation::Complete;
                Ok(())
            }
        }
    }

    pub fn runtime_state(&self) -> Option<RuntimeState> {
        self.runtime.as_ref().map(LocalRuntime::state)
    }

    /// Real procfs memory sampling remains outside the workload owner.
    /// No service, signal handler, live state or network is activated.
    pub fn run_for_os_memory(&mut self, duration: Duration) -> io::Result<RuntimeState> {
        self.run_for(duration, || crate::resource::memory_snapshot().ok())
    }

    pub fn run_for(
        &mut self,
        duration: Duration,
        sample: impl FnMut() -> Option<MemorySnapshot>,
    ) -> io::Result<RuntimeState> {
        if self.shutdown.requested()
            && !matches!(
                self.phase(),
                Phase::Cleanup(_) | Phase::Quarantined | Phase::Stopped
            )
        {
            self.shutdown()?;
        }
        if !self.shutdown.requested() && self.runtime.is_some() {
            self.require_enrolled_receipt()?;
        }
        let Some(runtime) = self.runtime.as_mut() else {
            return if self.shutdown.requested() {
                // No owner was created, so there are no runtime handles to drain.
                self.connection.stop();
                self.connection.cleanup_finished(self.generation(), true, 0);
                self.invalidate()?;
                Ok(RuntimeState::DirectHandlesJoined)
            } else {
                Err(invalid("WORKER_CONNECTION_UNCONFIRMED"))
            };
        };
        // The protocol clock is caller-driven outside run_for. While the
        // controller runs, the same logical clock also advances with elapsed
        // monotonic time, and pending ACK deadlines cap the scheduler interval.
        let budget = self.pending_ack.map_or(duration, |due| {
            duration.min(Duration::from_millis(due.saturating_sub(self.now_ms)))
        });
        let started = Instant::now();
        let result = runtime.run_for(budget, sample);
        let observed = runtime.state();
        self.now_ms = self
            .now_ms
            .saturating_add(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        if matches!(result, Ok(RuntimeState::Running))
            && self.pending_ack.is_some_and(|due| self.now_ms >= due)
        {
            self.disconnect(
                self.generation(),
                Disconnect::Transient {
                    reset_backoff: true,
                },
            )?;
            return Err(invalid("WORKER_HEARTBEAT_TIMEOUT"));
        }
        if !matches!(result, Ok(RuntimeState::Running)) {
            // Direct handle evidence is not sufficient to authorize a retry.
            self.connection.stop();
            match observed {
                RuntimeState::Quarantined => {
                    self.connection
                        .cleanup_finished(self.generation(), false, 0);
                }
                RuntimeState::DirectHandlesJoined => {
                    // Local owner is terminal, not authorization for a new generation.
                    self.connection.cleanup_finished(self.generation(), true, 0);
                }
                _ => {}
            }
            self.pending_ack = None;
            self.shutdown.request();
            // A failed invalidation cannot hide the original runtime error.
            let invalidation = self.invalidate();
            if result.is_ok() {
                invalidation?;
            }
        }
        result
    }
}
