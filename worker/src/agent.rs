//! Caller-driven local scheduler for synthetic fixtures. The entry point does
//! not instantiate it. No sockets, enrollment, receipts or service management.
use crate::{
    dispatch::{Action, Job, MAX_JOB_FRAME, Operation, Policy, Rejection},
    execution::StartRequest,
    lifecycle::{Connection, Phase},
    protocol::{
        MAX_CONCURRENT_JOBS, MAX_MESSAGE_BYTES, WorkerError, WorkerMessage, decode_server,
        encode_worker,
    },
    resource::{Cancellation, MEMORY_SAMPLE_MS, MemorySnapshot},
    workload::{CleanupReason, RegistryState, WorkloadKind, Workloads},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    time::{Duration, Instant},
};

pub const ACTIVE_TICK_MS: u64 = 10;
pub const OUTBOUND_BYTES: usize = 8 * 1024 * 1024;
pub const INBOUND_BYTES: usize = 8 * 1024 * 1024;

struct Queued {
    job: Job,
    deadline_ms: u64,
    frame_bytes: usize,
}
struct Running {
    local_id: String,
    deadline_ms: u64,
    detach_at_ms: Option<u64>,
    cancellation: Cancellation,
}
struct PendingStop {
    process_id: String,
    lines: usize,
    force: bool,
    grace_until_ms: u64,
    deadline_ms: u64,
}
struct Reply {
    id: String,
    bytes: Vec<u8>,
}

pub struct SyntheticSupervisor {
    workloads: Workloads,
    policy: Policy,
    initially_confirmed: bool,
    generation: u64,
    closed: bool,
    clock_ms: u64,
    queue: VecDeque<Queued>,
    queue_bytes: usize,
    running: BTreeMap<String, Running>,
    stops: BTreeMap<String, PendingStop>,
    replies: VecDeque<Reply>,
    reply_bytes: usize,
    generation_cancel: Cancellation,
}

impl SyntheticSupervisor {
    pub fn new(workloads: Workloads, policy: Policy, connection: Connection) -> Self {
        Self::from_connection(workloads, policy, &connection)
    }

    /// The protocol controller retains the connection model. This owner only
    /// accepts the generation that was confirmed when it was constructed.
    pub(crate) fn from_connection(
        workloads: Workloads,
        policy: Policy,
        connection: &Connection,
    ) -> Self {
        let generation = connection.generation();
        Self {
            workloads,
            policy,
            initially_confirmed: connection.phase() == Phase::Confirmed,
            generation,
            closed: false,
            clock_ms: 0,
            queue: VecDeque::new(),
            queue_bytes: 0,
            running: BTreeMap::new(),
            stops: BTreeMap::new(),
            replies: VecDeque::new(),
            reply_bytes: 0,
            generation_cancel: Cancellation::default(),
        }
    }

    pub fn outstanding(&self) -> usize {
        self.queue.len() + self.running.len() + self.stops.len() + self.replies.len()
    }
    pub fn active_count(&self) -> usize {
        self.workloads.active_count()
    }
    pub(crate) fn delegated_scopes(&self) -> Option<crate::containment::DelegatedScopes> {
        self.workloads.delegated_scopes()
    }

    pub fn accounting(&self) -> crate::containment::OwnedWorkloads {
        self.workloads.accounting()
    }
    pub(crate) fn confirmed(&self) -> bool {
        self.initially_confirmed && !self.closed && !self.generation_cancel.cancelled()
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn cancellation(&self) -> Cancellation {
        self.generation_cancel.clone()
    }
    pub(crate) fn clock_ms(&self) -> u64 {
        self.clock_ms
    }
    pub(crate) fn quarantine(&mut self) {
        self.fail_closed();
        self.workloads.quarantine();
    }
    pub fn registry_state(&self) -> RegistryState {
        self.workloads.state()
    }
    pub fn outbound_bytes(&self) -> usize {
        self.reply_bytes
    }

    /// Suggested next local scheduler wake; caller provides monotonic time.
    pub fn next_tick_ms(&self) -> u64 {
        if !self.queue.is_empty()
            || !self.running.is_empty()
            || !self.stops.is_empty()
            || self.active_count() != 0
            || self.registry_state() == RegistryState::Cleaning
        {
            ACTIVE_TICK_MS
        } else {
            MEMORY_SAMPLE_MS
        }
    }

    pub fn submit(&mut self, generation: u64, now_ms: u64, bytes: &[u8]) -> Result<(), Rejection> {
        self.submit_received(generation, now_ms, now_ms, bytes)
    }

    pub(crate) fn submit_received(
        &mut self,
        generation: u64,
        now_ms: u64,
        received_ms: u64,
        bytes: &[u8],
    ) -> Result<(), Rejection> {
        if received_ms > now_ms {
            return Err(Rejection::ClockReversed);
        }
        self.check_generation(generation)?;
        self.advance_clock(now_ms)?;
        if !self.initially_confirmed {
            return Err(Rejection::NotConfirmed);
        }
        if self.outstanding() >= MAX_CONCURRENT_JOBS {
            return Err(Rejection::Busy);
        }
        if bytes.len() > MAX_JOB_FRAME {
            return Err(Rejection::InvalidEnvelope);
        }
        if bytes.len() > INBOUND_BYTES - self.queue_bytes {
            return Err(Rejection::Busy);
        }
        let message = decode_server(bytes).map_err(|_| Rejection::InvalidEnvelope)?;
        let job = self.policy.validate(message)?;
        if self.running.contains_key(&job.id)
            || self.stops.contains_key(&job.id)
            || self.queue.iter().any(|queued| queued.job.id == job.id)
            || self.replies.iter().any(|reply| reply.id == job.id)
        {
            return Err(Rejection::DuplicateJob);
        }
        let deadline_ms = received_ms.saturating_add(job.timeout_ms);
        if now_ms >= deadline_ms {
            return Err(Rejection::JobTimeout);
        }
        self.queue_bytes += bytes.len();
        self.queue.push_back(Queued {
            job,
            deadline_ms,
            frame_bytes: bytes.len(),
        });
        Ok(())
    }

    /// Poll owned workloads before admission. At most one queued job starts per
    /// tick, so a burst cannot monopolize the scheduler. Blocking syscalls
    /// still need the isolated owner and cannot be forcibly interrupted.
    pub fn tick(&mut self, now_ms: u64, snapshot: Option<MemorySnapshot>) -> io::Result<()> {
        self.advance_clock(now_ms)
            .map_err(|error| io::Error::other(error.code()))?;
        // Cancel expired jobs before the owner polls; a timeout holds its
        // permit until the handle is actually reaped and the result consumed.
        for running in self.running.values() {
            if now_ms >= running.deadline_ms && !running.detach_at_ms.is_some_and(|at| now_ms >= at) {
                running.cancellation.cancel();
            }
        }
        if let Err(error) = self.workloads.tick(now_ms, snapshot) {
            self.fail_closed();
            return Err(error);
        }
        if self.closed || self.generation_cancel.cancelled() {
            self.workloads.discard_completed_workspace();
            return Ok(());
        }
        // No loss of completed results on backpressure. Reserve a full wire
        // frame before taking a completed record out of the owner.
        let ids: Vec<String> = self.running.keys().cloned().collect();
        for id in ids {
            if !self.reply_capacity() {
                break;
            }
            let Some(running) = self.running.get(&id) else {
                continue;
            };
            let detach_due = running.detach_at_ms.is_some_and(|at| now_ms >= at);
            let local_id = running.local_id.clone();
            let outcome = self.workloads.take_workspace_result(&local_id);
            match outcome {
                Ok(None) if detach_due => {
                    self.running.remove(&id);
                    let promoted = self
                        .workloads
                        .promote_workspace_to_managed(&local_id, self.generation_cancel.clone())
                        .and_then(|res| serde_json::to_value(res).map_err(io::Error::other));
                    self.reply(id, promoted)?;
                }
                Ok(None) => {}
                Ok(Some(result)) => {
                    self.running.remove(&id);
                    self.reply(id, serde_json::to_value(result).map_err(io::Error::other))?;
                }
                Err(error) => {
                    self.running.remove(&id);
                    self.reply(id, Err(error))?;
                }
            }
        }
        self.poll_stops(now_ms)?;
        if !self.reply_capacity() {
            return Ok(());
        }
        if let Some(queued) = self.queue.pop_front() {
            self.queue_bytes -= queued.frame_bytes;
            if let Err(error) = self.dispatch(queued, now_ms, snapshot) {
                self.fail_closed();
                let _ = self.workloads.begin_cleanup(CleanupReason::Shutdown);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Close only the current synthetic generation; all old queued work and
    /// unsent responses are discarded. This owner cannot be reactivated.
    pub fn cancel_generation(
        &mut self,
        generation: u64,
        reason: CleanupReason,
    ) -> Result<(), Rejection> {
        if generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        if reason == CleanupReason::MemoryEmergency {
            return Err(Rejection::InvalidPayload);
        }
        self.cancel_generation_by(
            generation,
            reason,
            Instant::now() + Duration::from_millis(crate::lifecycle::DISABLE_CLEANUP_TIMEOUT_MS),
        )
    }

    pub(crate) fn cancel_generation_by(
        &mut self,
        generation: u64,
        reason: CleanupReason,
        deadline: Instant,
    ) -> Result<(), Rejection> {
        if generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        self.fail_closed();
        self.workloads
            .begin_cleanup_by(reason, deadline)
            .map_err(|_| Rejection::Closed)
    }

    /// Local stream-control boundary. The caller must consume these bounded
    /// responses before another control call; no socket or delivery claim.
    pub fn stream_control(
        &mut self,
        generation: u64,
        frame: &[u8],
        snapshot: Option<MemorySnapshot>,
    ) -> Result<Vec<WorkerMessage>, Rejection> {
        self.check_generation(generation)?;
        if !self.initially_confirmed {
            return Err(Rejection::NotConfirmed);
        }
        if self.outstanding() >= MAX_CONCURRENT_JOBS || !self.reply_capacity() {
            return Err(Rejection::Busy);
        }
        if frame.len() > 256 * 1024 {
            return Err(Rejection::InvalidEnvelope);
        }
        self.policy.authorize(Operation::ShellAttach)?;
        let message = decode_server(frame).map_err(|_| Rejection::InvalidEnvelope)?;
        let cancellation = self.generation_cancel.clone();
        let (stream_id, result) = match message {
            crate::protocol::ServerMessage::StreamOpen {
                stream_id,
                operation,
                payload,
            } => {
                if operation != "shell.attach" {
                    return Err(Rejection::UnsupportedOperation);
                }
                if !valid_stream_id(&stream_id) {
                    return Err(Rejection::InvalidPayload);
                }
                let payload: AttachPayload = serde_json::from_value(Value::Object(payload))
                    .map_err(|_| Rejection::InvalidPayload)?;
                if !valid_stream_id(&payload.session_key) {
                    return Err(Rejection::InvalidPayload);
                }
                let request = crate::pty::ShellRequest {
                    key: &payload.session_key,
                    cwd: std::path::Path::new("."),
                    allow_shell: true,
                    cols: payload.cols.unwrap_or(80),
                    rows: payload.rows.unwrap_or(24),
                };
                let result = self
                    .workloads
                    .validate_shell_attachment(&stream_id, generation)
                    .and_then(|_| {
                        self.workloads
                            .shell_open(&request, cancellation.clone(), snapshot)
                    })
                    .and_then(|_| {
                        self.workloads.shell_attach(
                            &payload.session_key,
                            &stream_id,
                            generation,
                            request.cols,
                            request.rows,
                            &cancellation,
                        )
                    })
                    .map(|chunk| {
                        let mut messages = vec![WorkerMessage::StreamState {
                            stream_id: stream_id.clone(),
                            state: "CONNECTED".into(),
                        }];
                        if !chunk.data.is_empty() {
                            messages.push(WorkerMessage::StreamOutput {
                                stream_id: stream_id.clone(),
                                data: chunk.data,
                            });
                        }
                        messages
                    });
                (stream_id, result)
            }
            crate::protocol::ServerMessage::StreamInput { stream_id, data } => {
                if !valid_stream_id(&stream_id) {
                    return Err(Rejection::InvalidPayload);
                }
                self.policy.authorize(Operation::ShellSend)?;
                let result = self
                    .workloads
                    .shell_stream_input(&stream_id, generation, &data, &cancellation, snapshot)
                    .map(|_| Vec::new());
                (stream_id, result)
            }
            crate::protocol::ServerMessage::StreamResize {
                stream_id,
                cols,
                rows,
            } => {
                if !valid_stream_id(&stream_id) {
                    return Err(Rejection::InvalidPayload);
                }
                let result = self
                    .workloads
                    .shell_stream_resize(&stream_id, generation, cols, rows, &cancellation)
                    .map(|_| Vec::new());
                (stream_id, result)
            }
            crate::protocol::ServerMessage::StreamClose { stream_id } => {
                if !valid_stream_id(&stream_id) {
                    return Err(Rejection::InvalidPayload);
                }
                let result = self
                    .workloads
                    .shell_detach(&stream_id, generation)
                    .map(|_| Vec::new());
                (stream_id, result)
            }
            _ => return Err(Rejection::InvalidEnvelope),
        };
        Ok(match result {
            Ok(messages) => messages,
            Err(error) => {
                let code = error_code(&error);
                vec![WorkerMessage::StreamError {
                    stream_id,
                    error: WorkerError {
                        code: code.into(),
                        message: code.into(),
                    },
                }]
            }
        })
    }

    pub fn next_stream_event(
        &mut self,
        generation: u64,
        stream_id: &str,
    ) -> Result<Option<crate::pty::StreamEvent>, Rejection> {
        self.check_generation(generation)?;
        self.policy.authorize(Operation::ShellAttach)?;
        if !valid_stream_id(stream_id) {
            return Err(Rejection::InvalidPayload);
        }
        if !self.reply_capacity() {
            return Err(Rejection::Busy);
        }
        self.workloads
            .shell_next_event(stream_id, generation)
            .map_err(|_| Rejection::InvalidPayload)
    }

    pub fn take_reply(&mut self, generation: u64) -> Result<Option<Vec<u8>>, Rejection> {
        self.check_generation(generation)?;
        let Some(reply) = self.replies.pop_front() else {
            return Ok(None);
        };
        self.reply_bytes -= reply.bytes.len();
        Ok(Some(reply.bytes))
    }

    fn check_generation(&self, generation: u64) -> Result<(), Rejection> {
        if generation == 0 || generation != self.generation {
            return Err(Rejection::StaleGeneration);
        }
        if self.closed || self.generation_cancel.cancelled() {
            return Err(Rejection::Closed);
        }
        Ok(())
    }

    fn advance_clock(&mut self, now_ms: u64) -> Result<(), Rejection> {
        if now_ms < self.clock_ms {
            return Err(Rejection::ClockReversed);
        }
        self.clock_ms = now_ms;
        Ok(())
    }

    fn fail_closed(&mut self) {
        self.closed = true;
        self.generation_cancel.cancel();
        for running in self.running.values() {
            running.cancellation.cancel();
        }
        self.queue.clear();
        self.queue_bytes = 0;
        self.running.clear();
        self.stops.clear();
        self.replies.clear();
        self.reply_bytes = 0;
    }

    fn reply_capacity(&self) -> bool {
        self.reply_bytes <= OUTBOUND_BYTES - MAX_MESSAGE_BYTES
    }

    fn dispatch(
        &mut self,
        queued: Queued,
        now_ms: u64,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<()> {
        let Job { id, action, .. } = queued.job;
        if now_ms >= queued.deadline_ms {
            return self.reply(id, Err(io::Error::other("WORKER_JOB_TIMEOUT")));
        }
        if self.workloads.state() == RegistryState::Quarantined {
            self.fail_closed();
            return Err(io::Error::other("WORKER_CLEANUP_FAILED"));
        }
        if self.workloads.state() != RegistryState::Ready
            && matches!(&action, Action::Write { .. } | Action::Terminal { .. })
        {
            return self.reply(id, Err(io::Error::other("WORKER_SHUTTING_DOWN")));
        }
        self.generation_cancel.check()?;
        let deadline = Instant::now() + Duration::from_millis(queued.deadline_ms - now_ms);
        let job_cancel = self.generation_cancel.child_until(deadline);
        let result = match action {
            Action::Start {
                managed,
                command,
                cwd,
                timeout_ms,
                max_output_bytes,
                async_after_ms,
            } => {
                let promotable = !managed && async_after_ms.is_some();
                let cancellation = if managed {
                    self.generation_cancel.clone()
                } else {
                    self.generation_cancel.child_until(
                        Instant::now()
                            + Duration::from_millis(timeout_ms.min(queued.deadline_ms - now_ms)),
                    )
                };
                let remaining = queued.deadline_ms - now_ms;
                let request = StartRequest {
                    command: &command,
                    cwd: &cwd,
                    allow_shell: true,
                    run_as: None,
                    output_bytes: max_output_bytes,
                    timeout: Duration::from_millis(timeout_ms.min(remaining)),
                };
                let kind = if managed {
                    WorkloadKind::Managed
                } else {
                    WorkloadKind::Workspace
                };
                match self.workloads.start_with_options(
                    kind,
                    &request,
                    cancellation.clone(),
                    if managed { &job_cancel } else { &cancellation },
                    snapshot,
                    promotable,
                ) {
                    Ok(started) if !managed => {
                        let effective_deadline = now_ms.saturating_add(timeout_ms.min(remaining));
                        let detach_at_ms = async_after_ms
                            .map(|ms| now_ms.saturating_add(ms).min(effective_deadline.saturating_sub(50)));
                        self.running.insert(
                            id,
                            Running {
                                local_id: started.process_id,
                                deadline_ms: effective_deadline,
                                detach_at_ms,
                                cancellation,
                            },
                        );
                        return Ok(());
                    }
                    Ok(started) => {
                        let response = serde_json::to_value(&started).map_err(io::Error::other);
                        if job_cancel.cancelled() {
                            self.workloads.stop(&started.process_id)?;
                            return self.reply(id, Err(io::Error::other("WORKER_JOB_TIMEOUT")));
                        }
                        return self.reply(id, response);
                    }
                    Err(error) => Err(error),
                }
            }
            Action::Stop {
                process_id,
                grace_ms,
                force,
                lines,
            } => {
                if self
                    .stops
                    .values()
                    .any(|stop| stop.process_id == process_id)
                {
                    return self.reply(id, Err(io::Error::other("WORKER_BUSY")));
                }
                let status = self.workloads.status(&process_id, lines);
                match status {
                    Ok(status) if status.state == "EXITED" => {
                        let mut value = serde_json::to_value(status).map_err(io::Error::other)?;
                        value["forced"] = Value::Bool(false);
                        Ok(value)
                    }
                    Ok(_) => match job_cancel
                        .check()
                        .and_then(|_| self.workloads.stop_graceful(&process_id, grace_ms, force))
                    {
                        Ok(()) => {
                            self.stops.insert(
                                id,
                                PendingStop {
                                    process_id,
                                    lines,
                                    force,
                                    grace_until_ms: now_ms.saturating_add(grace_ms),
                                    deadline_ms: queued.deadline_ms,
                                },
                            );
                            return Ok(());
                        }
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                }
            }
            Action::Write {
                path,
                content,
                create_dirs,
            } => self
                .workloads
                .roots()
                .write(&path, content.as_bytes(), create_dirs, &job_cancel)
                .map(|_| serde_json::json!({"path":path})),
            Action::BatchPatch {
                edits,
                max_bytes,
                include_diagnostics,
                dry_run,
            } => {
                let converted: Vec<crate::checkpoint::BatchEdit> = edits
                    .into_iter()
                    .map(|e| crate::checkpoint::BatchEdit {
                        path: e.path,
                        old_text: e.old_text,
                        new_text: e.new_text,
                        expected_sha256: e.expected_sha256,
                        expected_count: e.expected_count,
                    })
                    .collect();
                self.workloads
                    .batch_patch(
                        &converted,
                        max_bytes,
                        include_diagnostics,
                        dry_run,
                        snapshot,
                        &job_cancel,
                    )
                    .and_then(|(res, diag)| {
                        let mut val = serde_json::to_value(res).map_err(io::Error::other)?;
                        if let Some(diag) = diag {
                            val["diagnostics"] = serde_json::to_value(diag).map_err(io::Error::other)?;
                        }
                        Ok(val)
                    })
            }
            Action::Undo {
                checkpoint_id,
                force,
            } => self
                .workloads
                .undo_checkpoint(&checkpoint_id, force, &job_cancel)
                .and_then(|res| serde_json::to_value(res).map_err(io::Error::other)),
            Action::History { limit } => self
                .workloads
                .list_checkpoints(limit)
                .and_then(|res| serde_json::to_value(res).map_err(io::Error::other)),
            Action::Diagnostics {
                cwd,
                paths,
                include_warnings,
                timeout_ms,
            } => self
                .workloads
                .check_diagnostics(
                    &cwd,
                    &paths,
                    include_warnings,
                    Duration::from_millis(timeout_ms),
                    snapshot,
                    &job_cancel,
                )
                .and_then(|res| serde_json::to_value(res).map_err(io::Error::other)),
            Action::CodeIntel {
                cwd,
                path,
                line,
                column,
                action,
                timeout_ms,
            } => self
                .workloads
                .query_code_intel(
                    &cwd,
                    &path,
                    line,
                    column,
                    &action,
                    Duration::from_millis(timeout_ms),
                    snapshot,
                    &job_cancel,
                )
                .and_then(|res| serde_json::to_value(res).map_err(io::Error::other)),
            Action::Collect {
                path,
                max_bytes,
                include_base64,
            } => self
                .workloads
                .roots()
                .collect_with_options(&path, max_bytes, include_base64, &job_cancel)
                .and_then(|artifact| serde_json::to_value(artifact).map_err(io::Error::other)),
            Action::Terminal {
                operation,
                key,
                text,
                submit,
                lines,
            } => self.terminal(
                TerminalJob {
                    operation,
                    key: &key,
                    text: &text,
                    submit,
                    lines,
                },
                snapshot,
                &job_cancel,
            ),
            Action::Status { process_id, lines } => self
                .workloads
                .status(&process_id, lines)
                .and_then(|status| serde_json::to_value(status).map_err(io::Error::other)),
            Action::Logs {
                process_id,
                cursor,
                max_bytes,
            } => self
                .workloads
                .logs(&process_id, cursor, max_bytes)
                .and_then(|logs| serde_json::to_value(logs).map_err(io::Error::other)),
        };
        // A syscall can return after its deadline; never report late success.
        // A completed mutation may be uncertain, so this is not a rollback claim.
        self.reply(id, job_cancel.check().and(result))
    }

    fn poll_stops(&mut self, now_ms: u64) -> io::Result<()> {
        let ids: Vec<String> = self.stops.keys().cloned().collect();
        for id in ids {
            if !self.reply_capacity() {
                break;
            }
            let Some(stop) = self.stops.get(&id) else {
                continue;
            };
            let result = if now_ms >= stop.deadline_ms {
                Err(io::Error::other("WORKER_JOB_TIMEOUT"))
            } else {
                match self.workloads.status(&stop.process_id, stop.lines) {
                    Ok(status)
                        if status.state == "EXITED"
                            || (!stop.force && now_ms >= stop.grace_until_ms) =>
                    {
                        let mut value = serde_json::to_value(status).map_err(io::Error::other)?;
                        value["forced"] =
                            Value::Bool(self.workloads.stop_was_forced(&stop.process_id)?);
                        Ok(value)
                    }
                    Ok(_) => continue,
                    Err(error) => Err(error),
                }
            };
            self.stops.remove(&id);
            self.reply(id, result)?;
        }
        Ok(())
    }

    fn terminal(
        &mut self,
        job: TerminalJob<'_>,
        snapshot: Option<MemorySnapshot>,
        cancellation: &Cancellation,
    ) -> io::Result<Value> {
        let TerminalJob {
            operation,
            key,
            text,
            submit,
            lines,
        } = job;
        cancellation.check()?;
        match operation {
            Operation::ShellInspect
            | Operation::ShellSend
            | Operation::ShellRead
            | Operation::ShellInterrupt => {
                let request = crate::pty::ShellRequest {
                    key,
                    cwd: std::path::Path::new("."),
                    allow_shell: true,
                    cols: 80,
                    rows: 24,
                };
                let info = self.workloads.shell_open_with_deadline(
                    &request,
                    self.generation_cancel.clone(),
                    cancellation,
                    snapshot,
                )?;
                cancellation.check()?;
                match operation {
                    Operation::ShellInspect => serde_json::to_value(info).map_err(io::Error::other),
                    Operation::ShellRead => {
                        serde_json::to_value(self.workloads.shell_read(key, lines)?)
                            .map_err(io::Error::other)
                    }
                    Operation::ShellSend => {
                        self.workloads.shell_send(
                            key,
                            text.as_bytes(),
                            submit,
                            cancellation,
                            snapshot,
                        )?;
                        Ok(
                            serde_json::json!({"code":"INPUT_SENT","target_pane":"shell","pane_current_command":"sh"}),
                        )
                    }
                    Operation::ShellInterrupt => {
                        self.workloads.shell_interrupt(key, cancellation)?;
                        Ok(
                            serde_json::json!({"code":"INTERRUPT_SENT","target_pane":"shell","pane_current_command":"sh"}),
                        )
                    }
                    _ => Err(io::Error::other("WORKER_OPERATION_UNSUPPORTED")),
                }
            }
            Operation::TmuxInspect
            | Operation::TmuxSend
            | Operation::TmuxRead
            | Operation::TmuxInterrupt => {
                // Only an explicitly pre-created private fixture server is eligible.
                self.workloads.require_tmux_session(key)?;
                match operation {
                    Operation::TmuxInspect => {
                        serde_json::to_value(self.workloads.tmux_inspect(cancellation)?)
                            .map_err(io::Error::other)
                    }
                    Operation::TmuxSend => serde_json::to_value(self.workloads.tmux_send(
                        text.as_bytes(),
                        submit,
                        cancellation,
                        snapshot,
                    )?)
                    .map_err(io::Error::other),
                    Operation::TmuxRead => {
                        serde_json::to_value(self.workloads.tmux_read(lines, cancellation)?)
                            .map_err(io::Error::other)
                    }
                    Operation::TmuxInterrupt => {
                        serde_json::to_value(self.workloads.tmux_interrupt(cancellation)?)
                            .map_err(io::Error::other)
                    }
                    _ => Err(io::Error::other("WORKER_OPERATION_UNSUPPORTED")),
                }
            }
            _ => Err(io::Error::other("WORKER_OPERATION_UNSUPPORTED")),
        }
    }

    fn reply(&mut self, id: String, result: io::Result<Value>) -> io::Result<()> {
        let message = match result {
            Ok(result) => WorkerMessage::Result {
                job_id: id.clone(),
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => failure_from_error(&id, &error),
        };
        let bytes = match encode_worker(&message) {
            Ok(bytes) => bytes,
            Err(_) => encode_worker(&failure(&id, "WORKER_RESULT_TOO_LARGE"))
                .map_err(|_| io::Error::other("result encoding failed"))?,
        };
        if bytes.len() > OUTBOUND_BYTES - self.reply_bytes {
            self.fail_closed();
            let _ = self.workloads.begin_cleanup(CleanupReason::Shutdown);
            return Err(io::Error::other("WORKER_OUTPUT_BACKPRESSURE"));
        }
        self.reply_bytes += bytes.len();
        self.replies.push_back(Reply { id, bytes });
        Ok(())
    }
}

struct TerminalJob<'a> {
    operation: Operation,
    key: &'a str,
    text: &'a str,
    submit: bool,
    lines: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachPayload {
    session_key: String,
    cols: Option<u32>,
    rows: Option<u32>,
}

fn valid_stream_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn failure(id: &str, code: &str) -> WorkerMessage {
    WorkerMessage::Result {
        job_id: id.to_owned(),
        ok: false,
        result: None,
        error: Some(WorkerError {
            code: code.to_owned(),
            message: code.to_owned(),
        }),
    }
}

fn failure_from_error(id: &str, error: &io::Error) -> WorkerMessage {
    let raw = error.to_string();
    if let Some(detail) = raw.strip_prefix("PATCH_CONTEXT_MISMATCH: ") {
        let clean: String = detail
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(320)
            .collect();
        return WorkerMessage::Result {
            job_id: id.to_owned(),
            ok: false,
            result: None,
            error: Some(WorkerError {
                code: "PATCH_CONTEXT_MISMATCH".to_owned(),
                message: clean,
            }),
        };
    }
    failure(id, error_code(error))
}

fn error_code(error: &io::Error) -> &'static str {
    // Never return an arbitrary OS error string or host path.
    match error.to_string().as_str() {
        "WORKER_BUSY" => "WORKER_BUSY",
        "WORKER_JOB_TIMEOUT" => "WORKER_JOB_TIMEOUT",
        "WORKER_MEMORY_EMERGENCY" => "WORKER_MEMORY_EMERGENCY",
        "WORKER_SHUTTING_DOWN" => "WORKER_SHUTTING_DOWN",
        "PROCESS_NOT_FOUND" => "PROCESS_NOT_FOUND",
        "WORKER_PATH_DENIED" => "WORKER_PATH_DENIED",
        "TMUX_SESSION_NOT_FOUND" => "TMUX_SESSION_NOT_FOUND",
        "FILE_TOO_LARGE" => "FILE_TOO_LARGE",
        "ARTIFACT_TOO_LARGE" => "ARTIFACT_TOO_LARGE",
        "ARTIFACT_NOT_FILE" => "ARTIFACT_NOT_FILE",
        "INVALID_COMMAND" => "INVALID_COMMAND",
        "INVALID_INPUT" => "INVALID_INPUT",
        "WORKER_RUN_AS_UNSUPPORTED" => "WORKER_RUN_AS_UNSUPPORTED",
        "WORKER_SHELL_DISABLED" => "WORKER_SHELL_DISABLED",
        "SHELL_SESSION_NOT_FOUND" => "SHELL_SESSION_NOT_FOUND",
        "SHELL_SESSION_LIMIT" => "SHELL_SESSION_LIMIT",
        "SHELL_SESSION_INVALID" => "SHELL_SESSION_INVALID",
        "SHELL_STREAM_NOT_FOUND" => "SHELL_STREAM_NOT_FOUND",
        "SHELL_STREAM_INVALID" => "SHELL_STREAM_INVALID",
        "SHELL_CLOSED" => "SHELL_CLOSED",
        "SHELL_INPUT_PARTIAL" => "SHELL_INPUT_PARTIAL",
        "TMUX_MULTIPLE_PANES" => "TMUX_MULTIPLE_PANES",
        "TMUX_TARGET_MISSING" => "TMUX_TARGET_MISSING",
        "TMUX_INSPECTION_FAILED" => "TMUX_INSPECTION_FAILED",
        "TMUX_PANE_CHANGED" => "TMUX_PANE_CHANGED",
        "TMUX_SOCKET_CHANGED" => "TMUX_SOCKET_CHANGED",
        "TMUX_CLIENT_CLEANUP_PENDING" => "TMUX_CLIENT_CLEANUP_PENDING",
        "TMUX_COMMAND_FAILED" => "TMUX_COMMAND_FAILED",
        "TMUX_COMMAND_TIMEOUT" => "TMUX_COMMAND_TIMEOUT",
        "TMUX_DIRECTORY_CHANGED" => "TMUX_DIRECTORY_CHANGED",
        "TMUX_MUTATION_UNCERTAIN" => "TMUX_MUTATION_UNCERTAIN",
        "TMUX_OUTPUT_LIMIT" => "TMUX_OUTPUT_LIMIT",
        "TMUX_SERVER_CLOSED" => "TMUX_SERVER_CLOSED",
        "TMUX_SERVER_EXIT_UNCERTAIN" => "TMUX_SERVER_EXIT_UNCERTAIN",
        "TMUX_SERVER_IDENTITY_CHANGED" => "TMUX_SERVER_IDENTITY_CHANGED",
        "SHELL_HISTORY_OVERFLOW" => "SHELL_HISTORY_OVERFLOW",
        "WORKER_DISABLED" => "WORKER_DISABLED",
        "CAPTURE_TOO_LARGE" => "CAPTURE_TOO_LARGE",
        "WORKER_CLEANUP_FAILED" => "WORKER_CLEANUP_FAILED",
        "FILE_CHANGED" => "FILE_CHANGED",
        "PATCH_CONTEXT_MISMATCH" => "PATCH_CONTEXT_MISMATCH",
        "INVALID_PATCH" => "INVALID_PATCH",
        "BINARY_FILE_UNSUPPORTED" => "BINARY_FILE_UNSUPPORTED",
        "CHECKPOINT_NOT_FOUND" => "CHECKPOINT_NOT_FOUND",
        "UNDO_CONFLICT" => "UNDO_CONFLICT",
        "DIAGNOSTICS_UNAVAILABLE" => "DIAGNOSTICS_UNAVAILABLE",

        _ => "WORKER_EXECUTION_FAILED",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dispatch::Operation, files::Roots, process_log::LogDirectory};
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

    #[test]
    fn known_resource_errors_preserve_code_without_exposing_host_details() {
        for code in [
            "TMUX_CLIENT_CLEANUP_PENDING",
            "TMUX_COMMAND_FAILED",
            "TMUX_COMMAND_TIMEOUT",
            "TMUX_DIRECTORY_CHANGED",
            "TMUX_MUTATION_UNCERTAIN",
            "TMUX_OUTPUT_LIMIT",
            "TMUX_SERVER_CLOSED",
            "TMUX_SERVER_EXIT_UNCERTAIN",
            "TMUX_SERVER_IDENTITY_CHANGED",
            "SHELL_HISTORY_OVERFLOW",
            "WORKER_DISABLED",
        ] {
            let message = failure("fixture", error_code(&io::Error::other(code)));
            let bytes = encode_worker(&message).expect("encode failure");
            let decoded: Value = serde_json::from_slice(&bytes).expect("decode failure");
            assert_eq!(decoded["ok"], false);
            assert_eq!(decoded["error"]["code"], code);
            assert_eq!(decoded["error"]["message"], code);
        }
        for unknown in [
            "private host detail",
            "TMUX_COMMAND_FAILED: private host detail",
        ] {
            assert_eq!(
                error_code(&io::Error::other(unknown)),
                "WORKER_EXECUTION_FAILED"
            );
        }
    }

    #[test]
    fn outbound_backpressure_preserves_queued_job_until_capacity_returns() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!("brw-supervisor-budget-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("fixture");
        {
            let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
            let logs = LogDirectory::open(&directory).expect("logs");
            let id = "11111111-2222-4333-8444-555555555555";
            let mut connection = Connection::new(id.into()).expect("model");
            let generation = connection.begin_attempt().expect("synthetic generation");
            assert!(connection.upgraded(generation));
            assert!(connection.connected(generation, id));
            assert!(connection.heartbeat_ack(generation, "2026-12-08T12:00:00.123Z"));
            let mut supervisor = SyntheticSupervisor::new(
                Workloads::new(roots, logs),
                Policy::new([Operation::WorkspaceExec], true, 1000),
                connection,
            );
            // Synthetic result buffers only, not output from a stress workload.
            for job_id in ["fixture-a", "fixture-b"] {
                supervisor
                    .reply(
                        job_id.into(),
                        Ok(Value::String("x".repeat(MAX_MESSAGE_BYTES / 2))),
                    )
                    .expect("fixture reply");
            }
            assert!(!supervisor.reply_capacity());
            assert!(supervisor.outbound_bytes() <= OUTBOUND_BYTES);
            supervisor.submit(generation, 0, br#"{"type":"job","job_id":"queued","operation":"workspace.exec","payload":{"command":":"},"timeout_ms":100}"#).expect("queued");
            supervisor.tick(100, None).expect("backpressured");
            assert_eq!(supervisor.queue.len(), 1);
            assert_eq!(supervisor.active_count(), 0);
            supervisor
                .take_reply(generation)
                .expect("reply")
                .expect("first");
            assert!(supervisor.reply_capacity());
            supervisor.tick(100, None).expect("dispatch expired job");
            assert!(supervisor.queue.is_empty());
            supervisor
                .take_reply(generation)
                .expect("reply")
                .expect("second");
            let expired = supervisor
                .take_reply(generation)
                .expect("reply")
                .expect("expired");
            let expired: Value = serde_json::from_slice(&expired).expect("JSON");
            assert_eq!(expired["error"]["code"], "WORKER_JOB_TIMEOUT");
            assert_eq!(supervisor.outbound_bytes(), 0);
            assert_eq!(supervisor.outstanding(), 0);
        }
        std::fs::remove_dir(directory).expect("fixture cleanup");
    }

    #[test]
    fn workspace_exec_with_async_after_ms_promotes_to_managed_process() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!("brw-async-promote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("fixture");
        {
            let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
            let logs = LogDirectory::open(&directory).expect("logs");
            let id = "11111111-2222-4333-8444-555555555555";
            let mut connection = Connection::new(id.into()).expect("model");
            let generation = connection.begin_attempt().expect("synthetic generation");
            assert!(connection.upgraded(generation));
            assert!(connection.connected(generation, id));
            assert!(connection.heartbeat_ack(generation, "2026-12-08T12:00:00.123Z"));
            let mut supervisor = SyntheticSupervisor::new(
                Workloads::new(roots, logs),
                Policy::new(
                    [
                        Operation::WorkspaceExec,
                        Operation::ProcessStatus,
                        Operation::ProcessLogs,
                    ],
                    true,
                    10000,
                ),
                connection,
            );
            supervisor
                .submit(
                    generation,
                    0,
                    br#"{"type":"job","job_id":"long-cmd","operation":"workspace.exec","payload":{"command":"echo start && sleep 0.3 && echo done","async_after_ms":1000},"timeout_ms":10000}"#,
                )
                .expect("submit");
            supervisor.tick(0, None).expect("dispatch");
            // Advance virtual clock past async_after_ms while process is still sleeping
            std::thread::sleep(Duration::from_millis(80));
            supervisor.tick(1050, None).expect("promote");
            let reply_bytes = supervisor
                .take_reply(generation)
                .expect("reply")
                .expect("detached reply");
            let decoded: Value = serde_json::from_slice(&reply_bytes).expect("JSON");
            assert_eq!(decoded["ok"], true);
            let res = &decoded["result"];
            assert_eq!(res["detached"], true);
            let process_id = res["process_id"].as_str().expect("process_id");
            assert!(process_id.starts_with("brproc-"));
            // Wait for background process to exit and verify status/logs work via managed process API
            std::thread::sleep(Duration::from_millis(400));
            let status_msg = format!(
                r#"{{"type":"job","job_id":"check-status","operation":"process.status","payload":{{"process_id":"{process_id}","lines":20}},"timeout_ms":5000}}"#
            );
            supervisor
                .submit(generation, 1500, status_msg.as_bytes())
                .expect("submit status");
            supervisor.tick(1500, None).expect("dispatch status");
            let status_bytes = supervisor
                .take_reply(generation)
                .expect("status reply")
                .expect("status json");
            let status_decoded: Value = serde_json::from_slice(&status_bytes).expect("JSON");
            assert_eq!(status_decoded["ok"], true);
            assert_eq!(status_decoded["result"]["state"], "EXITED");
            assert_eq!(status_decoded["result"]["exit_code"], 0);
        }
        let _ = std::fs::remove_dir_all(&directory);
    }
}
