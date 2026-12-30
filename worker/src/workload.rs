//! Single-owner DEV registry. The eventual daemon must drive tick continuously.
//! No sockets or service operations. All workload handles remain registry-owned.
use std::{
    collections::BTreeMap,
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;

use crate::{
    checkpoint::{BatchEdit, BatchPatchResult, CheckpointStore, PatchHistoryResult, UndoResult},
    containment::DelegatedScopes,
    diagnostics::{CodeIntelResult, DiagnosticsManager, DiagnosticsResult},
    execution::{ExecutionResult, ManagedProcess, StartRequest},
    files::Roots,
    lifecycle::{Connection, DISABLE_CLEANUP_TIMEOUT_MS, Disconnect, Phase},
    private_tmux::{PrivateTmux, TmuxAction, TmuxRead},
    process_log::{LogDirectory, LogPage},
    protocol::MAX_CONCURRENT_JOBS,
    pty::{Sessions, ShellInfo, ShellRead, ShellRequest, StreamChunk, StreamEvent},
    resource::{Cancellation, MemoryGuard, MemorySnapshot},
    tmux::Inspection,
};

pub const MAX_MANAGED_RECORDS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryState {
    Ready,
    Cleaning,
    Stopped,
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupReason {
    MemoryEmergency,
    TemporaryDisabled,
    AuthorityRevoked,
    Shutdown,
}

impl CleanupReason {
    fn code(self) -> &'static str {
        match self {
            Self::MemoryEmergency => "WORKER_MEMORY_EMERGENCY",
            Self::TemporaryDisabled => "WORKER_DISABLED",
            Self::AuthorityRevoked | Self::Shutdown => "WORKER_SHUTTING_DOWN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    Workspace,
    Managed,
}

#[derive(Debug, Serialize)]
pub struct ProcessStarted {
    pub process_id: String,
    pub pid: u32,
    pub state: &'static str,
    pub started_at: String,
}

#[derive(Debug, Serialize)]
pub struct DetachedWorkspaceResult {
    pub detached: bool,
    pub status: &'static str,
    pub job_id: String,
    pub process_id: String,
    pub pid: u32,
    pub started_at: String,
    pub elapsed_ms: u64,
    pub stdout_head: String,
    pub stdout_tail: String,
    pub output_tail: String,
    pub output_tail_truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ProcessStatus {
    pub process_id: String,
    pub pid: u32,
    pub state: &'static str,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub started_at: String,
    pub exited_at: Option<String>,
    pub output_tail: String,
    pub output_tail_truncated: bool,
    pub log_limit_reached: bool,
}

struct Record {
    kind: WorkloadKind,
    process: ManagedProcess,
    pid: u32,
    started_at: String,
    exited_at: Option<String>,
    order: u64,
    cancellation: Cancellation,
    timeout: Duration,
    failure: Option<&'static str>,
    cleanup_deadline: Option<Instant>,
    grace_deadline: Option<Instant>,
    term_sent: bool,
    forced_stop: bool,
}

pub struct Workloads {
    roots: Roots,
    logs: LogDirectory,
    scopes: Option<DelegatedScopes>,
    shells: Sessions,
    tmux: Option<PrivateTmux>,
    records: BTreeMap<String, Record>,
    state: RegistryState,
    memory: MemoryGuard,
    sequence: u64,
    cleanup_deadline: Option<Instant>,
    cleanup_reason: Option<CleanupReason>,
    checkpoints: CheckpointStore,
    diagnostics: DiagnosticsManager,
}

impl Workloads {
    pub fn new(roots: Roots, logs: LogDirectory) -> Self {
        let cp_dir = logs
            .path()
            .parent()
            .filter(|_parent| logs.path().file_name().is_some_and(|n| n == "logs"))
            .unwrap_or_else(|| logs.path())
            .join("checkpoints");
        Self {
            roots,
            logs,
            scopes: None,
            shells: Sessions::default(),
            tmux: None,
            records: BTreeMap::new(),
            state: RegistryState::Ready,
            memory: MemoryGuard::default(),
            sequence: 0,
            cleanup_deadline: None,
            cleanup_reason: None,
            checkpoints: CheckpointStore::new(cp_dir),
            diagnostics: DiagnosticsManager::new(),
        }
    }

    /// Native entry: refuse startup without a delegated cgroup controller.
    pub fn new_contained(roots: Roots, logs: LogDirectory, generation: u64) -> io::Result<Self> {
        let mut workloads = Self::new(roots, logs);
        workloads.scopes = Some(DelegatedScopes::current(generation)?);
        Ok(workloads)
    }

    fn check_scope_authority(&mut self) -> io::Result<()> {
        if let Some(scopes) = self.scopes.as_ref()
            && let Err(error) = scopes.check()
        {
            self.quarantine();
            return Err(error);
        }
        Ok(())
    }

    pub fn state(&self) -> RegistryState {
        self.state
    }

    pub fn cleanup_reason(&self) -> Option<CleanupReason> {
        self.cleanup_reason
    }

    pub(crate) fn delegated_scopes(&self) -> Option<DelegatedScopes> {
        self.scopes.clone()
    }

    pub fn accounting(&self) -> crate::containment::OwnedWorkloads {
        let mut accounting = crate::containment::OwnedWorkloads {
            pty: self.shells.len(),
            tmux: usize::from(self.tmux.is_some()),
            ..Default::default()
        };
        for record in self.records.values() {
            match (record.kind, record.process.pid().is_some()) {
                (WorkloadKind::Workspace, true) => accounting.workspace += 1,
                (WorkloadKind::Workspace, false) => accounting.completed_workspace += 1,
                (WorkloadKind::Managed, true) => accounting.managed += 1,
                (WorkloadKind::Managed, false) => accounting.completed_managed += 1,
            }
        }
        accounting
    }

    pub fn active_count(&self) -> usize {
        self.accounting().active()
    }

    pub(crate) fn discard_completed_workspace(&mut self) {
        self.records.retain(|_, record| {
            record.kind != WorkloadKind::Workspace || record.process.pid().is_some()
        });
    }

    pub fn start(
        &mut self,
        kind: WorkloadKind,
        request: &StartRequest<'_>,
        cancellation: Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<ProcessStarted> {
        let startup = cancellation.clone();
        self.start_with_deadline(kind, request, cancellation, &startup, snapshot)
    }

    pub(crate) fn start_with_deadline(
        &mut self,
        kind: WorkloadKind,
        request: &StartRequest<'_>,
        cancellation: Cancellation,
        startup: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<ProcessStarted> {
        self.start_with_options(kind, request, cancellation, startup, snapshot, false)
    }

    pub(crate) fn start_with_options(
        &mut self,
        kind: WorkloadKind,
        request: &StartRequest<'_>,
        cancellation: Cancellation,
        startup: &Cancellation,
        snapshot: Option<MemorySnapshot>,
        promotable: bool,
    ) -> io::Result<ProcessStarted> {
        startup.check()?;
        self.check_scope_authority()?;
        if self.state == RegistryState::Stopped
            && self.cleanup_reason == Some(CleanupReason::MemoryEmergency)
            && let Some(snapshot) = snapshot
        {
            if snapshot.emergency() {
                return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
            }
            self.resume_after_memory_emergency(snapshot);
        }
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        cancellation.check()?;
        if snapshot.is_some_and(MemorySnapshot::emergency) {
            return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
        }
        let running = self
            .records
            .values()
            .filter(|record| record.kind == kind && record.process.pid().is_some())
            .count();
        if running >= MAX_CONCURRENT_JOBS {
            return Err(io::Error::other("WORKER_BUSY"));
        }
        // Unconsumed workspace results retain their admission slots.
        if self
            .records
            .values()
            .filter(|record| record.kind == WorkloadKind::Workspace)
            .count()
            >= MAX_CONCURRENT_JOBS
        {
            return Err(io::Error::other("WORKER_BUSY"));
        }
        if kind == WorkloadKind::Managed || promotable {
            self.reserve_managed_record()?;
        }
        let mut random = [0_u8; 8];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random unavailable"))?;
        let prefix = if kind == WorkloadKind::Managed || promotable {
            "brproc-"
        } else {
            "brjob-"
        };
        let id = format!(
            "{prefix}{}",
            random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        if self.records.contains_key(&id) {
            return Err(io::Error::other("ID collision"));
        }
        let order = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("record counter exhausted"))?;
        let started_at = timestamp()?;
        let (root, cwd, _) = self.roots.resolve(request.cwd)?;
        let resolved = StartRequest {
            cwd: &cwd,
            ..*request
        };
        let log = if kind == WorkloadKind::Managed || promotable {
            Some(self.logs.create(&id)?)
        } else {
            None
        };
        let process = ManagedProcess::start(
            root,
            &resolved,
            startup,
            snapshot,
            log,
            self.scopes.as_ref(),
        )?;
        let pid = process
            .pid()
            .ok_or_else(|| io::Error::other("missing process PID"))?;
        self.sequence = order;
        self.records.insert(
            id.clone(),
            Record {
                kind,
                process,
                pid,
                started_at: started_at.clone(),
                exited_at: None,
                order,
                cancellation,
                timeout: request
                    .timeout
                    .clamp(Duration::from_millis(100), Duration::from_secs(300)),
                failure: None,
                cleanup_deadline: None,
                grace_deadline: None,
                term_sent: false,
                forced_stop: false,
            },
        );
        // Keep the new handle registered even when the startup deadline elapsed.
        if kind == WorkloadKind::Managed && startup.cancelled() {
            self.stop(&id)?;
            startup.check()?;
        }
        Ok(ProcessStarted {
            process_id: id,
            pid,
            state: "RUNNING",
            started_at,
        })
    }

    fn reserve_managed_record(&mut self) -> io::Result<()> {
        if self
            .records
            .values()
            .filter(|record| record.kind == WorkloadKind::Managed)
            .count()
            < MAX_MANAGED_RECORDS
        {
            return Ok(());
        }
        let oldest = self
            .records
            .iter()
            .filter(|(_, record)| {
                record.kind == WorkloadKind::Managed && record.exited_at.is_some()
            })
            .min_by_key(|(_, record)| record.order)
            .map(|(id, _)| id.clone());
        let oldest = oldest.ok_or_else(|| io::Error::other("WORKER_BUSY"))?;
        self.records
            .get_mut(&oldest)
            .ok_or_else(not_found)?
            .process
            .remove_log()?;
        self.records.remove(&oldest);
        Ok(())
    }

    /// Drive from a single owner. Snapshot is supplied by caller at monotonic cadence.
    /// RAM emergency signals all active workspace and managed groups before polling.
    pub fn tick(&mut self, monotonic_ms: u64, snapshot: Option<MemorySnapshot>) -> io::Result<()> {
        if self.state != RegistryState::Quarantined {
            self.check_scope_authority()?;
        }
        if self.state == RegistryState::Stopped {
            return Ok(());
        }
        if self.state == RegistryState::Quarantined {
            let mut failure = self.shells.tick().err();
            if let Err(error) = self.tick_tmux() {
                failure = Some(error);
            }
            for record in self.records.values_mut() {
                if record.process.pid().is_none() {
                    continue;
                }
                match record.process.poll() {
                    Ok(true) => record.exited_at = timestamp().ok(),
                    Ok(false) => {}
                    Err(error) => failure = Some(error),
                }
            }
            return match failure {
                Some(error) => Err(error),
                None => Ok(()),
            };
        }
        self.diagnostics.reap(snapshot);
        if self.state == RegistryState::Ready
            && self
                .memory
                .sample(monotonic_ms, self.active_count() != 0, snapshot)
        {
            self.begin_cleanup(CleanupReason::MemoryEmergency)?;
        }
        if self.state == RegistryState::Cleaning
            && self
                .cleanup_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.quarantine();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WORKER_CLEANUP_FAILED",
            ));
        }
        let mut failure = self.shells.tick().err();
        if let Err(error) = self.tick_tmux() {
            failure = Some(error);
        }
        for record in self.records.values_mut() {
            if record.process.pid().is_none() {
                continue;
            }
            let now = Instant::now();
            if record.cleanup_deadline.is_none()
                && (record.cancellation.cancelled()
                    || (record.kind == WorkloadKind::Workspace
                        && record.process.elapsed() >= record.timeout))
            {
                record.failure = Some("WORKER_JOB_TIMEOUT");
                record.cleanup_deadline =
                    Some(now + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS));
                if let Err(error) = record.process.begin_cleanup() {
                    failure = Some(error);
                    continue;
                }
            }
            if record.cleanup_deadline.is_none()
                && record
                    .grace_deadline
                    .is_some_and(|deadline| now >= deadline)
            {
                record.forced_stop = true;
                record.cleanup_deadline =
                    Some(now + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS));
                if let Err(error) = record.process.begin_cleanup() {
                    failure = Some(error);
                    continue;
                }
            }
            match record.process.poll() {
                Ok(true) => match timestamp() {
                    Ok(value) => record.exited_at = Some(value),
                    Err(error) => failure = Some(error),
                },
                Ok(false) => {
                    if record
                        .cleanup_deadline
                        .is_some_and(|deadline| now >= deadline)
                    {
                        failure = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "WORKER_CLEANUP_FAILED",
                        ));
                    }
                }
                Err(error) => {
                    failure = Some(error);
                }
            }
        }
        if let Some(error) = failure {
            // Stop every other owned group too, without repeating a failed signal.
            self.quarantine();
            return Err(error);
        }
        if self.state == RegistryState::Cleaning {
            if self
                .cleanup_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                self.quarantine();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WORKER_CLEANUP_FAILED",
                ));
            }
            if self.active_count() == 0 {
                self.state = RegistryState::Stopped;
            }
        }
        Ok(())
    }

    pub fn begin_cleanup(&mut self, reason: CleanupReason) -> io::Result<()> {
        self.begin_cleanup_by(
            reason,
            Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS),
        )
    }

    pub(crate) fn begin_cleanup_by(
        &mut self,
        reason: CleanupReason,
        deadline: Instant,
    ) -> io::Result<()> {
        // Authority loss is sticky and supersedes a previous RAM emergency.
        if self.state == RegistryState::Quarantined {
            return Err(io::Error::other("WORKER_CLEANUP_FAILED"));
        }
        if self.state == RegistryState::Cleaning {
            self.cleanup_deadline = Some(
                self.cleanup_deadline
                    .map_or(deadline, |previous| previous.min(deadline)),
            );
        }
        if self.cleanup_reason.is_some_and(|previous| {
            matches!(
                previous,
                CleanupReason::AuthorityRevoked | CleanupReason::Shutdown
            )
        }) {
            return Ok(());
        }
        if self.state == RegistryState::Cleaning || self.state == RegistryState::Stopped {
            if reason != CleanupReason::MemoryEmergency {
                self.cleanup_reason = Some(reason);
            }
            return Ok(());
        }
        self.state = RegistryState::Cleaning;
        self.cleanup_reason = Some(reason);
        self.cleanup_deadline = Some(deadline);
        let mut failure = self.shells.cleanup().err();
        if let Some(tmux) = self.tmux.as_mut()
            && let Err(error) = tmux.begin_cleanup()
        {
            failure = Some(error);
        }
        for record in self.records.values_mut() {
            if record.process.pid().is_none() {
                continue;
            }
            record.failure = Some(reason.code());
            record.cleanup_deadline = Some(
                record
                    .cleanup_deadline
                    .map_or(deadline, |previous| previous.min(deadline)),
            );
            if let Err(error) = record.process.begin_cleanup() {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            self.quarantine();
            return Err(error);
        }
        Ok(())
    }

    /// Coordinate the already-classified local protocol state with owned cleanup.
    /// No socket, retry, timer scheduling or authenticated receipt is performed.
    pub fn coordinate_cleanup(
        &mut self,
        connection: &mut Connection,
        generation: u64,
        monotonic_ms: u64,
        snapshot: Option<MemorySnapshot>,
        jitter_ms: u64,
    ) -> io::Result<bool> {
        if connection.generation() != generation {
            return Err(io::Error::other("STALE_CONNECTION_GENERATION"));
        }
        let Phase::Cleanup(cause) = connection.phase() else {
            return Ok(false);
        };
        let reason = match cause {
            Disconnect::TemporarilyDisabled => CleanupReason::TemporaryDisabled,
            Disconnect::Revoked | Disconnect::IdentityMismatch => CleanupReason::AuthorityRevoked,
            Disconnect::Transient { .. } => CleanupReason::Shutdown,
        };
        let cleanup = self
            .begin_cleanup(reason)
            .and_then(|_| self.tick(monotonic_ms, snapshot));
        if cleanup.is_err() || self.state == RegistryState::Quarantined {
            connection.cleanup_finished(generation, false, jitter_ms);
            return cleanup.and(Err(io::Error::other("WORKER_CLEANUP_FAILED")));
        }
        if self.state == RegistryState::Stopped && self.active_count() == 0 {
            return Ok(connection.cleanup_finished(generation, true, jitter_ms));
        }
        Ok(false)
    }

    pub fn resume_after_memory_emergency(&mut self, snapshot: MemorySnapshot) -> bool {
        if self.state != RegistryState::Stopped
            || self.cleanup_reason != Some(CleanupReason::MemoryEmergency)
            || snapshot.total_bytes == 0
            || snapshot.emergency()
        {
            return false;
        }
        self.state = RegistryState::Ready;
        self.cleanup_deadline = None;
        self.cleanup_reason = None;
        self.memory = MemoryGuard::default();
        true
    }

    pub(crate) fn quarantine(&mut self) {
        self.state = RegistryState::Quarantined;
        let _ = self.shells.cleanup();
        if let Some(tmux) = self.tmux.as_mut() {
            let _ = tmux.begin_cleanup();
        }
        for record in self.records.values_mut() {
            if record.process.pid().is_some() {
                let _ = record.process.begin_cleanup();
            }
        }
    }

    pub fn take_workspace_result(&mut self, id: &str) -> io::Result<Option<ExecutionResult>> {
        let record = self
            .records
            .get(id)
            .filter(|record| record.kind == WorkloadKind::Workspace)
            .ok_or_else(not_found)?;
        if record.process.pid().is_some() {
            return Ok(None);
        }
        let mut record = self.records.remove(id).ok_or_else(not_found)?;
        let _ = record.process.remove_log();
        if let Some(reason) = record.failure {
            return Err(io::Error::other(reason));
        }
        record
            .process
            .take_result()
            .map(Some)
            .ok_or_else(|| io::Error::other("missing workspace result"))
    }

    /// Promote a still-running promotable workspace job into a managed background process.
    pub fn promote_workspace_to_managed(
        &mut self,
        id: &str,
        generation_cancel: Cancellation,
    ) -> io::Result<DetachedWorkspaceResult> {
        let record = self
            .records
            .get_mut(id)
            .filter(|record| record.kind == WorkloadKind::Workspace)
            .ok_or_else(not_found)?;
        let log = record
            .process
            .log()
            .ok_or_else(|| io::Error::other("missing process log"))?;
        let (output_tail, output_tail_truncated) = log.tail(80)?;
        let head_page = log.page(id, 0, 4096)?;
        let stdout_head: String = head_page
            .text
            .lines()
            .take(25)
            .collect::<Vec<_>>()
            .join("\n");
        let stdout_tail: String = {
            let mut lines: Vec<&str> = output_tail.lines().rev().take(40).collect();
            lines.reverse();
            lines.join("\n")
        };
        let elapsed_ms = record.process.elapsed().as_millis() as u64;
        record.kind = WorkloadKind::Managed;
        record.cancellation = generation_cancel;
        Ok(DetachedWorkspaceResult {
            detached: true,
            status: "RUNNING",
            job_id: id.to_owned(),
            process_id: id.to_owned(),
            pid: record.pid,
            started_at: record.started_at.clone(),
            elapsed_ms,
            stdout_head,
            stdout_tail,
            output_tail,
            output_tail_truncated,
        })
    }

    pub fn batch_patch(
        &mut self,
        edits: &[BatchEdit],
        max_bytes: usize,
        include_diagnostics: bool,
        dry_run: bool,
        snapshot: Option<MemorySnapshot>,
        cancellation: &Cancellation,
    ) -> io::Result<(BatchPatchResult, Option<DiagnosticsResult>)> {
        let result = self.checkpoints.apply_batch_patch_with_options(
            &self.roots,
            edits,
            max_bytes,
            dry_run,
            cancellation,
        )?;
        let diag = if include_diagnostics && !dry_run {
            let paths: Vec<std::path::PathBuf> = result
                .edits
                .iter()
                .map(|e| std::path::PathBuf::from(&e.path))
                .collect();
            let cwd = paths
                .first()
                .and_then(|p| p.parent())
                .unwrap_or_else(|| std::path::Path::new("."))
                .to_path_buf();
            self.diagnostics
                .check(
                    &self.roots,
                    &cwd,
                    &paths,
                    false,
                    Duration::from_secs(3),
                    snapshot,
                    true,
                    cancellation,
                )
                .ok()
        } else {
            None
        };
        Ok((result, diag))
    }

    pub fn undo_checkpoint(
        &self,
        checkpoint_id: &str,
        force: bool,
        cancellation: &Cancellation,
    ) -> io::Result<UndoResult> {
        self.checkpoints
            .undo_checkpoint(&self.roots, checkpoint_id, force, cancellation)
    }

    pub fn list_checkpoints(&self, limit: usize) -> io::Result<PatchHistoryResult> {
        self.checkpoints.list_checkpoints(limit)
    }

    pub fn check_diagnostics(
        &mut self,
        cwd: &std::path::Path,
        paths: &[std::path::PathBuf],
        include_warnings: bool,
        timeout: Duration,
        snapshot: Option<MemorySnapshot>,
        cancellation: &Cancellation,
    ) -> io::Result<DiagnosticsResult> {
        self.diagnostics.check(
            &self.roots,
            cwd,
            paths,
            include_warnings,
            timeout,
            snapshot,
            false,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_code_intel(
        &mut self,
        cwd: &std::path::Path,
        path: &std::path::Path,
        line: u64,
        column: u64,
        action: &str,
        timeout: Duration,
        snapshot: Option<MemorySnapshot>,
        cancellation: &Cancellation,
    ) -> io::Result<CodeIntelResult> {
        self.diagnostics.query_intel(
            &self.roots,
            cwd,
            path,
            line,
            column,
            action,
            timeout,
            snapshot,
            cancellation,
        )
    }

    pub fn status(&self, id: &str, lines: usize) -> io::Result<ProcessStatus> {
        let record = self
            .records
            .get(id)
            .filter(|record| record.kind == WorkloadKind::Managed)
            .ok_or_else(not_found)?;
        let log = record
            .process
            .log()
            .ok_or_else(|| io::Error::other("missing process log"))?;
        let (output_tail, output_tail_truncated) = log.tail(lines)?;
        Ok(ProcessStatus {
            process_id: id.to_owned(),
            pid: record.pid,
            state: if record.process.pid().is_none() {
                "EXITED"
            } else {
                "RUNNING"
            },
            exit_code: record.process.result().map(|result| result.exit_code),
            signal: record.process.signal().map(signal_name),
            started_at: record.started_at.clone(),
            exited_at: record.exited_at.clone(),
            output_tail,
            output_tail_truncated,
            log_limit_reached: log.limited(),
        })
    }

    pub fn logs(&self, id: &str, cursor: i64, max_bytes: i64) -> io::Result<LogPage> {
        let record = self
            .records
            .get(id)
            .filter(|record| record.kind == WorkloadKind::Managed)
            .ok_or_else(not_found)?;
        record
            .process
            .log()
            .ok_or_else(|| io::Error::other("missing process log"))?
            .page(id, cursor, max_bytes)
    }

    /// Begin forced stop of a registry-owned managed process; tick confirms exit.
    pub fn stop(&mut self, id: &str) -> io::Result<()> {
        let record = self
            .records
            .get_mut(id)
            .filter(|record| record.kind == WorkloadKind::Managed)
            .ok_or_else(not_found)?;
        if record.process.pid().is_none() {
            return Ok(());
        }
        if record.cleanup_deadline.is_none() {
            record.cleanup_deadline =
                Some(Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS));
        }
        if let Err(error) = record.process.begin_cleanup() {
            self.quarantine();
            return Err(error);
        }
        Ok(())
    }

    /// TERM with optional forced escalation. Tick drives deadlines.
    pub(crate) fn stop_was_forced(&self, id: &str) -> io::Result<bool> {
        self.records
            .get(id)
            .filter(|record| record.kind == WorkloadKind::Managed)
            .map(|record| record.forced_stop)
            .ok_or_else(not_found)
    }

    pub fn stop_graceful(&mut self, id: &str, grace_ms: u64, force: bool) -> io::Result<()> {
        let record = self
            .records
            .get_mut(id)
            .filter(|record| record.kind == WorkloadKind::Managed)
            .ok_or_else(not_found)?;
        if record.process.pid().is_none() || record.cleanup_deadline.is_some() {
            return Ok(());
        }
        if !record.term_sent {
            record.term_sent = true;
            if let Err(error) = record.process.signal_group(libc::SIGTERM) {
                self.quarantine();
                return Err(error);
            }
        }
        if force && record.grace_deadline.is_none() {
            record.grace_deadline =
                Some(Instant::now() + Duration::from_millis(grace_ms.min(30_000)));
        }
        Ok(())
    }

    fn shell_admission(&mut self, snapshot: Option<MemorySnapshot>) -> io::Result<()> {
        self.check_scope_authority()?;
        if self.state == RegistryState::Stopped
            && let Some(snapshot) = snapshot
        {
            self.resume_after_memory_emergency(snapshot);
        }
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        if snapshot.is_some_and(MemorySnapshot::emergency) {
            return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
        }
        Ok(())
    }

    pub fn shell_open(
        &mut self,
        request: &ShellRequest<'_>,
        cancellation: Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<ShellInfo> {
        let startup = cancellation.clone();
        self.shell_open_with_deadline(request, cancellation, &startup, snapshot)
    }

    pub(crate) fn shell_open_with_deadline(
        &mut self,
        request: &ShellRequest<'_>,
        cancellation: Cancellation,
        startup: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<ShellInfo> {
        startup.check()?;
        self.shell_admission(snapshot)?;
        self.shells.open(
            &self.roots,
            request,
            cancellation,
            startup,
            self.scopes.as_ref(),
        )
    }

    pub fn shell_info(&self, key: &str) -> io::Result<ShellInfo> {
        self.shells.info(key)
    }

    pub fn shell_read(&self, key: &str, lines: usize) -> io::Result<ShellRead> {
        self.shells.history(key, lines)
    }

    pub fn shell_send(
        &mut self,
        key: &str,
        bytes: &[u8],
        submit: bool,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<()> {
        self.shell_admission(snapshot)?;
        self.shells.input(key, bytes, submit, cancellation)
    }

    pub fn shell_interrupt(&mut self, key: &str, cancellation: &Cancellation) -> io::Result<()> {
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        self.shells.input(key, &[3], false, cancellation)
    }

    pub(crate) fn validate_shell_attachment(
        &self,
        stream: &str,
        generation: u64,
    ) -> io::Result<()> {
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        self.shells.validate_attachment(stream, generation)
    }

    pub fn shell_attach(
        &mut self,
        key: &str,
        stream: &str,
        generation: u64,
        cols: u32,
        rows: u32,
        cancellation: &Cancellation,
    ) -> io::Result<StreamChunk> {
        cancellation.check()?;
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        self.shells.attach(key, stream, generation, cols, rows)
    }

    pub fn shell_stream_read(&mut self, stream: &str, generation: u64) -> io::Result<StreamChunk> {
        self.shells.read_stream(stream, generation)
    }

    pub fn shell_stream_input(
        &mut self,
        stream: &str,
        generation: u64,
        encoded: &str,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<()> {
        self.shell_admission(snapshot)?;
        self.shells
            .stream_input(stream, generation, encoded, cancellation)
    }

    pub fn shell_stream_resize(
        &self,
        stream: &str,
        generation: u64,
        cols: u32,
        rows: u32,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        cancellation.check()?;
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        self.shells.resize(stream, generation, cols, rows)
    }

    pub fn shell_detach(&mut self, stream: &str, generation: u64) -> io::Result<()> {
        self.shells.detach(stream, generation)
    }

    pub fn shell_detach_generation(&mut self, generation: u64) {
        self.shells.detach_generation(generation);
    }

    pub fn shell_next_event(
        &mut self,
        stream: &str,
        generation: u64,
    ) -> io::Result<Option<StreamEvent>> {
        self.shells.next_event(stream, generation)
    }

    fn tick_tmux(&mut self) -> io::Result<()> {
        if let Some(tmux) = self.tmux.as_mut()
            && tmux.tick()?
        {
            self.tmux.take();
        }
        Ok(())
    }

    pub fn tmux_start(
        &mut self,
        session: &str,
        allow_shell: bool,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<()> {
        self.shell_admission(snapshot)?;
        if !allow_shell {
            return Err(io::Error::other("WORKER_SHELL_DISABLED"));
        }
        if self.tmux.is_some() {
            return Err(io::Error::other("TMUX_ALREADY_OWNED"));
        }
        self.tmux = Some(PrivateTmux::start_scoped(
            session,
            cancellation,
            self.scopes.as_ref(),
        )?);
        Ok(())
    }

    pub(crate) fn require_tmux_session(&mut self, session: &str) -> io::Result<()> {
        if self.tmux_mut()?.session() != session {
            return Err(io::Error::other("TMUX_SESSION_NOT_FOUND"));
        }
        Ok(())
    }

    fn tmux_mut(&mut self) -> io::Result<&mut PrivateTmux> {
        if self.state != RegistryState::Ready {
            return Err(io::Error::other("WORKER_SHUTTING_DOWN"));
        }
        self.tmux
            .as_mut()
            .ok_or_else(|| io::Error::other("TMUX_SESSION_NOT_FOUND"))
    }

    pub fn tmux_inspect(&mut self, cancellation: &Cancellation) -> io::Result<Inspection> {
        self.tmux_mut()?.inspect(cancellation)
    }

    pub fn tmux_send(
        &mut self,
        text: &[u8],
        submit: bool,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<TmuxAction> {
        self.shell_admission(snapshot)?;
        self.tmux_mut()?.send(text, submit, cancellation)
    }

    pub fn tmux_read(&mut self, lines: usize, cancellation: &Cancellation) -> io::Result<TmuxRead> {
        self.tmux_mut()?.read(lines, cancellation)
    }

    pub fn tmux_interrupt(&mut self, cancellation: &Cancellation) -> io::Result<TmuxAction> {
        self.tmux_mut()?.interrupt(cancellation)
    }

    pub fn roots(&self) -> &Roots {
        &self.roots
    }
}

impl Drop for Workloads {
    fn drop(&mut self) {
        self.diagnostics.shutdown_all();
        // Best effort on owner destruction; the normal lifecycle must call
        // begin_cleanup and tick, and retain a quarantined owner on failure.
        let default_deadline = Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS);
        let deadline = self
            .cleanup_deadline
            .map_or(default_deadline, |previous| previous.min(default_deadline));
        let _ = self.shells.cleanup();
        if let Some(tmux) = self.tmux.as_mut() {
            let _ = tmux.begin_cleanup();
        }
        for record in self.records.values_mut() {
            if record.process.pid().is_some() {
                let _ = record.process.begin_cleanup();
            }
        }
        while self.active_count() != 0 && Instant::now() < deadline {
            let _ = self.shells.tick();
            let _ = self.tick_tmux();
            for record in self.records.values_mut() {
                if record.process.pid().is_some() {
                    let _ = record.process.poll();
                }
            }
            if self.active_count() != 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

// Go syscall.Signal.String uses these Linux names for the common signals.
fn signal_name(signal: i32) -> String {
    match signal {
        libc::SIGHUP => "hangup".into(),
        libc::SIGINT => "interrupt".into(),
        libc::SIGQUIT => "quit".into(),
        libc::SIGILL => "illegal instruction".into(),
        libc::SIGTRAP => "trace/breakpoint trap".into(),
        libc::SIGABRT => "aborted".into(),
        libc::SIGBUS => "bus error".into(),
        libc::SIGFPE => "floating point exception".into(),
        libc::SIGKILL => "killed".into(),
        libc::SIGUSR1 => "user defined signal 1".into(),
        libc::SIGSEGV => "segmentation fault".into(),
        libc::SIGUSR2 => "user defined signal 2".into(),
        libc::SIGPIPE => "broken pipe".into(),
        libc::SIGALRM => "alarm clock".into(),
        libc::SIGTERM => "terminated".into(),
        _ => format!("signal {signal}"),
    }
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "PROCESS_NOT_FOUND")
}

pub(crate) fn timestamp() -> io::Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let seconds = now.as_secs().try_into().map_err(io::Error::other)?;
    let mut calendar = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: input and output are valid for reentrant UTC conversion.
    if unsafe { libc::gmtime_r(&seconds, calendar.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful gmtime_r initialized calendar.
    let calendar = unsafe { calendar.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        calendar.tm_year + 1900,
        calendar.tm_mon + 1,
        calendar.tm_mday,
        calendar.tm_hour,
        calendar.tm_min,
        calendar.tm_sec,
        now.subsec_nanos()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt, path::Path};

    #[test]
    fn shared_deadline_cannot_extend_or_accept_late_drain() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!(
                "worker-rust-shared-deadline-{}",
                std::process::id()
            ));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("fixture");
        {
            let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
            let logs = LogDirectory::open(&directory).expect("logs");
            let mut registry = Workloads::new(roots, logs);
            let deadline = Instant::now() - Duration::from_millis(1);
            registry
                .begin_cleanup_by(CleanupReason::TemporaryDisabled, deadline)
                .expect("cleanup");
            registry
                .begin_cleanup_by(
                    CleanupReason::AuthorityRevoked,
                    Instant::now() + Duration::from_secs(10),
                )
                .expect("supersede");
            assert_eq!(registry.cleanup_deadline, Some(deadline));
            assert_eq!(
                registry.cleanup_reason(),
                Some(CleanupReason::AuthorityRevoked)
            );
            assert_eq!(
                registry.tick(0, None).expect_err("late drain").to_string(),
                "WORKER_CLEANUP_FAILED"
            );
            assert_eq!(registry.state(), RegistryState::Quarantined);
            assert_eq!(registry.accounting().active(), 0);
        }
        std::fs::remove_dir(directory).expect("fixture cleanup");
    }

    #[test]
    fn expired_incomplete_cleanup_quarantines_owner() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!("worker-rust-deadline-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("fixture");
        {
            let roots = Roots::open(std::slice::from_ref(&directory), &directory).expect("roots");
            let logs = LogDirectory::open(&directory).expect("logs");
            let mut registry = Workloads::new(roots, logs);
            let request = StartRequest {
                command: "sleep 2",
                cwd: Path::new("."),
                allow_shell: true,
                run_as: None,
                output_bytes: 16,
                timeout: Duration::from_secs(3),
            };
            let started = registry
                .start(
                    WorkloadKind::Managed,
                    &request,
                    Cancellation::default(),
                    None,
                )
                .expect("start");
            // Inject an expired deadline with an outstanding owned child.
            registry
                .records
                .get_mut(&started.process_id)
                .expect("record")
                .cleanup_deadline = Some(Instant::now() - Duration::from_millis(1));
            assert_eq!(
                registry.tick(0, None).expect_err("deadline").to_string(),
                "WORKER_CLEANUP_FAILED"
            );
            assert_eq!(registry.state(), RegistryState::Quarantined);
            assert!(
                registry
                    .start(
                        WorkloadKind::Managed,
                        &request,
                        Cancellation::default(),
                        None
                    )
                    .is_err()
            );
            assert!(!registry.resume_after_memory_emergency(MemorySnapshot {
                total_bytes: 100,
                available_bytes: 100
            }));
        }
        std::fs::remove_dir(directory).expect("fixture cleanup");
    }
}
