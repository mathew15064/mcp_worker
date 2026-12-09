//! Private enrollment validation and synthetic fixture ownership.
//! Native reads require an explicit caller-selected directory; no home discovery,
//! daemon startup or receipt acceptance. The native owner creates only a lock file.
use crate::{
    agent::SyntheticSupervisor,
    auth::Identity,
    config::{Config, State},
    containment::DrainEvidence,
    dispatch::Policy,
    files::{Root, Roots},
    isolated::IsolatedSupervisor,
    lifecycle::{Connection, DISABLE_CLEANUP_TIMEOUT_MS, Disconnect, Phase},
    process_log::LogDirectory,
    resource::Cancellation,
    runtime::{LocalRuntime, RuntimeState},
    workload::{CleanupReason, Workloads},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{DirBuilder, File},
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const STATE_LIMIT: usize = 128 * 1024;
pub const CONFIG_NAME: &str = "synthetic-config.json";
pub const STATE_NAME: &str = "synthetic-state.json";
pub(crate) const RECEIPT_NAME: &str = "synthetic-connection-receipt.json";

pub struct FixtureHome {
    path: PathBuf,
    root: Root,
    identity: (u64, u64),
}

pub struct LoadedState {
    config: Config,
    worker_id: String,
    config_hash: String,
    public_key_hash: String,
    home_identity: (u64, u64),
}

impl LoadedState {
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }
    pub(crate) fn public_key_hash(&self) -> &str {
        &self.public_key_hash
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.home_identity == other.home_identity
            && self.worker_id == other.worker_id
            && self.config_hash == other.config_hash
            && self.public_key_hash == other.public_key_hash
    }

    pub fn config_hash(&self) -> &str {
        &self.config_hash
    }
}

/// Validated Go-compatible enrollment, not evidence of daemon ownership or
/// an authenticated connection. No private key bytes are exposed.
pub struct NativeEnrollment {
    snapshot: LoadedState,
    identity: Identity,
    config_digest: ring::digest::Digest,
    state_digest: ring::digest::Digest,
}

impl NativeEnrollment {
    pub fn snapshot(&self) -> &LoadedState {
        &self.snapshot
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }
}

/// Load only an explicit private directory owned by the effective OS user.
/// This is a read-only primitive: the caller must establish lifecycle ownership
/// separately. It never searches HOME, creates files or accepts a receipt.
pub fn load_native_enrollment(path: &Path) -> io::Result<NativeEnrollment> {
    let root = Root::open(path)?;
    let info = root.directory(Path::new("."))?.metadata()?;
    let home_identity = (info.dev(), info.ino());
    read_enrollment(&root, path, home_identity, "config.json", "state.json")
}

/// Native startup ownership and enrollment snapshot. No transport or receipt
/// authority is created by this type. Retain it through eventual workload cleanup.
pub struct NativeLifecycle {
    root: Root,
    path: PathBuf,
    home_identity: (u64, u64),
    owner: Option<File>,
    enrollment: NativeEnrollment,
    connection: Connection,
    workloads: Option<IsolatedSupervisor>,
    runtime: Option<LocalRuntime>,
    native_receipt: Option<Vec<u8>>,
    native_receipt_enabled: bool,
    started: Instant,
    cleanup_deadline: Option<Instant>,
    install_trial: Option<String>,
    install_receipt: Option<crate::receipt::ReceiptFields>,
    go_compatible: bool,
}

impl NativeLifecycle {
    /// Acquire the same lock inode as Go before reading enrollment state.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        let root = Root::open(path)?;
        let info = root.directory(Path::new("."))?.metadata()?;
        let home_identity = (info.dev(), info.ino());
        check_private_home(&root, path, home_identity)?;
        let owner = root.lock_worker_owner(true)?;
        let enrollment = read_enrollment(&root, path, home_identity, "config.json", "state.json")?;
        root.check_worker_owner(&owner)?;
        let connection = Connection::new(enrollment.snapshot.worker_id().into())
            .ok_or_else(|| invalid("WORKER_IDENTITY_INVALID"))?;
        Ok(Self {
            root,
            path: path.to_owned(),
            home_identity,
            owner: Some(owner),
            enrollment,
            connection,
            workloads: None,
            runtime: None,
            native_receipt: None,
            native_receipt_enabled: false,
            started: Instant::now(),
            cleanup_deadline: None,
            install_trial: None,
            install_receipt: None,
            go_compatible: false,
        })
    }

    pub(crate) fn maintenance_root(&self) -> &Root {
        &self.root
    }

    pub(crate) fn initialize_dev_installation(
        &mut self,
        require_installed: bool,
    ) -> io::Result<()> {
        self.revalidate()?;
        self.install_trial = crate::native_install::startup(&self.path, self, require_installed)?;
        Ok(())
    }

    /// Select the separate owner-managed compatibility channel only after
    /// release and enrollment verification. Existing native slots cannot
    /// be adopted by this entrypoint.
    pub(crate) fn initialize_go_compatible(
        &mut self,
        release: &crate::go_compat::VerifiedRelease,
    ) -> io::Result<()> {
        self.revalidate()?;
        crate::native_install::require_no_dev_installation(&self.root)?;
        release.bind(self.snapshot())?;
        // Preserve the existing Go CLI's service/PID observation contract.
        // The shared owner lock is held before publishing this record.
        match self.root.read_private("worker.pid", 64) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.root.write(
            Path::new("worker.pid"),
            format!("{}\n", std::process::id()).as_bytes(),
            false,
            &Cancellation::default(),
        )?;
        self.go_compatible = true;
        Ok(())
    }

    pub(crate) fn finish_dev_trial(&mut self) -> io::Result<()> {
        if let (Some(trial), Some(receipt)) =
            (self.install_trial.as_deref(), self.install_receipt.take())
        {
            if self.phase() != Phase::Stopped
                || self.runtime.is_some()
                || self.workloads.is_some()
                || self.native_receipt_enabled
            {
                return Err(invalid("WORKER_DEV_CLEAN_STOP_REQUIRED"));
            }
            self.check_current()?;
            crate::containment::DelegatedScopes::current(self.connection.generation())?;
            crate::native_install::record_ack(self, trial, receipt)?;
        }
        Ok(())
    }

    pub fn phase(&self) -> Phase {
        self.connection.phase()
    }

    pub fn snapshot(&self) -> &LoadedState {
        &self.enrollment.snapshot
    }

    /// Validate pinned ownership and enrollment before the first protocol attempt.
    /// Failure closes admission; this does not open a socket or create a receipt.
    pub fn begin_attempt(&mut self) -> io::Result<u64> {
        self.revalidate()?;
        self.connection
            .begin_attempt()
            .ok_or_else(|| invalid("WORKER_CONNECTION_NOT_READY"))
    }

    // Called only by the native transport after acquiring the owner lock.
    pub(crate) fn start_native_receipts(&mut self) -> io::Result<()> {
        self.revalidate()?;
        self.root.remove_private("connection-receipt.json", 4096)?;
        self.native_receipt_enabled = true;
        self.install_receipt = None;
        Ok(())
    }

    pub(crate) fn signed_headers(
        &self,
        timestamp_ms: u64,
    ) -> io::Result<std::collections::BTreeMap<&'static str, String>> {
        self.enrollment
            .identity
            .connection_headers(timestamp_ms)
            .map_err(|_| invalid("WORKER_AUTH_INVALID"))
    }

    pub(crate) fn upgraded(&mut self, generation: u64) -> io::Result<()> {
        self.revalidate()?;
        if !self.connection.upgraded(generation) {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(())
    }

    pub(crate) fn heartbeat_due(&mut self, generation: u64, now_ms: u64) -> bool {
        self.connection.heartbeat_due(generation, now_ms)
    }

    pub(crate) fn connected(&mut self, generation: u64, worker_id: &str) -> io::Result<()> {
        self.revalidate()?;
        if !self.connection.connected(generation, worker_id) {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        Ok(())
    }

    pub(crate) fn acknowledge(&mut self, generation: u64, server_time: &str) -> io::Result<()> {
        self.revalidate()?;
        if !self.native_receipt_enabled || !self.connection.heartbeat_ack(generation, server_time) {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let fields = crate::receipt::ReceiptFields {
            pid: std::process::id(),
            worker_id: self.snapshot().worker_id().to_owned(),
            config_sha256: self.snapshot().config_hash().to_owned(),
            received_at: crate::workload::timestamp()?,
            server_time: server_time.to_owned(),
        };
        let mut bytes =
            serde_json::to_vec_pretty(&fields).map_err(|_| invalid("WORKER_RECEIPT_INVALID"))?;
        bytes.push(b'\n');
        if !self.connection.consume_receipt_ack(server_time) {
            return Err(invalid("WORKER_RECEIPT_ACK_CONSUMED"));
        }
        match self.root.read_private("connection-receipt.json", 4096) {
            Ok(current) if self.native_receipt.as_deref() == Some(current.as_slice()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::NotFound && self.native_receipt.is_none() => {}
            _ => return Err(invalid("WORKER_RECEIPT_CHANGED")),
        }
        self.root.write(
            Path::new("connection-receipt.json"),
            &bytes,
            false,
            &Cancellation::default(),
        )?;
        self.native_receipt = Some(bytes);
        if self.install_trial.is_some() {
            self.install_receipt = Some(fields);
        }
        Ok(())
    }

    pub(crate) fn start_confirmed_runtime(
        &mut self,
        workloads: Workloads,
        grants: impl IntoIterator<Item = crate::dispatch::Operation>,
    ) -> io::Result<()> {
        self.revalidate()?;
        self.check_native_receipt()?;
        if self.phase() != Phase::Confirmed
            || self.workloads.is_some()
            || self.runtime.is_some()
            || workloads.accounting() != crate::containment::OwnedWorkloads::default()
        {
            return Err(invalid("WORKER_CONNECTION_UNCONFIRMED"));
        }
        let config = self.snapshot().config();
        let roots = config.allowed_roots.as_deref().unwrap_or_default();
        let matches = if self.go_compatible {
            workloads.roots().matches_go_config(roots, &self.path)
        } else {
            workloads.roots().matches_fixture_config(roots, &self.path)
        };
        if !matches {
            return Err(invalid("WORKER_PATH_DENIED"));
        }
        let policy = Policy::new(grants, config.allow_shell, config.max_job_ms());
        self.runtime = Some(LocalRuntime::new(SyntheticSupervisor::from_connection(
            workloads,
            policy,
            &self.connection,
        ))?);
        Ok(())
    }

    fn check_native_receipt(&self) -> io::Result<()> {
        let receipt = self.root.read_private("connection-receipt.json", 4096)?;
        if self.native_receipt.as_deref() != Some(receipt.as_slice()) {
            return Err(invalid("WORKER_RECEIPT_CHANGED"));
        }
        Ok(())
    }

    pub(crate) fn native_offer(&mut self, generation: u64, frame: Vec<u8>) -> io::Result<()> {
        self.revalidate()?;
        self.check_native_receipt()?;
        self.runtime
            .as_mut()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?
            .offer(generation, frame)
            .map_err(|error| invalid(error.code()))
    }

    pub(crate) fn native_drive(&mut self) -> io::Result<()> {
        self.revalidate()?;
        self.check_native_receipt()?;
        let runtime = self
            .runtime
            .as_mut()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        if runtime.run_for(Duration::ZERO, || crate::resource::memory_snapshot().ok())?
            != RuntimeState::Running
            && !runtime.memory_emergency_pending()
        {
            return Err(invalid("WORKER_SHUTTING_DOWN"));
        }
        Ok(())
    }

    pub(crate) fn native_wait(&self) -> (Duration, Option<std::sync::Arc<tokio::sync::Notify>>) {
        self.runtime
            .as_ref()
            .map_or((Duration::from_millis(20), None), LocalRuntime::native_wait)
    }

    pub(crate) fn native_memory_pending(&self) -> bool {
        self.runtime
            .as_ref()
            .is_some_and(LocalRuntime::memory_emergency_pending)
    }

    pub(crate) fn native_tick(&mut self, generation: u64) -> io::Result<Option<(Vec<u8>, bool)>> {
        self.native_drive()?;
        let runtime = self
            .runtime
            .as_mut()
            .ok_or_else(|| invalid("WORKER_CONNECTION_UNCONFIRMED"))?;
        if let Some((snapshot, observed)) = runtime.take_memory_emergency() {
            let alert = self.resource_alert("task_running", snapshot, observed)?;
            let frame = crate::protocol::encode_worker(&alert)
                .map_err(|_| invalid("WORKER_PROTOCOL_INVALID"))?;
            return Ok(Some((frame, true)));
        }
        runtime
            .take_frame(generation)
            .map(|frame| frame.map(|bytes| (bytes, false)))
            .map_err(|error| invalid(error.code()))
    }

    pub(crate) fn resource_alert(
        &self,
        phase: &str,
        snapshot: crate::resource::MemorySnapshot,
        observed: crate::containment::OwnedWorkloads,
    ) -> io::Result<crate::protocol::WorkerMessage> {
        // Counts are the last observed targets of cleanup, not proof of drain.
        // The cleanup gate independently verifies kernel emptiness before retry.
        let stopped = serde_json::json!({
            "workspace_commands": observed.workspace,
            "managed_processes": observed.managed,
            "shell_sessions": observed.pty,
        })
        .as_object()
        .cloned()
        .ok_or_else(|| invalid("WORKER_PROTOCOL_INVALID"))?;
        Ok(crate::protocol::WorkerMessage::ResourceAlert {
            code: "WORKER_MEMORY_EMERGENCY".into(),
            severity: "critical".into(),
            phase: phase.into(),
            worker_id: self.snapshot().worker_id().into(),
            worker_name: self.snapshot().config().worker_name.clone(),
            memory_used_percent: snapshot
                .total_bytes
                .saturating_sub(snapshot.available_bytes) as f64
                * 100.0
                / snapshot.total_bytes as f64,
            memory_total_bytes: snapshot.total_bytes,
            memory_available_bytes: snapshot.available_bytes,
            threshold_percent: crate::resource::MEMORY_THRESHOLD_PERCENT as f64,
            stopped,
            at: crate::workload::timestamp()?,
        })
    }

    /// Offline pre-admission lifecycle test path. Never grants admission.
    pub fn prepare_workloads(&mut self, roots: Roots, logs: LogDirectory) -> io::Result<()> {
        self.prepare_owner(roots, logs, false)
    }

    /// Native startup must have a delegated controller before preparing an
    /// owner. A missing or invalid delegation is terminal, not a fallback.
    pub fn prepare_contained_workloads(
        &mut self,
        roots: Roots,
        logs: LogDirectory,
    ) -> io::Result<()> {
        self.prepare_owner(roots, logs, true)
    }

    fn prepare_owner(
        &mut self,
        roots: Roots,
        logs: LogDirectory,
        contained: bool,
    ) -> io::Result<()> {
        if self.phase() != Phase::Handshake || self.workloads.is_some() {
            return Err(invalid("WORKER_NATIVE_OWNER_NOT_READY"));
        }
        self.revalidate()?;
        let workloads = if contained {
            match Workloads::new_contained(roots, logs, self.connection.generation()) {
                Ok(workloads) => workloads,
                Err(error) => {
                    self.connection.stop();
                    return Err(error);
                }
            }
        } else {
            Workloads::new(roots, logs)
        };
        let supervisor = SyntheticSupervisor::from_connection(
            workloads,
            Policy::new([], false, self.enrollment.snapshot.config().max_job_ms()),
            &self.connection,
        );
        match IsolatedSupervisor::new(supervisor) {
            Ok(owner) => {
                self.workloads = Some(owner);
                Ok(())
            }
            Err(error) => {
                self.connection.stop();
                Err(error)
            }
        }
    }

    /// Close admission before requesting cleanup. Repeated shutdown cannot
    /// extend the original cleanup deadline or revive a quarantined owner.
    pub fn begin_cleanup(&mut self) -> io::Result<()> {
        self.connection.stop();
        self.request_cleanup(CleanupReason::Shutdown)
    }

    pub(crate) fn disconnect_native(&mut self, cause: Disconnect) -> io::Result<()> {
        let generation = self.connection.generation();
        if !matches!(self.phase(), Phase::Cleanup(_))
            && !self.connection.disconnect(generation, cause, 0)
        {
            return Err(invalid("WORKER_NATIVE_LIFECYCLE_CLOSED"));
        }
        if cause == Disconnect::Revoked {
            self.connection.stop();
        }
        let reason = match cause {
            Disconnect::TemporarilyDisabled => CleanupReason::TemporaryDisabled,
            Disconnect::Revoked | Disconnect::IdentityMismatch => CleanupReason::AuthorityRevoked,
            Disconnect::Transient { .. } => CleanupReason::Shutdown,
        };
        self.request_cleanup(reason)
    }

    pub(crate) fn backoff_elapsed(&mut self, elapsed_ms: u64) -> io::Result<()> {
        self.revalidate()?;
        if self.runtime.is_some()
            || self.workloads.is_some()
            || !self
                .connection
                .backoff_elapsed(self.connection.generation(), elapsed_ms)
        {
            return Err(invalid("WORKER_NATIVE_LIFECYCLE_CLOSED"));
        }
        Ok(())
    }

    fn request_cleanup(&mut self, reason: CleanupReason) -> io::Result<()> {
        match self.phase() {
            Phase::Quarantined => return Err(invalid("WORKER_CLEANUP_FAILED")),
            Phase::Stopped => return Ok(()),
            _ => {}
        }
        let deadline = *self.cleanup_deadline.get_or_insert_with(|| {
            Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS)
        });
        let generation = self.connection.generation();
        let mut failure = None;
        if let Some(owner) = self.workloads.as_mut()
            && owner
                .begin_cleanup_by(generation, reason, deadline)
                .is_err()
        {
            failure = Some(invalid("WORKER_CLEANUP_FAILED"));
        }
        if let Some(runtime) = self.runtime.as_mut()
            && runtime
                .begin_cleanup_by(generation, reason, deadline)
                .is_err()
        {
            failure = Some(invalid("WORKER_CLEANUP_FAILED"));
        }
        // Even if cancellation failed, remove the receipt before quarantine.
        if self.native_receipt_enabled {
            self.native_receipt_enabled = false;
            if let Err(error) = self.root.remove_private("connection-receipt.json", 4096) {
                failure.get_or_insert(error);
            }
            self.native_receipt = None;
        }
        if let Some(error) = failure {
            self.quarantine_cleanup();
            return Err(error);
        }
        Ok(())
    }

    /// Drive cleanup without waiting on the owner thread. Native runtime
    /// workloads require kernel scope drain before their direct handles retire.
    pub fn poll_cleanup(&mut self) -> io::Result<Phase> {
        match self.phase() {
            Phase::Stopped | Phase::Quarantined => return Ok(self.phase()),
            Phase::Cleanup(_) => {}
            _ => return Err(invalid("WORKER_CLEANUP_NOT_STARTED")),
        }
        // Also covers state invalidation before workload preparation.
        if self.cleanup_deadline.is_none() {
            self.begin_cleanup()?;
        }
        if self
            .cleanup_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.quarantine_cleanup();
            return Ok(self.phase());
        }
        let generation = self.connection.generation();
        let now_ms = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let drained = if let Some(runtime) = self.runtime.as_mut() {
            match runtime.run_for(Duration::ZERO, || None) {
                Ok(RuntimeState::DirectHandlesJoined) => Ok(true),
                Ok(RuntimeState::Quarantined) => Err(invalid("WORKER_CLEANUP_FAILED")),
                Ok(_) => Ok(false),
                Err(error) => Err(error),
            }
        } else {
            match self.workloads.as_mut() {
                None => Ok(true),
                Some(owner) => poll_native_owner(owner, generation, now_ms),
            }
        };
        match drained {
            Ok(true) => {
                // The Go-compatible backend only promises direct-handle
                // and owned process-group cleanup, never kernel scope drain.
                if self.runtime.is_some()
                    && !self.go_compatible
                    && crate::containment::DelegatedScopes::current(generation).is_err()
                {
                    self.quarantine_cleanup();
                    return Err(invalid("WORKER_SCOPE_DRAIN_UNCONFIRMED"));
                }
                if self
                    .cleanup_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
                {
                    self.quarantine_cleanup();
                } else {
                    // Only release the previous owner after a timely join.
                    self.runtime.take();
                    self.workloads.take();
                    self.cleanup_deadline = None;
                    let mut random = [0u8; 2];
                    let jitter = match SystemRandom::new().fill(&mut random) {
                        Ok(()) => u64::from(u16::from_le_bytes(random)) % 500,
                        Err(_) => {
                            self.quarantine_cleanup();
                            return Err(invalid("WORKER_RANDOM_UNAVAILABLE"));
                        }
                    };
                    self.connection.cleanup_finished(generation, true, jitter);
                }
            }
            Ok(false) => {}
            Err(error) => {
                self.quarantine_cleanup();
                return Err(error);
            }
        }
        Ok(self.phase())
    }

    fn quarantine_cleanup(&mut self) {
        if let Some(owner) = self.workloads.as_mut() {
            owner.mark_quarantine();
        }
        if let Some(runtime) = self.runtime.as_mut() {
            runtime.quarantine();
        }
        self.connection.stop();
        self.connection
            .cleanup_finished(self.connection.generation(), false, 0);
    }

    /// Recheck the native snapshot at a caller boundary. On any error, request
    /// terminal cleanup and retain the owner descriptor until the caller drops it.
    pub fn revalidate(&mut self) -> io::Result<()> {
        if matches!(
            self.connection.phase(),
            Phase::Cleanup(_) | Phase::Stopped | Phase::Quarantined
        ) {
            return Err(invalid("WORKER_NATIVE_LIFECYCLE_CLOSED"));
        }
        let result = self.check_current();
        if result.is_err() {
            let _ = self.begin_cleanup();
        }
        result
    }

    fn check_current(&self) -> io::Result<()> {
        let owner = self
            .owner
            .as_ref()
            .ok_or_else(|| invalid("WORKER_NATIVE_OWNER_MISSING"))?;
        self.root.check_worker_owner(owner)?;
        let (config_bytes, state_bytes) = stable_enrollment_bytes(
            &self.root,
            &self.path,
            self.home_identity,
            "config.json",
            "state.json",
        )?;
        // Same authenticated bytes need no repeated JSON parsing or Ed25519
        // key derivation. Always read both private files twice and check their
        // identity/mode, even when the contents are unchanged.
        let config_digest = ring::digest::digest(&ring::digest::SHA256, &config_bytes);
        let state_digest = ring::digest::digest(&ring::digest::SHA256, &state_bytes);
        if config_digest.as_ref() == self.enrollment.config_digest.as_ref()
            && state_digest.as_ref() == self.enrollment.state_digest.as_ref()
        {
            self.root.check_worker_owner(owner)?;
            return Ok(());
        }
        // Preserve semantic compatibility for a harmless JSON reformat; a
        // changed file still goes through the complete existing validation.
        let current = read_enrollment(
            &self.root,
            &self.path,
            self.home_identity,
            "config.json",
            "state.json",
        )?;
        self.root.check_worker_owner(owner)?;
        if !self.enrollment.snapshot.matches(&current.snapshot) {
            return Err(invalid("WORKER_NATIVE_ENROLLMENT_CHANGED"));
        }
        Ok(())
    }
}

fn poll_native_owner(
    owner: &mut IsolatedSupervisor,
    generation: u64,
    now_ms: u64,
) -> io::Result<bool> {
    if owner.evidence() == DrainEvidence::Pending {
        owner.drive(generation, now_ms, None)?;
    }
    match owner.evidence() {
        DrainEvidence::Pending => Ok(false),
        DrainEvidence::Quarantined => Err(invalid("WORKER_CLEANUP_FAILED")),
        DrainEvidence::DirectHandlesOnly => {
            owner.close_drained()?;
            owner.try_join()
        }
    }
}

impl Drop for NativeLifecycle {
    fn drop(&mut self) {
        if self.go_compatible
            && self
                .owner
                .as_ref()
                .is_some_and(|owner| self.root.check_worker_owner(owner).is_ok())
            && self.root.read_private("worker.pid", 64).is_ok_and(|bytes| {
                bytes.as_slice() == format!("{}\n", std::process::id()).as_bytes()
            })
        {
            let _ = self.root.remove_private("worker.pid", 64);
        }
        if (self.workloads.is_some() || self.runtime.is_some() || self.native_receipt_enabled)
            && self.phase() != Phase::Stopped
        {
            let _ = self.begin_cleanup();
            // Fail closed even if a caller abandons a blocked/quarantined owner.
            // Retain this exact lock descriptor for the rest of the process;
            // releasing it would allow a second owner without proven cleanup.
            // A process crash still releases OS locks; full native containment
            // and a durable restart gate remain separate prerequisites.
            if let Some(owner) = self.owner.take() {
                std::mem::forget(owner);
            }
        }
    }
}

/// Only the narrow conventional unsigned legacy manual layout is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyLayout {
    StateOnly,
    ManualInstallation,
}

/// Read-only observation under the existing Go owner lock. Not authorization
/// to migrate, evidence of host service absence, or a binary trust decision.
#[derive(Debug, PartialEq, Eq)]
pub struct MigrationPreflight {
    pub layout: LegacyLayout,
    pub worker_id: String,
    pub config_sha256: String,
}

/// The caller explicitly chooses the original OS home. Never discover HOME,
/// create a missing lock, read a live service, or write migration files.
/// A stale PID marker is conservatively rejected without signalling any PID.
pub fn preflight_legacy_migration(home: &Path) -> io::Result<MigrationPreflight> {
    Ok(lock_legacy_candidate(home)?.preflight)
}

struct LegacyCandidate {
    base: Root,
    root: Root,
    owner: File,
    base_identity: (u64, u64),
    state_identity: (u64, u64),
    enrollment: NativeEnrollment,
    preflight: MigrationPreflight,
}

fn lock_legacy_candidate(home: &Path) -> io::Result<LegacyCandidate> {
    if home == Path::new("/") || !home.is_absolute() {
        return Err(invalid("WORKER_MIGRATION_UNSAFE"));
    }
    let base = Root::open(home)?;
    let base_info = base.directory(Path::new("."))?.metadata()?;
    let base_identity = (base_info.dev(), base_info.ino());
    check_private_home(&base, home, base_identity)?;
    let state_path = home.join(".worker_mcp");
    let root = Root::open(&state_path)?;
    let info = root.directory(Path::new("."))?.metadata()?;
    let identity = (info.dev(), info.ino());
    check_private_home(&root, &state_path, identity)?;
    // No lock creation: an unowned or unknown legacy layout needs review.
    let owner = root.lock_worker_owner(false)?;
    let layout = check_legacy_layout(home, &base, &root)?;
    let enrollment = read_enrollment(&root, &state_path, identity, "config.json", "state.json")?;
    for allowed_root in enrollment.snapshot.config().allowed_roots.iter().flatten() {
        if allowed_root.is_empty()
            || allowed_root.contains(',')
            || allowed_root.trim() != allowed_root
        {
            return Err(invalid("WORKER_MIGRATION_ROOT_REVIEW_REQUIRED"));
        }
        // Require a real absolute symlink-free directory without normalizing it.
        Root::open(Path::new(allowed_root))?;
    }
    if check_legacy_layout(home, &base, &root)? != layout {
        return Err(invalid("WORKER_MIGRATION_LAYOUT_CHANGED"));
    }
    check_private_home(&base, home, base_identity)?;
    check_private_home(&root, &state_path, identity)?;
    root.check_worker_owner(&owner)?;
    let preflight = MigrationPreflight {
        layout,
        worker_id: enrollment.snapshot.worker_id().to_owned(),
        config_sha256: enrollment.snapshot.config_hash().to_owned(),
    };
    Ok(LegacyCandidate {
        base,
        root,
        owner,
        base_identity,
        state_identity: identity,
        enrollment,
        preflight,
    })
}

/// State-only DEV migration. The caller must have stopped the old owner and
/// selected an isolated private home. No system installation or trust changes.
/// Keep the same lock inode across a no-replace rename and durable parent sync.
pub fn migrate_dev_state(
    home: &Path,
    worker_id: &str,
    config_sha256: &str,
) -> io::Result<MigrationPreflight> {
    crate::containment::DelegatedScopes::current(1)?;
    let candidate = lock_legacy_candidate(home)?;
    let config = candidate.enrollment.snapshot.config();
    let source = home.join(".worker_mcp");
    let destination = home.join(".mcp_worker");
    let loopback = config.server_url == "https://127.0.0.1"
        || config.server_url == "https://127.0.0.1/"
        || config.server_url.starts_with("https://127.0.0.1:");
    if candidate.preflight.layout != LegacyLayout::StateOnly
        || candidate.preflight.worker_id != worker_id
        || candidate.preflight.config_sha256 != config_sha256
        || !loopback
        || config.tmux_created_by_worker
        || !config.tmux_session.is_empty()
        || candidate
            .root
            .inspect_entry(Path::new("connection-receipt.json"))?
            .is_some()
        || config.allowed_roots.as_ref().is_none_or(|roots| {
            roots.is_empty()
                || roots
                    .iter()
                    .any(|path| Path::new(path).starts_with(&source))
        })
    {
        return Err(invalid("WORKER_MIGRATION_REVIEW_REQUIRED"));
    }
    check_private_home(&candidate.base, home, candidate.base_identity)?;
    check_private_home(&candidate.root, &source, candidate.state_identity)?;
    candidate.root.check_worker_owner(&candidate.owner)?;
    if check_legacy_layout(home, &candidate.base, &candidate.root)? != LegacyLayout::StateOnly {
        return Err(invalid("WORKER_MIGRATION_LAYOUT_CHANGED"));
    }
    let directory = candidate.base.directory(Path::new("."))?;
    // SAFETY: both fixed names are relative to the pinned private parent.
    // RENAME_NOREPLACE refuses collisions, including dangling symlinks.
    if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            c".worker_mcp".as_ptr(),
            directory.as_raw_fd(),
            c".mcp_worker".as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // A failure after rename is an uncertain mutation, never retry blindly.
    let validate = || -> io::Result<()> {
        directory.sync_all()?;
        check_private_home(&candidate.base, home, candidate.base_identity)?;
        check_private_home(&candidate.root, &destination, candidate.state_identity)?;
        candidate.root.check_worker_owner(&candidate.owner)?;
        let current = read_enrollment(
            &candidate.root,
            &destination,
            candidate.state_identity,
            "config.json",
            "state.json",
        )?;
        if !candidate.enrollment.snapshot.matches(&current.snapshot)
            || candidate
                .base
                .inspect_entry(Path::new(".worker_mcp"))?
                .is_some()
        {
            return Err(invalid("WORKER_MIGRATION_LAYOUT_CHANGED"));
        }
        Ok(())
    };
    validate().map_err(|_| invalid("WORKER_MIGRATION_OUTCOME_UNKNOWN"))?;
    Ok(candidate.preflight)
}

fn check_legacy_layout(home: &Path, base: &Root, state: &Root) -> io::Result<LegacyLayout> {
    for name in [
        "release-version",
        "release-commit",
        "release-key-sha256",
        "release-manifest-sha256",
        "release-public-key.pem",
        "service-mode",
        "local-dev-install",
        ".personal-update.lock",
    ] {
        if state.inspect_entry(Path::new(name))?.is_some() {
            return Err(invalid("WORKER_MIGRATION_REVIEW_REQUIRED"));
        }
    }
    if state.inspect_entry(Path::new("worker.pid"))?.is_some() {
        return Err(invalid("WORKER_MIGRATION_PID_REVIEW_REQUIRED"));
    }
    for path in [
        ".mcp_worker",
        ".local/share/mcp_worker",
        ".local/bin/mcp_worker",
        ".config/systemd/user/mcp_worker.service",
        ".config/systemd/user/worker_mcp.service",
        ".config/systemd/user/mcp_worker.service.d",
        ".config/systemd/user/worker_mcp.service.d",
    ] {
        if base.inspect_entry(Path::new(path))?.is_some() {
            return Err(invalid("WORKER_MIGRATION_EXISTING_OR_MANAGED"));
        }
    }
    let install = base.inspect_entry(Path::new(".local/share/worker_mcp"))?;
    let alias = base.inspect_entry(Path::new(".local/bin/worker_mcp"))?;
    let install_record = state.inspect_entry(Path::new("install-root"))?;
    let alias_record = state.inspect_entry(Path::new("bin-path"))?;
    let (Some(install), Some(alias), Some(_), Some(_)) = (
        install.as_ref(),
        alias.as_ref(),
        install_record.as_ref(),
        alias_record.as_ref(),
    ) else {
        if install.is_none()
            && alias.is_none()
            && install_record.is_none()
            && alias_record.is_none()
        {
            return Ok(LegacyLayout::StateOnly);
        }
        return Err(invalid("WORKER_MIGRATION_LAYOUT_INCOMPLETE"));
    };
    let install_path = home.join(".local/share/worker_mcp");
    let alias_path = home.join(".local/bin/worker_mcp");
    let executable = install_path.join("current/worker_mcp");
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    for relative in [
        ".local",
        ".local/share",
        ".local/bin",
        ".local/share/worker_mcp/current",
    ] {
        let info = base.directory(Path::new(relative))?.metadata()?;
        if info.uid() != uid || info.mode() & 0o022 != 0 {
            return Err(invalid("WORKER_MIGRATION_UNSAFE"));
        }
    }
    if alias.metadata()?.uid() != uid {
        return Err(invalid("WORKER_MIGRATION_UNSAFE"));
    }
    let info = install.metadata()?;
    if !info.is_dir() || info.uid() != uid || info.mode() & 0o022 != 0 {
        return Err(invalid("WORKER_MIGRATION_UNSAFE"));
    }
    let binary = base
        .inspect_entry(Path::new(".local/share/worker_mcp/current/worker_mcp"))?
        .ok_or_else(|| invalid("WORKER_MIGRATION_LAYOUT_INCOMPLETE"))?;
    let info = binary.metadata()?;
    if !info.is_file()
        || info.uid() != uid
        || info.nlink() != 1
        || info.mode() & 0o7000 != 0
        || info.mode() & 0o100 == 0
        || info.mode() & 0o022 != 0
        || info.len() == 0
    {
        return Err(invalid("WORKER_MIGRATION_UNSAFE"));
    }
    if Root::link_target(alias)? != executable {
        return Err(invalid("WORKER_MIGRATION_ALIAS_INVALID"));
    }
    for (name, expected) in [("install-root", install_path), ("bin-path", alias_path)] {
        let bytes = state.read_private(name, 4096)?;
        let recorded =
            std::str::from_utf8(&bytes).map_err(|_| invalid("WORKER_MIGRATION_RECORD_INVALID"))?;
        if Path::new(recorded.trim()) != expected {
            return Err(invalid("WORKER_MIGRATION_RECORD_INVALID"));
        }
    }
    Ok(LegacyLayout::ManualInstallation)
}

fn check_private_home(root: &Root, path: &Path, home_identity: (u64, u64)) -> io::Result<()> {
    let info = root.directory(Path::new("."))?.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !info.is_dir()
        || info.uid() != uid
        || info.mode() & 0o7777 != 0o700
        || (info.dev(), info.ino()) != home_identity
    {
        return Err(invalid("WORKER_PRIVATE_HOME_INVALID"));
    }
    let named = std::fs::symlink_metadata(path)?;
    if !named.is_dir() || (named.dev(), named.ino()) != home_identity {
        return Err(invalid("WORKER_PRIVATE_HOME_CHANGED"));
    }
    Ok(())
}

type PrivateBytes = zeroize::Zeroizing<Vec<u8>>;

fn stable_enrollment_bytes(
    root: &Root,
    path: &Path,
    home_identity: (u64, u64),
    config_name: &str,
    state_name: &str,
) -> io::Result<(PrivateBytes, PrivateBytes)> {
    check_private_home(root, path, home_identity)?;
    let config = root
        .read_private(config_name, STATE_LIMIT)
        .map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state = root
        .read_private(state_name, STATE_LIMIT)
        .map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    check_private_home(root, path, home_identity)?;
    if *config != *root.read_private(config_name, STATE_LIMIT)?
        || *state != *root.read_private(state_name, STATE_LIMIT)?
    {
        return Err(invalid("WORKER_STATE_CHANGED"));
    }
    check_private_home(root, path, home_identity)?;
    Ok((config, state))
}

fn read_enrollment(
    root: &Root,
    path: &Path,
    home_identity: (u64, u64),
    config_name: &str,
    state_name: &str,
) -> io::Result<NativeEnrollment> {
    check_private_home(root, path, home_identity)?;
    let config_bytes = root
        .read_private(config_name, STATE_LIMIT)
        .map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let config: Config =
        serde_json::from_slice(&config_bytes).map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let state_bytes = root
        .read_private(state_name, STATE_LIMIT)
        .map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    let state: State =
        serde_json::from_slice(&state_bytes).map_err(|_| invalid("WORKER_STATE_INVALID"))?;
    validate_origin(&config.server_url)?;
    validate_origin(&state.server_url)?;
    if config.server_url != state.server_url || config.allow_insecure_http {
        return Err(invalid("WORKER_ENROLLED_ORIGIN_MISMATCH"));
    }
    // Validate the keypair; never expose the private PEM in a returned view.
    let identity = Identity::from_state(&state).map_err(|_| invalid("WORKER_IDENTITY_INVALID"))?;
    if state.name.trim().is_empty() || state.enrolled_at.trim().is_empty() {
        return Err(invalid("WORKER_STATE_INVALID"));
    }
    check_private_home(root, path, home_identity)?;
    // Detect ordinary edits between config and state reads.
    if *config_bytes != *root.read_private(config_name, STATE_LIMIT)?
        || *state_bytes != *root.read_private(state_name, STATE_LIMIT)?
    {
        return Err(invalid("WORKER_STATE_CHANGED"));
    }
    check_private_home(root, path, home_identity)?;
    let config_hash = config
        .fingerprint()
        .map_err(|_| invalid("WORKER_CONFIG_INVALID"))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, state.public_key.as_bytes());
    let public_key_hash = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(NativeEnrollment {
        snapshot: LoadedState {
            config,
            worker_id: state.worker_id.clone(),
            config_hash,
            public_key_hash,
            home_identity,
        },
        identity,
        config_digest: ring::digest::digest(&ring::digest::SHA256, &config_bytes),
        state_digest: ring::digest::digest(&ring::digest::SHA256, &state_bytes),
    })
}

fn invalid(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, code)
}

impl FixtureHome {
    /// Create a new private directory, never adopt an existing directory.
    pub fn create() -> io::Result<Self> {
        let base = std::env::temp_dir().canonicalize()?;
        let mut random = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random unavailable"))?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = base.join(format!("brw-state-fixture-{suffix}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        let root = Root::open(&path)?;
        let info = root.directory(Path::new("."))?.metadata()?;
        let home = Self {
            path,
            root,
            identity: (info.dev(), info.ino()),
        };
        home.check()?;
        Ok(home)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        check_private_home(&self.root, &self.path, self.identity)
    }

    pub(crate) fn root(&self) -> &Root {
        &self.root
    }

    /// Nonblocking exclusive lock on this fixture directory inode.
    /// No lockfile is created and no existing live Worker home is opened.
    pub(crate) fn acquire_owner(&self) -> io::Result<File> {
        self.check()?;
        let directory = self.root.directory(Path::new("."))?;
        // SAFETY: valid owned descriptor; flock does not change ownership or mode.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(invalid("WORKER_FIXTURE_OWNER_BUSY"));
        }
        self.check()?;
        Ok(directory)
    }

    /// Only synthetic named files under this freshly created fixture are read.
    pub fn load(&self) -> io::Result<LoadedState> {
        self.check()?;
        let enrollment = read_enrollment(
            &self.root,
            &self.path,
            self.identity,
            CONFIG_NAME,
            STATE_NAME,
        )?;
        Ok(enrollment.snapshot)
    }

    pub(crate) fn read_receipt(&self) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.check()?;
        self.root.read_private(RECEIPT_NAME, 4096)
    }

    pub(crate) fn write_receipt(
        &self,
        bytes: &[u8],
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        self.check()?;
        // Refuse an existing non-private target instead of repairing its mode.
        match self.root.read_private(RECEIPT_NAME, 4096) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if bytes.len() > 4096 {
            return Err(invalid("WORKER_RECEIPT_INVALID"));
        }
        self.root
            .write(Path::new(RECEIPT_NAME), bytes, false, cancellation)
    }

    /// Explicit invalidation of the fixture receipt only. Never touches Go names.
    pub fn invalidate_synthetic_receipt(&self) -> io::Result<()> {
        self.check()?;
        self.root.remove_private(RECEIPT_NAME, 4096)
    }
}

impl Drop for FixtureHome {
    fn drop(&mut self) {
        // Only remove our exact named fixture files in the originally created directory.
        // No recursive deletion of unknown paths or cleanup of a replacement directory.
        if self.check().is_ok() {
            for name in [CONFIG_NAME, STATE_NAME, RECEIPT_NAME] {
                let _ = std::fs::remove_file(self.path.join(name));
            }
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// Deliberately strict ASCII HTTPS origin subset, not a general URL parser.
/// No network resolution, userinfo, path, query, fragment, or normalization.
pub fn validate_origin(value: &str) -> io::Result<()> {
    let denied = || invalid("WORKER_SERVER_URL_INVALID");
    let authority = value.strip_prefix("https://").ok_or_else(denied)?;
    if authority.is_empty() || authority.len() > 300 || !authority.is_ascii() {
        return Err(denied());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or_else(denied)?;
        host.parse::<Ipv6Addr>().map_err(|_| denied())?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(denied)?)
        };
        (host, port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() || host.len() > 253 {
            return Err(denied());
        }
        if host.parse::<Ipv4Addr>().is_err() {
            // Reject alternate all-numeric IP spellings and ambiguous numeric TLDs.
            let last = host.rsplit('.').next().ok_or_else(denied)?;
            if !last.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                return Err(denied());
            }
            for label in host.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err(denied());
                }
            }
        }
        (host, port)
    };
    if host.is_empty() {
        return Err(denied());
    }
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|port| *port != 0).is_none())
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    #[test]
    fn fixture_owner_lock_is_exclusive_until_descriptor_release() {
        let home = FixtureHome::create().expect("fixture");
        let owner = home.acquire_owner().expect("owner");
        assert_eq!(
            home.acquire_owner().expect_err("already owned").to_string(),
            "WORKER_FIXTURE_OWNER_BUSY"
        );
        drop(owner);
        assert!(home.acquire_owner().is_ok());
    }
}
