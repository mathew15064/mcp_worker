//! Local DEV process-group execution. No service, privilege or network operations.
//! Process groups are not a sandbox; descendants which leave the group are not contained.
use std::{
    fs::File,
    io::{self, PipeReader, Read},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::{
    containment::{DelegatedScopes, WorkloadScope},
    files::Root,
    resource::{Cancellation, JobLimit, JobPermit, MemorySnapshot, blocks_start},
};

pub use crate::protocol::{MAX_COMMAND_BYTES, MAX_STREAM_BYTES};

#[derive(Serialize, Debug)]
pub struct ExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

struct Output {
    bytes: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl Output {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            truncated: false,
        }
    }

    // Bound work per tick even if a child continuously writes.
    fn drain(
        &mut self,
        pipe: &mut impl Read,
        mut log: Option<&mut crate::process_log::ProcessLog>,
    ) -> io::Result<()> {
        let mut buffer = [0_u8; 8192];
        for _ in 0..8 {
            match pipe.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(count) => {
                    if let Some(log) = log.as_deref_mut() {
                        log.append(&buffer[..count])?;
                    }
                    let keep = count.min(self.limit.saturating_sub(self.bytes.len()));
                    self.bytes.extend_from_slice(&buffer[..keep]);
                    self.truncated |= keep < count;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

pub(crate) fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: descriptor is owned by the pipe and remains valid.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: only updates file status flags on the pipe.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// This executor is the sole reaper. Check ownership again before signaling.
pub(crate) fn child_exited(child: &Child) -> io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    loop {
        // SAFETY: WNOWAIT preserves the owned child's PID until finish.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if waited == 0 {
            // SAFETY: waitid initialized the zeroed output; zero PID means no event.
            return Ok(unsafe { info.assume_init().si_pid() } != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub struct StartRequest<'a> {
    pub command: &'a str,
    pub cwd: &'a Path,
    pub allow_shell: bool,
    pub run_as: Option<&'a str>,
    pub output_bytes: usize,
    pub timeout: Duration,
}

pub struct ManagedProcess {
    child: Option<Child>,
    scope: Option<WorkloadScope>,
    stdout: Output,
    stderr: Output,
    started: Instant,
    result: Option<ExecutionResult>,
    running_permit: Option<JobPermit>,
    last_sample: Instant,
    stdout_pipe: Option<PipeReader>,
    stderr_pipe: Option<PipeReader>,
    log: Option<crate::process_log::ProcessLog>,
    cleanup_started: bool,
    cleanup_failed: bool,
    signal: Option<i32>,
}

impl ManagedProcess {
    pub(crate) fn start(
        root: &Root,
        request: &StartRequest<'_>,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
        log: Option<crate::process_log::ProcessLog>,
        scopes: Option<&DelegatedScopes>,
    ) -> io::Result<Self> {
        cancellation.check()?;
        if request.run_as.is_some_and(|value| !value.is_empty()) {
            return Err(invalid("WORKER_RUN_AS_UNSUPPORTED"));
        }
        if !request.allow_shell {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WORKER_SHELL_DISABLED",
            ));
        }
        if request.command.trim().is_empty()
            || request.command.len() > MAX_COMMAND_BYTES
            || request.command.contains('\0')
        {
            return Err(invalid("INVALID_COMMAND"));
        }
        if blocks_start("process.start", snapshot) {
            return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
        }
        let directory: File = root.directory(request.cwd)?;
        let mut command = Command::new("/bin/sh");
        let (stdout_pipe, stdout_writer) = std::io::pipe()?;
        nonblocking(&stdout_pipe)?;
        let stderr_pipe = if log.is_some() {
            command.stderr(Stdio::from(stdout_writer.try_clone()?));
            None
        } else {
            let (reader, writer) = std::io::pipe()?;
            nonblocking(&reader)?;
            command.stderr(Stdio::from(writer));
            Some(reader)
        };
        command
            .arg("-c")
            .arg(request.command)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_writer))
            .process_group(0);
        if let Some(path_env) = enriched_shell_path() {
            command.env("PATH", path_env);
        }
        // SAFETY: child hook performs only async-signal-safe fchdir and errno handling.
        // The owned descriptor stays alive in the closure through fork/exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fchdir(directory.as_raw_fd()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let scope = scopes.map(DelegatedScopes::create).transpose()?;
        if let Some(scope) = scope.as_ref() {
            scope.attach(&mut command)?;
        }
        cancellation.check()?;
        let started = Instant::now();
        let child = command.spawn()?;
        let limit = if log.is_some() {
            0
        } else {
            request.output_bytes.clamp(1, MAX_STREAM_BYTES)
        };
        Ok(Self {
            child: Some(child),
            scope,
            stdout: Output::new(limit),
            stderr: Output::new(limit),
            started,
            result: None,
            running_permit: None,
            last_sample: started,
            stdout_pipe: Some(stdout_pipe),
            stderr_pipe,
            log,
            cleanup_started: false,
            cleanup_failed: false,
            signal: None,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn result(&self) -> Option<&ExecutionResult> {
        self.result.as_ref()
    }

    // Read only retained output. Caller must poll to drain pipes.
    pub fn logs(&self) -> (&[u8], &[u8]) {
        (&self.stdout.bytes, &self.stderr.bytes)
    }

    pub(crate) fn log(&self) -> Option<&crate::process_log::ProcessLog> {
        self.log.as_ref()
    }

    pub(crate) fn remove_log(&mut self) -> io::Result<()> {
        self.log
            .as_mut()
            .ok_or_else(|| io::Error::other("missing process log"))?
            .remove()
    }

    pub(crate) fn signal(&self) -> Option<i32> {
        self.signal
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub(crate) fn take_result(&mut self) -> Option<ExecutionResult> {
        self.result.take()
    }

    fn drain_output(&mut self) -> io::Result<()> {
        if let Some(pipe) = self.stdout_pipe.as_mut() {
            self.stdout.drain(pipe, self.log.as_mut())?;
        }
        if let Some(pipe) = self.stderr_pipe.as_mut() {
            self.stderr.drain(pipe, None)?;
        }
        Ok(())
    }

    /// Signal the owned group once; leave the leader unreaped until confirmed exited.
    pub(crate) fn begin_cleanup(&mut self) -> io::Result<()> {
        if self.child.is_none() || self.cleanup_started {
            return if self.cleanup_failed {
                Err(io::Error::other("WORKER_CLEANUP_FAILED"))
            } else {
                Ok(())
            };
        }
        self.cleanup_started = true;
        let result = match self.scope.as_mut() {
            Some(scope) => scope.kill(),
            None => self.signal_group(libc::SIGKILL),
        };
        self.cleanup_failed = result.is_err();
        result
    }

    pub(crate) fn signal_group(&self, signal: i32) -> io::Result<()> {
        let Some(child) = self.child.as_ref() else {
            return Ok(());
        };
        child_exited(child)?;
        let pid = child.id() as i32;
        if pid <= 1 {
            return Err(io::Error::other("invalid child PID"));
        }
        // SAFETY: the sole reaper still owns this process-group leader.
        if unsafe { libc::kill(-pid, signal) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Nonblocking progress. Never call wait until waitid confirms exit.
    pub(crate) fn poll(&mut self) -> io::Result<bool> {
        if self.child.is_none() {
            return Ok(true);
        }
        let output_error = self.drain_output().err();
        let child = self
            .child
            .as_ref()
            .ok_or_else(|| io::Error::other("missing child"))?;
        if !child_exited(child)? {
            return match output_error {
                Some(error) => Err(error),
                None => Ok(false),
            };
        }
        self.begin_cleanup()?;
        if let Some(scope) = self.scope.as_mut()
            && !scope.drain()?
        {
            return Ok(false);
        }
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("missing child"))?;
        let status = child.wait()?;
        self.child.take();
        self.running_permit.take();
        self.signal = status.signal();
        let mut output_error = output_error;
        for _ in 0..16 {
            if let Err(error) = self.drain_output() {
                output_error = Some(error);
                break;
            }
        }
        self.stdout_pipe.take();
        self.stderr_pipe.take();
        self.result = Some(ExecutionResult {
            exit_code: status
                .code()
                .unwrap_or(if self.signal.is_some() { -1 } else { 1 }),
            stdout: String::from_utf8_lossy(&self.stdout.bytes).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr.bytes).into_owned(),
            duration_ms: self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            stdout_truncated: self.stdout.truncated,
            stderr_truncated: self.stderr.truncated,
        });
        match output_error {
            Some(error) => Err(error),
            None => Ok(true),
        }
    }

    pub fn poll_guarded(
        &mut self,
        cancellation: &Cancellation,
        mut snapshot: impl FnMut() -> Option<MemorySnapshot>,
    ) -> io::Result<bool> {
        if self.child.is_none() {
            return Ok(true);
        }
        if cancellation.cancelled() {
            self.stop()?;
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "WORKER_JOB_TIMEOUT",
            ));
        }
        if self.last_sample.elapsed() >= Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS) {
            self.last_sample = Instant::now();
            if snapshot().is_some_and(MemorySnapshot::emergency) {
                self.stop()?;
                return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
            }
        }
        self.poll()
    }

    /// Standalone DEV helper; registry uses nonblocking cleanup with one deadline.
    pub fn stop(&mut self) -> io::Result<()> {
        self.begin_cleanup()?;
        let deadline =
            Instant::now() + Duration::from_millis(crate::lifecycle::DISABLE_CLEANUP_TIMEOUT_MS);
        while !self.poll()? {
            if Instant::now() >= deadline {
                self.cleanup_failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WORKER_CLEANUP_FAILED",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

fn enriched_shell_path() -> Option<std::ffi::OsString> {
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut entries: Vec<std::path::PathBuf> = std::env::split_paths(&current).collect();
    let mut extra: Vec<std::path::PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = std::path::PathBuf::from(home);
        for rel in [".cargo/bin", ".local/bin", ".nvm/current/bin", ".bun/bin"] {
            extra.push(home.join(rel));
        }
    }
    extra.push(std::path::PathBuf::from("/usr/local/bin"));
    let mut changed = false;
    for dir in extra {
        if dir.is_dir() && !entries.iter().any(|existing| existing == &dir) {
            entries.push(dir);
            changed = true;
        }
    }
    if changed {
        std::env::join_paths(entries).ok()
    } else {
        None
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        // Best-effort emergency cleanup. Explicit stop/poll reports errors.
        if !self.cleanup_started {
            let _ = self.stop();
        }
    }
}

/// One local executor owns shared admission counters. Construct once per Worker.
pub struct LocalExecutor {
    root: Root,
    jobs: JobLimit,
    running: JobLimit,
}

impl LocalExecutor {
    pub fn new(root: Root) -> Self {
        Self {
            root,
            jobs: JobLimit::default(),
            running: JobLimit::default(),
        }
    }

    pub fn start_managed(
        &self,
        request: &StartRequest<'_>,
        cancellation: &Cancellation,
        snapshot: Option<MemorySnapshot>,
    ) -> io::Result<ManagedProcess> {
        let _job = self
            .jobs
            .acquire()
            .ok_or_else(|| io::Error::other("WORKER_BUSY"))?;
        let running = self
            .running
            .acquire()
            .ok_or_else(|| io::Error::other("WORKER_BUSY"))?;
        let mut process =
            ManagedProcess::start(&self.root, request, cancellation, snapshot, None, None)?;
        process.running_permit = Some(running);
        if cancellation.cancelled() {
            process.stop()?;
            cancellation.check()?;
        }
        Ok(process)
    }

    pub fn workspace_exec(
        &self,
        request: &StartRequest<'_>,
        cancellation: &Cancellation,
        mut snapshot: impl FnMut() -> Option<MemorySnapshot>,
    ) -> io::Result<ExecutionResult> {
        let _job = self
            .jobs
            .acquire()
            .ok_or_else(|| io::Error::other("WORKER_BUSY"))?;
        let mut process =
            ManagedProcess::start(&self.root, request, cancellation, snapshot(), None, None)?;
        let timeout = request
            .timeout
            .clamp(Duration::from_millis(100), Duration::from_secs(300));
        loop {
            if process.started.elapsed() >= timeout {
                process.stop()?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WORKER_JOB_TIMEOUT",
                ));
            }
            if process.poll_guarded(cancellation, &mut snapshot)? {
                return process
                    .result
                    .take()
                    .ok_or_else(|| io::Error::other("missing process result"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
