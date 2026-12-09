//! Observed ownership accounting, not a claim of kernel containment.
//! Scope creation and privilege discovery are deliberately absent.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnedWorkloads {
    pub workspace: usize,
    pub managed: usize,
    pub pty: usize,
    pub tmux: usize,
    pub completed_workspace: usize,
    pub completed_managed: usize,
}

impl OwnedWorkloads {
    pub fn active(self) -> usize {
        self.workspace + self.managed + self.pty + self.tmux
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainEvidence {
    Pending,
    /// All tracked direct handles are reaped. Escaped descendants are unknown.
    DirectHandlesOnly,
    /// Deadline expired, owner panicked, or cleanup failed; terminal state.
    Quarantined,
}

/// Parse the kernel's cgroup v2 populated flag without assuming missing data
/// means empty. Other fields are irrelevant; duplicate populated is invalid.
pub fn cgroup_populated(events: &str) -> std::io::Result<bool> {
    let mut populated = None;
    for line in events.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("populated") {
            continue;
        }
        let value = match (fields.next(), fields.next()) {
            (Some("0"), None) => false,
            (Some("1"), None) => true,
            _ => return Err(std::io::Error::other("WORKER_SCOPE_EVIDENCE_INVALID")),
        };
        if populated.replace(value).is_some() {
            return Err(std::io::Error::other("WORKER_SCOPE_EVIDENCE_INVALID"));
        }
    }
    populated.ok_or_else(|| std::io::Error::other("WORKER_SCOPE_EVIDENCE_INVALID"))
}

/// This compares observations only. It never opens, creates or kills a scope.
/// KernelScope collects real observations; scope ownership remains a caller contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeIdentity {
    pub generation: u64,
    pub device: u64,
    pub inode: u64,
}

pub fn empty_scope_observation(
    expected: ScopeIdentity,
    observed: ScopeIdentity,
    direct: OwnedWorkloads,
    events: &str,
) -> std::io::Result<bool> {
    if expected.generation == 0 || expected.inode == 0 || expected != observed {
        return Err(std::io::Error::other("WORKER_SCOPE_IDENTITY_MISMATCH"));
    }
    let populated = cgroup_populated(events)?;
    Ok(direct.active() == 0 && !populated)
}

/// Read-only kernel observation of a caller-selected, provisioned cgroup.
/// Pin at scope creation, before admitting workloads. The caller must
/// independently establish exclusive scope ownership and placement of every
/// workload; a populated flag alone proves neither. No cgroup mutations.
pub struct KernelScope {
    path: std::path::PathBuf,
    directory: std::fs::File,
    identity: ScopeIdentity,
}

impl KernelScope {
    pub fn pin(path: &std::path::Path, generation: u64) -> std::io::Result<Self> {
        if generation == 0 {
            return Err(std::io::Error::other("WORKER_SCOPE_IDENTITY_MISMATCH"));
        }
        let directory = crate::files::Root::open(path)?.directory(std::path::Path::new("."))?;
        require_cgroup2(&directory)?;
        let identity = scope_identity(&directory, generation)?;
        let scope = Self {
            path: path.to_owned(),
            directory,
            identity,
        };
        scope.check_identity()?;
        Ok(scope)
    }

    pub fn identity(&self) -> ScopeIdentity {
        self.identity
    }

    /// Observe actual kernel membership using the pinned directory, refusing
    /// an unlinked or replaced named scope. Admission must already be closed
    /// before interpreting a true result as a cleanup observation.
    pub fn observe_empty(&self, direct: OwnedWorkloads) -> std::io::Result<bool> {
        use std::{
            fs::File,
            io::Read,
            os::fd::{AsRawFd, FromRawFd},
        };

        const MAX_EVENTS_BYTES: u64 = 4096;
        self.check_identity()?;
        // SAFETY: fixed kernel filename, owned directory, no symlink following.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                c"cgroup.events".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: successful openat returns a new owned descriptor.
        let events = unsafe { File::from_raw_fd(fd) };
        require_cgroup2(&events)?;
        if !events.metadata()?.is_file() {
            return Err(std::io::Error::other("WORKER_SCOPE_EVIDENCE_INVALID"));
        }
        let mut text = String::new();
        events
            .take(MAX_EVENTS_BYTES + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_EVENTS_BYTES {
            return Err(std::io::Error::other("WORKER_SCOPE_EVIDENCE_INVALID"));
        }
        let observed = self.check_identity()?;
        empty_scope_observation(self.identity, observed, direct, &text)
    }

    fn check_identity(&self) -> std::io::Result<ScopeIdentity> {
        let pinned = scope_identity(&self.directory, self.identity.generation)?;
        let named = crate::files::Root::open(&self.path)?.directory(std::path::Path::new("."))?;
        require_cgroup2(&named)?;
        let observed = scope_identity(&named, self.identity.generation)?;
        if pinned != self.identity || observed != self.identity {
            return Err(std::io::Error::other("WORKER_SCOPE_IDENTITY_MISMATCH"));
        }
        Ok(observed)
    }
}

fn scope_identity(directory: &std::fs::File, generation: u64) -> std::io::Result<ScopeIdentity> {
    use std::os::unix::fs::MetadataExt;

    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.ino() == 0 || metadata.nlink() == 0 {
        return Err(std::io::Error::other("WORKER_SCOPE_IDENTITY_MISMATCH"));
    }
    Ok(ScopeIdentity {
        generation,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn require_cgroup2(file: &std::fs::File) -> std::io::Result<()> {
    use std::{mem::MaybeUninit, os::fd::AsRawFd};

    let mut filesystem = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: valid owned descriptor and writable output pointer.
    if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstatfs initialized the output.
    let filesystem = unsafe { filesystem.assume_init() };
    if i128::from(filesystem.f_type) != i128::from(libc::CGROUP2_SUPER_MAGIC) {
        return Err(std::io::Error::other("WORKER_SCOPE_NOT_CGROUP2"));
    }
    Ok(())
}

use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Component, Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// A service manager must provision a delegated subtree with the controller in
/// its own "controller" subgroup. No arbitrary cgroup paths from job input.
/// This contains ordinary descendant trees, not hostile code with the same UID.
#[derive(Clone)]
pub struct DelegatedScopes(Arc<ScopeParent>);

struct ScopeParent {
    parent: KernelScope,
    controller: PathBuf,
    poisoned: AtomicBool,
}

impl DelegatedScopes {
    pub fn current(generation: u64) -> io::Result<Self> {
        let controller = current_cgroup()?;
        let parent = controller
            .parent()
            .filter(|path| path.extension().is_some_and(|ext| ext == "service"))
            .ok_or_else(scope_denied)?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if uid == 0
            || controller
                .file_name()
                .is_none_or(|name| name != "controller")
        {
            return Err(scope_denied());
        }
        let parent = KernelScope::pin(parent, generation)?;
        if parent.directory.metadata()?.uid() != uid {
            return Err(scope_denied());
        }
        // A new generation must never adopt an old or foreign workload scope.
        // Empty-but-unremoved scopes also fail closed rather than being reused.
        for entry in fs::read_dir(&parent.path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.path() != controller {
                return Err(scope_denied());
            }
        }
        parent.check_identity()?;
        Ok(Self(Arc::new(ScopeParent {
            parent,
            controller,
            poisoned: AtomicBool::new(false),
        })))
    }

    pub(crate) fn recovery_identity(&self) -> io::Result<(PathBuf, u64, u64)> {
        self.check()?;
        // Recheck that no leftover workload scope exists, not merely that the parent is pinned.
        let current = Self::current(self.0.parent.identity.generation)?;
        if current.0.parent.identity != self.0.parent.identity {
            return Err(scope_denied());
        }
        Ok((
            self.0.parent.path.clone(),
            self.0.parent.identity.device,
            self.0.parent.identity.inode,
        ))
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.0.poisoned.load(Ordering::Acquire) || current_cgroup()? != self.0.controller {
            return Err(scope_denied());
        }
        self.0.parent.check_identity()?;
        Ok(())
    }

    pub(crate) fn create(&self) -> io::Result<WorkloadScope> {
        self.check()?;
        let mut random = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| scope_denied())?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let name =
            std::ffi::CString::new(format!("workload-{suffix}")).map_err(|_| scope_denied())?;
        // SAFETY: single generated component under our pinned delegated parent.
        if unsafe { libc::mkdirat(self.0.parent.directory.as_raw_fd(), name.as_ptr(), 0o700) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let path = self
            .0
            .parent
            .path
            .join(name.to_str().map_err(|_| scope_denied())?);
        let scope = match KernelScope::pin(&path, self.0.parent.identity.generation) {
            Ok(scope) => scope,
            Err(error) => {
                self.0.poisoned.store(true, Ordering::Release);
                return Err(error);
            }
        };
        let owned = WorkloadScope {
            parent: self.clone(),
            scope,
            name,
            kill_attempted: false,
            deadline: None,
            finished: false,
        };
        // Refuse admission if either required kernel control is inaccessible.
        owned.control(c"cgroup.procs")?;
        owned.control(c"cgroup.kill")?;
        if !owned.scope.observe_empty(OwnedWorkloads::default())? {
            return Err(scope_denied());
        }
        Ok(owned)
    }
}

fn scope_denied() -> io::Error {
    io::Error::other("WORKER_SCOPE_AUTHORITY_UNAVAILABLE")
}

fn current_cgroup() -> io::Result<PathBuf> {
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(scope_denied)?;
    let relative = Path::new(relative)
        .strip_prefix("/")
        .map_err(|_| scope_denied())?;
    if !relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(scope_denied());
    }
    Ok(Path::new("/sys/fs/cgroup").join(relative))
}

/// Created by the controller, pinned before spawn, never reused. Kill and
/// removal are restricted to the generated child, not the service or slice.
pub(crate) struct WorkloadScope {
    parent: DelegatedScopes,
    scope: KernelScope,
    name: std::ffi::CString,
    kill_attempted: bool,
    deadline: Option<Instant>,
    finished: bool,
}

impl WorkloadScope {
    fn control(&self, name: &std::ffi::CStr) -> io::Result<File> {
        self.scope.check_identity()?;
        // SAFETY: fixed kernel filename relative to our owned directory.
        let fd = unsafe {
            libc::openat(
                self.scope.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        require_cgroup2(&file)?;
        if !file.metadata()?.is_file() {
            return Err(scope_denied());
        }
        Ok(file)
    }

    /// Move the forked child before executing any workload code. A failed
    /// placement fails spawn; there is no uncontained fallback.
    pub(crate) fn attach(&self, command: &mut Command) -> io::Result<()> {
        self.parent.check()?;
        if self.kill_attempted || self.finished {
            return Err(scope_denied());
        }
        let procs = self.control(c"cgroup.procs")?;
        // SAFETY: only async-signal-safe write; "0" refers to the calling
        // child. The descriptor is close-on-exec and never exposed to the job.
        unsafe {
            command.pre_exec(move || {
                let written = libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1);
                if written != 1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if self.finished || self.deadline.is_some() {
            return Ok(());
        }
        if self.kill_attempted {
            return Err(scope_denied());
        }
        self.kill_attempted = true;
        let deadline =
            Instant::now() + Duration::from_millis(crate::lifecycle::DISABLE_CLEANUP_TIMEOUT_MS);
        let result = self
            .control(c"cgroup.kill")
            .and_then(|mut file| file.write_all(b"1"));
        if result.is_err() {
            self.parent.0.poisoned.store(true, Ordering::Release);
        }
        result?;
        self.deadline = Some(deadline);
        Ok(())
    }

    pub(crate) fn drain(&mut self) -> io::Result<bool> {
        if self.finished {
            return Ok(true);
        }
        let Some(deadline) = self.deadline else {
            return Err(scope_denied());
        };
        if Instant::now() >= deadline {
            self.parent.0.poisoned.store(true, Ordering::Release);
            return Err(io::Error::other("WORKER_CLEANUP_FAILED"));
        }
        if !self.scope.observe_empty(OwnedWorkloads::default())? {
            return Ok(false);
        }
        self.remove_empty()?;
        Ok(true)
    }

    fn remove_empty(&mut self) -> io::Result<()> {
        self.parent.0.parent.check_identity()?;
        self.scope.check_identity()?;
        // SAFETY: only our generated empty child, anchored at the parent.
        if unsafe {
            libc::unlinkat(
                self.parent.0.parent.directory.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.finished = true;
        Ok(())
    }
}

impl Drop for WorkloadScope {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // A failed startup with no members can remove its own empty scope.
        if !self.kill_attempted
            && self
                .scope
                .observe_empty(OwnedWorkloads::default())
                .unwrap_or(false)
            && self.remove_empty().is_ok()
        {
            return;
        }
        // An abandoned or uncertain scope closes subsequent admission.
        self.parent.0.poisoned.store(true, Ordering::Release);
        let _ = self.kill();
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    #[test]
    fn kernel_scope_reads_current_process_membership() {
        use std::path::{Component, Path};

        let membership = std::fs::read_to_string("/proc/self/cgroup").expect("kernel membership");
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .expect("cgroup v2");
        let relative = Path::new(relative)
            .strip_prefix("/")
            .expect("absolute cgroup");
        assert!(
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
            "unexpected cgroup path"
        );
        let path = Path::new("/sys/fs/cgroup").join(relative);
        let scope = KernelScope::pin(&path, 1).expect("actual cgroup directory");
        assert_eq!(scope.identity().generation, 1);
        assert!(
            !scope
                .observe_empty(OwnedWorkloads::default())
                .expect("actual populated flag")
        );
        assert!(KernelScope::pin(&path, 0).is_err());
        assert!(KernelScope::pin(&std::env::temp_dir(), 1).is_err());
    }

    #[test]
    fn scope_observation_requires_identity_and_explicit_empty_membership() {
        let scope = ScopeIdentity {
            generation: 1,
            device: 12,
            inode: 34,
        };
        let idle = OwnedWorkloads::default();
        assert!(
            empty_scope_observation(scope, scope, idle, "populated 0\nfrozen 0\n").expect("empty")
        );
        assert!(!empty_scope_observation(scope, scope, idle, "populated 1\n").expect("populated"));
        assert!(
            !empty_scope_observation(
                scope,
                scope,
                OwnedWorkloads {
                    workspace: 1,
                    ..idle
                },
                "populated 0\n"
            )
            .expect("direct handle")
        );
        assert!(
            empty_scope_observation(
                scope,
                ScopeIdentity { inode: 35, ..scope },
                idle,
                "populated 0\n"
            )
            .is_err()
        );
        assert!(
            empty_scope_observation(
                scope,
                scope,
                OwnedWorkloads {
                    workspace: 1,
                    ..idle
                },
                ""
            )
            .is_err()
        );
        for events in [
            "",
            "frozen 0\n",
            "populated 0\npopulated 1\n",
            "populated 2\n",
            "populated 0 extra\n",
        ] {
            assert!(cgroup_populated(events).is_err(), "{events:?}");
        }
    }
}
