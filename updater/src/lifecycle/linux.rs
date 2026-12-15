use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::time::Duration;

use super::{Lifecycle, run};
use crate::recovery::{fixture_root_identity, verify_metadata};

/// Native systemd adapter restricted to disposable locally-created runtime units.
/// Real installation/service policy binding is a later integration step.
pub struct FixtureSystemd {
    unit: String,
    root: PathBuf,
    root_identity: (u64, u64),
}

impl FixtureSystemd {
    pub fn new(unit: &str, root: &Path) -> io::Result<Self> {

        if !unit.starts_with("mcp-updater-fixture-") || !unit.ends_with(".service")
            || !unit.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(&byte))
            || unit == "mcp-updater-fixture-.service"
        {
            return Err(io::Error::new(ErrorKind::InvalidInput, "not a fixture unit/root"));
        }
        let root_identity = fixture_root_identity(root)?;
        Ok(Self { unit: unit.to_owned(), root: root.to_owned(), root_identity })
    }

    /// Read-only fixture installation check. Does not query or control systemd.
    pub fn validate_installation(&self, executable: &Path) -> io::Result<()> {

        if fixture_root_identity(&self.root)? != self.root_identity
            || executable != self.root.join("worker") || fs::canonicalize(executable)? != executable
        {
            return Err(io::Error::new(ErrorKind::InvalidData, "fixture installation binding differs"));
        }
        let metadata = fs::symlink_metadata(executable)?;
        verify_metadata(&metadata)?;
        if metadata.mode() & 0o7777 != 0o700 {
            return Err(io::Error::new(ErrorKind::InvalidData, "fixture executable must have mode 0700"));
        }
        Ok(())
    }

    fn show(&self, property: &str) -> io::Result<String> {

        Ok(run(Command::new("/usr/bin/systemctl").args(["show", "--no-pager", "--value", "--property", property, &self.unit]), Duration::from_secs(5))?.trim().to_owned())
    }

    fn inspect(&self, executable: &Path) -> io::Result<Option<u32>> {

        self.validate_installation(executable)?;
        if self.show("FragmentPath")? != format!("/run/systemd/system/{}", self.unit)
            || !self.show("DropInPaths")?.is_empty()
            || self.show("Restart")? != "no"
            || self.show("KillMode")? != "control-group"
        {
            return Err(io::Error::new(ErrorKind::InvalidData, "fixture service binding differs"));
        }
        let expected_start = format!("{{ path={} ; argv[]={}", executable.display(), executable.display());
        let start = self.show("ExecStart")?;
        if !start.starts_with(&format!("{expected_start} ;")) || start.matches("path=").count() != 1
            || !self.show("ExecStartPre")?.is_empty() || !self.show("ExecStartPost")?.is_empty()
            || !self.show("ExecStop")?.is_empty() || !self.show("ExecStopPost")?.is_empty()
        {
            return Err(io::Error::new(ErrorKind::InvalidData, "fixture service command differs"));
        }
        let pid: u32 = self.show("MainPID")?.parse().map_err(io::Error::other)?;
        if pid == 0 {
            let state = self.show("ActiveState")?;
            if state != "inactive" && state != "failed" {
                return Err(io::Error::new(ErrorKind::WouldBlock, "fixture state uncertain"));
            }
            let group = self.show("ControlGroup")?;
            if !group.is_empty() {
                if group != format!("/system.slice/{}", self.unit) {
                    return Err(io::Error::new(ErrorKind::InvalidData, "unexpected stopped cgroup"));
                }
                let directory = format!("/sys/fs/cgroup{group}");
                match fs::read_dir(&directory) {
                    Ok(entries) => {
                        for entry in entries {
                            if entry?.file_type()?.is_dir() {
                                return Err(io::Error::new(ErrorKind::WouldBlock, "fixture has child cgroups"));
                            }
                        }
                        if !fs::read_to_string(format!("{directory}/cgroup.procs"))?.trim().is_empty() {
                            return Err(io::Error::new(ErrorKind::WouldBlock, "fixture has residual processes"));
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            return Ok(None);
        }
        let actual = fs::read_link(format!("/proc/{pid}/exe"))?;
        let running = fs::metadata(format!("/proc/{pid}/exe"))?;
        let installed = fs::metadata(executable)?;
        if actual != executable || running.ino() != installed.ino() || running.dev() != installed.dev() {
            return Err(io::Error::new(ErrorKind::InvalidData, "running executable differs"));
        }
        let group = self.show("ControlGroup")?;
        if group != format!("/system.slice/{}", self.unit) {
            return Err(io::Error::new(ErrorKind::InvalidData, "unexpected fixture cgroup"));
        }
        let directory = format!("/sys/fs/cgroup{group}");
        for entry in fs::read_dir(&directory)? {
            if entry?.file_type()?.is_dir() {
                return Err(io::Error::new(ErrorKind::WouldBlock, "fixture has child cgroups"));
            }
        }
        let processes = fs::read_to_string(format!("{directory}/cgroup.procs"))?;
        if processes.split_whitespace().any(|value| value.parse::<u32>().ok() != Some(pid)) {
            return Err(io::Error::new(ErrorKind::WouldBlock, "fixture has active children"));
        }
        Ok(Some(pid))
    }
}

impl Lifecycle for FixtureSystemd {
    fn binding(&self) -> String {

        format!("systemd:{}:{}:{}", self.unit, self.root_identity.0, self.root_identity.1)
    }

    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {

        self.inspect(executable)?.ok_or_else(|| io::Error::other("fixture not running"))?;
        Ok(())
    }

    fn stop(&mut self, executable: &Path) -> io::Result<()> {

        if self.inspect(executable)?.is_some() {
            run(Command::new("/usr/bin/systemctl").args(["stop", &self.unit]), Duration::from_secs(20))?;
        }
        if self.inspect(executable)?.is_some() {
            return Err(io::Error::other("fixture stop unconfirmed"));
        }
        Ok(())
    }

    fn start(&mut self, executable: &Path) -> io::Result<()> {

        if self.inspect(executable)?.is_some() {
            return Err(io::Error::other("fixture already running"));
        }
        run(Command::new("/usr/bin/systemctl").args(["start", &self.unit]), Duration::from_secs(20))?;
        self.require_running(executable)
    }

    fn require_running(&mut self, executable: &Path) -> io::Result<()> {

        self.require_idle(executable)
    }

    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {
        if self.inspect(executable)?.is_some() {
            return Err(io::Error::new(ErrorKind::WouldBlock, "fixture still running"));
        }
        Ok(())
    }
}


/// The locally invoked DEV controller owns one child in its already
/// provisioned service scope. It never uses systemctl, a remote PID, or
/// a caller-supplied executable/argument list.
pub enum DevComponent {
    Worker,
    Updater { helper_sha256: String },
}

#[derive(serde::Serialize,serde::Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ExecutorBinding {
    root_identity:(u64,u64),
    role:String,
    ca_sha256:String,
    unit:PathBuf,
    unit_identity:(u64,u64),
    boot_id:String,
    pid:u32,
}

pub struct OwnedDevAgent {
    root: PathBuf,
    root_identity: (u64, u64),
    scope: PathBuf,
    component: DevComponent,
    ca_sha256:String,
    owner_binding:String,
    signed_transaction:Option<String>,
    child: Option<std::process::Child>,
}

fn dev_controller_scope() -> io::Result<PathBuf> {
    dev_process_scope(std::process::id())
}

fn dev_process_scope(pid: u32) -> io::Result<PathBuf> {
    let denied = || io::Error::other("existing unprivileged DEV controller scope required");
    if unsafe { libc::geteuid() } == 0 { return Err(denied()); }
    let process = PathBuf::from(format!("/proc/{pid}"));
    if pid <= 1 || fs::metadata(&process)?.uid() != unsafe { libc::geteuid() } { return Err(denied()); }
    let membership = fs::read_to_string(process.join("cgroup"))?;
    let relative = membership.trim_end().strip_prefix("0::").ok_or_else(denied)?;
    let path = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let unit = path.parent().ok_or_else(denied)?;
    if path.file_name().and_then(|name|name.to_str()) != Some("controller")
        || unit.parent() != Some(Path::new("/sys/fs/cgroup/rust.slice/rust-worker.slice/rust-worker-dev.slice"))
        || !unit.file_name().and_then(|name|name.to_str()).is_some_and(|name|
            name.starts_with("rust-worker-dev-") && name.ends_with(".service")
            && name.bytes().all(|byte|byte.is_ascii_alphanumeric() || b"-.".contains(&byte)))
        || fs::canonicalize(&path)? != path
        || fs::metadata(unit)?.uid() != unsafe { libc::geteuid() } {
        return Err(denied());
    }
    Ok(path)
}

impl OwnedDevAgent {
    pub fn new(root: &Path, component: DevComponent) -> io::Result<Self> {
        let scope = dev_controller_scope()?;
        let root_identity = fixture_root_identity(root)?;
        if let DevComponent::Updater { helper_sha256 } = &component
            && !crate::release::valid_hex(helper_sha256, 64) {
            return Err(io::Error::other("independent DEV helper pin required"));
        }
        let ca_sha256=Self::ca_digest(root)?;
        let role=match &component {DevComponent::Worker=>"worker".to_owned(),
            DevComponent::Updater{helper_sha256}=>format!("updater:{helper_sha256}")};
        let unit=scope.parent().ok_or_else(||io::Error::other("missing DEV unit"))?.to_owned();
        let meta=fs::metadata(&unit)?;
        let owner=ExecutorBinding {root_identity,role,ca_sha256:ca_sha256.clone(),unit,
            unit_identity:(meta.dev(),meta.ino()),boot_id:fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().into(),
            pid:std::process::id()};
        let owner_binding=serde_json::to_string(&owner).map_err(io::Error::other)?;
        let value = Self {root:root.to_owned(),root_identity,scope,component,ca_sha256,owner_binding,signed_transaction:None,child:None};
        value.validate(&root.join("worker"))?;
        Ok(value)
    }

    pub(crate) fn fence_signed_transaction(&mut self,id:&str)->io::Result<()> {
        if !crate::release::valid_hex(id,32) || self.child.is_some() {
            return Err(io::Error::other("invalid signed maintenance fence"));
        }
        self.signed_transaction=Some(id.into());
        Ok(())
    }

    /// Explicit cross-service recovery only after the exact old executor
    /// and its entire service cgroup are retired. No PID adoption or killing.
    pub(crate) fn require_retired_executor(&self, binding:&str, executable:&Path)->io::Result<()> {
        self.validate(executable)?;
        let denied=||io::Error::other("previous executor scope not retired");
        let old:ExecutorBinding=serde_json::from_str(binding).map_err(|_|denied())?;
        let now:ExecutorBinding=serde_json::from_str(&self.owner_binding).map_err(|_|denied())?;
        if old.root_identity!=now.root_identity || old.role!=now.role || old.ca_sha256!=now.ca_sha256
            || old.boot_id!=now.boot_id || old.unit==now.unit || old.pid<=1
            || old.unit.parent()!=now.unit.parent()
            || !old.unit.file_name().and_then(|v|v.to_str()).is_some_and(|v|
                v.starts_with("rust-worker-dev-") && v.ends_with(".service")
                && v.bytes().all(|b|b.is_ascii_alphanumeric() || b"-.".contains(&b))) {
            return Err(denied());
        }
        match fs::symlink_metadata(format!("/proc/{}",old.pid)) {
            Err(e) if e.kind()==ErrorKind::NotFound=>{},
            _=>return Err(denied()),
        }
        match fs::symlink_metadata(&old.unit) {
            Err(e) if e.kind()==ErrorKind::NotFound=>{},
            Ok(meta) if meta.is_dir() && (meta.dev(),meta.ino())==old.unit_identity
                && fs::canonicalize(&old.unit)?==old.unit
                && fs::read_to_string(old.unit.join("cgroup.events"))?.lines().any(|l|l=="populated 0")=>{},
            _=>return Err(denied()),
        }
        self.require_no_workloads()
    }

    /// Invoke the existing runtime-owner recovery using only the already
    /// hash-verified installed image (and pinned helper for Updater).
    pub(crate) fn recover_retired_runtime(&self,executable:&Path)->io::Result<()> {
        self.validate(executable)?;
        match fs::symlink_metadata(self.root.join("dev-runtime-owner.json")) {
            Err(e) if e.kind()==ErrorKind::NotFound=>return self.require_clear_receipts(),
            Err(e)=>return Err(e),
            Ok(meta)=>verify_metadata(&meta)?,
        }
        let mut command=Command::new(executable);
        if let DevComponent::Updater{helper_sha256}=&self.component {
            command.arg("dev-owner").arg(helper_sha256);
        }
        command.arg("dev-recover-runtime").arg(&self.root).env_clear().env("PATH","/usr/bin:/bin");
        run(&mut command,Duration::from_secs(5))?;
        self.require_clear_receipts()
    }

    fn validate(&self, executable: &Path) -> io::Result<()> {
        if dev_controller_scope()? != self.scope || fixture_root_identity(&self.root)? != self.root_identity
            || executable != self.root.join("worker") || fs::canonicalize(executable)? != executable {
            return Err(io::Error::other("owned DEV agent binding changed"));
        }
        let image = fs::symlink_metadata(executable)?;
        verify_metadata(&image)?;
        if image.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other("private DEV executable mode required"));
        }
        if Self::ca_digest(&self.root)?!=self.ca_sha256 {
            return Err(io::Error::other("local DEV TLS CA binding changed"));
        }
        Ok(())
    }

    fn ca_digest(root:&Path)->io::Result<String> {
        let ca=root.join("ca.pem");
        let meta=fs::symlink_metadata(&ca)?;
        verify_metadata(&meta)?;
        if fs::canonicalize(&ca)?!=ca || meta.len()>16384 {
            return Err(io::Error::other("invalid local DEV TLS CA"));
        }
        let bytes=fs::read(&ca)?;
        if bytes.len() as u64!=meta.len() {
            return Err(io::Error::other("local DEV TLS CA changed"));
        }
        Ok(crate::release::sha256(&bytes))
    }

    fn require_no_workloads(&self) -> io::Result<()> {
        let unit = self.scope.parent().ok_or_else(||io::Error::other("missing DEV scope"))?;
        for entry in fs::read_dir(unit)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.path() != self.scope {
                return Err(io::Error::new(ErrorKind::WouldBlock,"DEV workload scope still present"));
            }
        }
        Ok(())
    }

    fn require_clear_receipts(&self) -> io::Result<()> {
        for name in ["dev-runtime-owner.json","connection-receipt.json"] {
            match fs::symlink_metadata(self.root.join(name)) {
                Err(error) if error.kind()==ErrorKind::NotFound => {},
                Ok(_) => return Err(io::Error::other("DEV runtime recovery required")),
                Err(error) => return Err(error),
            }
        }
        self.require_no_workloads()
    }

    /// Probe only the independently pinned candidate or previous image.
    /// The DEV label is not a claim of signed release provenance.
    pub(crate) fn version(&self, executable: &Path) -> io::Result<String> {
        if fs::canonicalize(executable)? != executable { return Err(io::Error::other("unsafe DEV image")); }
        verify_metadata(&fs::symlink_metadata(executable)?)?;
        let (arg,prefix,suffix) = match self.component {
            DevComponent::Worker => ("dev-version","worker_mcp "," DEV linux/amd64\n"),
            DevComponent::Updater{..} => ("version","mcp-worker-updater ","\n"),
        };
        let output = run(Command::new(executable).arg(arg).env_clear(),Duration::from_secs(5))?;
        let version = output.strip_prefix(prefix).and_then(|value|value.strip_suffix(suffix))
            .ok_or_else(||io::Error::other("DEV component identity differs"))?;
        if version.len()>64 { return Err(io::Error::other("DEV version exceeds bound")); }
        crate::release::compare_versions(version,version)?;
        Ok(version.to_owned())
    }

    /// Wait for the fresh authenticated heartbeat receipt from this owned child.
    /// For an Updater, the receipt is written by its pinned transport helper.
    pub fn wait_connected(&mut self, executable: &Path) -> io::Result<()> {
        #[derive(serde::Deserialize)]
        struct Receipt { pid: u32 }
        let deadline = std::time::Instant::now()+Duration::from_secs(8);
        let path = self.root.join("connection-receipt.json");
        loop {
            self.require_running(executable)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    verify_metadata(&metadata)?;
                    if metadata.len()>4096 { return Err(io::Error::other("oversized DEV receipt")); }
                    let receipt:Receipt=serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
                    let pid=self.pid().ok_or_else(||io::Error::other("owned DEV child absent"))?;
                    let matches=match self.component {
                        DevComponent::Worker=>receipt.pid==pid,
                        DevComponent::Updater{..}=>{
                            let status=fs::read_to_string(format!("/proc/{}/status",receipt.pid))?;
                            status.lines().find_map(|line|line.strip_prefix("PPid:"))
                                .and_then(|value|value.trim().parse::<u32>().ok())==Some(pid)
                                && dev_process_scope(receipt.pid)?==self.scope
                        }
                    };
                    if !matches { return Err(io::Error::other("DEV receipt process differs")); }
                    return Ok(());
                }
                Err(error) if error.kind()==ErrorKind::NotFound=>{},
                Err(error)=>return Err(error),
            }
            if std::time::Instant::now()>=deadline {
                return Err(io::Error::new(ErrorKind::TimedOut,"native DEV heartbeat not confirmed"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Only exposes the owned child's PID to the trusted local controller.
    pub fn pid(&self) -> Option<u32> { self.child.as_ref().map(std::process::Child::id) }
}

impl Lifecycle for OwnedDevAgent {
    fn binding(&self) -> String {
        self.owner_binding.clone()
    }

    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {
        self.require_running(executable)?;
        self.require_no_workloads()
    }

    fn require_running(&mut self, executable: &Path) -> io::Result<()> {
        self.validate(executable)?;
        let child = self.child.as_mut().ok_or_else(||io::Error::other("owned DEV child absent"))?;
        if child.try_wait()?.is_some() {
            return Err(io::Error::other("owned DEV child exited"));
        }
        let process = PathBuf::from(format!("/proc/{}",child.id()));
        let actual = fs::metadata(process.join("exe"))?;
        let expected = fs::metadata(executable)?;
        if fs::read_link(process.join("exe"))? != executable
            || (actual.dev(),actual.ino()) != (expected.dev(),expected.ino())
            || fs::read(process.join("cgroup"))? != fs::read("/proc/self/cgroup")? {
            return Err(io::Error::other("owned DEV image or scope differs"));
        }
        Ok(())
    }

    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {
        self.validate(executable)?;
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                return Err(io::Error::new(ErrorKind::WouldBlock,"owned DEV child still running"));
            }
            self.child.take();
        }
        self.require_clear_receipts()
    }

    fn start(&mut self, executable: &Path) -> io::Result<()> {
        self.require_stopped(executable)?;
        let mut command = Command::new(executable);
        match &self.component {
            DevComponent::Worker => { command.arg("dev-pair-daemon").arg(&self.root); },
            DevComponent::Updater {helper_sha256} => {
                command.arg("dev-owner").arg(helper_sha256).arg("dev-maintenance-daemon").arg(&self.root);
            },
        }
        command.env_clear().env("PATH","/usr/bin:/bin").env("HOME",&self.root)
            .env("SSL_CERT_FILE",self.root.join("ca.pem")).stdin(std::process::Stdio::null());
        if let Some(id)=&self.signed_transaction {
            command.env("MCP_WORKER_SIGNED_TRANSACTION",id);
        }
        self.child = Some(command.spawn()?);
        // A child can briefly be visible before its exec/cgroup observation
        // is coherent. Observe the same owned child, never respawn it or
        // accept a mismatched image or scope.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            match self.require_running(executable) {
                Ok(()) => return self.wait_connected(executable),
                Err(error) => {
                    let child = self.child.as_mut().ok_or_else(||io::Error::other("owned DEV child absent"))?;
                    if child.try_wait()?.is_some() || std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn stop(&mut self, executable: &Path) -> io::Result<()> {
        self.validate(executable)?;
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                // Only our unreaped child; never signal a PID from approval
                // or from a remote heartbeat. Graceful shutdown owns cleanup.
                if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error()!=Some(libc::ESRCH) { return Err(error); }
                }
                let deadline = std::time::Instant::now()+Duration::from_secs(12);
                loop {
                    if let Some(status) = child.try_wait()? {
                        if !status.success() {
                            return Err(io::Error::other("owned DEV shutdown failed; retain recovery evidence"));
                        }
                        break;
                    }
                    if std::time::Instant::now()>=deadline {
                        return Err(io::Error::new(ErrorKind::TimedOut,"owned DEV shutdown unconfirmed"));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            self.child.take();
        }
        self.require_stopped(executable)
    }
}

impl Drop for OwnedDevAgent {
    fn drop(&mut self) {
        // Do not bypass uncertain recovery or kill unrelated workloads.
        // The enclosing approved DEV service remains the cleanup authority.
        let _ = self.stop(&self.root.join("worker"));
    }
}


/// A separately provisioned native DEV peer. Its process identity is pinned
/// by the local owner; it is read-only and never a signal/command target.
pub struct DevPeer {
    root: PathBuf,
    root_identity: (u64,u64),
    scope: PathBuf,
    pid: u32,
    started: String,
}

fn process_start(pid: u32) -> io::Result<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')').and_then(|(_,tail)|tail.split_whitespace().nth(19))
        .filter(|value|!value.is_empty() && value.bytes().all(|byte|byte.is_ascii_digit()))
        .map(str::to_owned).ok_or_else(||io::Error::other("invalid DEV process identity"))
}

impl DevPeer {
    pub fn new(root: &Path, pid: u32) -> io::Result<Self> {
        let root_identity = fixture_root_identity(root)?;
        let scope = dev_process_scope(pid)?;
        if scope == dev_controller_scope()? { return Err(io::Error::other("peer needs an independent DEV service")); }
        let mut peer = Self {root:root.to_owned(),root_identity,scope,pid,started:process_start(pid)?};
        peer.require_running(&root.join("worker"))?;
        Ok(peer)
    }
}

impl Lifecycle for DevPeer {
    fn binding(&self) -> String {
        format!("observed-dev:{}:{}:{}:{}:{}",self.scope.display(),self.pid,self.started,self.root_identity.0,self.root_identity.1)
    }
    fn require_idle(&mut self, executable: &Path) -> io::Result<()> { self.require_running(executable) }
    fn stop(&mut self, _: &Path) -> io::Result<()> { Err(io::Error::other("peer lifecycle is read-only")) }
    fn start(&mut self, _: &Path) -> io::Result<()> { Err(io::Error::other("peer lifecycle is read-only")) }
    fn require_running(&mut self, executable: &Path) -> io::Result<()> {
        if fixture_root_identity(&self.root)? != self.root_identity || executable != self.root.join("worker")
            || fs::canonicalize(executable)? != executable || dev_process_scope(self.pid)? != self.scope
            || self.scope == dev_controller_scope()? || process_start(self.pid)? != self.started {
            return Err(io::Error::other("DEV peer binding changed"));
        }
        let actual = PathBuf::from(format!("/proc/{}/exe",self.pid));
        let running = fs::metadata(&actual)?;
        let installed = fs::symlink_metadata(executable)?;
        verify_metadata(&installed)?;
        if installed.mode() & 0o7777 != 0o700 || fs::read_link(actual)? != executable
            || (running.dev(),running.ino()) != (installed.dev(),installed.ino()) {
            return Err(io::Error::other("DEV peer executable differs"));
        }
        Ok(())
    }
}
