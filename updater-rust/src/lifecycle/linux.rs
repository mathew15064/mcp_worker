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
