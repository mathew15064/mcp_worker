//! Windows fixture-only lifecycle. Never opens or terminates an unrelated PID.
//! Scheduled Task/ACL binding is deliberately not enabled by this adapter.
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::Lifecycle;

/// Native Child owns the Windows process handle. This is only useful for
/// disposable fixtures launched by the adapter, not enrolled Workers.
pub struct FixtureProcess {
    root: PathBuf,
    child: Option<Child>,
}

impl FixtureProcess {
    pub fn new(root: &Path) -> io::Result<Self> {

        if !root.is_absolute() || std::fs::canonicalize(root)? != root {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid fixture root"));
        }
        Ok(Self { root: root.to_owned(), child: None })
    }

    fn check(&self, executable: &Path) -> io::Result<()> {

        if executable.parent() != Some(self.root.as_path())
            || std::fs::canonicalize(executable)? != executable
        {
            return Err(io::Error::new(ErrorKind::InvalidInput, "fixture executable differs"));
        }
        Ok(())
    }
}

impl Lifecycle for FixtureProcess {
    fn binding(&self) -> String {

        format!("owned-fixture:{}", self.root.display())
    }

    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {

        self.require_running(executable)
    }

    fn stop(&mut self, executable: &Path) -> io::Result<()> {

        self.check(executable)?;
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "fixture exit uncertain"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            self.child = None;
        }
        Ok(())
    }

    fn start(&mut self, executable: &Path) -> io::Result<()> {

        self.check(executable)?;
        if self.child.is_some() {
            return Err(io::Error::new(ErrorKind::AlreadyExists, "fixture already started"));
        }
        self.child = Some(Command::new(executable).env_clear().stdin(Stdio::null())
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
        Ok(())
    }

    fn require_running(&mut self, executable: &Path) -> io::Result<()> {

        self.check(executable)?;
        let child = self.child.as_mut().ok_or_else(|| io::Error::other("fixture not started"))?;
        if child.try_wait()?.is_some() {
            return Err(io::Error::other("fixture exited"));
        }
        Ok(())
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {

        if let Some(child) = self.child.as_mut() {
            // Only the process launched by this test adapter is owned.
            if child.kill().is_ok() {
                let _ = child.wait();
            }
        }
    }
}
