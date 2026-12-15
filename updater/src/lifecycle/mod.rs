//! Native lifecycle is separate from verification and recovery.
//! The caller must provide a locally configured installation, never a remote command.
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::tempfile;

use crate::release::ReleasePin;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows;

/// No network authentication proof is manufactured here. Signed acceptance
/// requires the separate authenticated Gateway acknowledgement.
pub trait Lifecycle {
    fn binding(&self) -> String;
    fn require_idle(&mut self, executable: &Path) -> io::Result<()>;
    fn stop(&mut self, executable: &Path) -> io::Result<()>;
    fn start(&mut self, executable: &Path) -> io::Result<()>;
    fn require_running(&mut self, executable: &Path) -> io::Result<()>;

    /// Prove the bound lifecycle is stopped, not merely that a health check failed.
    fn require_stopped(&mut self, _executable: &Path) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "stopped lifecycle not qualified"))
    }
}

/// Fixed argument calls only, with bounded time and output. No shell.
pub(crate) fn run(command: &mut Command, timeout: Duration) -> io::Result<String> {

    let mut output = tempfile()?;
    let mut child = command.stdin(Stdio::null()).stdout(output.try_clone()?)
        .stderr(Stdio::null()).spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other("native command failed"));
            }
            break;
        }
        if Instant::now() >= deadline || output.metadata()?.len() > 8192 {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::new(ErrorKind::TimedOut, "native command exceeded bound"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    use std::io::Seek;
    output.rewind()?;
    let mut bytes = Vec::new();
    output.take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err(io::Error::new(ErrorKind::InvalidData, "native output exceeds bound"));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}

pub(crate) fn verify_component_version(executable:&Path,release:&ReleasePin,platform:&str,component:crate::release::ReleaseComponent)->io::Result<()> {
    if component.is_worker() {
        let output=run(Command::new(executable).arg("version").env_clear(),Duration::from_secs(5))?;
        return validate_version_output(&output,release,platform);
    }
    release.validate()?;
    if platform!="linux/amd64" {return Err(io::Error::other("unsupported signed Updater platform"));}
    let output=run(Command::new(executable).arg("release-version").env_clear(),Duration::from_secs(5))?;
    let prefix=format!("mcp-worker-updater {} commit={} runtime=rustc",release.version,release.commit);
    let compiler=output.strip_prefix(&prefix).and_then(|s|s.strip_suffix(" linux/amd64\n"))
        .filter(|s|s.len()<=32 && crate::release::compare_versions(s,s).is_ok());
    if compiler.is_none() {return Err(io::Error::other("Updater executable identity differs"));}
    Ok(())
}

fn validate_version_output(output: &str, release: &ReleasePin, platform: &str) -> io::Result<()> {
    release.validate()?;
    let prefix = format!("worker_mcp {} commit={} runtime=", release.version, release.commit);
    let normalized = output.replace("\r\n", "\n");
    let valid = normalized.strip_prefix(&prefix).and_then(|value| value.strip_suffix('\n'))
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(runtime, actual_platform)| {
            let go = runtime.strip_prefix("go").is_some_and(|version| {
                !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
            });
            let rust = runtime.strip_prefix("rustc").is_some_and(|version| {
                version.len() <= 32 && crate::release::compare_versions(version, version).is_ok()
            });
            (go || rust) && actual_platform == platform
        });
    if !valid {
        return Err(io::Error::new(ErrorKind::InvalidData, "worker executable identity differs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_go_and_rust_release_identity() {
        let pin = ReleasePin { version: "3.0.0".into(), commit: "a".repeat(40), manifest_sha256: "b".repeat(64) };
        let prefix = format!("worker_mcp 3.0.0 commit={} runtime=", pin.commit);
        for runtime in ["go1.26.10", "rustc1.100.1"] {
            assert!(validate_version_output(&format!("{prefix}{runtime} linux/amd64\n"), &pin, "linux/amd64").is_ok());
        }
        assert!(validate_version_output(&format!("{prefix}rustc1.100.1 windows/amd64\r\n"), &pin, "windows/amd64").is_ok());
        assert!(validate_version_output(&format!("{prefix}rustc1.100.1 linux/amd64\n"), &pin, "windows/amd64").is_err());
        for wrong in [
            format!("{prefix}rustc linux/amd64\n"),
            format!("{prefix}rustc01.100.1 linux/amd64\n"),
            format!("{prefix}rustc1.100.1 linux/arm64\n"),
            format!("{prefix}rustc1.100.1 linux/amd64\nextra\n"),
            "worker_mcp 3.0.0 DEV linux/amd64\n".to_owned(),
        ] {
            assert!(validate_version_output(&wrong, &pin, "linux/amd64").is_err());
        }
    }
}
