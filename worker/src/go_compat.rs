//! Go-compatible Linux startup helpers. The existing isolated DEV channel
//! remains unchanged. Release authority is independent of the Go state files.
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{
    owner_release::{Approval, ApprovalRef},
    private_state::{LoadedState, NativeLifecycle},
    release::{self, ReleasePins},
};

fn invalid(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, code)
}

/// Same selection order as Go workerHome(): explicit override, existing
/// legacy home, then canonical home. Do not follow or migrate state here.
pub(crate) fn worker_home_from(
    override_home: Option<&OsStr>,
    home: Option<&OsStr>,
    cwd: &Path,
) -> io::Result<PathBuf> {
    if let Some(value) = override_home {
        let text = value
            .to_str()
            .ok_or_else(|| invalid("WORKER_PRIVATE_HOME_INVALID"))?
            .trim();
        if !text.is_empty() {
            let path = Path::new(text);
            return Ok(if path.is_absolute() {
                path.to_owned()
            } else {
                cwd.join(path)
            });
        }
    }
    let home = home
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| invalid("WORKER_PRIVATE_HOME_INVALID"))?;
    let legacy = home.join(".worker_mcp");
    match fs::symlink_metadata(&legacy) {
        Ok(_) => Ok(legacy),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(home.join(".mcp_worker")),
        Err(error) => Err(error),
    }
}

pub(crate) fn worker_home() -> io::Result<PathBuf> {
    worker_home_from(
        std::env::var_os("MCP_WORKER_WORKER_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        &std::env::current_dir()?,
    )
}

/// Go installations do not necessarily have the Rust process-log directory.
/// Create it only under the already pinned private home, with private mode.
pub(crate) fn prepare_logs(lifecycle: &NativeLifecycle, home: &Path) -> io::Result<()> {
    let directory = lifecycle.maintenance_root().directory(Path::new("."))?;
    // SAFETY: directory is an owned descriptor and the name is fixed.
    if unsafe { libc::mkdirat(directory.as_raw_fd(), c"logs".as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    crate::process_log::LogDirectory::open(&home.join("logs"))?;
    Ok(())
}

fn read_bounded(mut file: File, limit: usize) -> io::Result<Vec<u8>> {
    let info = file.metadata()?;
    if !info.is_file() || info.len() > limit as u64 {
        return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != info.len() || bytes.len() > limit {
        return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
    }
    Ok(bytes)
}

fn read_package_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    read_bounded(file, limit)
}

/// Only a verified owner-managed release can select compatibility startup.
/// Signed Go trust records are never interpreted as approval for Rust.
pub(crate) struct VerifiedRelease(Approval);

impl VerifiedRelease {
    pub(crate) fn from_environment() -> io::Result<Self> {
        let required_path = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))
        };
        let approval = ApprovalRef {
            path: required_path("MCP_WORKER_OWNER_APPROVAL")?,
            sha256: std::env::var("MCP_WORKER_OWNER_APPROVAL_SHA256")
                .map_err(|_| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?,
        }
        .load()?;
        let package = required_path("MCP_WORKER_RELEASE_DIR")?;
        let manifest = read_package_file(&package.join("SHA256SUMS"), 4096)?;
        let metadata = read_package_file(&package.join("RELEASE_METADATA.json"), 16384)?;
        if approval.updater.is_none() {
            return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
        }
        approval.verify_metadata(&manifest, &metadata)?;
        let binary = read_bounded(File::open("/proc/self/exe")?, release::MAX_RELEASE_ARTIFACT)?;
        approval.verify_binary(&binary)?;
        let identity = release::version_output()?;
        let pins = ReleasePins {
            version: &approval.version,
            commit: &approval.commit,
            manifest_sha256: &approval.manifest_sha256,
        };
        release::verify_runtime_output(&pins, identity.as_bytes(), identity.as_bytes())?;
        Ok(Self(approval))
    }

    /// The foreground Updater and the transport helper must be the exact
    /// two approved images, not merely processes claiming the same role.
    pub(crate) fn verify_maintenance_images(
        &self, version: &str, commit: &str, updater_sha: &str, helper_sha: &str,
    ) -> io::Result<()> {

        let updater = self.0.updater.as_ref()
            .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
        if updater.version != version || updater.commit != commit
            || updater.binary_sha256 != updater_sha || self.0.binary_sha256 != helper_sha {
            return Err(invalid("WORKER_MAINTENANCE_SUPERVISOR_INVALID"));
        }
        Ok(())
    }

    pub(crate) fn maintenance_origin(&self) -> Option<&str> {

        self.0.maintenance_origin.as_deref()
    }

    pub(crate) fn bind(&self, snapshot: &LoadedState) -> io::Result<()> {
        let config = snapshot.config();
        if !config.tmux_session.is_empty() || config.tmux_created_by_worker {
            return Err(invalid("WORKER_GO_COMPAT_TMUX_UNSUPPORTED"));
        }
        self.0.bind_enrollment(
            snapshot.worker_id(),
            snapshot.config_hash(),
            snapshot.public_key_hash(),
        )
    }
}

/// Read-only candidate verification for the independent installer. The
/// installer holds the existing Go owner lock during selection. No login,
/// trust-record rewrite, or connection is performed by this check.
pub(crate) fn check_candidate(
    updater: &Path,
    validate_role: impl FnOnce(&crate::config::Config, &Path, Option<&str>) -> io::Result<()>,
) -> io::Result<()> {
    let home = worker_home()?;
    let release = VerifiedRelease::from_environment()?;
    let enrollment = crate::private_state::load_native_enrollment(&home)?;
    release.bind(enrollment.snapshot())?;
    let root = crate::files::Root::open(&home)?;
    crate::native_install::require_no_dev_installation(&root)?;
    if root
        .inspect_entry(Path::new("dev-runtime-owner.json"))?
        .is_some()
    {
        return Err(invalid("WORKER_DEV_RUNTIME_RECOVERY_REQUIRED"));
    }
    let config = enrollment.snapshot().config();
    validate_role(config, &home, release.maintenance_origin())?;
    if !config.tmux_session.is_empty() || config.tmux_created_by_worker {
        return Err(invalid("WORKER_GO_COMPAT_TMUX_UNSUPPORTED"));
    }
    let pin = release
        .0
        .updater
        .as_ref()
        .ok_or_else(|| invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"))?;
    let bytes = read_package_file(updater, release::MAX_RELEASE_ARTIFACT)?;
    if !bytes.starts_with(b"\x7fELF") || release::hash(&bytes) != pin.binary_sha256 {
        return Err(invalid("WORKER_OWNER_RELEASE_APPROVAL_REQUIRED"));
    }
    print!("{}", release::version_output()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_maintenance_supervisor_requires_both_approved_images() {

        use crate::owner_release::ToolPin;
        let release = VerifiedRelease(Approval {
            channel: "owner-managed".into(),
            platform: "linux/amd64".into(),
            worker_id: "11111111-2222-4333-8444-555555555555".into(),
            config_sha256: "a".repeat(64),
            public_key_sha256: "b".repeat(64),
            artifact_commit: "c".repeat(40),
            version: "3.0.9".into(),
            commit: "d".repeat(40),
            manifest_sha256: "e".repeat(64),
            binary_sha256: "f".repeat(64),
            maintenance_origin: None,
            updater: Some(ToolPin {
                version: "0.1.8".into(),
                commit: "d".repeat(40),
                binary_sha256: "9".repeat(64),
            }),
        });
        let commit = "d".repeat(40);
        let updater = "9".repeat(64);
        let helper = "f".repeat(64);
        assert!(release.verify_maintenance_images("0.1.8", &commit, &updater, &helper).is_ok());
        assert!(release.verify_maintenance_images("0.1.7", &commit, &updater, &helper).is_err());
        assert!(release.verify_maintenance_images("0.1.8", &"1".repeat(40), &updater, &helper).is_err());
        assert!(release.verify_maintenance_images("0.1.8", &commit, &helper, &helper).is_err());
        assert!(release.verify_maintenance_images("0.1.8", &commit, &updater, &updater).is_err());
        let mut without_updater = release;
        without_updater.0.updater = None;
        assert!(without_updater.verify_maintenance_images("0.1.8", &commit, &updater, &helper).is_err());
    }

    #[test]
    fn go_home_override_and_legacy_selection() {
        let fixture = crate::private_state::FixtureHome::create().expect("private fixture");
        let home = fixture.path();
        let cwd = Path::new("/tmp");
        assert_eq!(
            worker_home_from(None, Some(home.as_os_str()), cwd).unwrap(),
            home.join(".mcp_worker")
        );
        fs::create_dir(home.join(".worker_mcp")).unwrap();
        assert_eq!(
            worker_home_from(None, Some(home.as_os_str()), cwd).unwrap(),
            home.join(".worker_mcp")
        );
        assert_eq!(
            worker_home_from(Some(OsStr::new(" relative ")), Some(home.as_os_str()), cwd).unwrap(),
            cwd.join("relative")
        );
        assert_eq!(
            worker_home_from(Some(OsStr::new("/custom/home")), None, cwd).unwrap(),
            Path::new("/custom/home")
        );
        assert!(worker_home_from(None, None, cwd).is_err());
        fs::remove_dir(home.join(".worker_mcp")).unwrap();
    }

    #[test]
    fn go_empty_allowlist_preserves_os_access_without_opening_private_home() {
        let fixture = crate::private_state::FixtureHome::create().expect("private fixture");
        let home = fixture.path();
        let cwd = home.parent().unwrap();
        let roots = crate::files::Roots::open_go_compatible(&[], cwd, home).unwrap();
        assert!(roots.matches_go_config(&[], home));
        assert!(roots.resolve(cwd).is_ok());
        assert!(roots.resolve(&home.join("state.json")).is_err());
        assert!(roots.resolve(Path::new("../escape")).is_err());
        assert!(!roots.matches_fixture_config(&[], home));
        let explicit = vec![cwd.to_string_lossy().into_owned()];
        let roots = crate::files::Roots::open_go_compatible(&explicit, cwd, home).unwrap();
        assert!(roots.matches_go_config(&explicit, home));
        assert!(roots.resolve(Path::new("/etc")).is_err());
        assert!(roots.resolve(&home.join("config.json")).is_err());
    }
}
