//! Local, owner-invoked selection of an independently approved Rust release
//! for an existing root-managed Go systemd installation. Never change the
//! signed Go records, enrollment, original executable, or existing drop-ins.
//! Like Go's offline updater, selection requires a stopped Worker.
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::release::{compare_versions, sha256};
use tempfile::NamedTempFile;

const SELECTOR: &str = "99-owner-managed-rust.conf";
const MARKER: &str = "# mcp-worker owner-managed Rust selection v1";
const MAX_ARTIFACT: usize = 150 * 1024 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn safe_path(path: &Path) -> io::Result<&str> {
    let value = path.to_str().ok_or_else(|| invalid("invalid path"))?;
    if !path.is_absolute()
        || value.is_empty()
        || value
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"/._-".contains(&b))
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(invalid("unsafe owner-managed path"));
    }
    Ok(value)
}

fn secure_directory(path: &Path) -> io::Result<()> {
    safe_path(path)?;
    if fs::canonicalize(path)? != path {
        return Err(invalid("unsafe directory"));
    }
    for parent in path.ancestors() {
        let info = fs::symlink_metadata(parent)?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(invalid("owner-controlled directory required"));
        }
    }
    Ok(())
}

fn read_regular(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    secure_directory(path.parent().ok_or_else(|| invalid("missing parent"))?)?;
    safe_path(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != 0
        || info.nlink() != 1
        || info.mode() & 0o7022 != 0
        || info.len() > limit as u64
    {
        return Err(invalid("unsafe owner-managed file"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != info.len() || bytes.len() > limit {
        return Err(invalid("file changed during read"));
    }
    let named = fs::symlink_metadata(path)?;
    if (named.dev(), named.ino()) != (info.dev(), info.ino()) {
        return Err(invalid("file changed during read"));
    }
    Ok(bytes)
}

fn valid_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn owner_lock(home: &Path) -> io::Result<File> {
    secure_directory(home)?;
    if fs::metadata(home)?.mode() & 0o7777 != 0o700 {
        return Err(invalid("private Worker home required"));
    }
    let path = home.join(".worker-log-owner.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o7777 != 0o600 {
        return Err(invalid("invalid Worker owner lock"));
    }
    file.try_lock().map_err(io::Error::other)?;
    let named = fs::symlink_metadata(path)?;
    if (named.dev(), named.ino()) != (info.dev(), info.ino()) {
        return Err(invalid("Worker owner lock changed"));
    }
    Ok(file)
}

fn service_unit(home: &Path) -> io::Result<&'static str> {
    match std::str::from_utf8(&read_regular(&home.join("service-mode"), 256)?)
        .map_err(io::Error::other)?
        .trim()
    {
        "systemd" => Ok("worker_mcp.service"),
        "systemd:mcp_worker.service" => Ok("mcp_worker.service"),
        _ => Err(invalid("existing managed Linux Worker required")),
    }
}

fn systemctl(args: &[&str]) -> io::Result<String> {
    let output = Command::new("/usr/bin/systemctl")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout.len() > 8192 {
        return Err(invalid("systemctl operation failed"));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn require_stopped(unit: &str) -> io::Result<()> {
    let status = systemctl(&[
        "show",
        unit,
        "--property=LoadState,ActiveState,MainPID,User,KillMode",
        "--no-pager",
    ])?;
    let fields: std::collections::BTreeMap<_, _> = status
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    if fields.get("LoadState") != Some(&"loaded")
        || fields.get("ActiveState") != Some(&"inactive")
        || fields.get("MainPID") != Some(&"0")
        || !matches!(fields.get("User"), Some(&"root" | &""))
        || fields.get("KillMode") != Some(&"control-group")
    {
        return Err(invalid(
            "stop the existing root-managed Worker before selection",
        ));
    }
    Ok(())
}

fn selection(
    version: &str,
    home: &Path,
    worker: &Path,
    approval: &Path,
    approval_sha: &str,
    package: &Path,
) -> io::Result<String> {
    compare_versions(version, version)?;
    if !valid_sha(approval_sha) {
        return Err(invalid("independent approval SHA-256 required"));
    }
    Ok(format!(
        "{MARKER}\n# version={version}\n[Service]\nExecStart=\nExecStart={} run\nEnvironment=\"MCP_WORKER_WORKER_HOME={}\"\nEnvironment=\"MCP_WORKER_OWNER_APPROVAL={}\"\nEnvironment=\"MCP_WORKER_OWNER_APPROVAL_SHA256={approval_sha}\"\nEnvironment=\"MCP_WORKER_RELEASE_DIR={}\"\n",
        safe_path(worker)?,
        safe_path(home)?,
        safe_path(approval)?,
        safe_path(package)?
    ))
}

fn version_from_selector(bytes: &[u8]) -> io::Result<&str> {
    let value = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    let mut lines = value.lines();
    if lines.next() != Some(MARKER) {
        return Err(invalid("refusing to alter unrelated systemd drop-in"));
    }
    let version = lines
        .next()
        .and_then(|s| s.strip_prefix("# version="))
        .ok_or_else(|| invalid("invalid selection record"))?;
    compare_versions(version, version)?;
    // Only the exact deterministic selector shape is ours.
    let body: Vec<_> = lines.collect();
    if body.len() != 7
        || body[0] != "[Service]"
        || body[1] != "ExecStart="
        || !body[2].starts_with("ExecStart=/")
        || !body[2].ends_with(" run")
        || !body[3].starts_with("Environment=\"MCP_WORKER_WORKER_HOME=/")
        || !body[4].starts_with("Environment=\"MCP_WORKER_OWNER_APPROVAL=/")
        || !body[5].starts_with("Environment=\"MCP_WORKER_OWNER_APPROVAL_SHA256=")
        || !body[6].starts_with("Environment=\"MCP_WORKER_RELEASE_DIR=/")
    {
        return Err(invalid("invalid selection record"));
    }
    let path_value = |line: &'_ str, prefix: &str, suffix: &str| -> io::Result<String> {
        let value = line
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .ok_or_else(|| invalid("invalid selection record"))?;
        safe_path(Path::new(value))?;
        Ok(value.to_owned())
    };
    let worker = path_value(body[2], "ExecStart=", " run")?;
    let home = path_value(body[3], "Environment=\"MCP_WORKER_WORKER_HOME=", "\"")?;
    let approval = path_value(body[4], "Environment=\"MCP_WORKER_OWNER_APPROVAL=", "\"")?;
    let approval_sha = body[5]
        .strip_prefix("Environment=\"MCP_WORKER_OWNER_APPROVAL_SHA256=")
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| invalid("invalid selection record"))?;
    let package = path_value(body[6], "Environment=\"MCP_WORKER_RELEASE_DIR=", "\"")?;
    if Path::new(&worker).parent() != Some(Path::new(&package))
        || selection(
            version,
            Path::new(&home),
            Path::new(&worker),
            Path::new(&approval),
            approval_sha,
            Path::new(&package),
        )?
        .as_bytes()
            != bytes
    {
        return Err(invalid("invalid selection record"));
    }
    Ok(version)
}

fn existing_selection(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        Ok(_) => {
            let bytes = read_regular(path, 8192)?;
            version_from_selector(&bytes)?;
            Ok(Some(bytes))
        }
    }
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing selector parent"))?;
    secure_directory(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()
}

fn candidate_version(
    home: &Path,
    worker: &Path,
    approval: &Path,
    approval_sha: &str,
    worker_sha: &str,
) -> io::Result<String> {
    if !valid_sha(worker_sha) || !valid_sha(approval_sha) {
        return Err(invalid("independent SHA-256 pins required"));
    }
    let package = worker.parent().ok_or_else(|| invalid("missing package"))?;
    let bytes = read_regular(worker, MAX_ARTIFACT)?;
    if !bytes.starts_with(b"\x7fELF") || sha256(&bytes) != worker_sha {
        return Err(invalid("candidate SHA-256 mismatch"));
    }
    if sha256(&read_regular(approval, 4096)?) != approval_sha {
        return Err(invalid("owner approval SHA-256 mismatch"));
    }
    let own = fs::read_link("/proc/self/exe")?;
    read_regular(&own, MAX_ARTIFACT)?;
    let output = Command::new(worker)
        .arg("compat-check")
        .arg(&own)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("MCP_WORKER_WORKER_HOME", home)
        .env("MCP_WORKER_OWNER_APPROVAL", approval)
        .env("MCP_WORKER_OWNER_APPROVAL_SHA256", approval_sha)
        .env("MCP_WORKER_RELEASE_DIR", package)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout.len() > 512 {
        return Err(invalid(
            "candidate approval/enrollment/provenance check failed",
        ));
    }
    let text = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    let version = text
        .strip_prefix("worker_mcp ")
        .and_then(|s| s.split_once(' '))
        .map(|(v, _)| v)
        .ok_or_else(|| invalid("invalid candidate identity"))?;
    compare_versions(version, version)?;
    Ok(version.to_owned())
}

/// No automatic service restart: this mirrors Go's stopped-update lifecycle.
/// The same operation is usable locally when the remote Worker is unavailable.
pub fn execute(operation: &str, args: &[OsString]) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid("run as the existing root service owner"));
    }
    let home = Path::new(args.first().ok_or_else(|| invalid("missing Worker home"))?);
    secure_directory(home)?;
    let unit = service_unit(home)?;
    if operation == "compat-check" {
        if args.len() != 5 {
            return Err(invalid(
                "usage: compat-check HOME WORKER APPROVAL APPROVAL_SHA256 WORKER_SHA256",
            ));
        }
        let version = candidate_version(
            home,
            Path::new(&args[1]),
            Path::new(&args[2]),
            args[3]
                .to_str()
                .ok_or_else(|| invalid("invalid approval pin"))?,
            args[4]
                .to_str()
                .ok_or_else(|| invalid("invalid worker pin"))?,
        )?;
        println!("WORKER_COMPAT_CHECK_OK version={version} unit={unit}");
        return Ok(());
    }
    let expected_count = if operation == "compat-rollback-go" {
        1
    } else {
        5
    };
    if args.len() != expected_count {
        return Err(invalid("invalid compatibility operation arguments"));
    }
    require_stopped(unit)?;
    let _owner = owner_lock(home)?;
    require_stopped(unit)?;
    let directory = PathBuf::from("/etc/systemd/system").join(format!("{unit}.d"));
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if operation != "compat-install" {
                return Err(invalid("no existing Rust selection"));
            }
            secure_directory(Path::new("/etc/systemd/system"))?;
            fs::create_dir(&directory)?;
        }
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    secure_directory(&directory)?;
    let path = directory.join(SELECTOR);
    let old = existing_selection(&path)?;
    if operation == "compat-rollback-go" {
        if old.is_none() {
            return Err(invalid("no existing Rust selection"));
        }
        fs::remove_file(&path)?;
        File::open(&directory)?.sync_all()?;
        if let Err(error) = systemctl(&["daemon-reload"]) {
            publish(&path, old.as_ref().unwrap())?;
            return Err(error);
        }
        println!("WORKER_COMPAT_GO_SELECTED; Worker remains stopped");
        return Ok(());
    }
    let worker = Path::new(&args[1]);
    let approval = Path::new(&args[2]);
    let approval_sha = args[3]
        .to_str()
        .ok_or_else(|| invalid("invalid approval pin"))?;
    let worker_sha = args[4]
        .to_str()
        .ok_or_else(|| invalid("invalid worker pin"))?;
    let version = candidate_version(home, worker, approval, approval_sha, worker_sha)?;
    match (operation, &old) {
        ("compat-install", None) => {}
        ("compat-update", Some(bytes))
            if compare_versions(&version, version_from_selector(bytes)?)?.is_gt() => {}
        _ => {
            return Err(invalid(
                "wrong install/update operation or non-increasing version",
            ));
        }
    }
    let next = selection(
        &version,
        home,
        worker,
        approval,
        approval_sha,
        worker.parent().ok_or_else(|| invalid("missing package"))?,
    )?;
    require_stopped(unit)?;
    if existing_selection(&path)? != old {
        return Err(invalid("selection changed concurrently"));
    }
    publish(&path, next.as_bytes())?;
    if let Err(error) = systemctl(&["daemon-reload"]) {
        match &old {
            Some(bytes) => publish(&path, bytes)?,
            None => {
                fs::remove_file(&path)?;
                File::open(&directory)?.sync_all()?;
            }
        }
        return Err(error);
    }
    println!("WORKER_COMPAT_RUST_SELECTED version={version}; Worker remains stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_is_single_file_and_preserves_existing_service_policy() {
        let bytes = selection(
            "3.0.1",
            Path::new("/root/.worker_mcp"),
            Path::new("/opt/releases/3.0.1/worker_mcp"),
            Path::new("/etc/owner/approval.json"),
            &"a".repeat(64),
            Path::new("/opt/releases/3.0.1"),
        )
        .unwrap();
        assert_eq!(version_from_selector(bytes.as_bytes()).unwrap(), "3.0.1");
        assert!(!bytes.contains("User="));
        assert!(!bytes.contains("KillMode="));
        assert!(!bytes.contains("Restart="));
        assert!(version_from_selector(b"[Service]\nExecStart=/bin/true\n").is_err());
        assert!(
            selection(
                "3.0.1",
                Path::new("/root/\n[Service]"),
                Path::new("/opt/worker"),
                Path::new("/etc/approval"),
                &"a".repeat(64),
                Path::new("/opt")
            )
            .is_err()
        );
    }
}
