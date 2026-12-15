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

// Selection-only projection of the existing owner approval. The candidate
// Worker's full approval/manifest/enrollment verifier remains authoritative.
#[derive(serde::Deserialize)]
struct PairApproval {
    channel: String,
    platform: String,
    version: String,
    commit: String,
    binary_sha256: String,
    updater: PairToolPin,
}

#[derive(serde::Deserialize)]
struct PairToolPin {
    version: String,
    commit: String,
    binary_sha256: String,
}

fn valid_source_commit(value: &str) -> bool {
    crate::release::valid_hex(value, 40)
        && value != "0000000000000000000000000000000000000000"
        && value != "1111111111111111111111111111111111111111"
}

impl PairApproval {
    fn verify_images(
        &self,
        worker: &Path,
        worker_bytes: &[u8],
        worker_sha: &str,
        updater: &Path,
        updater_bytes: &[u8],
        updater_sha: &str,
    ) -> io::Result<()> {

        if self.channel != "owner-managed"
            || self.platform != "linux/amd64"
            || self.version.len() > 32
            || self.updater.version.len() > 32
            || compare_versions(&self.version, "3.0.0")?.is_lt()
            || compare_versions(&self.updater.version, &self.updater.version).is_err()
            || !valid_source_commit(&self.commit)
            || !valid_source_commit(&self.updater.commit)
            || !valid_sha(worker_sha)
            || !valid_sha(updater_sha)
            || worker_sha == updater_sha
            || self.binary_sha256 != worker_sha
            || self.updater.binary_sha256 != updater_sha
            || worker.parent() != updater.parent()
            || worker.file_name().and_then(|name| name.to_str())
                != Some(format!("owner-managed-{}-worker_mcp-linux-amd64", self.version).as_str())
            || updater.file_name().and_then(|name| name.to_str())
                != Some(format!("owner-managed-{}-mcp-worker-updater-linux-amd64", self.updater.version).as_str())
            || !worker_bytes.starts_with(b"\x7fELF")
            || !updater_bytes.starts_with(b"\x7fELF")
            || sha256(worker_bytes) != worker_sha
            || sha256(updater_bytes) != updater_sha
        {
            return Err(invalid("approved Worker/Updater pair differs"));
        }
        Ok(())
    }

    fn verify_identity(&self, output: &str, updater: bool) -> io::Result<()> {

        let (name, version, commit) = if updater {
            ("mcp-worker-updater", &self.updater.version, &self.updater.commit)
        } else {
            ("worker_mcp", &self.version, &self.commit)
        };
        let prefix = format!("{name} {version} commit={commit} runtime=rustc");
        let compiler = output.strip_prefix(&prefix)
            .and_then(|text| text.strip_suffix(" linux/amd64\n"))
            .ok_or_else(|| invalid("approved component identity differs"))?;
        if compiler.len() > 32 || compare_versions(compiler, compiler).is_err() {
            return Err(invalid("approved component identity differs"));
        }
        Ok(())
    }
}

/// Read-only component pair check. The owner supplies immutable local paths
/// and independent digests; no service operation or new approval is created.
fn check_pair(args: &[OsString]) -> io::Result<String> {

    if args.len() != 7 {
        return Err(invalid("usage: compat-check-pair HOME WORKER UPDATER APPROVAL APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256"));
    }
    let home = Path::new(&args[0]);
    let worker = Path::new(&args[1]);
    let updater = Path::new(&args[2]);
    let approval_path = Path::new(&args[3]);
    let approval_sha = args[4].to_str().ok_or_else(|| invalid("invalid approval pin"))?;
    let worker_sha = args[5].to_str().ok_or_else(|| invalid("invalid worker pin"))?;
    let updater_sha = args[6].to_str().ok_or_else(|| invalid("invalid updater pin"))?;
    secure_directory(home)?;
    let approval_bytes = read_regular(approval_path, 4096)?;
    if !valid_sha(approval_sha)
        || sha256(&approval_bytes) != approval_sha
        || fs::symlink_metadata(approval_path)?.mode() & 0o7777 != 0o444
    {
        return Err(invalid("independent owner approval required"));
    }
    let approval: PairApproval = serde_json::from_slice(&approval_bytes).map_err(io::Error::other)?;
    let worker_bytes = read_regular(worker, MAX_ARTIFACT)?;
    let updater_bytes = read_regular(updater, MAX_ARTIFACT)?;
    approval.verify_images(worker, &worker_bytes, worker_sha, updater, &updater_bytes, updater_sha)?;
    // Verify the complete existing contract, including exact metadata,
    // enrolled identity and the candidate updater hash, before invoking
    // the updater's fixed read-only version probe.
    let package = worker.parent().ok_or_else(|| invalid("missing package"))?;
    let output = crate::lifecycle::run(
        Command::new(worker).arg("compat-check").arg(updater)
            .env_clear().env("PATH", "/usr/bin:/bin")
            .env("MCP_WORKER_WORKER_HOME", home)
            .env("MCP_WORKER_OWNER_APPROVAL", approval_path)
            .env("MCP_WORKER_OWNER_APPROVAL_SHA256", approval_sha)
            .env("MCP_WORKER_RELEASE_DIR", package),
        std::time::Duration::from_secs(10),
    )?;
    approval.verify_identity(&output, false)?;
    let output = crate::lifecycle::run(
        Command::new(updater).arg("release-version").env_clear(),
        std::time::Duration::from_secs(5),
    )?;
    approval.verify_identity(&output, true)?;
    if read_regular(approval_path, 4096)? != approval_bytes
        || sha256(&read_regular(worker, MAX_ARTIFACT)?) != worker_sha
        || sha256(&read_regular(updater, MAX_ARTIFACT)?) != updater_sha
        || fs::symlink_metadata(approval_path)?.mode() & 0o7777 != 0o444
    {
        return Err(invalid("approved pair changed during verification"));
    }
    println!("WORKER_UPDATER_PAIR_CHECK_OK worker={} updater={}", approval.version, approval.updater.version);
    Ok(approval.version)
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

// The owner retains both exact selector digests outside the Worker home.
// A pin for one installation cannot authorize restoring another home.
fn validate_rollback_selection(
    home: &Path,
    current: &[u8],
    previous: &[u8],
    current_sha: &str,
    previous_sha: &str,
) -> io::Result<()> {

    let current_version = version_from_selector(current)?;
    let previous_version = version_from_selector(previous)?;
    let home_line = format!("Environment=\"MCP_WORKER_WORKER_HOME={}\"", safe_path(home)?);
    if !valid_sha(current_sha) || sha256(current) != current_sha
        || !valid_sha(previous_sha) || sha256(previous) != previous_sha
        || !std::str::from_utf8(current).map_err(io::Error::other)?.lines().any(|line| line == home_line)
        || !std::str::from_utf8(previous).map_err(io::Error::other)?.lines().any(|line| line == home_line)
        || !compare_versions(previous_version, current_version)?.is_lt()
    {
        return Err(invalid("rollback selector binding differs"));
    }
    Ok(())
}

/// No automatic service restart: this mirrors Go's stopped-update lifecycle.
/// The same operation is usable locally when the remote Worker is unavailable.
pub fn execute(operation: &str, args: &[OsString]) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid("run as the existing root service owner"));
    }
    if operation == "compat-check-pair" {
        return check_pair(args).map(|_| ());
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
    } else if operation == "compat-rollback-rust" {
        9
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
    // Restore only the exact independently retained prior selector, not
    // an arbitrary downgrade. The original pair may use a different Updater.
    if operation == "compat-rollback-rust" {
        let current = old.as_deref().ok_or_else(|| invalid("no existing Rust selection"))?;
        let current_sha = args[7].to_str().ok_or_else(|| invalid("invalid current selector pin"))?;
        let previous_sha = args[8].to_str().ok_or_else(|| invalid("invalid previous selector pin"))?;
        if !valid_sha(current_sha) || sha256(current) != current_sha || !valid_sha(previous_sha) {
            return Err(invalid("rollback selector pins differ"));
        }
        let version = check_pair(&args[..7])?;
        let worker = Path::new(&args[1]);
        let previous = selection(
            &version, home, worker, Path::new(&args[3]),
            args[4].to_str().ok_or_else(|| invalid("invalid approval pin"))?,
            worker.parent().ok_or_else(|| invalid("missing package"))?,
        )?;
        validate_rollback_selection(home, current, previous.as_bytes(), current_sha, previous_sha)?;
        require_stopped(unit)?;
        if existing_selection(&path)? != old {
            return Err(invalid("selection changed concurrently"));
        }
        publish(&path, previous.as_bytes())?;
        if let Err(error) = systemctl(&["daemon-reload"]) {
            publish(&path, current)?;
            return Err(error);
        }
        println!("WORKER_COMPAT_RUST_ROLLBACK_SELECTED version={version}; Worker remains stopped");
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
    fn owner_pair_pins_both_images_and_runtime_identities() {
        let worker_bytes = b"\x7fELF synthetic worker";
        let updater_bytes = b"\x7fELF synthetic updater";
        let worker_sha = sha256(worker_bytes);
        let updater_sha = sha256(updater_bytes);
        let approval: PairApproval = serde_json::from_value(serde_json::json!({
            "channel":"owner-managed", "platform":"linux/amd64",
            "version":"3.0.6","commit":"a".repeat(40),"binary_sha256":worker_sha,
            "updater":{"version":"0.1.4","commit":"b".repeat(40),"binary_sha256":updater_sha}
        })).unwrap();
        let worker = Path::new("/fixture/owner-managed-3.0.6-worker_mcp-linux-amd64");
        let updater = Path::new("/fixture/owner-managed-0.1.4-mcp-worker-updater-linux-amd64");
        assert!(approval.verify_images(worker, worker_bytes, &worker_sha, updater, updater_bytes, &updater_sha).is_ok());
        assert!(approval.verify_images(worker, worker_bytes, &worker_sha, updater, worker_bytes, &updater_sha).is_err());
        assert!(approval.verify_images(worker, worker_bytes, &worker_sha, updater, updater_bytes, &"0".repeat(64)).is_err());
        assert!(approval.verify_images(worker, worker_bytes, &worker_sha, Path::new("/other/owner-managed-0.1.4-mcp-worker-updater-linux-amd64"), updater_bytes, &updater_sha).is_err());
        let worker_output = format!("worker_mcp 3.0.6 commit={} runtime=rustc1.100.1 linux/amd64\n", "a".repeat(40));
        let updater_output = format!("mcp-worker-updater 0.1.4 commit={} runtime=rustc1.100.1 linux/amd64\n", "b".repeat(40));
        assert!(approval.verify_identity(&worker_output, false).is_ok());
        assert!(approval.verify_identity(&updater_output, true).is_ok());
        assert!(approval.verify_identity(&worker_output, true).is_err());
        assert!(approval.verify_identity(&updater_output.replace("0.1.4", "0.1.3"), true).is_err());
        assert!(approval.verify_identity(&updater_output.replace("rustc1.100.1", "rustc01.100.1"), true).is_err());
        assert!(approval.verify_identity(&updater_output.replace("linux/amd64", "linux/arm64"), true).is_err());
    }

    /// Read-only integration against the exact historical repository package.
    /// The approval below is synthetic and confined to a disposable test
    /// enrollment. It is not an operational owner approval.
    #[test]
    #[ignore = "requires root-owned disposable DEV directory and pinned Linux AMD64 fixture package"]
    fn actual_owner_pair_check_uses_both_real_binaries() {
        use std::os::unix::fs::PermissionsExt;
        use base64::{Engine, engine::general_purpose::STANDARD};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        assert_eq!(unsafe { libc::geteuid() }, 0);
        let package = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("dist/worker");
        let worker = package.join("owner-managed-3.0.6-worker_mcp-linux-amd64");
        let updater = package.join("owner-managed-0.1.4-mcp-worker-updater-linux-amd64");
        let worker_sha = "7bf88275c026fb599bcabba57a48e79288b572a1ac9934520f22ed4561618520";
        let updater_sha = "7332707406523d3b92ba83d252b15e9336cc7402775eb4a3bbad190d60e2d47c";
        let manifest_sha = "cf2cb35dd94769bb9edbbeb9bb893d6fb6d8800b6dca136e254d93033a25f073";
        assert_eq!(sha256(&read_regular(&worker, MAX_ARTIFACT).unwrap()), worker_sha);
        assert_eq!(sha256(&read_regular(&updater, MAX_ARTIFACT).unwrap()), updater_sha);
        assert_eq!(sha256(&read_regular(&package.join("SHA256SUMS"), 4096).unwrap()), manifest_sha);

        let directory = tempfile::Builder::new().prefix("mcp-owner-pair-test-").tempdir_in("/var/lib").unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let home = directory.path().join("fixture-home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let config = r#"{"server_url":"https://127.0.0.1:9","worker_name":"pair-test","profile_name":"pair-test","tmux_session":"","tmux_created_by_worker":false,"allowed_roots":[],"allow_shell":false,"allow_insecure_http":false,"max_job_ms":300000,"updated_at":"2026-12-14T00:00:00Z"}"#;
        let seed = [42_u8; 32];
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut private = vec![0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
        private.extend_from_slice(&seed);
        let mut public = vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
        public.extend_from_slice(key.public_key().as_ref());
        let public_pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(public));
        let id = "11111111-2222-4333-8444-555555555555";
        let state = serde_json::to_vec(&serde_json::json!({
            "worker_id":id,"name":"pair-test","server_url":"https://127.0.0.1:9",
            "enrolled_at":"2026-12-14T00:00:00Z",
            "private_key":format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(private)),
            "public_key":public_pem
        })).unwrap();
        for (name, bytes) in [("config.json", config.as_bytes()), ("state.json", state.as_slice())] {
            let path = home.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let approval = serde_json::to_vec(&serde_json::json!({
            "channel":"owner-managed","platform":"linux/amd64","worker_id":id,
            "config_sha256":sha256(config.as_bytes()),"public_key_sha256":sha256(public_pem.as_bytes()),
            "artifact_commit":"9bd3d95c4e24a8b5c9af13df6f47c6e88164772b",
            "version":"3.0.6","commit":"8b9ab1badc207f3fb9a4109a7de9022d31beed95",
            "manifest_sha256":manifest_sha,"binary_sha256":worker_sha,
            "updater":{"version":"0.1.4","commit":"8b9ab1badc207f3fb9a4109a7de9022d31beed95","binary_sha256":updater_sha}
        })).unwrap();
        let approval_path = directory.path().join("fixture-approval.json");
        fs::write(&approval_path, &approval).unwrap();
        fs::set_permissions(&approval_path, fs::Permissions::from_mode(0o444)).unwrap();
        let args = vec![home.as_os_str().to_owned(), worker.into_os_string(), updater.into_os_string(),
            approval_path.clone().into_os_string(), sha256(&approval).into(), worker_sha.into(), updater_sha.into()];
        check_pair(&args).expect("actual immutable package check");
        let mut wrong = args.clone();
        wrong[6] = "0".repeat(64).into();
        assert!(check_pair(&wrong).is_err());
        wrong = args.clone();
        wrong[4] = "0".repeat(64).into();
        assert!(check_pair(&wrong).is_err());
        fs::set_permissions(&approval_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_pair(&args).is_err());
        fs::set_permissions(&approval_path, fs::Permissions::from_mode(0o444)).unwrap();
        // A different enrollment must fail even with the exact real package.
        let changed = config.replace("pair-test", "wrong-enrollment");
        fs::write(home.join("config.json"), changed.as_bytes()).unwrap();
        assert!(check_pair(&args).is_err());
        assert_eq!(fs::read(home.join("config.json")).unwrap(), changed.as_bytes());
        fs::write(home.join("config.json"), config.as_bytes()).unwrap();
        assert_eq!(fs::read(home.join("config.json")).unwrap(), config.as_bytes());
        assert_eq!(fs::read(home.join("state.json")).unwrap(), state);
        assert_eq!(fs::read(&approval_path).unwrap(), approval);
        assert_eq!(fs::read_dir(&home).unwrap().count(), 2);
    }

    #[test]
    fn rollback_requires_exact_prior_and_current_selectors_for_same_home() {
        let home = Path::new("/root/.worker_mcp");
        let build = |version: &str, selected_home: &Path| {
            let package = PathBuf::from(format!("/opt/releases/{version}"));
            selection(version, selected_home, &package.join("worker_mcp"),
                &package.join("approval.json"), &"a".repeat(64), &package).unwrap()
        };
        let current = build("3.0.6", home);
        let previous = build("3.0.5", home);
        let current_sha = sha256(current.as_bytes());
        let previous_sha = sha256(previous.as_bytes());
        assert!(validate_rollback_selection(home, current.as_bytes(), previous.as_bytes(),
            &current_sha, &previous_sha).is_ok());
        assert!(validate_rollback_selection(home, current.as_bytes(), previous.as_bytes(),
            &"0".repeat(64), &previous_sha).is_err());
        assert!(validate_rollback_selection(home, current.as_bytes(), previous.as_bytes(),
            &current_sha, &"0".repeat(64)).is_err());
        assert!(validate_rollback_selection(home, previous.as_bytes(), current.as_bytes(),
            &previous_sha, &current_sha).is_err());
        assert!(validate_rollback_selection(home, current.as_bytes(), current.as_bytes(),
            &current_sha, &current_sha).is_err());
        let other = build("3.0.5", Path::new("/root/other-home"));
        assert!(validate_rollback_selection(home, current.as_bytes(), other.as_bytes(),
            &current_sha, &sha256(other.as_bytes())).is_err());
    }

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
