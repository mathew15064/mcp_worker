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
    worker_id: String,
    config_sha256: String,
    public_key_sha256: String,
    artifact_commit: String,
    manifest_sha256: String,
    version: String,
    commit: String,
    binary_sha256: String,
    updater: PairToolPin,
    #[serde(default)]
    maintenance_origin: Option<String>,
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

    check_pair_role(args, false)
}

fn read_pair_approval(path: &Path, pin: &str) -> io::Result<(PairApproval, Vec<u8>)> {

    let bytes = read_regular(path, 4096)?;
    if !valid_sha(pin) || sha256(&bytes) != pin
        || fs::symlink_metadata(path)?.mode() & 0o7777 != 0o444
    {
        return Err(invalid("independent owner approval required"));
    }
    let approval = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    Ok((approval, bytes))
}

/// Match the immutable release bundle without sharing agent identity.
fn validate_independent_pair(worker: &PairApproval, maintenance: &PairApproval) -> io::Result<()> {

    for approval in [worker, maintenance] {
        if approval.channel != "owner-managed" || approval.platform != "linux/amd64"
            || !crate::protocol::canonical_uuid(&approval.worker_id)
            || !valid_sha(&approval.config_sha256)
            || !valid_sha(&approval.public_key_sha256)
            || !valid_source_commit(&approval.artifact_commit)
            || !valid_sha(&approval.manifest_sha256)
        {
            return Err(invalid("invalid independent enrollment approval"));
        }
    }
    if worker.maintenance_origin.is_some() || worker.worker_id == maintenance.worker_id
        || worker.config_sha256 == maintenance.config_sha256
        || worker.public_key_sha256 == maintenance.public_key_sha256
        || worker.artifact_commit != maintenance.artifact_commit
        || worker.manifest_sha256 != maintenance.manifest_sha256
        || worker.version != maintenance.version || worker.commit != maintenance.commit
        || worker.binary_sha256 != maintenance.binary_sha256
        || worker.updater.version != maintenance.updater.version
        || worker.updater.commit != maintenance.updater.commit
        || worker.updater.binary_sha256 != maintenance.updater.binary_sha256
    {
        return Err(invalid("independent owner-managed pair binding differs"));
    }
    Ok(())
}

fn disjoint_paths(a: &Path, b: &Path) -> bool {

    !a.starts_with(b) && !b.starts_with(a)
}

/// Local preflight only: no new approval, service control, or trust adoption.
fn check_dual_pair(args: &[OsString]) -> io::Result<()> {

    if args.len() != 10 {
        return Err(invalid("usage: compat-check-dual-pair WORKER_HOME MAINTENANCE_HOME WORKER UPDATER WORKER_APPROVAL WORKER_APPROVAL_SHA256 MAINTENANCE_APPROVAL MAINTENANCE_APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256"));
    }
    let worker_home = Path::new(&args[0]);
    let maintenance_home = Path::new(&args[1]);
    secure_directory(worker_home)?;
    let (maintenance_uid, _) = maintenance_home_owner(maintenance_home)?;
    if maintenance_uid == 0 {
        return Err(invalid("independent non-root maintenance account required"));
    }
    let worker_approval = Path::new(&args[4]);
    let maintenance_approval = Path::new(&args[6]);
    let package = Path::new(&args[2]).parent().ok_or_else(|| invalid("missing package"))?;
    if !disjoint_paths(worker_home, maintenance_home) || worker_approval == maintenance_approval
        || [worker_home, maintenance_home, package].iter().any(|directory|
            worker_approval.starts_with(directory) || maintenance_approval.starts_with(directory))
        || !disjoint_paths(worker_home, package) || !disjoint_paths(maintenance_home, package)
    {
        return Err(invalid("independent homes and external approvals required"));
    }
    let worker_pin = args[5].to_str().ok_or_else(|| invalid("invalid approval pin"))?;
    let maintenance_pin = args[7].to_str().ok_or_else(|| invalid("invalid approval pin"))?;
    let (worker, worker_bytes) = read_pair_approval(worker_approval, worker_pin)?;
    let (maintenance, maintenance_bytes) = read_pair_approval(maintenance_approval, maintenance_pin)?;
    validate_independent_pair(&worker, &maintenance)?;
    let worker_args = [0, 2, 3, 4, 5, 8, 9].map(|i| args[i].clone());
    let maintenance_args = [1, 2, 3, 6, 7, 8, 9].map(|i| args[i].clone());
    check_pair_role(&worker_args, false)?;
    check_pair_role(&maintenance_args, true)?;
    if read_pair_approval(worker_approval, worker_pin)?.1 != worker_bytes
        || read_pair_approval(maintenance_approval, maintenance_pin)?.1 != maintenance_bytes
    {
        return Err(invalid("pair approval changed during verification"));
    }
    println!("OWNER_MANAGED_DUAL_PAIR_PREFLIGHT_OK; no service activation");
    Ok(())
}

/// The maintenance home belongs to its dedicated account, while all
/// package and approval ancestors remain under independent OS ownership.
fn maintenance_home_owner(path: &Path) -> io::Result<(u32, u32)> {

    safe_path(path)?;
    secure_directory(path.parent().ok_or_else(|| invalid("missing maintenance home parent"))?)?;
    let metadata = fs::symlink_metadata(path)?;
    if fs::canonicalize(path)? != path || !metadata.is_dir()
        || metadata.mode() & 0o7777 != 0o700
        || (metadata.uid() != 0 && metadata.gid() == 0) {
        return Err(invalid("private maintenance home required"));
    }
    let caller = unsafe { libc::geteuid() };
    if caller != 0 && metadata.uid() != caller {
        return Err(invalid("maintenance account differs"));
    }
    Ok((metadata.uid(), metadata.gid()))
}

/// Construct only the approved local foreground maintenance helper.
/// The caller already owns the dedicated non-root account. No elevation,
/// systemd operation, enrollment creation or approval publication occurs.
pub fn prepare_maintenance_service(args: &[OsString]) -> io::Result<Command> {

    if args.len() != 6 || unsafe { libc::geteuid() } == 0 {
        return Err(invalid("non-root owner-managed maintenance service required"));
    }
    require_maintenance_service_scope(&fs::read_to_string("/proc/self/cgroup")?)?;
    let home = Path::new(&args[0]);
    let worker = Path::new(&args[1]);
    let approval = Path::new(&args[2]);
    let updater = fs::read_link("/proc/self/exe")?;
    let package = worker.parent().ok_or_else(|| invalid("missing package"))?;
    if !disjoint_paths(home, package) || approval.starts_with(home)
        || approval.starts_with(package) {
        return Err(invalid("independent maintenance home and approval required"));
    }
    let pair_args = [
        args[0].clone(), args[1].clone(), updater.into_os_string(),
        args[2].clone(), args[3].clone(), args[4].clone(), args[5].clone(),
    ];
    check_pair_role(&pair_args, true)?;
    let mut command = Command::new(worker);
    command.arg("owner-maintenance-daemon")
        .current_dir(home)
        .env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home)
        .env("MCP_WORKER_WORKER_HOME", home)
        .env("MCP_WORKER_OWNER_APPROVAL", approval)
        .env("MCP_WORKER_OWNER_APPROVAL_SHA256", &args[3])
        .env("MCP_WORKER_RELEASE_DIR", package);
    Ok(command)
}

fn check_pair_role(args: &[OsString], maintenance: bool) -> io::Result<String> {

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
    let maintenance_account = if maintenance {
        Some(maintenance_home_owner(home)?)
    } else {
        secure_directory(home)?;
        None
    };
    let (approval, approval_bytes) = read_pair_approval(approval_path, approval_sha)?;
    if !maintenance && approval.maintenance_origin.is_some() {
        return Err(invalid("maintenance approval cannot select execution role"));
    }
    let worker_bytes = read_regular(worker, MAX_ARTIFACT)?;
    let updater_bytes = read_regular(updater, MAX_ARTIFACT)?;
    approval.verify_images(worker, &worker_bytes, worker_sha, updater, &updater_bytes, updater_sha)?;
    // Verify the complete existing contract, including exact metadata,
    // enrolled identity and the candidate updater hash, before invoking
    // the updater's fixed read-only version probe.
    let package = worker.parent().ok_or_else(|| invalid("missing package"))?;
    let mut probe = Command::new(worker);
    probe.arg(if maintenance { "compat-check-maintenance" } else { "compat-check" })
        .arg(updater)
        .env_clear().env("PATH", "/usr/bin:/bin")
        .env("MCP_WORKER_WORKER_HOME", home)
        .env("MCP_WORKER_OWNER_APPROVAL", approval_path)
        .env("MCP_WORKER_OWNER_APPROVAL_SHA256", approval_sha)
        .env("MCP_WORKER_RELEASE_DIR", package);
    let mut updater_probe=Command::new(updater);
    updater_probe.arg("release-version").env_clear();
    if let Some((uid, gid)) = maintenance_account {
        // Both binaries must be executable by the actual maintenance
        // account, not merely readable by the independent root reviewer.
        for command in [&mut probe,&mut updater_probe] {
            command.current_dir(home).env("HOME",home);
            if unsafe { libc::geteuid() } == 0 && uid != 0 {
                use std::os::unix::process::CommandExt;
                command.uid(uid).gid(gid);
            }
        }
    }
    let output = crate::lifecycle::run(&mut probe, std::time::Duration::from_secs(10))?;
    approval.verify_identity(&output, false)?;
    let output = crate::lifecycle::run(&mut updater_probe,std::time::Duration::from_secs(5))?;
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

const MAINTENANCE_UNIT: &str = "mcp_worker_updater.service";

fn require_maintenance_service_scope(cgroup: &str) -> io::Result<()> {

    let expected = format!("0::/system.slice/{MAINTENANCE_UNIT}");
    if cgroup.lines().count() != 1 || cgroup.trim_end() != expected {
        return Err(invalid("independent maintenance service scope required"));
    }
    Ok(())
}

/// An approved local service observation. It does not grant systemd
/// authority. In particular the peer adapter can never stop or start a unit.
struct OwnerManagedPeer {
    unit: &'static str,
    uid: u32,
    executable: PathBuf,
    image_sha: String,
    helper: Option<(PathBuf, String)>,
}

fn validate_service_processes(main_pid: u32, processes: &[u32], helper: bool) -> io::Result<()> {

    let expected_count = if main_pid == 0 { 0 } else if helper { 2 } else { 1 };
    if processes.len() != expected_count
        || (main_pid != 0 && (main_pid <= 1 || !processes.contains(&main_pid)))
        || processes.iter().any(|pid| *pid <= 1)
        || (processes.len() == 2 && processes[0] == processes[1]) {
        return Err(invalid("service process membership differs"));
    }
    Ok(())
}

impl OwnerManagedPeer {
    fn verify_image(&self, pid: u32, executable: &Path, digest: &str) -> io::Result<()> {

        let process = PathBuf::from(format!("/proc/{pid}"));
        let image = process.join("exe");
        let running = fs::metadata(&image)?;
        let installed = fs::symlink_metadata(executable)?;
        if fs::metadata(&process)?.uid() != self.uid
            || fs::read_link(&image)? != executable
            || (running.dev(), running.ino()) != (installed.dev(), installed.ino())
            || sha256(&read_regular(executable, MAX_ARTIFACT)?) != digest
            || fs::read_to_string(process.join("cgroup"))?.trim_end()
                != format!("0::/system.slice/{}", self.unit) {
            return Err(invalid("owner-managed running image differs"));
        }
        Ok(())
    }

    fn snapshot(&self) -> io::Result<String> {

        crate::lifecycle::run(
            Command::new("/usr/bin/systemctl")
                .args(["show", "--no-pager",
                    "--property=LoadState,ActiveState,SubState,MainPID,User,Type,KillMode,ControlGroup,FragmentPath",
                    self.unit])
                .env_clear().env("PATH", "/usr/bin:/bin"),
            std::time::Duration::from_secs(5),
        )
    }

    fn inspect(&self, executable: &Path) -> io::Result<Option<u32>> {

        if executable != self.executable || sha256(&read_regular(executable, MAX_ARTIFACT)?) != self.image_sha {
            return Err(invalid("owner-managed executable pin differs"));
        }
        let observation = self.snapshot()?;
        let fields: std::collections::BTreeMap<_, _> = observation.lines()
            .filter_map(|line| line.split_once('=')).collect();
        let fragment = format!("/etc/systemd/system/{}", self.unit);
        let uid = self.uid.to_string();
        let user = fields.get("User").copied();
        if fields.get("LoadState") != Some(&"loaded")
            || fields.get("FragmentPath") != Some(&fragment.as_str())
            || fields.get("KillMode") != Some(&"control-group")
            || !matches!(fields.get("Type"), Some(&"simple" | &"exec"))
            || !(user == Some(uid.as_str()) || (self.uid == 0 && matches!(user, Some("" | "root")))) {
            return Err(invalid("owner-managed unit binding differs"));
        }
        read_regular(Path::new(&fragment), 8192)?;
        let main_pid: u32 = fields.get("MainPID")
            .ok_or_else(|| invalid("missing MainPID"))?.parse().map_err(io::Error::other)?;
        let expected_group = format!("/system.slice/{}", self.unit);
        let group = fields.get("ControlGroup").copied();
        let stopped = main_pid == 0 && fields.get("ActiveState") == Some(&"inactive")
            && fields.get("SubState") == Some(&"dead");
        if !(stopped || main_pid > 1 && fields.get("ActiveState") == Some(&"active")
            && fields.get("SubState") == Some(&"running"))
            || !(group == Some(expected_group.as_str()) || stopped && group == Some("")) {
            return Err(invalid("owner-managed service state uncertain"));
        }
        let directory = PathBuf::from(format!("/sys/fs/cgroup{expected_group}"));
        let processes = match fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries {
                    if entry?.file_type()?.is_dir() {
                        return Err(invalid("owner-managed service has child cgroups"));
                    }
                }
                fs::read_to_string(directory.join("cgroup.procs"))?.split_whitespace()
                    .map(|value| value.parse::<u32>().map_err(io::Error::other))
                    .collect::<io::Result<Vec<_>>>()?
            }
            Err(error) if stopped && error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        validate_service_processes(main_pid, &processes, self.helper.is_some())?;
        if !stopped {
            self.verify_image(main_pid, executable, &self.image_sha)?;
            if let Some((helper, digest)) = &self.helper {
                let child = *processes.iter().find(|pid| **pid != main_pid)
                    .ok_or_else(|| invalid("maintenance helper missing"))?;
                self.verify_image(child, helper, digest)?;
                let status = fs::read_to_string(format!("/proc/{child}/status"))?;
                let parent = status.lines().find_map(|line| line.strip_prefix("PPid:"))
                    .and_then(|value| value.trim().parse::<u32>().ok());
                if parent != Some(main_pid) {
                    return Err(invalid("maintenance supervisor differs"));
                }
            }
        }
        if observation != self.snapshot()? {
            return Err(invalid("owner-managed service observation changed"));
        }
        Ok(if stopped { None } else { Some(main_pid) })
    }
}

impl crate::lifecycle::Lifecycle for OwnerManagedPeer {
    fn binding(&self) -> String {

        format!("owner-managed-observer:{}:{}:{}", self.unit, self.uid, self.image_sha)
    }

    fn require_idle(&mut self, _executable: &Path) -> io::Result<()> {

        Err(io::Error::new(io::ErrorKind::Unsupported, "authenticated workload drain required"))
    }

    fn require_running(&mut self, executable: &Path) -> io::Result<()> {

        self.inspect(executable)?.ok_or_else(|| invalid("approved service not running"))?;
        Ok(())
    }

    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {

        if self.inspect(executable)?.is_some() {
            return Err(invalid("approved service still running"));
        }
        Ok(())
    }

    fn stop(&mut self, _executable: &Path) -> io::Result<()> {

        Err(io::Error::new(io::ErrorKind::PermissionDenied, "owner-managed observer cannot control services"))
    }

    fn start(&mut self, _executable: &Path) -> io::Result<()> {

        Err(io::Error::new(io::ErrorKind::PermissionDenied, "owner-managed observer cannot control services"))
    }
}

// Separate local privilege boundary. No DEV receipt can authorize this
// controller, and no network input selects a path, unit or executable.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlTarget { Worker, Maintenance }

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlEndpoint {
    home: PathBuf,
    worker: PathBuf,
    updater: PathBuf,
    approval: PathBuf,
    approval_sha256: String,
    worker_sha256: String,
    updater_sha256: String,
    unit_sha256: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlPolicy {
    transaction: String,
    boot_id: String,
    target: ControlTarget,
    worker: ControlEndpoint,
    maintenance: ControlEndpoint,
    gateway_key_hex: String,
    state_dir: PathBuf,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainGrant {
    domain: String,
    policy_sha256: String,
    transaction: String,
    target_id: String,
    peer_id: String,
    target_pid: u32,
    peer_pid: u32,
    target_sha256: String,
    peer_sha256: String,
    target_generation: String,
    peer_generation: String,
    phase: String,
    issued_at: u64,
    expires_at: u64,
}

fn verify_drain_grant(bytes: &[u8], signature: &[u8], key: &[u8],
    policy_sha: &str, transaction: &str, now: u64) -> io::Result<DrainGrant> {

    if bytes.len()>4096 || signature.len()!=64 || key.len()!=32 || !valid_sha(policy_sha) {
        return Err(invalid("invalid maintenance grant envelope"));
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519,key)
        .verify(bytes,signature).map_err(|_|invalid("maintenance grant signature differs"))?;
    let grant:DrainGrant=serde_json::from_slice(bytes).map_err(io::Error::other)?;
    if grant.domain!="mcp-owner-service-drain-v1" || grant.policy_sha256!=policy_sha
        || grant.transaction!=transaction || !crate::protocol::canonical_uuid(transaction)
        || !crate::protocol::canonical_uuid(&grant.target_id)
        || !crate::protocol::canonical_uuid(&grant.peer_id) || grant.target_id==grant.peer_id
        || grant.target_pid<=1 || grant.peer_pid<=1 || grant.target_pid==grant.peer_pid
        || !valid_sha(&grant.target_sha256) || !valid_sha(&grant.peer_sha256)
        || grant.target_generation.is_empty() || grant.target_generation.len()>128
        || grant.peer_generation.is_empty() || grant.peer_generation.len()>128
        || grant.phase!="blocked" || grant.issued_at>now || grant.expires_at<=now
        || grant.expires_at.saturating_sub(grant.issued_at)>30 {
        return Err(invalid("maintenance grant binding or freshness differs"));
    }
    Ok(grant)
}

fn unit_pin(unit: &str, expected: &str) -> io::Result<()> {

    if !matches!(unit,"worker_mcp.service"|"mcp_worker_updater.service") || !valid_sha(expected) {
        return Err(invalid("fixed controller unit required"));
    }
    let status=crate::lifecycle::run(Command::new("/usr/bin/systemctl")
        .args(["show","--no-pager","--property=NeedDaemonReload","--value",unit])
        .env_clear().env("PATH","/usr/bin:/bin"),std::time::Duration::from_secs(5))?;
    let contents=crate::lifecycle::run(Command::new("/usr/bin/systemctl")
        .args(["cat","--no-pager",unit]).env_clear().env("PATH","/usr/bin:/bin"),
        std::time::Duration::from_secs(5))?;
    let after=crate::lifecycle::run(Command::new("/usr/bin/systemctl")
        .args(["show","--no-pager","--property=NeedDaemonReload","--value",unit])
        .env_clear().env("PATH","/usr/bin:/bin"),std::time::Duration::from_secs(5))?;
    if status.trim()!="no" || after!=status || sha256(contents.as_bytes())!=expected {
        return Err(invalid("owner-approved unit definition differs"));
    }
    Ok(())
}

impl ControlEndpoint {
    fn observe(&self, maintenance: bool) -> io::Result<(PairApproval,OwnerManagedPeer)> {

        let args=[
            self.home.as_os_str().to_owned(),self.worker.as_os_str().to_owned(),
            self.updater.as_os_str().to_owned(),self.approval.as_os_str().to_owned(),
            self.approval_sha256.clone().into(),self.worker_sha256.clone().into(),self.updater_sha256.clone().into(),
        ];
        check_pair_role(&args,maintenance)?;
        let (approval,_)=read_pair_approval(&self.approval,&self.approval_sha256)?;
        let (unit,uid,executable,image_sha,helper)=if maintenance {
            let (uid,_)=maintenance_home_owner(&self.home)?;
            if uid==0 || approval.maintenance_origin.is_none() {
                return Err(invalid("independent maintenance account and origin required"));
            }
            (MAINTENANCE_UNIT,uid,self.updater.clone(),self.updater_sha256.clone(),
                Some((self.worker.clone(),self.worker_sha256.clone())))
        } else {
            if service_unit(&self.home)?!="worker_mcp.service" {
                return Err(invalid("fixed execution service required"));
            }
            ("worker_mcp.service",0,self.worker.clone(),self.worker_sha256.clone(),None)
        };
        unit_pin(unit,&self.unit_sha256)?;
        Ok((approval,OwnerManagedPeer{unit,uid,executable,image_sha,helper}))
    }
}

fn controller_time() -> io::Result<u64> {
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?.as_secs())
}

/// A deliberately narrow local same-image lifecycle primitive. It cannot
/// change selectors, install binaries or accept releases. It is not exposed
/// by the CLI until the owner-managed drain issuer and recovery integration
/// exist. The root service definition remains an independent owner action.
pub struct OwnerServiceController {
    policy_path: PathBuf,
    policy_sha: String,
    policy: ControlPolicy,
    target: OwnerManagedPeer,
    peer: OwnerManagedPeer,
    target_id: String,
    peer_id: String,
    grant: DrainGrant,
    _controller_lock: File,
    armed: Option<File>,
    stopped: bool,
}

impl OwnerServiceController {
    pub fn authorize(policy_path: &Path, policy_sha: &str,
        receipt: &[u8], signature: &[u8]) -> io::Result<Self> {

        if unsafe { libc::geteuid() }!=0
            || fs::read_to_string("/proc/self/cgroup")?.trim_end()
                !="0::/system.slice/mcp_worker_maintenance_controller.service" {
            return Err(invalid("independent OS-owner controller scope required"));
        }
        let bytes=read_regular(policy_path,16384)?;
        if !valid_sha(policy_sha) || sha256(&bytes)!=policy_sha
            || fs::symlink_metadata(policy_path)?.mode() & 0o7777 != 0o444 {
            return Err(invalid("independent controller policy required"));
        }
        let policy:ControlPolicy=serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()!=policy.boot_id
            || !disjoint_paths(&policy.worker.home,&policy.maintenance.home)
            || policy.worker.approval==policy.maintenance.approval {
            return Err(invalid("controller boot or pair differs"));
        }
        secure_directory(&policy.state_dir)?;
        if fs::metadata(&policy.state_dir)?.mode() & 0o7777 != 0o700 {
            return Err(invalid("private controller journal directory required"));
        }
        for endpoint in [&policy.worker,&policy.maintenance] {
            let package=endpoint.worker.parent().ok_or_else(||invalid("missing package"))?;
            if !disjoint_paths(&policy.state_dir,&endpoint.home)
                || !disjoint_paths(&policy.state_dir,package)
                || !disjoint_paths(&policy.worker.home,package)
                || !disjoint_paths(&policy.maintenance.home,package)
                || endpoint.approval.starts_with(&policy.worker.home)
                || endpoint.approval.starts_with(&policy.maintenance.home)
                || endpoint.approval.starts_with(package)
                || policy_path.starts_with(&endpoint.home) || policy_path.starts_with(package) {
                return Err(invalid("controller policy and enrollment paths must be independent"));
            }
        }
        let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
            .open(policy.state_dir.join("controller.lock"))?;
        let lock_info=lock.metadata()?;
        if !lock_info.is_file() || lock_info.uid()!=0 || lock_info.nlink()!=1
            || lock_info.mode() & 0o7777 != 0o600 {
            return Err(invalid("private controller lock required"));
        }
        lock.try_lock().map_err(io::Error::other)?;
        let key=hex::decode(&policy.gateway_key_hex).map_err(io::Error::other)?;
        let grant=verify_drain_grant(receipt,signature,&key,policy_sha,&policy.transaction,controller_time()?)?;
        let (worker_approval,worker)=policy.worker.observe(false)?;
        let (maintenance_approval,maintenance)=policy.maintenance.observe(true)?;
        if worker_approval.worker_id==maintenance_approval.worker_id
            || worker_approval.public_key_sha256==maintenance_approval.public_key_sha256
            || worker_approval.config_sha256==maintenance_approval.config_sha256 {
            return Err(invalid("independent controller enrollments required"));
        }
        let (target,peer,target_id,peer_id)=match policy.target {
            ControlTarget::Worker=>(worker,maintenance,worker_approval.worker_id,maintenance_approval.worker_id),
            ControlTarget::Maintenance=>(maintenance,worker,maintenance_approval.worker_id,worker_approval.worker_id),
        };
        let controller=Self {policy_path:policy_path.to_owned(),policy_sha:policy_sha.into(),policy,
            target,peer,target_id,peer_id,grant,_controller_lock:lock,armed:None,stopped:false};
        controller.require_drain(&controller.target.executable)?;
        Ok(controller)
    }

    fn require_policy(&self) -> io::Result<()> {

        if unsafe { libc::geteuid() }!=0
            || fs::read_to_string("/proc/self/cgroup")?.trim_end()
                !="0::/system.slice/mcp_worker_maintenance_controller.service"
            || sha256(&read_regular(&self.policy_path,16384)?)!=self.policy_sha
            || fs::symlink_metadata(&self.policy_path)?.mode() & 0o7777 != 0o444
            || fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()!=self.policy.boot_id {
            return Err(invalid("controller authority changed"));
        }
        secure_directory(&self.policy.state_dir)?;
        if fs::metadata(&self.policy.state_dir)?.mode() & 0o7777 != 0o700 {
            return Err(invalid("controller journal directory changed"));
        }
        for endpoint in [&self.policy.worker,&self.policy.maintenance] {
            read_pair_approval(&endpoint.approval,&endpoint.approval_sha256)?;
        }
        unit_pin("worker_mcp.service",&self.policy.worker.unit_sha256)?;
        unit_pin(MAINTENANCE_UNIT,&self.policy.maintenance.unit_sha256)
    }

    fn require_drain(&self, executable: &Path) -> io::Result<()> {

        self.require_policy()?;
        let now=controller_time()?;
        if now<self.grant.issued_at || now>=self.grant.expires_at
            || self.grant.target_id!=self.target_id || self.grant.peer_id!=self.peer_id
            || self.grant.target_sha256!=self.target.image_sha || self.grant.peer_sha256!=self.peer.image_sha
            || self.target.inspect(executable)?!=Some(self.grant.target_pid)
            || self.peer.inspect(&self.peer.executable)?!=Some(self.grant.peer_pid) {
            return Err(invalid("fresh authenticated drain and exact pair required"));
        }
        Ok(())
    }

    fn request(&self, operation: &'static str) -> io::Result<()> {
        self.require_policy()?;
        crate::lifecycle::run(Command::new("/usr/bin/systemctl")
            .args(["--no-ask-password",operation,self.target.unit])
            .env_clear().env("PATH","/usr/bin:/bin"),std::time::Duration::from_secs(15))?;
        Ok(())
    }

    fn journal(&mut self, phase: &str) -> io::Result<()> {
        let file=self.armed.as_mut().ok_or_else(||invalid("missing controller journal"))?;
        file.write_all(phase.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    }
}

impl crate::lifecycle::Lifecycle for OwnerServiceController {
    fn binding(&self) -> String {
        format!("owner-controller:{}:{}",self.policy_sha,self.policy.transaction)
    }

    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {
        if self.armed.is_some() {
            return Err(invalid("controller grant already used"));
        }
        self.require_drain(executable)
    }

    fn stop(&mut self, executable: &Path) -> io::Result<()> {
        self.require_idle(executable)?;
        // Persist the one-use intent before making a service-control request.
        // An ambiguous failure remains armed for independent owner recovery.
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC)
            .open(self.policy.state_dir.join(format!("{}.control",self.policy.transaction)))?;
        writeln!(file,"{}\narmed",self.policy_sha)?;
        file.sync_all()?;
        File::open(&self.policy.state_dir)?.sync_all()?;
        self.armed=Some(file);
        self.require_drain(executable)?;
        self.request("stop")?;
        self.require_stopped(executable)?;
        self.stopped=true;
        self.journal("stopped")
    }

    fn start(&mut self, executable: &Path) -> io::Result<()> {
        // Only restore the exact previously approved image, never select a
        // candidate or release a Gateway fence. Independent recovery is
        // required if stop/start or the journal result is ambiguous.
        if !self.stopped || self.armed.is_none() {
            return Err(invalid("no confirmed stopped controller transaction"));
        }
        self.require_stopped(executable)?;
        self.journal("restore-requested")?;
        self.stopped=false;
        self.request("start")?;
        self.require_running(executable)?;
        self.journal("restored")
    }

    fn require_running(&mut self, executable: &Path) -> io::Result<()> {
        self.require_policy()?;
        crate::lifecycle::Lifecycle::require_running(&mut self.target,executable)
    }

    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {
        self.require_policy()?;
        crate::lifecycle::Lifecycle::require_stopped(&mut self.target,executable)
    }
}

/// Check a single locally approved service. Never accepts a release or
/// infers idle remote workloads from an OS process observation.
fn check_owner_service(args: &[OsString]) -> io::Result<()> {

    use crate::lifecycle::Lifecycle;
    if args.len() != 8 {
        return Err(invalid("usage: compat-check-service ROLE HOME WORKER UPDATER APPROVAL APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256"));
    }
    let maintenance = match args[0].to_str() {
        Some("worker") => false,
        Some("maintenance") => true,
        _ => return Err(invalid("invalid owner-managed service role")),
    };
    check_pair_role(&args[1..], maintenance)?;
    let home = Path::new(&args[1]);
    let worker = PathBuf::from(&args[2]);
    let updater = PathBuf::from(&args[3]);
    let worker_sha = args[6].to_str().ok_or_else(|| invalid("invalid Worker pin"))?.to_owned();
    let updater_sha = args[7].to_str().ok_or_else(|| invalid("invalid Updater pin"))?.to_owned();
    let (unit, uid, executable, image_sha, helper) = if maintenance {
        let (uid, _) = maintenance_home_owner(home)?;
        if uid == 0 {
            return Err(invalid("independent non-root maintenance account required"));
        }
        (MAINTENANCE_UNIT, uid, updater, updater_sha, Some((worker, worker_sha)))
    } else {
        (service_unit(home)?, 0, worker, worker_sha, None)
    };
    let mut service = OwnerManagedPeer { unit, uid, executable, image_sha, helper };
    let executable = service.executable.clone();
    service.require_running(&executable)?;
    println!("OWNER_MANAGED_SERVICE_OBSERVED unit={unit}; no control or MCP acceptance");
    Ok(())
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

// Local selector recovery is independent of signed release trust. Keep the
// exact pre-change selection until systemd has loaded the new selection.
// This does not accept an activated release or authorize a service restart.
const SELECTOR_RECOVERY: &str = ".owner-managed-selector-recovery.json";
const MAX_SELECTOR_RECOVERY: usize = 65536;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectorRecovery {
    home: PathBuf,
    unit: String,
    previous: Option<String>,
    attempted: Option<String>,
}

impl SelectorRecovery {
    fn new(home: &Path, unit: &str, previous: Option<&[u8]>,
        attempted: Option<&[u8]>) -> io::Result<Self> {

        let decode = |bytes: Option<&[u8]>| bytes.map(|value|
            String::from_utf8(value.to_vec()).map_err(io::Error::other)).transpose();
        let record=Self {home:home.to_owned(),unit:unit.to_owned(),
            previous:decode(previous)?,attempted:decode(attempted)?};
        record.validate(home,unit)?;
        Ok(record)
    }

    fn validate(&self, home: &Path, unit: &str) -> io::Result<()> {

        if self.home!=home || self.unit!=unit
            || !matches!(unit,"worker_mcp.service"|"mcp_worker.service")
            || self.previous==self.attempted {
            return Err(invalid("selector recovery binding differs"));
        }
        let home_line=format!("Environment=\"MCP_WORKER_WORKER_HOME={}\"",safe_path(home)?);
        for selector in [&self.previous,&self.attempted].into_iter().flatten() {
            version_from_selector(selector.as_bytes())?;
            if selector.len()>8192 || !selector.lines().any(|line|line==home_line) {
                return Err(invalid("selector recovery home differs"));
            }
        }
        Ok(())
    }

    fn previous(&self) -> Option<&[u8]> {
        self.previous.as_deref().map(str::as_bytes)
    }

    fn attempted(&self) -> Option<&[u8]> {
        self.attempted.as_deref().map(str::as_bytes)
    }

    fn require_known(&self, observed: Option<&[u8]>) -> io::Result<()> {
        if observed!=self.previous() && observed!=self.attempted() {
            return Err(invalid("unknown selector; independent owner reconciliation required"));
        }
        Ok(())
    }
}

fn read_selector_recovery(directory: &Path) -> io::Result<Vec<u8>> {

    let journal=directory.join(SELECTOR_RECOVERY);
    let bytes=read_regular(&journal,MAX_SELECTOR_RECOVERY)?;
    if fs::symlink_metadata(&journal)?.mode() & 0o7777!=0o600 {
        return Err(invalid("private selector recovery journal required"));
    }
    Ok(bytes)
}

fn write_selector_recovery(directory: &Path, record: &SelectorRecovery) -> io::Result<Vec<u8>> {

    secure_directory(directory)?;
    let bytes=serde_json::to_vec(record).map_err(io::Error::other)?;
    if bytes.len()>MAX_SELECTOR_RECOVERY {
        return Err(invalid("selector recovery journal too large"));
    }
    let mut file=NamedTempFile::new_in(directory)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(directory.join(SELECTOR_RECOVERY)).map_err(|error|error.error)?;
    File::open(directory)?.sync_all()?;
    Ok(bytes)
}

fn set_selector(path: &Path, next: Option<&[u8]>) -> io::Result<()> {

    match next {
        Some(bytes)=>publish(path,bytes),
        None=>{
            match fs::remove_file(path) {
                Ok(())=>{},
                Err(error) if error.kind()==io::ErrorKind::NotFound=>{},
                Err(error)=>return Err(error),
            }
            File::open(path.parent().ok_or_else(||invalid("missing selector parent"))?)?.sync_all()
        },
    }
}

fn clear_selector_recovery(directory: &Path, bytes: &[u8]) -> io::Result<()> {

    if read_selector_recovery(directory)?!=bytes {
        return Err(invalid("selector recovery journal changed"));
    }
    fs::remove_file(directory.join(SELECTOR_RECOVERY))?;
    File::open(directory)?.sync_all()
}

fn recover_selector(directory: &Path, record: &SelectorRecovery, bytes: &[u8]) -> io::Result<()> {

    // The owner lock remains held by the caller throughout recovery.
    require_stopped(&record.unit)?;
    if read_selector_recovery(directory)?!=bytes {
        return Err(invalid("selector recovery journal changed"));
    }
    let path=directory.join(SELECTOR);
    let observed=existing_selection(&path)?;
    record.require_known(observed.as_deref())?;
    if observed.as_deref()!=record.previous() {
        set_selector(&path,record.previous())?;
    }
    require_stopped(&record.unit)?;
    systemctl(&["daemon-reload"])?;
    require_stopped(&record.unit)?;
    if existing_selection(&path)?.as_deref()!=record.previous() {
        return Err(invalid("selector recovery verification failed"));
    }
    clear_selector_recovery(directory,bytes)
}

fn switch_selector(home: &Path, unit: &str, directory: &Path,
    previous: Option<&[u8]>, attempted: Option<&[u8]>) -> io::Result<()> {

    let record=SelectorRecovery::new(home,unit,previous,attempted)?;
    let path=directory.join(SELECTOR);
    require_stopped(unit)?;
    if existing_selection(&path)?.as_deref()!=previous {
        return Err(invalid("selection changed concurrently"));
    }
    let bytes=write_selector_recovery(directory,&record)?;
    println!("OWNER_SELECTOR_RECOVERY_SHA256 {}",sha256(&bytes));
    let result=(|| {
        require_stopped(unit)?;
        if existing_selection(&path)?.as_deref()!=previous {
            return Err(invalid("selection changed concurrently"));
        }
        set_selector(&path,attempted)?;
        systemctl(&["daemon-reload"])?;
        require_stopped(unit)?;
        if existing_selection(&path)?.as_deref()!=attempted {
            return Err(invalid("selector verification failed"));
        }
        Ok(())
    })();
    if let Err(error)=result {
        recover_selector(directory,&record,&bytes)?;
        return Err(error);
    }
    clear_selector_recovery(directory,&bytes)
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
    if operation == "compat-check-dual-pair" {
        return check_dual_pair(args);
    }
    if operation == "compat-check-service" {
        return check_owner_service(args);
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
    let expected_count = if operation == "compat-recover-selector" {
        2
    } else if operation == "compat-rollback-go" {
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
    if operation=="compat-recover-selector" {
        let pin=args[1].to_str().ok_or_else(||invalid("invalid recovery journal pin"))?;
        let bytes=read_selector_recovery(&directory)?;
        if !valid_sha(pin) || sha256(&bytes)!=pin {
            return Err(invalid("independent recovery journal pin required"));
        }
        let record:SelectorRecovery=serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        record.validate(home,unit)?;
        recover_selector(&directory,&record,&bytes)?;
        println!("OWNER_SELECTOR_RECOVERED; Worker remains stopped");
        return Ok(());
    }
    match fs::symlink_metadata(directory.join(SELECTOR_RECOVERY)) {
        Err(error) if error.kind()==io::ErrorKind::NotFound=>{},
        Err(error)=>return Err(error),
        Ok(_)=>return Err(invalid("pending selector recovery; no new selection permitted")),
    }
    let old = existing_selection(&path)?;
    if operation == "compat-rollback-go" {
        if old.is_none() {
            return Err(invalid("no existing Rust selection"));
        }
        switch_selector(home,unit,&directory,old.as_deref(),None)?;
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
        switch_selector(home,unit,&directory,Some(current),Some(previous.as_bytes()))?;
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
    switch_selector(home,unit,&directory,old.as_deref(),Some(next.as_bytes()))?;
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
            "worker_id":"11111111-2222-4333-8444-555555555555",
            "config_sha256":"c".repeat(64),"public_key_sha256":"d".repeat(64),
            "artifact_commit":"e".repeat(40),"manifest_sha256":"f".repeat(64),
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

    #[test]
    fn dual_pair_requires_independent_identity_and_exact_common_bundle() {

        let base = serde_json::json!({
            "channel":"owner-managed","platform":"linux/amd64",
            "worker_id":"11111111-2222-4333-8444-555555555555",
            "config_sha256":"a".repeat(64),"public_key_sha256":"b".repeat(64),
            "artifact_commit":"c".repeat(40),"manifest_sha256":"d".repeat(64),
            "version":"3.0.9","commit":"e".repeat(40),"binary_sha256":"f".repeat(64),
            "updater":{"version":"0.1.8","commit":"e".repeat(40),"binary_sha256":"9".repeat(64)}
        });
        let worker: PairApproval = serde_json::from_value(base.clone()).unwrap();
        let mut peer = base.clone();
        peer["worker_id"] = serde_json::json!("22222222-3333-4444-8555-666666666666");
        peer["config_sha256"] = serde_json::json!("1".repeat(64));
        peer["public_key_sha256"] = serde_json::json!("2".repeat(64));
        let check = |value| validate_independent_pair(&worker, &serde_json::from_value(value).unwrap());
        assert!(check(peer.clone()).is_ok());
        for field in ["worker_id", "config_sha256", "public_key_sha256"] {
            let mut wrong = peer.clone();
            wrong[field] = base[field].clone();
            assert!(check(wrong).is_err(), "{field}");
        }
        for field in ["artifact_commit", "manifest_sha256", "binary_sha256"] {
            let mut wrong = peer.clone();
            wrong[field] = serde_json::json!("7".repeat(if field == "artifact_commit" { 40 } else { 64 }));
            assert!(check(wrong).is_err(), "{field}");
        }
        let mut wrong = peer;
        wrong["updater"]["binary_sha256"] = serde_json::json!("8".repeat(64));
        assert!(check(wrong).is_err());
        assert!(!disjoint_paths(Path::new("/fixture/worker"), Path::new("/fixture/worker/peer")));
        assert!(!disjoint_paths(Path::new("/fixture/worker"), Path::new("/fixture/worker")));
        assert!(disjoint_paths(Path::new("/fixture/worker"), Path::new("/fixture/maintenance")));
    }

    #[test]
    fn owner_managed_service_observer_rejects_unbound_scope_and_processes() {

        assert!(require_maintenance_service_scope("0::/system.slice/mcp_worker_updater.service\n").is_ok());
        for other in ["0::/system.slice/worker_mcp.service", "0::/rust.slice/rust-worker-dev.service",
            "0::/system.slice/mcp_worker_updater.service/child", "0::/user.slice", ""] {
            assert!(require_maintenance_service_scope(other).is_err());
        }
        assert!(validate_service_processes(0, &[], false).is_ok());
        assert!(validate_service_processes(0, &[], true).is_ok());
        assert!(validate_service_processes(42, &[42], false).is_ok());
        assert!(validate_service_processes(42, &[42, 43], true).is_ok());
        assert!(validate_service_processes(42, &[42, 43], false).is_err());
        assert!(validate_service_processes(42, &[42, 42], true).is_err());
        assert!(validate_service_processes(42, &[43, 44], true).is_err());
        assert!(validate_service_processes(0, &[43], false).is_err());
        use crate::lifecycle::Lifecycle;
        let executable = PathBuf::from("/fixture/worker");
        let mut observer = OwnerManagedPeer {
            unit: "worker_mcp.service", uid: 0, executable: executable.clone(),
            image_sha: "a".repeat(64), helper: None,
        };
        assert_eq!(observer.start(&executable).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(observer.stop(&executable).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(observer.require_idle(&executable).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn owner_control_grant_requires_exact_fresh_signed_envelope() {

        use ring::signature::{Ed25519KeyPair,KeyPair};
        let signer=Ed25519KeyPair::from_seed_unchecked(&[72;32]).unwrap();
        let wrong_signer=Ed25519KeyPair::from_seed_unchecked(&[73;32]).unwrap();
        let policy="a".repeat(64);
        let transaction="11111111-2222-4333-8444-555555555555";
        let grant=serde_json::json!({
            "domain":"mcp-owner-service-drain-v1","policy_sha256":policy,
            "transaction":transaction,"target_id":"22222222-3333-4444-8555-666666666666",
            "peer_id":"33333333-4444-4555-8666-777777777777",
            "target_pid":42,"peer_pid":43,"target_sha256":"b".repeat(64),
            "peer_sha256":"c".repeat(64),"target_generation":"target-generation",
            "peer_generation":"peer-generation","phase":"blocked","issued_at":100,"expires_at":130
        });
        let check=|value:&serde_json::Value,now:u64|{
            let bytes=serde_json::to_vec(value).unwrap();
            verify_drain_grant(&bytes,signer.sign(&bytes).as_ref(),signer.public_key().as_ref(),
                &policy,transaction,now)
        };
        assert!(check(&grant,110).is_ok());
        assert!(check(&grant,99).is_err());
        assert!(check(&grant,130).is_err());
        for (field,value) in [
            ("domain",serde_json::json!("mcp-pair-trial-v1")),
            ("policy_sha256",serde_json::json!("d".repeat(64))),
            ("transaction",serde_json::json!("44444444-5555-4666-8777-888888888888")),
            ("peer_id",grant["target_id"].clone()),
            ("target_pid",serde_json::json!(1)),
            ("phase",serde_json::json!("idle")),
            ("expires_at",serde_json::json!(131)),
            ("target_generation",serde_json::json!("")),
        ] {
            let mut changed=grant.clone();
            changed[field]=value;
            assert!(check(&changed,110).is_err(),"{field}");
        }
        let bytes=serde_json::to_vec(&grant).unwrap();
        assert!(verify_drain_grant(&bytes,wrong_signer.sign(&bytes).as_ref(),signer.public_key().as_ref(),
            &policy,transaction,110).is_err());
        let mut changed=grant;
        changed["command"]=serde_json::json!("start");
        assert!(check(&changed,110).is_err());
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
    fn selector_recovery_binds_exact_previous_and_attempted_bytes() {

        let home=Path::new("/fixture/home");
        let package=Path::new("/fixture/package");
        let approval=Path::new("/fixture/approval.json");
        let pin="a".repeat(64);
        let old=selection("3.0.8",home,&package.join("worker-old"),approval,&pin,package).unwrap();
        let next=selection("3.0.9",home,&package.join("worker-new"),approval,&pin,package).unwrap();
        let record=SelectorRecovery::new(home,"worker_mcp.service",Some(old.as_bytes()),Some(next.as_bytes())).unwrap();
        let bytes=serde_json::to_vec(&record).unwrap();
        let loaded:SelectorRecovery=serde_json::from_slice(&bytes).unwrap();
        assert!(loaded.validate(home,"worker_mcp.service").is_ok());
        assert!(loaded.validate(Path::new("/fixture/other"),"worker_mcp.service").is_err());
        assert!(loaded.validate(home,"mcp_worker_updater.service").is_err());
        assert!(loaded.require_known(Some(old.as_bytes())).is_ok());
        assert!(loaded.require_known(Some(next.as_bytes())).is_ok());
        assert!(loaded.require_known(None).is_err());
        assert!(loaded.require_known(Some(b"unknown")).is_err());
        assert!(SelectorRecovery::new(home,"worker_mcp.service",Some(old.as_bytes()),Some(old.as_bytes())).is_err());
        let installed=SelectorRecovery::new(home,"worker_mcp.service",None,Some(next.as_bytes())).unwrap();
        assert!(installed.require_known(None).is_ok());
        assert_eq!(installed.previous(),None);
        let go=SelectorRecovery::new(home,"worker_mcp.service",Some(old.as_bytes()),None).unwrap();
        assert!(go.require_known(None).is_ok());
        assert_eq!(go.previous(),Some(old.as_bytes()));
        let different_home=next.replace("/fixture/home","/fixture/other");
        assert!(SelectorRecovery::new(home,"worker_mcp.service",Some(old.as_bytes()),Some(different_home.as_bytes())).is_err());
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
