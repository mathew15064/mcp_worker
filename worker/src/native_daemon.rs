//! Shared authenticated WSS runtime. DEV entrypoints only until canonical
//! release authority is available.
use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{
        Error as WebSocketError, Message, client::IntoClientRequest, protocol::WebSocketConfig,
    },
};

use crate::{
    auth::CONNECT_PATH,
    dispatch::Operation,
    files::Roots,
    lifecycle::{Disconnect, Phase, classify_close, classify_handshake, valid_gateway_time},
    native_shutdown::NativeShutdown,
    private_state::NativeLifecycle,
    process_log::LogDirectory,
    protocol::{
        HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, MAX_MESSAGE_BYTES, ServerMessage, WorkerError,
        WorkerMessage, decode_server, encode_worker,
    },
    workload::{Workloads, timestamp},
};

const POLL_INTERVAL: Duration = Duration::from_millis(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const ALERT_DRAIN_GRACE: Duration = Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS);
// Match the Go default: private tmux has no native provisioning entrypoint
// yet. Do not advertise operations that cannot reach an owned session.
const CAPABILITIES: [&str; 17] = [
    "shell.inspect",
    "shell.send",
    "shell.read",
    "shell.interrupt",
    "shell.attach",
    "workspace.exec",
    "artifact.collect",
    "file.write",
    "file.batch_patch",
    "file.undo",
    "file.history",
    "diagnostics.check",
    "code_intel.query",
    "process.start",
    "process.status",
    "process.logs",
    "process.stop",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Worker,
    Maintenance,
}

impl Role {
    fn validate(self, config: &crate::config::Config) -> io::Result<()> {
        if self == Self::Maintenance
            && (config.allow_shell
                || config.allow_insecure_http
                || !config.tmux_session.is_empty()
                || config.tmux_created_by_worker
                || !config.allowed_roots.as_ref().is_some_and(|roots| roots.len() == 1))
        {
            return Err(error("WORKER_MAINTENANCE_CONFIG_INVALID"));
        }
        Ok(())
    }

    fn capabilities(self, allow_shell: bool) -> Vec<String> {
        if self == Self::Maintenance {
            return vec!["artifact.collect".into()];
        }
        CAPABILITIES
            .iter()
            .filter(|name| {
                allow_shell
                    || matches!(
                        **name,
                        "artifact.collect"
                            | "file.write"
                            | "process.status"
                            | "process.logs"
                            | "process.stop"
                    )
            })
            .map(|name| (*name).to_owned())
            .collect()
    }
}

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn error(code: &'static str) -> io::Error {
    io::Error::other(code)
}

/// Existing fixture entrypoint remains restricted to loopback.
pub fn run_dev_daemon(home: &Path) -> io::Result<()> {
    run_daemon(home, None, false, None, Role::Worker, false)
}

/// Paired owner runtime: retain loopback restriction, and require durable
/// ownership evidence before any connection can publish a receipt.
pub fn run_dev_pair_daemon(home:&Path)->io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    run_daemon(home,None,false,None,Role::Worker,true)
}

/// Exercise an explicitly approved HTTPS origin under the isolated DEV slice.
/// Canonical production authority is not inferred from a URL or a build flag.
pub fn run_dev_release(home: &Path, approved_origin: &str) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    crate::private_state::validate_origin(approved_origin)?;
    run_daemon(home, Some(approved_origin), false, None, Role::Worker, false)
}

/// Owner-managed installed entrypoint. The DEV slice, signed slot and
/// enrolled origin remain mandatory; canonical production is not enabled.
pub fn run_installed_dev(home: &Path, approved_origin: &str) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    crate::private_state::validate_origin(approved_origin)?;
    run_daemon(home, Some(approved_origin), true, None, Role::Worker, false)
}

/// Ordinary Go-style foreground service. The OS owner supplies the same
/// independent immutable release approval used by owner-managed distribution.
/// Process-group mode has the trusted-owner operating boundary of Go fallback,
/// not delegated cgroup containment.
pub fn check_go_compatible(updater: &Path) -> io::Result<()> {
    crate::go_compat::check_candidate(updater, |_, _, origin| {
        require_execution_approval(origin)
    })
}

/// Read-only owner-managed maintenance enrollment check. This is not a
/// daemon entrypoint, and does not grant service control or DEV authority.
pub fn check_owner_maintenance(updater: &Path) -> io::Result<()> {

    crate::go_compat::check_candidate(updater, validate_owner_maintenance_config)
}

fn require_execution_approval(origin: Option<&str>) -> io::Result<()> {

    if origin.is_some() {
        return Err(error("WORKER_MAINTENANCE_APPROVAL_ROLE_MISMATCH"));
    }
    Ok(())
}

fn validate_owner_maintenance_config(config: &crate::config::Config, home: &Path,
    approved_origin: Option<&str>) -> io::Result<()> {

    Role::Maintenance.validate(config)?;
    crate::config::validate_origin(&config.server_url)?;
    let request = format!("wss://{}{}", &config.server_url["https://".len()..], CONNECT_PATH)
        .into_client_request().map_err(|_| error("WORKER_ORIGIN_INVALID"))?;
    match approved_origin {
        Some(origin) if origin != config.server_url =>
            return Err(error("WORKER_MAINTENANCE_ORIGIN_PIN_MISMATCH")),
        None if request.uri().host() != Some("127.0.0.1") =>
            return Err(error("WORKER_OWNER_MAINTENANCE_LOOPBACK_REQUIRED")),
        _ => {}
    }
    let root = config.allowed_roots.as_ref().and_then(|roots| roots.first())
        .map(Path::new).ok_or_else(|| error("WORKER_MAINTENANCE_CONFIG_INVALID"))?;
    if !root.is_absolute() || root.starts_with(home) || home.starts_with(root)
        || std::fs::canonicalize(root)? != root || !root.is_dir() {
        return Err(error("WORKER_MAINTENANCE_CONFIG_INVALID"));
    }
    Ok(())
}

pub fn run_go_compatible() -> io::Result<()> {
    let home = crate::go_compat::worker_home()?;
    let release = crate::go_compat::VerifiedRelease::from_environment()?;
    run_daemon(&home, None, false, Some(&release), Role::Worker, false)
}

/// Independent owner-approved observation transport. Remote HTTPS requires
/// the distinct maintenance origin pin. No cross-update or service authority.
pub fn run_owner_maintenance_daemon() -> io::Result<()> {

    if unsafe { libc::geteuid() } == 0 {
        return Err(error("WORKER_MAINTENANCE_NONROOT_REQUIRED"));
    }
    let scope = std::fs::read_to_string("/proc/self/cgroup")?;
    if scope.lines().count() != 1
        || scope.trim_end() != "0::/system.slice/mcp_worker_updater.service" {
        return Err(error("WORKER_MAINTENANCE_SERVICE_SCOPE_REQUIRED"));
    }
    let home = crate::go_compat::worker_home()?;
    let release = crate::go_compat::VerifiedRelease::from_environment()?;
    run_daemon(&home, None, false, Some(&release), Role::Maintenance, false)
}

/// Separate DEV maintenance endpoint. Reuse the same authenticated transport
/// and containment; this entrypoint cannot activate an installed release.
pub fn run_dev_maintenance_daemon(home: &Path) -> io::Result<()> {
    crate::native_recovery::validate_dev_scope()?;
    run_daemon(home, None, false, None, Role::Maintenance, false)
}

// Observe the running image, not a mutable candidate path. Bound the read
// and hash once per process; the report is diagnostic, not a trust grant.
fn running_image_sha256(path: &Path) -> io::Result<String> {
    use std::io::Read;
    const MAX_IMAGE_BYTES: u64 = 150 * 1024 * 1024;
    let image = std::fs::File::open(path)?;
    let expected = image.metadata()?.len();
    if expected == 0 || expected > MAX_IMAGE_BYTES {
        return Err(error("WORKER_RUNTIME_IMAGE_INVALID"));
    }
    let mut bounded = image.take(MAX_IMAGE_BYTES + 1);
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0_u8; 32 * 1024];
    let mut total = 0_u64;
    loop {
        let count = bounded.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        digest.update(&buffer[..count]);
    }
    if total != expected {
        return Err(error("WORKER_RUNTIME_IMAGE_CHANGED"));
    }
    Ok(digest.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

// The supervised maintenance connection represents the Updater, not the
// transport helper. This remains a runtime observation: the owner controller
// must verify the approved image independently before granting a trial.
struct RuntimeImage {
    pid: u32,
    sha256: String,
    version: String,
    commit: String,
    parent_image: Option<(u64, u64)>,
    helper_sha256:Option<String>,
}

impl RuntimeImage {
    fn worker() -> io::Result<Self> {

        Ok(Self {
            pid: std::process::id(),
            sha256: running_image_sha256(Path::new("/proc/self/exe"))?,
            version: env!("CARGO_PKG_VERSION").into(),
            commit: crate::release::build_identity()
                .map(|(commit,_)|commit.to_owned()).unwrap_or_default(),
            parent_image: None,
            helper_sha256: None,
        })
    }

    fn current(role: Role) -> io::Result<Option<Self>> {
        use std::os::unix::fs::MetadataExt;
        let pid = std::env::var_os("MCP_WORKER_UPDATER_PID");
        let version = std::env::var_os("MCP_WORKER_UPDATER_VERSION");
        let commit = std::env::var_os("MCP_WORKER_UPDATER_COMMIT");
        match (pid, version, commit) {
            (None,None,None) => Ok(Self::worker().ok()),
            (Some(pid),Some(version),Some(commit)) if role == Role::Maintenance => {
                let denied = || error("WORKER_MAINTENANCE_SUPERVISOR_INVALID");
                let pid: u32 = pid.to_str().and_then(|value|value.parse().ok()).filter(|pid|*pid>1).ok_or_else(denied)?;
                let version = version.into_string().map_err(|_|denied())?;
                let commit = commit.into_string().map_err(|_|denied())?;
                if version.len()>64 || version.split('.').count()!=3
                    || version.split('.').any(|part|part.is_empty() || (part.len()>1 && part.starts_with('0'))
                        || !part.bytes().all(|byte|byte.is_ascii_digit()))
                    || (!commit.is_empty() && (commit.len()!=40 || !commit.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))))
                    || unsafe { libc::getppid() } as u32 != pid {
                    return Err(denied());
                }
                let process = PathBuf::from(format!("/proc/{pid}"));
                if std::fs::metadata(&process)?.uid() != unsafe { libc::geteuid() }
                    || std::fs::read(process.join("cgroup"))? != std::fs::read("/proc/self/cgroup")? {
                    return Err(denied());
                }
                let path = process.join("exe");
                let metadata = std::fs::metadata(&path)?;
                let sha256 = running_image_sha256(&path)?;
                let value = Self {pid,sha256,version,commit,parent_image:Some((metadata.dev(),metadata.ino())),helper_sha256:Some(running_image_sha256(Path::new("/proc/self/exe"))?)};
                value.revalidate()?;
                Ok(Some(value))
            }
            _ => Err(error("WORKER_MAINTENANCE_SUPERVISOR_INVALID")),
        }
    }

    fn revalidate(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if let Some(expected) = self.parent_image {
            if unsafe { libc::getppid() } as u32 != self.pid {
                return Err(error("WORKER_MAINTENANCE_SUPERVISOR_CHANGED"));
            }
            let metadata = std::fs::metadata(format!("/proc/{}/exe",self.pid))?;
            if (metadata.dev(),metadata.ino()) != expected {
                return Err(error("WORKER_MAINTENANCE_SUPERVISOR_CHANGED"));
            }
        }
        Ok(())
    }
}

// The owner executor passes a transaction ID only to its signed DEV
// target. Missing, malformed or nonterminal evidence always blocks work,
// including after a Gateway reconnect. The heartbeat remains available.
fn verify_maintenance_trust(lifecycle:&NativeLifecycle,record:&serde_json::Value,phase:&str,image:&RuntimeImage)->Option<()> {
        let updater=image.helper_sha256.is_some();
        let component=if updater {"updater"} else {"worker"};
        if record.get("component").and_then(|v|v.as_str()).unwrap_or("worker")!=component
            || record["platform"]!="linux/amd64" {return None;}
        let root=lifecycle.maintenance_root();
        let expected=if phase=="accepted" {&record["target_sha256"]} else {&record["previous_sha256"]};
        let release=if phase=="accepted" {&record["target"]} else {&record["previous"]};
        if expected.as_str()!=Some(image.sha256.as_str()) || release["version"].as_str()!=Some(&image.version)
            || release["commit"].as_str()!=Some(&image.commit) {return None;}
        let hashes=record["record_hashes"].as_array()?;
        if hashes.len()!=if updater {9}else{7} {return None;}
        let prefix=if updater {"updater-release-"}else{"release-"};
        let fields=["version","commit","manifest-sha256","key-sha256","public-key.pem"];
        let mut current=Vec::new();
        for suffix in fields {
            current.push(root.read_private(&format!("{prefix}{suffix}"),16384).ok()?);
        }
        for (index,name) in ["config.json","state.json"].iter().enumerate() {
            let bytes=root.read_private(name,16384).ok()?;
            if hashes[5+index].as_str()!=Some(crate::release::hash(&bytes).as_str()) {return None;}
        }
        if updater {
            if hashes[7].as_str()!=image.helper_sha256.as_deref() {return None;}
            let ca=root.read_private("ca.pem",16384).ok()?;
            if hashes[8].as_str()!=Some(crate::release::hash(&ca).as_str()) {return None;}
        }
        if std::str::from_utf8(&current[3]).ok()?.trim()!=record["fingerprint"].as_str()? {return None;}
        for index in 3..5 {
            if hashes[index].as_str()!=Some(crate::release::hash(&current[index]).as_str()) {return None;}
        }
        let release_fields=["version","commit","manifest_sha256"];
        for (index,name) in release_fields.iter().enumerate() {
            if std::str::from_utf8(&current[index]).ok()?.trim()!=release[*name].as_str()? {return None;}
            let expected_hash=if phase=="accepted" && record["previous"][*name]!=record["target"][*name] {
                crate::release::hash(release[*name].as_str()?.as_bytes())
            } else {hashes[index].as_str()?.to_owned()};
            if crate::release::hash(&current[index])!=expected_hash {return None;}
        }
    Some(())
}

fn preparation_abort_status(lifecycle:&NativeLifecycle,id:&str,image:&RuntimeImage)->Option<serde_json::Value> {
    let root=lifecycle.maintenance_root();
    for name in ["journal.json","recovery.json","signed-acceptance.json","retiring.json",
        "owner-dev-journal.json","owner-dev-recovery.json","previous","candidate"] {
        if root.inspect_entry(Path::new(name)).ok()?.is_some() {return None;}
    }
    let bytes=root.read_private(&format!("preparation-abort-{id}.json"),16384).ok()?;
    let record:serde_json::Value=serde_json::from_slice(&bytes).ok()?;
    if record["transaction_id"].as_str()!=Some(id)
        || record["target_id"].as_str()!=Some(lifecycle.snapshot().worker_id()) {return None;}
    let approval=record["approval_sha256"].as_str()?;
    if approval.len()!=64 || !approval.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) {return None;}
    verify_maintenance_trust(lifecycle,&record,"rolled_back",image)?;
    root.sync_private_directory().ok()?;
    Some(serde_json::json!({"transaction_id":id,"phase":"preparation_aborted",
        "recovery_sha256":crate::release::hash(&bytes),"approval_sha256":approval}))
}

fn signed_maintenance_status(lifecycle:&NativeLifecycle,id:&str,image:&RuntimeImage)->serde_json::Value {
    let blocked=||serde_json::json!({"transaction_id":id,"phase":"blocked"});
    let verified=(||->Option<serde_json::Value>{
        let root=lifecycle.maintenance_root();
        let journal_bytes=root.read_private("journal.json",4096).ok()?;
        let journal:serde_json::Value=serde_json::from_slice(&journal_bytes).ok()?;
        if journal["transaction_id"].as_str()!=Some(id) {return None;}
        let phase=journal["phase"].as_str()?;
        if !matches!(phase,"accepted"|"rolled_back") {return None;}
        let record_bytes=root.read_private("recovery.json",16384).ok()?;
        let record_hash=crate::release::hash(&record_bytes);
        let record:serde_json::Value=serde_json::from_slice(&record_bytes).ok()?;
        if journal["recovery_sha256"].as_str()!=Some(record_hash.as_str())
            || record["transaction_id"].as_str()!=Some(id) || record["target"]!=journal["target"] {
            return None;
        }
        verify_maintenance_trust(lifecycle,&record,phase,image)?;
        let component=if image.helper_sha256.is_some() {"updater"}else{"worker"};
        let hashes=record["record_hashes"].as_array()?;
        let mut report=serde_json::json!({"transaction_id":id,"phase":phase,
            "journal_sha256":crate::release::hash(&journal_bytes),"recovery_sha256":record_hash});
        if phase=="accepted" {
            let marker=root.read_private("signed-acceptance.json",16384).ok()?;
            let hash=crate::release::hash(&marker);
            if journal["acceptance_sha256"].as_str()!=Some(hash.as_str()) {return None;}
            let proof:serde_json::Value=serde_json::from_slice(&marker).ok()?;
            let receipt=&proof["receipt"];
            if proof["recovery_sha256"].as_str()!=Some(record_hash.as_str())
                || receipt["transaction"].as_str()?.replace('-', "")!=id
                || receipt["target_id"].as_str()!=Some(lifecycle.snapshot().worker_id())
                || receipt["peer_id"]==receipt["target_id"]
                || !crate::auth::valid_worker_id(receipt["peer_id"].as_str()?)
                || receipt["component"].as_str().unwrap_or("worker")!=component
                || receipt["release"]!=record["target"] || receipt["artifact_sha256"]!=record["target_sha256"]
                || receipt["key_sha256"]!=record["fingerprint"] {
                return None;
            }
            let approval=receipt["approval_sha256"].as_str()?;
            if approval.len()!=64 || !approval.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) {return None;}
            let prior=proof["previous_fields"].as_array()?;
            if prior.len()!=3 {return None;}
            for (index,bytes) in prior.iter().enumerate() {
                let bytes=serde_json::from_value::<Vec<u8>>(bytes.clone()).ok()?;
                if hashes[index].as_str()!=Some(crate::release::hash(&bytes).as_str()) {return None;}
            }
            report["acceptance_sha256"]=serde_json::json!(hash);
        } else if !journal["acceptance_sha256"].is_null() {return None;}
        // The journal file is fsynced before rename. Sync its containing
        // directory too before reporting the terminal transition.
        root.sync_private_directory().ok()?;
        Some(report)
    })();
    verified.or_else(||preparation_abort_status(lifecycle,id,image)).unwrap_or_else(blocked)
}

fn run_daemon(
    home: &Path,
    approved_origin: Option<&str>,
    require_installed: bool,
    compatibility_release: Option<&crate::go_compat::VerifiedRelease>,
    role: Role,
    durable_dev:bool,
) -> io::Result<()> {
    let shutdown = NativeShutdown::install()?;
    let mut lifecycle = NativeLifecycle::acquire(home)?;
    let mut pair_pin = if compatibility_release.is_none() && approved_origin.is_none() {
        std::env::var("MCP_WORKER_PAIR_APPROVAL_SHA256").ok()
    } else { None };
    if pair_pin.is_some() { crate::native_recovery::validate_dev_scope()?; }
    let owner_maintenance = compatibility_release.is_some() && role == Role::Maintenance;
    let runtime_image = if compatibility_release.is_none() || owner_maintenance {
        RuntimeImage::current(role)?
    } else {
        // The approved ordinary Worker reports its actual image, without
        // acquiring maintenance proof, fence or service-control authority.
        Some(RuntimeImage::worker()?)
    };
    let signed_transaction=match std::env::var_os("MCP_WORKER_SIGNED_TRANSACTION") {
        Some(value) if compatibility_release.is_none() && approved_origin.is_none() && (durable_dev || role==Role::Maintenance)=>{
            crate::native_recovery::validate_dev_scope()?;
            let id=value.into_string().map_err(|_|error("WORKER_MAINTENANCE_TRANSACTION_INVALID"))?;
            if id.len()!=32 || !id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
                || runtime_image.is_none() {return Err(error("WORKER_MAINTENANCE_TRANSACTION_INVALID"));}
            Some(id)
        }
        Some(_)=>return Err(error("WORKER_MAINTENANCE_TRANSACTION_INVALID")),
        None=>None,
    };
    crate::native_recovery::require_clear(&lifecycle)?;
    role.validate(lifecycle.snapshot().config())?;
    if role == Role::Maintenance {
        crate::native_install::require_no_dev_installation(lifecycle.maintenance_root())?;
    }
    let origin = lifecycle.snapshot().config().server_url.clone();
    let request = format!(
        "wss://{}{}",
        origin
            .strip_prefix("https://")
            .ok_or_else(|| error("WORKER_HTTPS_REQUIRED"))?,
        CONNECT_PATH
    );
    let endpoint = request;
    let request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| error("WORKER_ORIGIN_INVALID"))?;
    if let Some(release) = compatibility_release {
        if owner_maintenance {
            validate_owner_maintenance_config(lifecycle.snapshot().config(), home, release.maintenance_origin())?;
            let image = runtime_image.as_ref()
                .filter(|image| image.parent_image.is_some())
                .ok_or_else(|| error("WORKER_MAINTENANCE_SUPERVISOR_INVALID"))?;
            let helper_sha = image.helper_sha256.as_deref()
                .ok_or_else(|| error("WORKER_MAINTENANCE_SUPERVISOR_INVALID"))?;
            release.verify_maintenance_images(&image.version, &image.commit, &image.sha256, helper_sha)?;
            image.revalidate()?;
        } else {
            require_execution_approval(release.maintenance_origin())?;
        }
        // Approval binds the exact Go enrollment, including its HTTPS origin.
        // Never select this path as a fallback from failed DEV containment.
        lifecycle.initialize_go_compatible(release)?;
        crate::go_compat::prepare_logs(&lifecycle, home)?;
        eprintln!("WORKER_ISOLATION_MODE process-group-fallback");
    } else {
        match approved_origin {
            Some(approved) if approved != origin => {
                return Err(error("WORKER_DEV_ORIGIN_PIN_MISMATCH"));
            }
            None if request.uri().host() != Some("127.0.0.1") => {
                return Err(error("WORKER_DEV_LOOPBACK_REQUIRED"));
            }
            _ => {}
        }
        lifecycle.initialize_dev_installation(require_installed)?;
    }
    let configured = lifecycle
        .snapshot()
        .config()
        .allowed_roots
        .clone()
        .unwrap_or_default();
    let paths: Vec<PathBuf> = configured.iter().map(PathBuf::from).collect();
    let base = if compatibility_release.is_some() {
        std::env::current_dir()?
    } else {
        paths
            .first()
            .cloned()
            .ok_or_else(|| error("WORKER_PATH_DENIED"))?
    };
    let compatible_roots = if compatibility_release.is_some() {
        Some(Roots::open_go_compatible(&configured, &base, home)?)
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let durable = if durable_dev || pair_pin.is_some() || approved_origin.is_some()
        || (role == Role::Maintenance && !owner_maintenance) {
        Some(crate::native_recovery::begin(&mut lifecycle)?)
    } else {
        None
    };
    loop {
        if shutdown.requested() {
            if let Some(record) = &durable {
                crate::native_recovery::finish(&lifecycle, record)?;
            }
            return Ok(());
        }
        let generation = lifecycle.begin_attempt()?;
        let logs = LogDirectory::open(&home.join("logs"))?;
        let workloads = if let Some(roots) = &compatible_roots {
            Workloads::new(roots.try_clone()?, logs)
        } else {
            Workloads::new_contained(Roots::open(&paths, &base)?, logs, generation)?
        };
        lifecycle.start_native_receipts()?;
        let request = endpoint
            .as_str()
            .into_client_request()
            .map_err(|_| error("WORKER_ORIGIN_INVALID"))?;
        let mut cause = Disconnect::Revoked;
        let outcome = runtime.block_on(run_connection(
            &mut lifecycle,
            &shutdown,
            generation,
            request,
            workloads,
            &mut cause,
            ConnectionIdentity {
                home,
                role,
                runtime_image: runtime_image.as_ref(),
                pair_pin: &mut pair_pin,
                signed_transaction: signed_transaction.as_deref(),
            },
        ));
        if let Err(error) = &outcome
            && matches!(error.kind(), io::ErrorKind::ConnectionAborted)
        {
            cause = Disconnect::Transient {
                reset_backoff: lifecycle.phase() == Phase::Confirmed,
            };
        }
        if shutdown.requested() {
            cause = Disconnect::Revoked;
        }
        eprintln!("WORKER_DISCONNECTED generation={generation} cause={cause:?}");
        let _ = lifecycle.disconnect_native(cause);
        let delay_ms = loop {
            match shutdown.poll(&mut lifecycle) {
                Ok(Phase::Stopped) => {
                    if let Some(record) = &durable {
                        crate::native_recovery::finish(&lifecycle, record)?;
                    }
                    return if shutdown.requested() {
                        lifecycle.finish_dev_trial()?;
                        Ok(())
                    } else {
                        outcome
                    };
                }
                Ok(Phase::Backoff { delay_ms }) => break delay_ms,
                Ok(Phase::Quarantined) => {
                    eprintln!("WORKER_CLEANUP_QUARANTINED");
                    loop {
                        std::thread::park_timeout(Duration::from_secs(1));
                    }
                }
                Ok(_) | Err(_) => std::thread::sleep(POLL_INTERVAL),
            }
        };
        eprintln!(
            "WORKER_RECONNECT_BACKOFF generation={generation} cause={cause:?} delay_ms={delay_ms}"
        );
        let backoff_started = Instant::now();
        while backoff_started.elapsed() < Duration::from_millis(delay_ms) {
            if shutdown.requested() {
                if let Some(record) = &durable {
                    crate::native_recovery::finish(&lifecycle, record)?;
                }
                return Ok(());
            }
            lifecycle.revalidate()?;
            let remaining =
                Duration::from_millis(delay_ms).saturating_sub(backoff_started.elapsed());
            std::thread::sleep(
                remaining.min(Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS)),
            );
        }
        lifecycle
            .backoff_elapsed(backoff_started.elapsed().as_millis().min(u64::MAX as u128) as u64)?;
    }
}

struct ConnectionIdentity<'a> {
    home: &'a Path,
    role: Role,
    runtime_image: Option<&'a RuntimeImage>,
    pair_pin: &'a mut Option<String>,
    signed_transaction: Option<&'a str>,
}

async fn run_connection(
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    generation: u64,
    mut request: tokio_tungstenite::tungstenite::http::Request<()>,
    workloads: Workloads,
    cause: &mut Disconnect,
    identity: ConnectionIdentity<'_>,
) -> io::Result<()> {
    let ConnectionIdentity { home, role, runtime_image, pair_pin, signed_transaction } = identity;
    let start = Instant::now();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)?;
    for (name, value) in lifecycle.signed_headers(timestamp_ms)? {
        request.headers_mut().insert(
            name,
            value.parse().map_err(|_| error("WORKER_AUTH_INVALID"))?,
        );
    }
    let config = WebSocketConfig::default()
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE_BYTES + 1024)
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let connection = connect_async_with_config(request, Some(config), true);
    tokio::pin!(connection);
    let mut socket = loop {
        if shutdown.requested() {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_millis(HANDSHAKE_TIMEOUT_MS) {
            *cause = Disconnect::Transient {
                reset_backoff: false,
            };
            return Err(error("WORKER_HANDSHAKE_TIMEOUT"));
        }
        tokio::select! {
            result = &mut connection => {
                match result {
                    Ok((socket, _)) => break socket,
                    Err(WebSocketError::Http(response)) => {
                        let status = response.status().as_u16();
                        *cause = classify_handshake(status,
                            response.body().as_deref().unwrap_or_default());
                        eprintln!("WORKER_WSS_HTTP_REJECTED status={status} cause={cause:?}");
                        return Err(error("WORKER_WSS_HTTP_REJECTED"));
                    }
                    Err(WebSocketError::Io(io_error)) if io_error.kind() != io::ErrorKind::InvalidData => {
                        *cause = Disconnect::Transient { reset_backoff: false };
                        return Err(error("WORKER_WSS_CONNECT_FAILED"));
                    }
                    Err(_) => return Err(error("WORKER_WSS_CONNECT_FAILED")),
                }
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    };
    lifecycle.upgraded(generation)?;
    let mut workloads = Some(workloads);
    let mut pending_ack = None;
    let capabilities = role.capabilities(lifecycle.snapshot().config().allow_shell);
    let mut last_maintenance=None;
    loop {
        if shutdown.requested() {
            return Ok(());
        }
        let now_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        if workloads.is_some() && now_ms >= HANDSHAKE_TIMEOUT_MS {
            *cause = Disconnect::Transient {
                reset_backoff: false,
            };
            return Err(error("WORKER_CONFIRMATION_TIMEOUT"));
        }
        if pending_ack.is_some_and(|deadline| now_ms >= deadline) {
            *cause = Disconnect::Transient {
                reset_backoff: true,
            };
            return Err(error("WORKER_HEARTBEAT_TIMEOUT"));
        }
        let maintenance=signed_transaction.zip(runtime_image).map(|(id,image)|signed_maintenance_status(lifecycle,id,image));
        let fenced=maintenance.as_ref().is_some_and(|status|status["phase"]=="blocked");
        if pending_ack.is_none() && maintenance!=last_maintenance {
            lifecycle.request_heartbeat();
        }
        if lifecycle.heartbeat_due(generation, now_ms) {
            last_maintenance=maintenance.clone();
            lifecycle.revalidate()?;
            if let Some(image) = runtime_image { image.revalidate()?; }
            let heartbeat = WorkerMessage::Heartbeat {
                at: timestamp()?,
                runtime: "rust".into(),
                version: runtime_image.map(|image|image.version.clone()).unwrap_or_else(||env!("CARGO_PKG_VERSION").into()),
                commit: runtime_image.map(|image|image.commit.clone()).unwrap_or_else(||crate::release::build_identity()
                    .map(|(commit, _)| commit.to_owned())
                    .unwrap_or_default()),
                platform: "linux/amd64".into(),
                uptime_seconds: start.elapsed().as_secs(),
                update_check_protocol: 0,
                process_id: runtime_image.map(|image|image.pid),
                executable_sha256: runtime_image.map(|image|image.sha256.clone()),
                pair_maintenance:maintenance.clone(),
                host_id: crate::protocol::host_id(),
                workspaces: crate::protocol::load_workspaces(home),
                capabilities: if fenced {Vec::new()} else {capabilities.clone()},
            };
            send(
                &mut socket,
                &heartbeat,
                lifecycle,
                shutdown,
                workloads.is_none(),
            )
            .await?;
            pending_ack = Some(now_ms.saturating_add(HEARTBEAT_INTERVAL_MS));
        }
        if workloads.is_none()
            && let Some((frame, emergency)) = lifecycle.native_tick(generation)?
        {
            send_frame(&mut socket, frame, lifecycle, shutdown, !emergency).await?;
            if emergency {
                *cause = Disconnect::Transient {
                    reset_backoff: true,
                };
                lifecycle.disconnect_native(*cause)?;
                drain_alert(&mut socket, lifecycle, shutdown, cause).await?;
                return Err(error("WORKER_MEMORY_EMERGENCY"));
            }
            if lifecycle.native_memory_pending() {
                continue;
            }
        }
        if workloads.is_none() && lifecycle.native_memory_pending() {
            continue;
        }
        let (mut delay, notification) = lifecycle.native_wait();
        if signed_transaction.is_some() && fenced {delay=delay.min(Duration::from_millis(50));}
        let incoming = tokio::select! {
            message = socket.next() => message,
            _ = tokio::time::sleep(delay) => continue,
            _ = async {
                if let Some(notification) = notification {
                    notification.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => continue,
        };
        let incoming = match incoming {
            Some(Ok(message)) => message,
            None
            | Some(Err(
                WebSocketError::ConnectionClosed
                | WebSocketError::AlreadyClosed
                | WebSocketError::Io(_),
            )) => {
                *cause = Disconnect::Transient {
                    reset_backoff: lifecycle.phase() == Phase::Confirmed,
                };
                return Err(error("WORKER_WSS_DISCONNECTED"));
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        };
        if shutdown.requested() {
            return Ok(());
        }
        let bytes = match incoming {
            Message::Text(text) => text.as_bytes().to_vec(),
            Message::Ping(_) => {
                bounded_write(socket.flush(), lifecycle, shutdown, workloads.is_none()).await?;
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(frame) => {
                *cause = frame.map_or(
                    Disconnect::Transient {
                        reset_backoff: lifecycle.phase() == Phase::Confirmed,
                    },
                    |frame| {
                        let code = u16::from(frame.code);
                        let classified = classify_close(code, &frame.reason);
                        eprintln!("WORKER_WSS_CLOSED code={code} cause={classified:?}");
                        classified
                    },
                );
                return Err(error("WORKER_WSS_CLOSED"));
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        };
        let message = decode_server(&bytes).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
        match message {
            ServerMessage::Connected {
                worker_id,
                server_time,
            } if valid_gateway_time(&server_time) => {
                lifecycle.connected(generation, &worker_id)?;
            }
            ServerMessage::HeartbeatAck { server_time } if pending_ack.is_some() => {
                lifecycle.acknowledge(generation, &server_time)?;
                pending_ack = None;
                if let Some(workloads) = workloads.take() {
                    lifecycle.start_confirmed_runtime(
                        workloads,
                        capabilities
                            .iter()
                            .filter_map(|name| Operation::parse(name)),
                    )?;
                }
            }
            ServerMessage::Unknown => {}
            // Registration can be visible to the Gateway before our first
            // heartbeat ACK. Reject early work without dispatch or treating
            // a valid job envelope as a fatal protocol error.
            ServerMessage::Job {job_id,..} if workloads.is_some() && crate::runtime::valid_id(&job_id) => {
                let reply=WorkerMessage::Result {job_id,ok:false,result:None,error:Some(WorkerError {
                    code:"WORKER_BUSY".into(),message:"Worker awaiting confirmation".into()
                })};
                send(&mut socket,&reply,lifecycle,shutdown,false).await?;
            }
            ServerMessage::StreamOpen{stream_id,..}|ServerMessage::StreamInput{stream_id,..}
            |ServerMessage::StreamResize{stream_id,..}|ServerMessage::StreamClose{stream_id}
                if workloads.is_some() && crate::runtime::valid_id(&stream_id) => {
                let reply=WorkerMessage::StreamError {stream_id,error:WorkerError{
                    code:"WORKER_BUSY".into(),message:"Worker awaiting confirmation".into()
                }};
                send(&mut socket,&reply,lifecycle,shutdown,false).await?;
            }
            ServerMessage::Job { job_id, operation, payload, .. }
                if operation == "worker.pair_proof" && workloads.is_none() =>
            {
                let proof = (|| -> io::Result<String> {
                    if !crate::runtime::valid_id(&job_id) || payload.len()!=1 {
                        return Err(error("WORKER_PAIR_APPROVAL_DENIED"));
                    }
                    let pin=pair_pin.as_deref().ok_or_else(||error("WORKER_PAIR_APPROVAL_DENIED"))?;
                    let image=runtime_image.ok_or_else(||error("WORKER_PAIR_APPROVAL_DENIED"))?;
                    image.revalidate()?;
                    let message=payload.get("message").and_then(|v|v.as_str())
                        .ok_or_else(||error("WORKER_PAIR_APPROVAL_DENIED"))?;
                    lifecycle.approved_pair_proof(message,pin,&image.sha256)
                })();
                let reply=match proof {
                    Ok(signature)=>{
                        // No automatic retry, even when the response is lost.
                        pair_pin.take();
                        WorkerMessage::Result {job_id,ok:true,result:Some(serde_json::json!({"signature":signature})),error:None}
                    }
                    Err(_)=>WorkerMessage::Result {job_id,ok:false,result:None,error:Some(WorkerError{
                        code:"WORKER_PAIR_APPROVAL_DENIED".into(),message:"Pair approval denied".into()})},
                };
                send(&mut socket,&reply,lifecycle,shutdown,true).await?;
            }
            ServerMessage::Job {
                job_id, operation, ..
            } if workloads.is_none() => {
                let snapshot = crate::resource::memory_snapshot().ok();
                let code = if signed_transaction.zip(runtime_image).is_some_and(|(id,image)|signed_maintenance_status(lifecycle,id,image)["phase"]=="blocked") {
                    Some("WORKER_BUSY")
                } else if crate::runtime::valid_id(&job_id)
                    && capabilities.contains(&operation)
                    && crate::resource::blocks_start(&operation, snapshot)
                {
                    lifecycle.native_drive()?;
                    let alert = lifecycle.resource_alert(
                        "task_start",
                        snapshot.expect("blocked by snapshot"),
                        Default::default(),
                    )?;
                    send(&mut socket, &alert, lifecycle, shutdown, true).await?;
                    Some("WORKER_MEMORY_EMERGENCY")
                } else {
                    match lifecycle.native_offer(generation, bytes) {
                        Ok(()) => None,
                        Err(rejection) if rejection.to_string() == "WORKER_BUSY" => {
                            Some("WORKER_BUSY")
                        }
                        Err(rejection) => return Err(rejection),
                    }
                };
                if let Some(code) = code {
                    let reply = WorkerMessage::Result {
                        job_id,
                        ok: false,
                        result: None,
                        error: Some(WorkerError {
                            code: code.into(),
                            message: code.into(),
                        }),
                    };
                    send(&mut socket, &reply, lifecycle, shutdown, true).await?;
                }
            }
            ServerMessage::StreamOpen { stream_id, .. }
            | ServerMessage::StreamInput { stream_id, .. }
            | ServerMessage::StreamResize { stream_id, .. }
            | ServerMessage::StreamClose { stream_id }
                if workloads.is_none() =>
            {
                let blocked=signed_transaction.zip(runtime_image).is_some_and(|(id,image)|signed_maintenance_status(lifecycle,id,image)["phase"]=="blocked");
                let offered=if blocked {Err(error("WORKER_BUSY"))} else {lifecycle.native_offer(generation, bytes)};
                if let Err(rejection) = offered {
                    if rejection.to_string() != "WORKER_BUSY" {
                        return Err(rejection);
                    }
                    let reply = WorkerMessage::StreamError {
                        stream_id,
                        error: WorkerError {
                            code: "WORKER_BUSY".into(),
                            message: "Worker busy".into(),
                        },
                    };
                    send(&mut socket, &reply, lifecycle, shutdown, true).await?;
                }
            }
            _ => return Err(error("WORKER_PROTOCOL_INVALID")),
        }
    }
}

// No job admission during this short best-effort delivery window. The
// controller has already cancelled the owner and invalidated its receipt.
// A Gateway may still abort provider delivery; there is no alert ACK.
async fn drain_alert(
    socket: &mut Socket,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    cause: &mut Disconnect,
) -> io::Result<()> {
    let deadline = Instant::now() + ALERT_DRAIN_GRACE;
    while Instant::now() < deadline {
        let phase = shutdown.poll(lifecycle)?;
        if shutdown.requested() || matches!(phase, Phase::Quarantined | Phase::Stopped) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(POLL_INTERVAL.min(remaining), socket.next()).await {
            Err(_) => {}
            Ok(Some(Ok(Message::Close(Some(frame))))) => {
                let classified = classify_close(u16::from(frame.code), &frame.reason);
                if classified == Disconnect::Revoked {
                    *cause = classified;
                    lifecycle.disconnect_native(classified)?;
                }
                break;
            }
            Ok(Some(Ok(Message::Close(None)))) | Ok(None) | Ok(Some(Err(_))) => break,
            Ok(Some(Ok(_))) => {} // No dispatch or ACK from a retired generation.
        }
    }
    Ok(())
}

async fn send(
    socket: &mut Socket,
    message: &WorkerMessage,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let frame = encode_worker(message).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
    send_frame(socket, frame, lifecycle, shutdown, drive).await
}

async fn send_frame(
    socket: &mut Socket,
    bytes: Vec<u8>,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let text = String::from_utf8(bytes).map_err(|_| error("WORKER_PROTOCOL_INVALID"))?;
    bounded_write(
        socket.send(Message::Text(text.into())),
        lifecycle,
        shutdown,
        drive,
    )
    .await
}

// Keep the controller ticking while one bounded frame is pending.
// A failed or partial write closes the connection; never resend it.
async fn bounded_write(
    write: impl std::future::Future<Output = Result<(), WebSocketError>>,
    lifecycle: &mut NativeLifecycle,
    shutdown: &NativeShutdown,
    drive: bool,
) -> io::Result<()> {
    let write = tokio::time::timeout(WRITE_TIMEOUT, write);
    tokio::pin!(write);
    loop {
        if shutdown.requested() {
            return Err(error("WORKER_SHUTTING_DOWN"));
        }
        tokio::select! {
            result = &mut write => {
                return result
                    .map_err(|_| {
                        eprintln!("WORKER_WSS_WRITE_TIMEOUT");
                        io::Error::new(io::ErrorKind::ConnectionAborted, "WORKER_WSS_WRITE_TIMEOUT")
                    })?
                    .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "WORKER_WSS_WRITE_FAILED"));
            }
            _ = tokio::time::sleep(POLL_INTERVAL) => {
                if drive {
                    lifecycle.native_drive()?;
                }
            }
        }
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;
    use crate::{config::Config, dispatch::{Policy, Rejection}};

    #[test]
    fn running_image_digest_matches_actual_executable() {
        let executable = std::fs::read_link("/proc/self/exe").unwrap();
        let bytes = std::fs::read(executable).unwrap();
        let image=RuntimeImage::worker().unwrap();
        assert_eq!(image.sha256, crate::release::hash(&bytes));
        assert_eq!(image.pid, std::process::id());
        assert_eq!(image.version, env!("CARGO_PKG_VERSION"));
        assert!(image.parent_image.is_none() && image.helper_sha256.is_none());
    }

    #[test]
    fn maintenance_grants_only_read_only_artifact_collection() {
        let capabilities = Role::Maintenance.capabilities(true);
        assert_eq!(capabilities, ["artifact.collect"]);
        let policy = Policy::new(capabilities.iter().filter_map(|name| Operation::parse(name)), true, 1000);
        assert!(policy.authorize(Operation::ArtifactCollect).is_ok());
        for operation in CAPABILITIES.iter().filter_map(|name| Operation::parse(name)) {
            if operation != Operation::ArtifactCollect {
                assert_eq!(policy.authorize(operation), Err(Rejection::CapabilityDenied));
            }
        }
        assert!(Role::Worker.capabilities(true).contains(&"workspace.exec".into()));
        assert!(Role::Worker.capabilities(false).contains(&"file.write".into()));
    }

    #[test]
    fn owner_maintenance_requires_disjoint_canonical_artifact_root() {

        let home = crate::private_state::FixtureHome::create().unwrap();
        let artifacts = crate::private_state::FixtureHome::create().unwrap();
        let mut config = Config {
            server_url: "https://127.0.0.1:9443".into(),
            allowed_roots: Some(vec![artifacts.path().display().to_string()]),
            ..Config::default()
        };
        assert!(validate_owner_maintenance_config(&config, home.path(), None).is_ok());
        for origin in ["https://example.invalid", "https://localhost:9443", "http://127.0.0.1:9443", "https://127.0.0.1/path"] {
            config.server_url=origin.into();
            assert!(validate_owner_maintenance_config(&config,home.path(),None).is_err());
        }
        config.server_url="https://example.invalid".into();
        assert!(validate_owner_maintenance_config(&config, home.path(), Some("https://example.invalid")).is_ok());
        assert!(validate_owner_maintenance_config(&config, home.path(), Some("https://other.invalid")).is_err());
        assert!(require_execution_approval(Some("https://example.invalid")).is_err());
        assert!(require_execution_approval(None).is_ok());
        config.server_url="https://127.0.0.1:9443".into();
        for denied in [home.path(), home.path().parent().unwrap(), Path::new("relative")] {
            config.allowed_roots = Some(vec![denied.display().to_string()]);
            assert!(validate_owner_maintenance_config(&config, home.path(), None).is_err());
        }
        let link = home.path().join("artifact-link");
        std::os::unix::fs::symlink(artifacts.path(), &link).unwrap();
        config.allowed_roots = Some(vec![link.display().to_string()]);
        assert!(validate_owner_maintenance_config(&config, home.path(), None).is_err());
        std::fs::remove_file(link).unwrap();
        config.allowed_roots = Some(vec![artifacts.path().display().to_string()]);
        config.allow_shell = true;
        assert!(validate_owner_maintenance_config(&config, home.path(), None).is_err());
    }

    #[test]
    fn maintenance_requires_explicit_non_shell_config() {
        let mut config = Config::default();
        assert!(Role::Maintenance.validate(&config).is_err());
        config.allowed_roots = Some(vec!["/fixture/maintenance".into()]);
        assert!(Role::Maintenance.validate(&config).is_ok());
        config.allow_shell = true;
        assert!(Role::Maintenance.validate(&config).is_err());
        assert!(Role::Worker.validate(&config).is_ok());
        config.allow_shell = false;
        config.tmux_session = "fixture".into();
        assert!(Role::Maintenance.validate(&config).is_err());
        config.tmux_session.clear();
        config.allow_insecure_http = true;
        assert!(Role::Maintenance.validate(&config).is_err());
    }
}
