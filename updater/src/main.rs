#[cfg(target_os = "linux")]
fn owner_maintenance(args: &[std::ffi::OsString], channel: &str) -> std::io::Result<()> {
    use std::io::{self, Read};
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    use std::process::{Command, Stdio};

    let denied = || io::Error::other("owner DEV maintenance binding refused");
    let pin = args
        .first()
        .and_then(|arg| arg.to_str())
        .ok_or_else(denied)?;
    let operation = args
        .get(1)
        .and_then(|arg| arg.to_str())
        .ok_or_else(denied)?;
    if channel != "dev" {
        release_identity()?;
    }
    if !operation.starts_with(&format!("{channel}-")) {
        return Err(denied());
    }
    let count = match operation {
        "owner-managed-install" | "owner-managed-recover-install" => 6,
        "owner-managed-update" | "owner-managed-recover-stage" => 7,
        "owner-managed-rollback"
        | "owner-managed-accept"
        | "owner-managed-selected"
        | "owner-managed-recover-trial"
        | "owner-managed-unit"
        | "owner-managed-uninstall" => 3,
        "experimental-install" | "experimental-recover-install" => 9,
        "experimental-update" | "experimental-recover-stage" => 11,
        "experimental-rollback"
        | "experimental-accept"
        | "experimental-selected"
        | "experimental-recover-trial"
        | "experimental-unit"
        | "experimental-uninstall" => 3,
        "dev-install" | "dev-recover-install" => 9,
        "dev-update" | "dev-recover-stage" => 8,
        "dev-rollback"
        | "dev-accept"
        | "dev-selected"
        | "dev-recover-trial"
        | "dev-recover-runtime"
        | "dev-maintenance-daemon"
        | "dev-unit"
        | "dev-uninstall" => 3,
        _ => return Err(denied()),
    };
    if args.len() != count
        || pin.len() != 64
        || !pin
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !std::path::Path::new(&args[2]).is_absolute()
    {
        return Err(denied());
    }
    // Independent, owner-provisioned maintenance executable, never the
    // selected Worker slot or an executable path supplied by the Gateway.
    let own = std::fs::read_link("/proc/self/exe")?;
    let parent = own.parent().ok_or_else(denied)?;
    let directory = std::fs::metadata(parent)?;
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || directory.uid() != uid || directory.mode() & 0o022 != 0 {
        return Err(denied());
    }
    let mut helper = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(parent.join("worker-maintenance"))?;
    let metadata = helper.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o500
        || metadata.len() > 150 * 1024 * 1024
    {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    (&mut helper)
        .take(150 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len()
        || !bytes.starts_with(b"\x7fELF")
        || mcp_worker_updater::release::sha256(&bytes) != pin
    {
        return Err(denied());
    }
    // The supervisor remains alive; do not retain the full helper image.
    drop(bytes);
    // The helper owns the existing lock, signed-slot verification and durable
    // selection record. Do not open a second transaction journal here.
    let mut command = Command::new(format!("/proc/self/fd/{}", helper.as_raw_fd()));
    command
        .args(&args[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    if operation == "dev-maintenance-daemon" {
        // The local DEV service supplies its loopback TLS CA. The pinned
        // helper still enforces its dedicated cgroup and maintenance role.
        if let Some(ca) = std::env::var_os("SSL_CERT_FILE") {
            command.env("SSL_CERT_FILE", ca);
        }
        // Owner-provisioned independent pin, only for this DEV helper.
        if let Some(pin) = std::env::var_os("MCP_WORKER_PAIR_APPROVAL_SHA256") {
            command.env("MCP_WORKER_PAIR_APPROVAL_SHA256", pin);
        }
        if let Some(id)=std::env::var_os("MCP_WORKER_SIGNED_TRANSACTION") {
            command.env("MCP_WORKER_SIGNED_TRANSACTION",id);
        }
        // Keep the actual Updater as the foreground service; the pinned
        // child owns the existing WSS identity and containment lifecycle.
        // The transport report names the actual component being maintained.
        // The helper independently hashes the live parent image and checks
        // this exact parent PID. Local runtime receipts still identify it.
        command.env("MCP_WORKER_UPDATER_PID", std::process::id().to_string())
            .env("MCP_WORKER_UPDATER_VERSION", env!("CARGO_PKG_VERSION"))
            .env("MCP_WORKER_UPDATER_COMMIT", option_env!("UPDATER_RELEASE_COMMIT").unwrap_or(""));
        return supervise_maintenance(&mut command);
    }
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other(
            "owner DEV maintenance failed; inspect durable state before retry",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn install_shutdown_handler() -> std::io::Result<()> {
    use std::{io,sync::atomic::Ordering};
    extern "C" fn request_stop(_: libc::c_int) {
        STOP.store(true, Ordering::Release);
    }

    // This entrypoint is single-threaded before spawn. Do not change the
    // service's signal mask, or install handlers in the transport child.
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    let status = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = request_stop as *const () as usize;
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::sigismember(&mask, signal) } != 0 {
            return Err(io::Error::other("maintenance shutdown signal blocked"));
        }
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(signal, std::ptr::null(), &mut previous) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if previous.sa_sigaction != libc::SIG_DFL && previous.sa_sigaction != libc::SIG_IGN {
            return Err(io::Error::other("maintenance shutdown handler already set"));
        }
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn supervise_maintenance(command: &mut std::process::Command) -> std::io::Result<()> {
    use std::{io, os::unix::process::CommandExt, sync::atomic::Ordering, time::Duration};
    install_shutdown_handler()?;
    if STOP.load(Ordering::Acquire) {
        return Ok(());
    }
    let parent = std::process::id() as libc::pid_t;
    // No child survives a lost supervisor by design. The parent identity
    // check closes the race between fork and installing the death signal.
    unsafe {
        command.pre_exec(move || {
            // Restore default termination before arming parent-death signal.
            // A caught disposition inherited across fork must not swallow it.
            let mut default_action: libc::sigaction = std::mem::zeroed();
            default_action.sa_sigaction = libc::SIG_DFL;
            if libc::sigemptyset(&mut default_action.sa_mask) != 0
                || libc::sigaction(libc::SIGTERM, &default_action, std::ptr::null_mut()) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let mut forwarded = false;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            return Err(io::Error::other("maintenance helper failed; inspect durable state"));
        }
        if STOP.load(Ordering::Acquire) && !forwarded {
            // This is our unreaped child, never a PID supplied by a job.
            // Its existing shutdown handler owns the workload/receipt cleanup.
            let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            forwarded = true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// Release identity is separate from the historical DEV version command.
// Build labels must be checked against the reviewed clean Git checkout.
fn release_identity() -> std::io::Result<String> {
    let denied = || std::io::Error::other("UPDATER_RELEASE_PROVENANCE_REQUIRED");
    let commit = option_env!("UPDATER_RELEASE_COMMIT").ok_or_else(denied)?;
    let compiler = option_env!("UPDATER_RELEASE_RUSTC_VERSION").ok_or_else(denied)?;
    if !cfg!(all(
        any(target_os = "linux", windows),
        target_arch = "x86_64"
    )) || commit.len() != 40
        || !commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || commit == "0000000000000000000000000000000000000000"
        || commit == "1111111111111111111111111111111111111111"
        || compiler.len() > 32
        || mcp_worker_updater::release::compare_versions(compiler, compiler).is_err()
    {
        return Err(denied());
    }
    let platform = if cfg!(windows) {
        "windows/amd64"
    } else {
        "linux/amd64"
    };
    Ok(format!(
        "mcp-worker-updater {} commit={commit} runtime=rustc{compiler} {platform}",
        env!("CARGO_PKG_VERSION")
    ))
}

fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let result = match args.get(1).and_then(|arg| arg.to_str()) {
        Some("release-version") if args.len() == 2 => {
            release_identity().map(|identity| println!("{identity}"))
        }
        #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
        Some("dev-enroll") => mcp_worker_updater::enroll::execute(&args[2..]),
        #[cfg(target_os = "linux")]
        Some("dev-maintenance-enroll") => mcp_worker_updater::enroll::execute_maintenance(&args[2..]),
        #[cfg(target_os = "linux")]
        Some("owner-maintenance-enroll") => release_identity()
            .and_then(|_| mcp_worker_updater::enroll::execute_owner_maintenance(&args[2..])),
        Some("version") if args.len() == 2 => {
            println!("mcp-worker-updater {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Some("dev-status") if args.len() == 3 => {
            mcp_worker_updater::recovery::Transaction::open(std::path::Path::new(&args[2]))
                .and_then(|transaction| transaction.status())
                .and_then(|journal| {
                    println!(
                        "{}",
                        serde_json::to_string(&journal).map_err(std::io::Error::other)?
                    );
                    Ok(())
                })
        }
        #[cfg(target_os = "linux")]
        Some("dev-owner") => owner_maintenance(&args[2..], "dev"),
        #[cfg(target_os = "linux")]
        Some("owner-maintenance-service") => release_identity().and_then(|_| {
            let mut command = mcp_worker_updater::go_compat::prepare_maintenance_service(&args[2..])?;
            command.env("MCP_WORKER_UPDATER_PID", std::process::id().to_string())
                .env("MCP_WORKER_UPDATER_VERSION", env!("CARGO_PKG_VERSION"))
                .env("MCP_WORKER_UPDATER_COMMIT", option_env!("UPDATER_RELEASE_COMMIT").unwrap_or(""));
            supervise_maintenance(&mut command)
        }),
        #[cfg(target_os = "linux")]
        Some("dev-pair-archive"|"dev-pair-recover") => install_shutdown_handler().and_then(|_| {
            mcp_worker_updater::recovery::execute_settled_or_recovery(&args[2..],
                args[1]=="dev-pair-recover",||STOP.load(std::sync::atomic::Ordering::Acquire))
        }),
        #[cfg(target_os = "linux")]
        Some("dev-pair-trial") => install_shutdown_handler().and_then(|_| {
            mcp_worker_updater::recovery::execute_owner_dev(&args[2..],
                || STOP.load(std::sync::atomic::Ordering::Acquire))
        }),
        #[cfg(target_os = "linux")]
        Some("experimental-owner") => owner_maintenance(&args[2..], "experimental"),
        #[cfg(target_os = "linux")]
        Some("owner-managed") => owner_maintenance(&args[2..], "owner-managed"),
        #[cfg(all(windows, target_arch = "x86_64"))]
        Some("owner-managed") => release_identity()
            .and_then(|_| mcp_worker_updater::lifecycle::windows::owner_managed(&args[2..])),
        #[cfg(all(windows, target_arch = "x86_64"))]
        Some("compat-check") => release_identity()
            .and_then(|_| mcp_worker_updater::lifecycle::windows::compat_check(&args[2..])),
        #[cfg(target_os = "linux")]
        Some(
            operation
            @ ("compat-check" | "compat-check-pair" | "compat-check-dual-pair" | "compat-check-service" | "compat-install" | "compat-update" | "compat-rollback-go" | "compat-rollback-rust" | "compat-recover-selector"),
        ) => release_identity()
            .and_then(|_| mcp_worker_updater::go_compat::execute(operation, &args[2..])),
        _ => Err(std::io::Error::other(
            "Updater DEV only; use version, dev-status or dev-owner. Remote activation is not enabled.",
        )),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
