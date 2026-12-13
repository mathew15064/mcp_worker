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
    // The helper owns the existing lock, signed-slot verification and durable
    // selection record. Do not open a second transaction journal here.
    let status = Command::new(format!("/proc/self/fd/{}", helper.as_raw_fd()))
        .args(&args[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(
            "owner DEV maintenance failed; inspect durable state before retry",
        ));
    }
    Ok(())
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
            @ ("compat-check" | "compat-install" | "compat-update" | "compat-rollback-go"),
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
