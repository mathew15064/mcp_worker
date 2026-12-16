fn main() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() == 6 && args[1] == "run-owner" {
            let result = args[4]
                .to_str()
                .ok_or_else(|| std::io::Error::other("invalid approval digest"))
                .and_then(|sha| {
                    worker_rust::windows_daemon::run_owner_task(
                        std::path::Path::new(&args[2]),
                        std::path::Path::new(&args[3]),
                        sha,
                        std::path::Path::new(&args[5]),
                    )
                });
            if let Err(error) = result {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 3 && args[1] == "compat-check" {
            if let Err(error) =
                worker_rust::windows_daemon::check_go_compatible(std::path::Path::new(&args[2]))
            {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 2 && args[1] == "run" {
            if let Err(error) = worker_rust::windows_daemon::run_go_compatible() {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 2 && args[1] == "version" {
            match worker_rust::release::version_output() {
                Ok(identity) => print!("{identity}"),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
            return;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() == 3 && matches!(args[1].to_str(), Some("compat-check" | "compat-check-maintenance")) {
            let check = if args[1] == "compat-check-maintenance" {
                worker_rust::native_daemon::check_owner_maintenance
            } else {
                worker_rust::native_daemon::check_go_compatible
            };
            if let Err(error) = check(std::path::Path::new(&args[2]))
            {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 2 && args[1] == "owner-maintenance-daemon" {
            if let Err(error) = worker_rust::native_daemon::run_owner_maintenance_daemon() {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 2 && args[1] == "run" {
            if let Err(error) = worker_rust::native_daemon::run_go_compatible() {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 4 && args[1] == "run" {
            let Some(origin) = args[3].to_str() else {
                std::process::exit(1);
            };
            if let Err(error) = worker_rust::native_daemon::run_installed_dev(
                std::path::Path::new(&args[2]),
                origin,
            ) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 4 && args[1] == "dev-release-run" {
            let Some(origin) = args[3].to_str() else {
                std::process::exit(1);
            };
            if let Err(error) =
                worker_rust::native_daemon::run_dev_release(std::path::Path::new(&args[2]), origin)
            {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 3 && args[1] == "dev-recover-runtime" {
            if let Err(error) =
                worker_rust::native_recovery::recover(std::path::Path::new(&args[2]))
            {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 2 && args[1] == "version" {
            match worker_rust::release::version_output() {
                Ok(identity) => print!("{identity}"),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        if args.len() == 2 && args[1] == "dev-version" {
            print!("{}", worker_rust::native_install::DEV_VERSION_OUTPUT);
            return;
        }
        if args
            .get(1)
            .and_then(|value| value.to_str())
            .is_some_and(|value| {
                matches!(
                    value,
                    "dev-install"
                        | "dev-update"
                        | "dev-rollback"
                        | "dev-accept"
                        | "dev-selected"
                        | "dev-recover-install"
                        | "dev-recover-stage"
                        | "dev-recover-trial"
                        | "dev-uninstall"
                        | "dev-unit"
                        | "experimental-install"
                        | "experimental-recover-install"
                        | "experimental-update"
                        | "experimental-recover-stage"
                        | "experimental-rollback"
                        | "experimental-recover-trial"
                        | "experimental-accept"
                        | "experimental-selected"
                        | "experimental-unit"
                        | "experimental-uninstall"
                        | "owner-managed-install"
                        | "owner-managed-recover-install"
                        | "owner-managed-update"
                        | "owner-managed-recover-stage"
                        | "owner-managed-rollback"
                        | "owner-managed-recover-trial"
                        | "owner-managed-accept"
                        | "owner-managed-selected"
                        | "owner-managed-unit"
                        | "owner-managed-uninstall"
                )
            })
        {
            if let Err(error) = worker_rust::native_install::maintenance(&args[1..]) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 5 && args[1] == "dev-migrate-state" {
            let Some(worker_id) = args[3].to_str() else {
                std::process::exit(1);
            };
            let Some(config_hash) = args[4].to_str() else {
                std::process::exit(1);
            };
            match worker_rust::private_state::migrate_dev_state(
                std::path::Path::new(&args[2]),
                worker_id,
                config_hash,
            ) {
                Ok(_) => println!("WORKER_DEV_MIGRATION_COMPLETE"),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        if args.len() == 3 && args[1] == "dev-maintenance-daemon" {
            if let Err(error) = worker_rust::native_daemon::run_dev_maintenance_daemon(
                std::path::Path::new(&args[2]),
            ) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 3 && args[1] == "dev-pair-daemon" {
            if let Err(error)=worker_rust::native_daemon::run_dev_pair_daemon(std::path::Path::new(&args[2])) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if args.len() == 3 && args[1] == "dev-daemon" {
            if let Err(error) =
                worker_rust::native_daemon::run_dev_daemon(std::path::Path::new(&args[2]))
            {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
    }
    eprintln!(
        "Rust Worker {} DEV scaffold only; execution is unavailable.",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(1);
}
