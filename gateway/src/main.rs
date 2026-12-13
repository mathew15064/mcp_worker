use std::process::ExitCode;

fn main() -> ExitCode {

    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    if mode.as_deref()==Some(std::ffi::OsStr::new("code-mode-runner")) {
        if args.next().is_none() {
            return app::services::code_mode_service::run_child();
        }
        return ExitCode::FAILURE;
    }
    if mode.as_deref()==Some(std::ffi::OsStr::new("healthcheck")) {
        if args.next().is_none() && app::gateway::healthcheck() {
            return ExitCode::SUCCESS;
        }
        return ExitCode::FAILURE;
    }
    if mode.as_deref()==Some(std::ffi::OsStr::new("readycheck")) {
        if args.next().is_none() && app::gateway::readycheck() {
            return ExitCode::SUCCESS;
        }
        return ExitCode::FAILURE;
    }
    if mode.as_deref()==Some(std::ffi::OsStr::new("init-fresh")) {
        if args.next().is_none() {
            return app::gateway::initialize_production();
        }
        eprintln!("Usage: mcp-worker-v4-poc init-fresh");
        return ExitCode::FAILURE;
    }
    if mode.as_deref()==Some(std::ffi::OsStr::new("serve")) {
        if args.next().is_none() {
            return app::gateway::run_production();
        }
        eprintln!("Usage: mcp-worker-v4-poc serve");
        return ExitCode::FAILURE;
    }
    if mode.as_deref()==Some(std::ffi::OsStr::new("dev-serve")) {
        if let Some(directory) = args.next() && args.next().is_none() {
            return app::gateway::run(std::path::PathBuf::from(directory));
        }
        eprintln!("Usage: mcp-worker-v4-poc dev-serve /tmp/private-dev-directory");
        return ExitCode::FAILURE;
    }
    eprintln!("Usage: mcp-worker serve | init-fresh | healthcheck | readycheck | dev-serve <private-directory>");
    ExitCode::FAILURE
}
