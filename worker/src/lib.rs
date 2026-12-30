//! Local DEV cores. No transport, live persistence or daemon startup.
pub mod auth;
pub mod config;
pub mod lifecycle;
pub mod protocol;

#[cfg(target_os = "linux")]
pub mod checkpoint;
#[cfg(target_os = "linux")]
pub mod diagnostics;
#[cfg(target_os = "linux")]
pub mod execution;
#[cfg(target_os = "linux")]
pub mod files;
pub mod resource;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod windows_daemon;
#[cfg(windows)]
pub mod windows_files;
#[cfg(windows)]
pub mod windows_process;

#[cfg(target_os = "linux")]
pub mod process_log;
#[cfg(target_os = "linux")]
pub mod workload;

#[cfg(target_os = "linux")]
pub mod private_tmux;
#[cfg(target_os = "linux")]
pub mod pty;
pub mod tmux;

#[cfg(target_os = "linux")]
pub mod agent;
#[cfg(any(target_os = "linux", windows))]
pub mod dispatch;

#[cfg(target_os = "linux")]
pub mod containment;
#[cfg(target_os = "linux")]
pub mod isolated;

#[cfg(target_os = "linux")]
mod go_compat;

#[cfg(target_os = "linux")]
pub mod native_daemon;
#[cfg(target_os = "linux")]
pub mod native_install;
#[cfg(target_os = "linux")]
pub mod native_recovery;
#[cfg(target_os = "linux")]
pub mod native_shutdown;
#[cfg(target_os = "linux")]
pub mod private_state;
#[cfg(target_os = "linux")]
pub mod receipt;

#[cfg(all(test, target_os = "linux"))]
mod offline_fixture;

#[cfg(target_os = "linux")]
pub mod runtime;

#[cfg(target_os = "linux")]
pub mod session;

pub mod release;

#[cfg(any(target_os = "linux", windows))]
mod owner_release;

#[cfg(target_os = "linux")]
pub mod native_fixture;
