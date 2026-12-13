//! Offline update preparation. No network listener, command execution or activation.
pub mod config;
pub mod journal;
pub mod release;
pub mod staging;
pub mod download;
pub mod lifecycle;
pub mod recovery;
pub mod protocol;
pub mod fixture_transport;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
pub mod enroll;
#[cfg(target_os = "linux")]
pub mod go_compat;
