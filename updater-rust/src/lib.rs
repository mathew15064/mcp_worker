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
#[cfg(target_os = "linux")]
pub mod go_compat;
