//! Durable DEV runtime ownership. A crash leaves the record in place even
//! after flock is released. No automatic recovery, no cgroup killing here.
use crate::{
    containment::{DelegatedScopes, KernelScope, OwnedWorkloads},
    private_state::NativeLifecycle,
    receipt::ReceiptFields,
    resource::Cancellation,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};

const RECORD: &str = "dev-runtime-owner.json";
const LIMIT: usize = 4096;
const DEV_SLICE: &str = "/sys/fs/cgroup/rust.slice/rust-worker.slice/rust-worker-dev.slice";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeOwner {
    worker_id: String,
    config_sha256: String,
    public_key_sha256: String,
    boot_id: String,
    pid: u32,
    scope: (PathBuf, u64, u64),
}

fn denied() -> io::Error {
    io::Error::other("WORKER_DEV_RUNTIME_RECOVERY_REQUIRED")
}

pub(crate) fn boot_id() -> io::Result<String> {
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let value = value.trim();
    if !crate::auth::valid_worker_id(value) {
        return Err(denied());
    }
    Ok(value.into())
}

pub(crate) fn dev_scope() -> io::Result<(PathBuf, u64, u64)> {
    let scope = DelegatedScopes::current(1)?.recovery_identity()?;
    if scope.0.parent() != Some(Path::new(DEV_SLICE))
        || !scope
            .0
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| {
                value.starts_with("rust-worker-dev-") && value.ends_with(".service")
            })
    {
        return Err(denied());
    }
    Ok(scope)
}

pub(crate) fn validate_dev_scope() -> io::Result<()> {
    dev_scope().map(|_| ())
}

fn read(lifecycle: &NativeLifecycle) -> io::Result<Option<RuntimeOwner>> {
    match lifecycle.maintenance_root().read_private(RECORD, LIMIT) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| denied()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn match_enrollment(record: &RuntimeOwner, lifecycle: &NativeLifecycle) -> io::Result<()> {
    let snapshot = lifecycle.snapshot();
    if record.worker_id != snapshot.worker_id()
        || record.config_sha256 != snapshot.config_hash()
        || record.public_key_sha256 != snapshot.public_key_hash()
        || record.pid <= 1
        || record.scope.0.parent() != Some(Path::new(DEV_SLICE))
        || !record
            .scope
            .0
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| {
                value.starts_with("rust-worker-dev-") && value.ends_with(".service")
            })
        || !crate::auth::valid_worker_id(&record.boot_id)
        || record.scope.2 == 0
    {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn require_clear(lifecycle: &NativeLifecycle) -> io::Result<()> {
    if read(lifecycle)?.is_some() {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn begin(lifecycle: &mut NativeLifecycle) -> io::Result<RuntimeOwner> {
    lifecycle.revalidate()?;
    require_clear(lifecycle)?;
    let root = lifecycle.maintenance_root();
    if root
        .inspect_entry(Path::new("connection-receipt.json"))?
        .is_some()
    {
        return Err(denied());
    }
    let snapshot = lifecycle.snapshot();
    let record = RuntimeOwner {
        worker_id: snapshot.worker_id().into(),
        config_sha256: snapshot.config_hash().into(),
        public_key_sha256: snapshot.public_key_hash().into(),
        boot_id: boot_id()?,
        pid: std::process::id(),
        scope: dev_scope()?,
    };
    let bytes = serde_json::to_vec(&record).map_err(|_| denied())?;
    root.write(Path::new(RECORD), &bytes, false, &Cancellation::default())?;
    if read(lifecycle)?.as_ref() != Some(&record) {
        return Err(denied());
    }
    Ok(record)
}

pub(crate) fn finish(lifecycle: &NativeLifecycle, record: &RuntimeOwner) -> io::Result<()> {
    match_enrollment(record, lifecycle)?;
    if dev_scope()? != record.scope
        || boot_id()? != record.boot_id
        || read(lifecycle)?.as_ref() != Some(record)
        || lifecycle
            .maintenance_root()
            .inspect_entry(Path::new("connection-receipt.json"))?
            .is_some()
    {
        return Err(denied());
    }
    lifecycle.maintenance_root().remove_private(RECORD, LIMIT)
}

/// Verify a previously bound DEV service without adopting its workloads.
pub(crate) fn require_retired_scope(
    scope: &(PathBuf, u64, u64),
    recorded_boot: &str,
) -> io::Result<()> {
    let current = dev_scope()?;
    if recorded_boot != boot_id()?
        || scope.0.parent() != Some(Path::new(DEV_SLICE))
        || !scope
            .0
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| {
                value.starts_with("rust-worker-dev-") && value.ends_with(".service")
            })
        || scope.2 == 0
    {
        return Err(denied());
    }
    if current.0 == scope.0 {
        // Legacy same-service trial: the current controller is pinned and
        // recovery_identity already proved no residual sibling workloads.
        return if current == *scope {
            Ok(())
        } else {
            Err(denied())
        };
    }
    match std::fs::symlink_metadata(&scope.0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(info) if info.is_dir() => {
            let pinned = KernelScope::pin(&scope.0, 1)?;
            let identity = pinned.identity();
            if (identity.device, identity.inode) != (scope.1, scope.2)
                || !pinned.observe_empty(OwnedWorkloads::default())?
            {
                return Err(denied());
            }
            Ok(())
        }
        _ => Err(denied()),
    }
}

/// Explicit same-boot recovery from a retired service. A removed cgroup has
/// no remaining members; a present one must be the pinned inode and empty.
/// Refuse a recreated path or different boot pending independent review.
pub fn recover(home: &Path) -> io::Result<()> {
    let mut lifecycle = NativeLifecycle::acquire(home)?;
    lifecycle.revalidate()?;
    let record = read(&lifecycle)?.ok_or_else(denied)?;
    match_enrollment(&record, &lifecycle)?;
    let current = dev_scope()?;
    if record.boot_id != boot_id()? || current.0 == record.scope.0 {
        return Err(denied());
    }
    match std::fs::symlink_metadata(format!("/proc/{}", record.pid)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(denied()),
    }
    match std::fs::symlink_metadata(&record.scope.0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(info) if info.is_dir() => {
            let scope = KernelScope::pin(&record.scope.0, 1)?;
            let identity = scope.identity();
            if (identity.device, identity.inode) != (record.scope.1, record.scope.2)
                || !scope.observe_empty(OwnedWorkloads::default())?
            {
                return Err(denied());
            }
        }
        _ => return Err(denied()),
    }
    let root = lifecycle.maintenance_root();
    if root
        .inspect_entry(Path::new("connection-receipt.json"))?
        .is_some()
    {
        let receipt: ReceiptFields =
            serde_json::from_slice(&root.read_private("connection-receipt.json", LIMIT)?)
                .map_err(|_| denied())?;
        if receipt.pid != record.pid
            || receipt.worker_id != record.worker_id
            || receipt.config_sha256 != record.config_sha256
            || crate::receipt::utc_key(&receipt.received_at).is_err()
            || crate::receipt::utc_key(&receipt.server_time).is_err()
        {
            return Err(denied());
        }
    }
    lifecycle.revalidate()?;
    let root = lifecycle.maintenance_root();
    // Receipt first. If interrupted, the durable gate still prevents startup.
    root.remove_private("connection-receipt.json", LIMIT)?;
    root.remove_private(RECORD, LIMIT)?;
    println!("WORKER_DEV_RUNTIME_RECOVERED");
    Ok(())
}
