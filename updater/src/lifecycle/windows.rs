//! Windows disposable fixture lifecycle and private installation binding.
//! Owner-managed selection is separate from signed fixture transactions.
use super::Lifecycle;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GENERIC_EXECUTE, GENERIC_READ, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetSecurityDescriptorControl, GetTokenInformation, IsValidAcl, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "unsafe Windows fixture installation",
    )
}

pub(crate) fn identity(file: &File, directory: bool) -> io::Result<(u32, u64)> {
    let mut data = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: borrowed file handle and writable metadata.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut data) } == 0
        || data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && data.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    Ok((
        data.dwVolumeSerialNumber,
        (u64::from(data.nFileIndexHigh) << 32) | u64::from(data.nFileIndexLow),
    ))
}

/// Private fixture ACL: only the current user, SYSTEM and Administrators.
/// Inherited file ACLs are allowed only under a protected fixture directory.
pub(crate) fn private_acl(file: &File, protected: bool) -> io::Result<()> {
    check_acl(file, protected, false, false)
}

/// Owner approvals and executable candidates must not be modifiable by the
/// current Worker account. Ancestors may permit creation of unrelated children,
/// but not deletion or modification of existing owner-controlled children.
fn owner_acl(file: &File, ancestor: bool) -> io::Result<()> {
    check_acl(file, !ancestor, true, ancestor)
}

fn check_acl(file: &File, protected: bool, owner_managed: bool, ancestor: bool) -> io::Result<()> {
    let mut token = ptr::null_mut();
    // SAFETY: current process pseudo-handle and token output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        );
    }
    if size < size_of::<TOKEN_USER>() as u32 || size > 65536 {
        return Err(denied());
    }
    let mut user = vec![0_usize; (size as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user_sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut system = [0_u32; 17];
    let mut admin = [0_u32; 17];
    let system_sid: PSID = system.as_mut_ptr().cast();
    let admin_sid: PSID = admin.as_mut_ptr().cast();
    let mut system_len = size_of_val(&system) as u32;
    let mut admin_len = size_of_val(&admin) as u32;
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            ptr::null_mut(),
            system_sid,
            &mut system_len,
        )
    } == 0
        || unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                admin_sid,
                &mut admin_len,
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let equal = |a: PSID, b: PSID| unsafe { EqualSid(a, b) != 0 };
    // Never run fixture maintenance as SYSTEM or an elevated administrator.
    let mut elevated = 0;
    if equal(user_sid, system_sid)
        || equal(user_sid, admin_sid)
        || unsafe {
            windows_sys::Win32::Security::CheckTokenMembership(
                ptr::null_mut(),
                admin_sid,
                &mut elevated,
            )
        } == 0
        || elevated != 0
    {
        return Err(denied());
    }
    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let mut owner = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if descriptor.is_null() {
        return Err(denied());
    }
    let _guard = Descriptor(descriptor);
    if owner.is_null()
        || acl.is_null()
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { IsValidAcl(acl) } == 0
        || if owner_managed {
            !equal(owner, system_sid) && !equal(owner, admin_sid)
        } else {
            !equal(owner, user_sid)
        }
    {
        return Err(denied());
    }
    let (mut control, mut revision) = (0, 0);
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
        || (protected && control & SE_DACL_PROTECTED == 0)
    {
        return Err(denied());
    }
    let mut user_granted = false;
    for index in 0..u32::from(unsafe { (*acl).AceCount }) {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(denied());
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if header.AceType != 0 || usize::from(header.AceSize) < offset + 8 {
            return Err(denied());
        }
        let sid = unsafe { ace.cast::<u8>().add(offset) };
        let length = 8 + usize::from(unsafe { *sid.add(1) }) * 4;
        if offset + length != usize::from(header.AceSize) || unsafe { IsValidSid(sid.cast()) } == 0
        {
            return Err(denied());
        }
        if equal(sid.cast(), system_sid)
            || equal(sid.cast(), admin_sid)
            || (ancestor && header.AceFlags & 8 != 0)
        {
            continue;
        }
        if !ancestor && !equal(sid.cast(), user_sid) {
            return Err(denied());
        }
        if owner_managed {
            let mask = unsafe { (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask };
            let allowed = FILE_GENERIC_READ
                | FILE_GENERIC_EXECUTE
                | GENERIC_READ
                | GENERIC_EXECUTE
                | if ancestor { 0x0002 | 0x0004 } else { 0 };
            if mask & !allowed != 0 {
                return Err(denied());
            }
        }
        user_granted |= header.AceFlags & 8 == 0;
    }
    if !ancestor && !user_granted {
        return Err(denied());
    }
    Ok(())
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0_u16; 32768];
    let size = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    if size == 0 || size >= buffer.len() {
        return Err(denied());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &buffer[..size],
    )))
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let expected = fs::canonicalize(path)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    identity(&file, false)?;
    private_acl(&file, false)?;
    if final_path(&file)? != expected {
        return Err(denied());
    }
    Ok(file)
}

pub(crate) fn open_lock(root: &Path, create: bool) -> io::Result<File> {
    let path = root.join("update.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    identity(&file, false)?;
    private_acl(&file, false)?;
    if final_path(&file)? != path {
        return Err(denied());
    }
    Ok(file)
}

pub(crate) fn pin_directories(root: &Path, owner: bool) -> io::Result<Vec<File>> {
    use std::path::{Component, Prefix};
    let mut parts = root.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(denied());
    };
    let Prefix::VerbatimDisk(letter) = prefix.kind() else {
        return Err(denied());
    };
    let drive: Vec<u16> = format!("{}:\\", char::from(letter))
        .encode_utf16()
        .chain([0])
        .collect();
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(drive.as_ptr()) } != 3 {
        return Err(denied());
    }
    if parts.next() != Some(Component::RootDir)
        || parts
            .clone()
            .any(|part| !matches!(part, Component::Normal(_)))
        || fs::canonicalize(root)? != root
    {
        return Err(denied());
    }
    let mut paths: Vec<_> = root.ancestors().filter(|p| p.has_root()).collect();
    paths.reverse();
    let mut pinned = Vec::new();
    for path in paths {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        identity(&file, true)?;
        if final_path(&file)? != path {
            return Err(denied());
        }
        if owner {
            owner_acl(&file, true)?;
        }
        pinned.push(file);
    }
    if owner {
        owner_acl(pinned.last().ok_or_else(denied)?, false)?;
    }
    Ok(pinned)
}

pub(crate) fn pin_root(root: &Path) -> io::Result<Vec<File>> {
    let pinned = pin_directories(root, false)?;
    let directory = pinned.last().ok_or_else(denied)?;
    private_acl(directory, true)?;
    let mut marker = Vec::new();
    open_regular(&root.join("fixture-only"))?
        .take(129)
        .read_to_end(&mut marker)?;
    if marker != b"mcp-updater-disposable-fixture\n" {
        return Err(denied());
    }
    Ok(pinned)
}

/// Read-only owner-managed preflight. Verify the candidate under an immutable
/// owner-controlled package before executing its fixed compat-check command.
/// The Worker reuses its enrollment and package verifier and checks this
/// Updater against the approved updater pin. No trust record is changed.
pub fn compat_check(args: &[std::ffi::OsString]) -> io::Result<()> {
    let pin = compat_candidate(args)?;
    println!(
        "WORKER_COMPAT_CHECK_OK version={} platform=windows/amd64",
        pin.version
    );
    Ok(())
}

fn compat_candidate(args: &[std::ffi::OsString]) -> io::Result<crate::release::ReleasePin> {
    use crate::release::{sha256, valid_hex};
    if args.len() != 5 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "usage: compat-check HOME WORKER APPROVAL APPROVAL_SHA256 WORKER_SHA256",
        ));
    }
    let home = Path::new(&args[0]);
    let worker = Path::new(&args[1]);
    let approval = Path::new(&args[2]);
    let approval_sha = args[3]
        .to_str()
        .filter(|v| valid_hex(v, 64))
        .ok_or_else(denied)?;
    let worker_sha = args[4]
        .to_str()
        .filter(|v| valid_hex(v, 64))
        .ok_or_else(denied)?;
    // Require ordinary absolute local DOS paths, not UNC or device aliases.
    let home_canonical = canonical_dos(home)?;
    let _home = pin_directories(&home_canonical, false)?;
    private_acl(_home.last().ok_or_else(denied)?, true)?;
    let worker_canonical = canonical_dos(worker)?;
    let approval_canonical = canonical_dos(approval)?;
    let package = worker.parent().ok_or_else(denied)?;
    let package_canonical = worker_canonical.parent().ok_or_else(denied)?;
    let approval_parent = approval_canonical.parent().ok_or_else(denied)?;
    let _package = pin_directories(package_canonical, true)?;
    let _approval = pin_directories(approval_parent, true)?;
    let overlaps = |a: &Path, b: &Path| {
        let a = PathBuf::from(a.to_string_lossy().to_lowercase());
        let b = PathBuf::from(b.to_string_lossy().to_lowercase());
        a.starts_with(&b) || b.starts_with(&a)
    };
    if overlaps(&home_canonical, package_canonical)
        || overlaps(&home_canonical, approval_parent)
        || overlaps(package_canonical, approval_parent)
    {
        return Err(denied());
    }
    let open_owner = |path: &Path| -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        identity(&file, false)?;
        owner_acl(&file, false)?;
        if final_path(&file)? != path {
            return Err(denied());
        }
        Ok(file)
    };
    let mut executable = open_owner(&worker_canonical)?;
    let mut bytes = Vec::new();
    (&mut executable)
        .take(crate::staging::MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::staging::MAX_ARTIFACT_BYTES
        || !bytes.starts_with(b"MZ")
        || sha256(&bytes) != worker_sha
    {
        return Err(denied());
    }
    drop(bytes);
    let mut approval_file = open_owner(&approval_canonical)?;
    let mut bytes = Vec::new();
    (&mut approval_file).take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 || sha256(&bytes) != approval_sha {
        return Err(denied());
    }
    // The exact independently pinned approval must bind this worker hash
    // before any candidate code is executed.
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if value["channel"] != "owner-managed"
        || value["platform"] != "windows/amd64"
        || value["binary_sha256"].as_str() != Some(worker_sha)
    {
        return Err(denied());
    }
    let own = std::env::current_exe()?;
    let own_canonical = fs::canonicalize(&own)?;
    let own_dos = own_canonical
        .to_str()
        .and_then(|p| p.strip_prefix(r"\\?\"))
        .ok_or_else(denied)?;
    let _own_parent = pin_directories(own_canonical.parent().ok_or_else(denied)?, true)?;
    let mut own_file = open_owner(&own_canonical)?;
    let mut own_bytes = Vec::new();
    (&mut own_file)
        .take(crate::staging::MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut own_bytes)?;
    if own_bytes.len() as u64 > crate::staging::MAX_ARTIFACT_BYTES
        || value["updater"]["binary_sha256"].as_str() != Some(sha256(&own_bytes).as_str())
        || value["updater"]["version"].as_str() != Some(env!("CARGO_PKG_VERSION"))
        || value["updater"]["commit"].as_str()
            != Some(option_env!("UPDATER_RELEASE_COMMIT").ok_or_else(denied)?)
    {
        return Err(denied());
    }
    drop(own_bytes);
    let version = value["version"].as_str().ok_or_else(denied)?;
    let commit = value["commit"].as_str().ok_or_else(denied)?;
    let manifest = value["manifest_sha256"].as_str().ok_or_else(denied)?;
    let pin = crate::release::ReleasePin {
        version: version.into(),
        commit: commit.into(),
        manifest_sha256: manifest.into(),
    };
    pin.validate()?;
    let output = super::run(
        Command::new(worker)
            .arg("compat-check")
            .arg(own_dos)
            .env_clear()
            .env("MCP_WORKER_WORKER_HOME", home)
            .env("MCP_WORKER_OWNER_APPROVAL", approval)
            .env("MCP_WORKER_OWNER_APPROVAL_SHA256", approval_sha)
            .env("MCP_WORKER_RELEASE_DIR", package),
        Duration::from_secs(15),
    )?;
    super::validate_version_output(&output, &pin, "windows/amd64")?;
    Ok(pin)
}

pub(crate) fn canonical_dos(path: &Path) -> io::Result<PathBuf> {
    use std::path::{Component, Prefix};
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || parts.next() != Some(Component::RootDir)
        || parts.any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(denied());
    }
    let resolved = fs::canonicalize(path)?;
    let dos = resolved
        .to_str()
        .and_then(|p| p.strip_prefix(r"\\?\"))
        .ok_or_else(denied)?;
    if Path::new(dos) != path {
        return Err(denied());
    }
    Ok(resolved)
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerSlot {
    worker: PathBuf,
    approval: PathBuf,
    approval_sha256: String,
    worker_sha256: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerSelection {
    transaction_id: String,
    task_id: String,
    home: PathBuf,
    journal_dir: PathBuf,
    config_file_sha256: String,
    state_file_sha256: String,
    previous: OwnerSlot,
    candidate: OwnerSlot,
}

impl OwnerSlot {
    fn verify(&self, home: &Path) -> io::Result<crate::release::ReleasePin> {
        compat_candidate(&[
            home.as_os_str().to_owned(),
            self.worker.as_os_str().to_owned(),
            self.approval.as_os_str().to_owned(),
            self.approval_sha256.clone().into(),
            self.worker_sha256.clone().into(),
        ])
    }

    fn arguments(&self, home: &Path) -> io::Result<String> {
        use crate::release::valid_hex;
        fn quote(path: &Path) -> io::Result<String> {
            let value = path.to_str().ok_or_else(denied)?;
            if !path.is_absolute()
                || value.ends_with('\\')
                || value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '%'))
            {
                return Err(denied());
            }
            Ok(format!("\"{value}\""))
        }
        if !valid_hex(&self.approval_sha256, 64) {
            return Err(denied());
        }
        Ok(format!(
            "run-owner {} {} {} {}",
            quote(home)?,
            quote(&self.approval)?,
            self.approval_sha256,
            quote(self.worker.parent().ok_or_else(denied)?)?
        ))
    }
}

fn read_bounded(mut file: File, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(denied());
    }
    Ok(bytes)
}

fn open_owner_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    identity(&file, false)?;
    owner_acl(&file, false)?;
    if final_path(&file)? != path {
        return Err(denied());
    }
    Ok(file)
}

/// Owner-managed trial selection. The immutable OS-owner plan binds both
/// slots, exact task and enrollment byte digests. Reuse Journal, never
/// reinterpret an unsigned owner approval as a signed VerifiedArtifact.
/// The task must have been cleanly stopped and disabled by the OS owner.
pub fn owner_managed(args: &[std::ffi::OsString]) -> io::Result<()> {
    use crate::{
        journal::{Journal, Phase},
        release::{compare_versions, sha256, valid_hex},
    };
    if args.len() != 3 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "usage: owner-managed activate|rollback PLAN PLAN_SHA256",
        ));
    }
    let operation = args[0]
        .to_str()
        .filter(|s| matches!(*s, "activate" | "rollback"))
        .ok_or_else(denied)?;
    let plan_sha = args[2]
        .to_str()
        .filter(|s| valid_hex(s, 64))
        .ok_or_else(denied)?;
    let plan_path = canonical_dos(Path::new(&args[1]))?;
    let _plan_parent = pin_directories(plan_path.parent().ok_or_else(denied)?, true)?;
    let plan_file = open_owner_file(&plan_path)?;
    let bytes = read_bounded(plan_file.try_clone()?, 16384)?;
    if sha256(&bytes) != plan_sha {
        return Err(denied());
    }
    let plan: OwnerSelection = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if !valid_hex(&plan.transaction_id, 32)
        || !valid_hex(&plan.task_id, 32)
        || !valid_hex(&plan.config_file_sha256, 64)
        || !valid_hex(&plan.state_file_sha256, 64)
        || plan.previous.worker == plan.candidate.worker
    {
        return Err(denied());
    }
    let home = canonical_dos(&plan.home)?;
    let journal_dir = canonical_dos(&plan.journal_dir)?;
    let home_dirs = pin_directories(&home, false)?;
    private_acl(home_dirs.last().ok_or_else(denied)?, true)?;
    let journal_dirs = pin_directories(&journal_dir, false)?;
    private_acl(journal_dirs.last().ok_or_else(denied)?, true)?;
    let overlaps = |a: &Path, b: &Path| {
        let a = PathBuf::from(a.to_string_lossy().to_lowercase());
        let b = PathBuf::from(b.to_string_lossy().to_lowercase());
        a.starts_with(&b) || b.starts_with(&a)
    };
    if overlaps(&home, &journal_dir)
        || overlaps(&home, &plan_path)
        || overlaps(&journal_dir, &plan_path)
    {
        return Err(denied());
    }
    let update_lock = open_lock(&journal_dir, true)?;
    update_lock.try_lock().map_err(io::Error::other)?;
    // Both packages must be approved for this same enrollment and independent
    // updater. Retain their on-disk images throughout task selection.
    let mut package_guards = Vec::new();
    for slot in [&plan.previous, &plan.candidate] {
        let image = canonical_dos(&slot.worker)?;
        let package = image.parent().ok_or_else(denied)?;
        if overlaps(package, &journal_dir) || overlaps(package, &home) {
            return Err(denied());
        }
        package_guards.extend(pin_directories(package, true)?);
        package_guards.push(open_owner_file(&image)?);
    }
    let unchanged = || -> io::Result<()> {
        for (name, digest) in [
            ("config.json", &plan.config_file_sha256),
            ("state.json", &plan.state_file_sha256),
        ] {
            if sha256(&read_bounded(open_regular(&home.join(name))?, 128 * 1024)?) != *digest {
                return Err(io::Error::other("enrollment changed; recovery retained"));
            }
        }
        Ok(())
    };
    unchanged()?;
    let previous = plan.previous.verify(&plan.home)?;
    let candidate = plan.candidate.verify(&plan.home)?;
    if !compare_versions(&candidate.version, &previous.version)?.is_gt() {
        return Err(denied());
    }
    unchanged()?;
    // A whole-file lock conflicts with the Worker's existing first-byte lock.
    // Do not create it, delete a stale receipt, or interrupt a running Worker.
    let lock_path = home.join(".worker-log-owner.lock");
    let owner_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&lock_path)?;
    identity(&owner_lock, false)?;
    private_acl(&owner_lock, false)?;
    if final_path(&owner_lock)? != lock_path {
        return Err(denied());
    }
    owner_lock.try_lock().map_err(io::Error::other)?;
    match fs::symlink_metadata(home.join("connection-receipt.json")) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => {
            return Err(io::Error::other(
                "clean Worker stop required; receipt retained",
            ));
        }
    }
    let task = format!("MCP Worker Owner Managed {}", plan.task_id);
    let task_call = |op: &str| -> io::Result<String> {
        let mut command = system_powershell(OWNER_TASK_SCRIPT)?;
        command
            .env("MCP_OWNER_TASK", &task)
            .env("MCP_OWNER_HOME", &plan.home)
            .env("MCP_OWNER_PREVIOUS", &plan.previous.worker)
            .env("MCP_OWNER_CANDIDATE", &plan.candidate.worker)
            .env(
                "MCP_OWNER_PREVIOUS_ARGS",
                plan.previous.arguments(&plan.home)?,
            )
            .env(
                "MCP_OWNER_CANDIDATE_ARGS",
                plan.candidate.arguments(&plan.home)?,
            )
            .env("MCP_OWNER_OPERATION", op);
        super::run(&mut command, Duration::from_secs(25)).map(|v| v.trim().to_owned())
    };
    let journal_path = journal_dir.join("owner-managed-journal.json");
    let mut journal = if operation == "activate" {
        if task_call("inspect")? != "PREVIOUS" {
            return Err(denied());
        }
        let mut journal = Journal {
            transaction_id: plan.transaction_id.clone(),
            target: candidate.clone(),
            phase: Phase::Staged,
            recovery_sha256: Some(plan_sha.into()),
            acceptance_sha256: None,
        };
        journal.create(&journal_path)?;
        journal.advance(&journal_path, Phase::Applying)?;
        journal
    } else {
        let journal = Journal::load(&journal_path)?;
        if journal.transaction_id != plan.transaction_id
            || journal.target != candidate
            || journal.recovery_sha256.as_deref() != Some(plan_sha)
            || !matches!(
                journal.phase,
                Phase::Staged | Phase::Applying | Phase::Verifying
            )
        {
            return Err(denied());
        }
        // Inspect accepts only the exact previous or candidate action, disabled.
        if !matches!(task_call("inspect")?.as_str(), "PREVIOUS" | "CANDIDATE") {
            return Err(denied());
        }
        journal
    };
    let selected = if operation == "activate" {
        "CANDIDATE"
    } else {
        "PREVIOUS"
    };
    unchanged()?;
    if task_call(if operation == "activate" {
        "select-candidate"
    } else {
        "select-previous"
    })? != selected
    {
        return Err(io::Error::other("selection unconfirmed; retain journal"));
    }
    unchanged()?;
    drop(owner_lock); // selected Worker must be able to acquire its own lock
    if task_call(if operation == "activate" {
        "start-candidate"
    } else {
        "start-previous"
    })? != "RUNNING"
    {
        return Err(io::Error::other("activation unconfirmed; retain journal"));
    }
    unchanged()?;
    // Running is not authenticated Gateway acceptance. Never commit trust.
    journal.advance(
        &journal_path,
        if operation == "activate" {
            Phase::Verifying
        } else {
            Phase::RolledBack
        },
    )?;
    println!(
        "OWNER_MANAGED_{}; authenticated Gateway confirmation still required",
        if operation == "activate" {
            "VERIFYING"
        } else {
            "ROLLBACK_STARTED"
        }
    );
    Ok(())
}

fn system_powershell(script: &str) -> io::Result<Command> {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0_u16; 32768];
    let count = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if count == 0 || count >= buffer.len() {
        return Err(denied());
    }
    let system = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..count]));
    let windows = system.parent().ok_or_else(denied)?;
    let powershell = system.join("WindowsPowerShell").join("v1.0");
    let mut command = Command::new(powershell.join("powershell.exe"));
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .env_clear()
        .env("SystemRoot", windows)
        .env("WINDIR", windows)
        .env("PATH", &system)
        .env("PSModulePath", powershell.join("Modules"))
        .current_dir(&system);
    Ok(command)
}

// No registration, principal change, trigger change, process termination,
// or automatic retry. Only the exact pre-provisioned manual trial task.
const OWNER_TASK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated selection refused' }
$name = $env:MCP_OWNER_TASK
$home = $env:MCP_OWNER_HOME
$old = $env:MCP_OWNER_PREVIOUS
$new = $env:MCP_OWNER_CANDIDATE
$oldArgs = $env:MCP_OWNER_PREVIOUS_ARGS
$newArgs = $env:MCP_OWNER_CANDIDATE_ARGS
$op = $env:MCP_OWNER_OPERATION
if ($name -cnotmatch '^MCP Worker Owner Managed [0-9a-f]{32}$') { throw 'Invalid task binding' }
function Get-BoundTask {
    $tasks = @(Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -ceq $name })
    if ($tasks.Count -ne 1) { throw 'Owner task missing or ambiguous' }
    $task = $tasks[0]
    $taskSid = $task.Principal.UserId
    if ($taskSid -ne $sid) { $taskSid = (New-Object Security.Principal.NTAccount($taskSid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    if ($taskSid -ne $sid -or $task.Principal.RunLevel.ToString() -ne 'Limited' -or
        $task.Principal.LogonType.ToString() -ne 'Interactive' -or @($task.Actions).Count -ne 1 -or
        @($task.Triggers | Where-Object { $null -ne $_ }).Count -ne 0 -or
        $task.Settings.RestartCount -ne 0 -or $task.Settings.MultipleInstances.ToString() -ne 'IgnoreNew') {
        throw 'Owner task definition changed'
    }
    $action = $task.Actions[0]
    if ($action.WorkingDirectory -ne $home) { throw 'Owner task working directory changed' }
    if ($action.Execute -ceq $old -and $action.Arguments -ceq $oldArgs) { $slot = 'PREVIOUS' }
    elseif ($action.Execute -ceq $new -and $action.Arguments -ceq $newArgs) { $slot = 'CANDIDATE' }
    else { throw 'Unknown task action' }
    return @{Task=$task;Slot=$slot}
}
function Get-SlotProcesses {
    foreach ($image in @($old,$new)) {
        $leaf = [IO.Path]::GetFileName($image)
        if ($leaf -notmatch '^[A-Za-z0-9_.-]+\.exe$') { throw 'Unexpected image name' }
        foreach ($process in @(Get-CimInstance Win32_Process -Filter ("Name='" + $leaf + "'"))) {
            if (-not $process.ExecutablePath) { throw 'Process path uncertain' }
            if ($process.ExecutablePath -ne $image) { continue }
            $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
            if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $sid -or
                $process.SessionId -ne (Get-Process -Id $PID).SessionId) { throw 'Process binding changed' }
            $process
        }
    }
}
$bound = Get-BoundTask
if ($bound.Task.State.ToString() -ne 'Disabled' -or @(Get-SlotProcesses).Count -ne 0) {
    throw 'Clean disabled task required; no forced stop'
}
if ($op -eq 'inspect') { Write-Output $bound.Slot; return }
switch ($op) {
    'select-candidate' { $target = 'CANDIDATE'; $image=$new; $arguments=$newArgs }
    'select-previous' { $target = 'PREVIOUS'; $image=$old; $arguments=$oldArgs }
    'start-candidate' { $target = 'CANDIDATE' }
    'start-previous' { $target = 'PREVIOUS' }
    default { throw 'Invalid owner operation' }
}
if ($op.StartsWith('select-')) {
    if ($bound.Slot -ne $target) {
        $action = New-ScheduledTaskAction -Execute $image -Argument $arguments -WorkingDirectory $home
        Set-ScheduledTask -TaskName $name -TaskPath '\' -Action $action | Out-Null
    }
    $after=Get-BoundTask
    if ($after.Slot -ne $target -or $after.Task.State.ToString() -ne 'Disabled' -or @(Get-SlotProcesses).Count -ne 0) { throw 'Selection unconfirmed' }
    Write-Output $target
    return
}
if ($bound.Slot -ne $target) { throw 'Selection changed before start' }
Enable-ScheduledTask -InputObject $bound.Task | Out-Null
$after=Get-BoundTask
if ($after.Slot -ne $target -or $after.Task.State.ToString() -ne 'Ready' -or @(Get-SlotProcesses).Count -ne 0) { throw 'Start state uncertain' }
Start-ScheduledTask -InputObject $after.Task
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    Start-Sleep -Milliseconds 200
    $after=Get-BoundTask
    if ($after.Slot -ne $target) { throw 'Selection changed' }
    $processes=@(Get-SlotProcesses)
    $expected=if ($target -eq 'CANDIDATE') {$new} else {$old}
    if ($after.Task.State.ToString() -eq 'Running' -and $processes.Count -eq 1 -and $processes[0].ExecutablePath -eq $expected) {
        Write-Output 'RUNNING'
        return
    }
} while ([DateTime]::UtcNow -lt $deadline)
throw 'Activation unconfirmed; retain journal'
"#;

/// Pre-provisioned, disposable Scheduled Task. Reuse the transaction engine
/// without registering tasks, changing privilege, or adopting Personal trust.
/// Fixture executables must not spawn descendants or access live enrollment.
pub struct FixtureScheduledTask {
    root: PathBuf,
    pinned: Vec<File>,
    name: String,
    binding: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TaskState {
    Running,
    Ready,
    Disabled,
}

fn fixture_task_name(id: &str) -> io::Result<String> {
    if !crate::release::valid_hex(id, 32) {
        return Err(denied());
    }
    Ok(format!("MCP Updater Fixture {id}"))
}

fn task_state(output: &str) -> io::Result<TaskState> {
    match output.trim() {
        "RUNNING" => Ok(TaskState::Running),
        "READY" => Ok(TaskState::Ready),
        "DISABLED" => Ok(TaskState::Disabled),
        _ => Err(denied()),
    }
}

impl FixtureScheduledTask {
    pub fn new(root: &Path, id: &str) -> io::Result<Self> {
        let name = fixture_task_name(id)?;
        let pinned = pin_root(root)?;
        let (volume, index) = identity(pinned.last().ok_or_else(denied)?, true)?;
        let adapter = Self {
            root: root.to_owned(),
            pinned,
            name,
            binding: format!("scheduled-fixture:{volume}:{index}:{id}"),
        };
        adapter.operation(&root.join("worker.exe"), "inspect")?;
        Ok(adapter)
    }

    fn operation(&self, executable: &Path, operation: &str) -> io::Result<TaskState> {
        if executable != self.root.join("worker.exe") {
            return Err(denied());
        }
        let pinned = pin_root(&self.root)?;
        if identity(pinned.last().ok_or_else(denied)?, true)?
            != identity(self.pinned.last().ok_or_else(denied)?, true)?
        {
            return Err(denied());
        }
        let _image = open_regular(executable)?;
        let root = self
            .root
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .ok_or_else(denied)?;
        let executable = executable
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .ok_or_else(denied)?;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buffer = vec![0_u16; 32768];
        let count =
            unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if count == 0 || count >= buffer.len() {
            return Err(denied());
        }
        let system = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..count]));
        let windows = system.parent().ok_or_else(denied)?;
        let powershell = system.join("WindowsPowerShell").join("v1.0");
        let output = super::run(
            Command::new(powershell.join("powershell.exe"))
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    FIXTURE_TASK_SCRIPT,
                ])
                .env_clear()
                .env("SystemRoot", windows)
                .env("WINDIR", windows)
                .env("PATH", &system)
                .env("PSModulePath", powershell.join("Modules"))
                .env("MCP_FIXTURE_TASK", &self.name)
                .env("MCP_FIXTURE_ROOT", root)
                .env("MCP_FIXTURE_IMAGE", executable)
                .env("MCP_FIXTURE_OPERATION", operation)
                .current_dir(&system),
            Duration::from_secs(25),
        )?;
        task_state(&output)
    }
}

impl Lifecycle for FixtureScheduledTask {
    fn binding(&self) -> String {
        self.binding.clone()
    }
    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {
        self.require_running(executable)
    }
    fn stop(&mut self, executable: &Path) -> io::Result<()> {
        if self.operation(executable, "stop")? != TaskState::Disabled {
            return Err(denied());
        }
        Ok(())
    }
    fn start(&mut self, executable: &Path) -> io::Result<()> {
        if self.operation(executable, "start")? != TaskState::Running {
            return Err(denied());
        }
        Ok(())
    }
    fn require_running(&mut self, executable: &Path) -> io::Result<()> {
        if self.operation(executable, "inspect")? != TaskState::Running {
            return Err(denied());
        }
        Ok(())
    }
    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {
        if self.operation(executable, "inspect")? == TaskState::Running {
            return Err(denied());
        }
        Ok(())
    }
}

// Fixed local commands, exact task binding; never passed remote shell input.
// Matches the Personal installer's Limited/Interactive and exact-action checks,
// but uses an isolated task namespace, no triggers and no restart policy.
const FIXTURE_TASK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated fixture refused' }
$name = $env:MCP_FIXTURE_TASK
$root = $env:MCP_FIXTURE_ROOT
$image = $env:MCP_FIXTURE_IMAGE
$op = $env:MCP_FIXTURE_OPERATION
if ($name -cnotmatch '^MCP Updater Fixture [0-9a-f]{32}$' -or $op -cnotin @('inspect','stop','start')) { throw 'Invalid fixture request' }
function Get-OwnTask {
    $matches = @(Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -ceq $name })
    if ($matches.Count -ne 1) { throw 'Fixture task missing or ambiguous' }
    $task = $matches[0]
    $taskSid = $task.Principal.UserId
    if ($taskSid -ne $sid) { $taskSid = (New-Object Security.Principal.NTAccount($taskSid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    if ($taskSid -ne $sid -or $task.Principal.RunLevel.ToString() -ne 'Limited' -or
        $task.Principal.LogonType.ToString() -ne 'Interactive' -or @($task.Actions).Count -ne 1 -or
        $task.Actions[0].Execute -ne $image -or $task.Actions[0].WorkingDirectory -ne $root -or
        -not [string]::IsNullOrEmpty($task.Actions[0].Arguments) -or
        @($task.Triggers | Where-Object { $null -ne $_ }).Count -ne 0 -or
        $task.Settings.RestartCount -ne 0 -or $task.Settings.MultipleInstances.ToString() -ne 'IgnoreNew') {
        throw 'Fixture task binding changed'
    }
    return $task
}
function Get-OwnProcesses {
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='worker.exe'")
    foreach ($process in $processes) {
        if (-not $process.ExecutablePath) { throw 'Unknown fixture process path' }
        if ($process.ExecutablePath -ne $image) { continue }
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $sid -or
            $process.SessionId -ne (Get-Process -Id $PID).SessionId) { throw 'Fixture process owner differs' }
        if (@(Get-CimInstance Win32_Process -Filter ('ParentProcessId=' + $process.ProcessId)).Count -ne 0) {
            throw 'Fixture has active descendants'
        }
        $process
    }
}
function Get-VerifiedState {
    $task = Get-OwnTask
    $processes = @(Get-OwnProcesses)
    switch ($task.State.ToString()) {
        'Running' { if ($processes.Count -eq 1) { return 'RUNNING' } }
        'Ready' { if ($processes.Count -eq 0) { return 'READY' } }
        'Disabled' { if ($processes.Count -eq 0) { return 'DISABLED' } }
    }
    throw 'Fixture state uncertain'
}
$before = Get-VerifiedState
if ($op -eq 'inspect') { Write-Output $before; return }
if ($op -eq 'stop') {
    if ($before -ne 'DISABLED') { Disable-ScheduledTask -InputObject (Get-OwnTask) | Out-Null }
    if ($before -eq 'RUNNING') { Stop-ScheduledTask -InputObject (Get-OwnTask) }
    $expected = 'DISABLED'
} else {
    if ($before -eq 'RUNNING') { throw 'Fixture already running' }
    if ($before -eq 'DISABLED') { Enable-ScheduledTask -InputObject (Get-OwnTask) | Out-Null }
    Start-ScheduledTask -InputObject (Get-OwnTask)
    $expected = 'RUNNING'
}
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    Start-Sleep -Milliseconds 200
    $task = Get-OwnTask
    $processes = @(Get-OwnProcesses)
    if (($expected -eq 'DISABLED' -and $task.State.ToString() -eq 'Disabled' -and $processes.Count -eq 0) -or
        ($expected -eq 'RUNNING' -and $task.State.ToString() -eq 'Running' -and $processes.Count -eq 1)) {
        Write-Output $expected
        return
    }
} while ([DateTime]::UtcNow -lt $deadline)
throw 'Fixture lifecycle unconfirmed'
"#;

#[cfg(test)]
mod scheduled_tests {
    use super::*;
    #[test]
    fn owner_task_arguments_bind_exact_release() {
        let slot = OwnerSlot {
            worker: PathBuf::from(r"C:\Owner Packages\v3\worker.exe"),
            approval: PathBuf::from(r"C:\Approvals\v3.json"),
            approval_sha256: "a".repeat(64),
            worker_sha256: "b".repeat(64),
        };
        let home = Path::new(r"C:\Users\fixture\.mcp_worker");
        assert_eq!(
            slot.arguments(home).unwrap(),
            format!(
                r#"run-owner "C:\Users\fixture\.mcp_worker" "C:\Approvals\v3.json" {} "C:\Owner Packages\v3""#,
                "a".repeat(64)
            )
        );
        assert!(slot.arguments(Path::new("relative")).is_err());
        assert!(slot.arguments(Path::new(r"C:\Users\%USER%")).is_err());
        let mut changed = slot.clone();
        changed.approval_sha256 = "not-a-digest".into();
        assert!(changed.arguments(home).is_err());
    }

    #[test]
    fn exact_fixture_task_and_state() {
        assert!(fixture_task_name(&"a".repeat(32)).is_ok());
        for invalid in ["MCP Worker Personal", "a*", "..", ""] {
            assert!(fixture_task_name(invalid).is_err());
        }
        assert_eq!(task_state("RUNNING\r\n").unwrap(), TaskState::Running);
        assert!(task_state("RUNNING\nREADY").is_err());
        assert!(task_state("Queued").is_err());
    }
}

/// A live adapter may stop only the child it launched. A new adapter cannot
/// assert that an earlier process exited; cross-process recovery stays closed.
pub struct FixtureProcess {
    root: PathBuf,
    pinned: Vec<File>,
    child: Option<Child>,
    known_stopped: bool,
    binding: String,
}

impl FixtureProcess {
    pub fn new(root: &Path) -> io::Result<Self> {
        let pinned = pin_root(root)?;
        let mut nonce = [0_u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| denied())?;
        Ok(Self {
            root: root.to_owned(),
            pinned,
            child: None,
            known_stopped: false,
            binding: format!("owned-fixture:{}:{}", root.display(), hex::encode(nonce)),
        })
    }

    fn check(&self, executable: &Path) -> io::Result<()> {
        if executable != self.root.join("worker.exe") {
            return Err(denied());
        }
        let pinned = pin_root(&self.root)?;
        if identity(pinned.last().ok_or_else(denied)?, true)?
            != identity(self.pinned.last().ok_or_else(denied)?, true)?
        {
            return Err(denied());
        }
        open_regular(executable)?;
        Ok(())
    }
}

impl Lifecycle for FixtureProcess {
    fn binding(&self) -> String {
        self.binding.clone()
    }
    fn require_idle(&mut self, executable: &Path) -> io::Result<()> {
        self.require_running(executable)
    }
    fn stop(&mut self, executable: &Path) -> io::Result<()> {
        self.check(executable)?;
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "fixture exit uncertain",
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            self.child = None;
            self.known_stopped = true;
        }
        self.require_stopped(executable)
    }
    fn start(&mut self, executable: &Path) -> io::Result<()> {
        self.check(executable)?;
        if self.child.is_some() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "fixture already started",
            ));
        }
        // This adapter is restricted to independently prepared synthetic
        // binaries which do not spawn descendants or use real enrollment.
        self.child = Some(
            Command::new(executable)
                .env_clear()
                .current_dir(&self.root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        self.known_stopped = false;
        std::thread::sleep(Duration::from_millis(100));
        self.require_running(executable)
    }
    fn require_running(&mut self, executable: &Path) -> io::Result<()> {
        self.check(executable)?;
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("fixture not started"))?;
        if child.try_wait()?.is_some() {
            return Err(io::Error::other("fixture exited"));
        }
        Ok(())
    }
    fn require_stopped(&mut self, executable: &Path) -> io::Result<()> {
        self.check(executable)?;
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                return Err(io::Error::other("fixture still running"));
            }
            self.child = None;
            self.known_stopped = true;
        }
        if !self.known_stopped {
            return Err(io::Error::other("fixture stopped state unconfirmed"));
        }
        Ok(())
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            if child.kill().is_ok() {
                let _ = child.wait();
            }
        }
    }
}
