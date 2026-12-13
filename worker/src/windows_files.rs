//! Windows DEV primitives for a caller-owned, already trusted directory handle.
//! Native ACL and handle checks; no home discovery, remote dispatch, or file mutation.
use std::{
    fs::File,
    io::{self, Read},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_TYPE_DISK,
            GetFileInformationByHandle, GetFileType, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

const MAX_READ: usize = 128 * 1024;

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "WORKER_PATH_DENIED")
}

fn checked_name(name: &str) -> io::Result<Vec<u16>> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(denied());
    }
    let stem = name
        .split('.')
        .next()
        .ok_or_else(denied)?
        .to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
    {
        return Err(denied());
    }
    Ok(name.encode_utf16().collect())
}

fn checked_directory_name(name: &str) -> io::Result<Vec<u16>> {
    // Directory components may include spaces, Unicode and a leading dot.
    // Reject alternate streams, device aliases, and Win32 normalization.
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with(['.', ' '])
        || name.encode_utf16().count() > 255
        || name.chars().any(|ch| {
            ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
    {
        return Err(denied());
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(
            &stem[3..],
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    {
        return Err(denied());
    }
    Ok(name.encode_utf16().collect())
}

fn info(file: &File, directory: bool) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let handle = file.as_raw_handle();
    let mut metadata = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns this handle and metadata is writable for the call.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK
        || unsafe { GetFileInformationByHandle(handle, &mut metadata) } == 0
    {
        return Err(denied());
    }
    if metadata.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (metadata.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && metadata.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    Ok(metadata)
}

/// Inspect the native security descriptor, rejecting null or unprotected DACLs,
/// unknown ACE types and grants to principals outside the intended boundary.
/// Approval files must be owned by SYSTEM/Administrators, not the Worker user.
pub fn check_private_acl(file: &File, approval: bool) -> io::Result<()> {
    check_acl(file, approval, false)
}

fn check_owner_ancestor(file: &File) -> io::Result<()> {
    check_acl(file, true, true)
}

fn check_acl(file: &File, approval: bool, ancestor: bool) -> io::Result<()> {
    use std::os::windows::io::OwnedHandle;
    use windows_sys::Win32::{
        Foundation::{GENERIC_EXECUTE, GENERIC_READ, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
            GetSecurityDescriptorControl, GetTokenInformation, IsValidAcl, IsValidSid,
            OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
            TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: GetSecurityInfo allocates this descriptor with LocalAlloc.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    let mut token = ptr::null_mut();
    // SAFETY: process pseudo-handle and writable token output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful call transfers the token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0_u32;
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
    // SAFETY: aligned buffer with sufficient capacity for TOKEN_USER and its SID.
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
    let mut system_size = size_of_val(&system) as u32;
    let mut admin_size = size_of_val(&admin) as u32;
    // SAFETY: aligned SID buffers sized to SECURITY_MAX_SID_SIZE.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            ptr::null_mut(),
            system_sid,
            &mut system_size,
        )
    } == 0
        || unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                admin_sid,
                &mut admin_size,
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let equal = |a: PSID, b: PSID| unsafe { EqualSid(a, b) != 0 };
    let trusted_owner = |sid: PSID| equal(sid, system_sid) || equal(sid, admin_sid);
    if approval {
        let mut elevated = 0;
        if unsafe { CheckTokenMembership(ptr::null_mut(), admin_sid, &mut elevated) } == 0
            || elevated != 0
            || trusted_owner(user_sid)
        {
            return Err(denied());
        }
    }
    let mut owner = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: existing file handle, writable outputs; owner and ACL borrow descriptor.
    let status = unsafe {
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
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(denied());
    }
    let _descriptor = Descriptor(descriptor);
    if owner.is_null()
        || acl.is_null()
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { IsValidAcl(acl) } == 0
        || (if approval {
            !trusted_owner(owner)
        } else {
            !equal(owner, user_sid)
        })
    {
        return Err(denied());
    }
    let mut control = 0;
    let mut revision = 0;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
        || (!ancestor && control & SE_DACL_PROTECTED == 0)
    {
        return Err(denied());
    }
    let count = unsafe { (*acl).AceCount };
    if count == 0 {
        return Err(denied());
    }
    let mut user_granted = false;
    for index in 0..u32::from(count) {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(denied());
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        // Only ordinary ACCESS_ALLOWED_ACE (type 0), no callback/object ACE.
        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if header.AceType != 0 || usize::from(header.AceSize) < sid_offset + 8 {
            return Err(denied());
        }
        let sid = unsafe { ace.cast::<u8>().add(sid_offset) };
        let sid_length = 8 + usize::from(unsafe { *sid.add(1) }) * 4;
        if sid_offset + sid_length != usize::from(header.AceSize)
            || unsafe { IsValidSid(sid.cast()) } == 0
        {
            return Err(denied());
        }
        if trusted_owner(sid.cast()) || (ancestor && header.AceFlags & 8 != 0) {
            continue;
        }
        if !ancestor && !equal(sid.cast(), user_sid) {
            return Err(denied());
        }
        let mask = unsafe { (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask };
        // An ancestor may allow creation of unrelated children, but never
        // deletion/rename of existing children, ACL changes or attribute writes.
        // Final owner directories and approval files remain strictly read-only.
        let allowed = FILE_GENERIC_READ
            | FILE_GENERIC_EXECUTE
            | GENERIC_READ
            | GENERIC_EXECUTE
            | if ancestor { 0x0002 | 0x0004 } else { 0 };
        if approval && mask & !allowed != 0 {
            return Err(denied());
        }
        user_granted = true;
    }
    if !ancestor && !user_granted {
        return Err(denied());
    }
    Ok(())
}

/// Read an existing single-name file relative to an explicitly trusted directory.
/// The caller must establish directory provenance, ACLs and lifecycle ownership.
/// No pathname fallback is allowed if the native operation is refused.
pub fn read_private_child(
    directory: &File,
    name: &str,
    limit: usize,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    read_child(directory, name, limit, None)
}

pub fn read_acl_child(
    directory: &File,
    name: &str,
    limit: usize,
    approval: bool,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    check_private_acl(directory, approval)?;
    read_child(directory, name, limit, Some(approval))
}

fn read_child(
    directory: &File,
    name: &str,
    limit: usize,
    acl: Option<bool>,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut name = checked_name(name)?;
    let maximum = if acl == Some(true) {
        crate::release::MAX_RELEASE_ARTIFACT
    } else {
        MAX_READ
    };
    if limit == 0 || limit > maximum {
        return Err(denied());
    }
    let root = info(directory, true)?;
    let mut file = open_child(
        directory,
        &mut name,
        FILE_READ_DATA
            | FILE_READ_ATTRIBUTES
            | SYNCHRONIZE
            | windows_sys::Win32::Storage::FileSystem::READ_CONTROL,
        FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE,
    )?;
    let before = info(&file, false)?;
    if let Some(approval) = acl {
        check_private_acl(&file, approval)?;
    }
    let size = (u64::from(before.nFileSizeHigh) << 32) | u64::from(before.nFileSizeLow);
    if before.dwVolumeSerialNumber != root.dwVolumeSerialNumber || size > limit as u64 {
        return Err(denied());
    }
    let mut data = zeroize::Zeroizing::new(Vec::new());
    (&mut file).take(limit as u64 + 1).read_to_end(&mut data)?;
    let after = info(&file, false)?;
    if let Some(approval) = acl {
        check_private_acl(&file, approval)?;
    }
    if data.len() as u64 != size
        || before.nFileSizeHigh != after.nFileSizeHigh
        || before.nFileSizeLow != after.nFileSizeLow
        || before.ftLastWriteTime.dwHighDateTime != after.ftLastWriteTime.dwHighDateTime
        || before.ftLastWriteTime.dwLowDateTime != after.ftLastWriteTime.dwLowDateTime
    {
        return Err(denied());
    }
    Ok(data)
}

fn open_child(
    directory: &File,
    name: &mut [u16],
    access: u32,
    share: u32,
    options: u32,
) -> io::Result<File> {
    open_or_create_child(
        directory,
        name,
        access,
        share,
        options,
        FILE_OPEN,
        ptr::null_mut(),
    )
}

fn open_or_create_child(
    directory: &File,
    name: &mut [u16],
    access: u32,
    share: u32,
    options: u32,
    disposition: u32,
    security: *mut std::ffi::c_void,
) -> io::Result<File> {
    let bytes = (name.len() * 2) as u16;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.cast(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the directory remains borrowed and all structures and name storage
    // remain valid for the synchronous call. Only an existing file may be opened.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status,
            ptr::null(),
            0,
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    if handle.is_null() {
        return Err(denied());
    }
    // SAFETY: successful NtCreateFile returned an owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Write a bounded receipt by atomic handle-relative rename. Caller holds
/// the lifecycle owner lock and has already qualified the private directory.
/// Only the two receipt names are supported, never arbitrary job paths.
pub(crate) fn write_receipt(
    directory: &File,
    name: &str,
    expected: Option<&[u8]>,
    bytes: &[u8],
) -> io::Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::io::Write;
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
        },
        Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
                DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            },
            Storage::FileSystem::{DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC},
        },
    };
    if !matches!(
        name,
        "connection-receipt.json" | "synthetic-connection-receipt.json"
    ) || bytes.is_empty()
        || bytes.len() > 4096
    {
        return Err(denied());
    }
    check_private_acl(directory, false)?;
    info(directory, true)?;
    let check_previous = || -> io::Result<()> {
        match read_acl_child(directory, name, 4096, false) {
            Ok(current) if expected == Some(current.as_slice()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound && expected.is_none() => Ok(()),
            _ => Err(denied()),
        }
    };
    check_previous()?;
    // Copy the already protected parent descriptor, without changing host ACLs.
    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            directory.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(denied());
    }
    let descriptor = Descriptor(descriptor);
    let mut nonce = [0_u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| denied())?;
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let mut temp = checked_name(&format!("receipt-tmp-{suffix}"))?;
    let mut file = open_or_create_child(
        directory,
        &mut temp,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | WRITE_DAC,
        0,
        FILE_NON_DIRECTORY_FILE,
        FILE_CREATE,
        descriptor.0,
    )?;
    let outcome = (|| {
        info(&file, false)?;
        check_private_acl(&file, false)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        check_private_acl(&file, false)?;
        check_previous()?;
        let target = checked_name(name)?;
        let offset = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let size = offset + target.len() * size_of::<u16>();
        let mut buffer = vec![
            0_usize;
            size.div_ceil(size_of::<usize>()).max(
                size_of::<FILE_RENAME_INFORMATION>().div_ceil(size_of::<usize>())
            )
        ];
        let rename = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        // SAFETY: aligned storage includes the fixed header and UTF-16 tail.
        // Rename uses the original directory handle; no pathname fallback.
        unsafe {
            (*rename).Anonymous.ReplaceIfExists = expected.is_some();
            (*rename).RootDirectory = directory.as_raw_handle();
            (*rename).FileNameLength = (target.len() * 2) as u32;
            ptr::copy_nonoverlapping(
                target.as_ptr(),
                buffer.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(),
                target.len(),
            );
        }
        let mut iosb = IO_STATUS_BLOCK::default();
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut iosb,
                rename.cast(),
                size as u32,
                FileRenameInformation,
            )
        };
        if status < 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ));
        }
        Ok(())
    })();
    if outcome.is_err() {
        delete_open_file(&file)?;
    }
    outcome?;
    drop(file);
    if *read_acl_child(directory, name, 4096, false)? != bytes {
        return Err(denied());
    }
    Ok(())
}

fn delete_open_file(file: &File) -> io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DISPOSITION_INFORMATION, FileDispositionInformation, NtSetInformationFile,
    };
    let info = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut iosb,
            (&info as *const FILE_DISPOSITION_INFORMATION).cast(),
            size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

/// Invalidate only the exact receipt this generation wrote, under owner lock.
pub(crate) fn invalidate_receipt(directory: &File, name: &str, expected: &[u8]) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
    if !matches!(
        name,
        "connection-receipt.json" | "synthetic-connection-receipt.json"
    ) || expected.is_empty()
        || expected.len() > 4096
    {
        return Err(denied());
    }
    check_private_acl(directory, false)?;
    let root = info(directory, true)?;
    let mut wide = checked_name(name)?;
    let mut file = open_child(
        directory,
        &mut wide,
        FILE_GENERIC_READ | DELETE,
        0,
        FILE_NON_DIRECTORY_FILE,
    )?;
    if info(&file, false)?.dwVolumeSerialNumber != root.dwVolumeSerialNumber {
        return Err(denied());
    }
    check_private_acl(&file, false)?;
    let mut bytes = Vec::new();
    (&mut file).take(4097).read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err(denied());
    }
    check_private_acl(&file, false)?;
    delete_open_file(&file)?;
    drop(file);
    match read_acl_child(directory, name, 4096, false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(denied()),
    }
}

/// Open the installed executable through the owner directory and compare its
/// file identity to the process executable path. Keep the handle open to deny
/// write/delete sharing during the caller's verification lifetime.
/// This is an on-disk check, not an attestation of loaded memory.
pub(crate) fn pin_current_image(
    directory: &File,
    name: &str,
    expected_sha: &str,
) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    };
    check_private_acl(directory, true)?;
    let root = info(directory, true)?;
    let mut name = checked_name(name)?;
    let mut pinned = open_child(
        directory,
        &mut name,
        FILE_GENERIC_READ,
        FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE,
    )?;
    let before = info(&pinned, false)?;
    check_private_acl(&pinned, true)?;
    if before.dwVolumeSerialNumber != root.dwVolumeSerialNumber {
        return Err(denied());
    }
    let current = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(std::env::current_exe()?)?;
    let same = |a: &BY_HANDLE_FILE_INFORMATION, b: &BY_HANDLE_FILE_INFORMATION| {
        a.dwVolumeSerialNumber == b.dwVolumeSerialNumber
            && a.nFileIndexHigh == b.nFileIndexHigh
            && a.nFileIndexLow == b.nFileIndexLow
            && a.nFileSizeHigh == b.nFileSizeHigh
            && a.nFileSizeLow == b.nFileSizeLow
    };
    if !same(&before, &info(&current, false)?) {
        return Err(denied());
    }
    check_private_acl(&current, true)?;
    let size = (u64::from(before.nFileSizeHigh) << 32) | u64::from(before.nFileSizeLow);
    let limit = crate::release::MAX_RELEASE_ARTIFACT;
    if size == 0 || size > limit as u64 {
        return Err(denied());
    }
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0_u8; 32768];
    let mut remaining = size;
    while remaining != 0 {
        let count = buffer.len().min(remaining as usize);
        let read = pinned.read(&mut buffer[..count])?;
        if read == 0 {
            return Err(denied());
        }
        digest.update(&buffer[..read]);
        remaining -= read as u64;
    }
    let value: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if value != expected_sha || !same(&before, &info(&pinned, false)?) {
        return Err(denied());
    }
    check_private_acl(&pinned, true)?;
    check_private_acl(directory, true)?;
    Ok(pinned)
}

/// Pin a working directory beneath one previously trusted root. No parent
/// traversal, reparse points, or path fallback. The returned handles must stay
/// alive until CreateProcessW has completed. The root itself must already have
/// trusted provenance; this does not establish authorization for a root.
pub struct PinnedCwd {
    _directories: Vec<File>,
    path: std::path::PathBuf,
}

impl PinnedCwd {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(crate) fn directory(&self) -> &File {
        self._directories.last().expect("pinned directory")
    }

    /// Open each component relative to the previous handle, pinning the
    /// entire local-drive path. Owner-managed paths require protected,
    /// independently owned ACLs on every directory in the chain.
    pub(crate) fn absolute(path: &std::path::Path, owner: bool) -> io::Result<Self> {
        use std::{
            os::windows::fs::OpenOptionsExt,
            path::{Component, PathBuf, Prefix},
        };
        use windows_sys::{
            Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE,
            Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
                FILE_SHARE_WRITE, GetDriveTypeW,
            },
        };
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(denied());
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return Err(denied());
        };
        if parts.next() != Some(Component::RootDir) {
            return Err(denied());
        }
        let base = format!("{}:\\", char::from(letter.to_ascii_uppercase()));
        let wide: Vec<u16> = base.encode_utf16().chain([0]).collect();
        // DRIVE_FIXED = 3. Reject removable, remote and device namespaces.
        if unsafe { GetDriveTypeW(wide.as_ptr()) } != 3 {
            return Err(denied());
        }
        let root = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&base)?;
        let metadata = info(&root, true)?;
        if owner {
            check_owner_ancestor(&root)?;
        }
        let mut directories = vec![root];
        let mut expected = PathBuf::from(format!(r"\\?\{}", base));
        for component in parts {
            let Component::Normal(name) = component else {
                return Err(denied());
            };
            let mut wide = checked_directory_name(name.to_str().ok_or_else(denied)?)?;
            let next = open_child(
                directories.last().ok_or_else(denied)?,
                &mut wide,
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_DIRECTORY_FILE,
            )?;
            if info(&next, true)?.dwVolumeSerialNumber != metadata.dwVolumeSerialNumber {
                return Err(denied());
            }
            if owner {
                check_owner_ancestor(&next)?;
            }
            expected.push(name);
            directories.push(next);
        }
        let pinned = Self::beneath(
            directories.last().ok_or_else(denied)?,
            std::path::Path::new("."),
        )?;
        if pinned.path != expected {
            return Err(denied());
        }
        Ok(Self {
            _directories: directories,
            path: expected,
        })
    }

    pub fn beneath(root: &File, requested: &std::path::Path) -> io::Result<Self> {
        use std::{
            ffi::OsString,
            os::windows::ffi::OsStringExt,
            path::{Component, PathBuf},
        };
        use windows_sys::{
            Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE,
            Win32::Storage::FileSystem::{
                FILE_GENERIC_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW,
            },
        };
        let metadata = info(root, true)?;
        let final_path = |file: &File| -> io::Result<PathBuf> {
            let mut buffer = vec![0_u16; 32768];
            // SAFETY: file owns the handle; the output buffer is writable.
            let length = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    0,
                )
            } as usize;
            if length == 0 || length >= buffer.len() {
                return Err(denied());
            }
            Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
        };
        let canonical_root = final_path(root)?;
        // Only local DOS drive paths; reject UNC/device namespace roots.
        let root_text = canonical_root.to_str().ok_or_else(denied)?;
        let dos = root_text.strip_prefix(r"\\?\").ok_or_else(denied)?;
        if dos.as_bytes().get(1..3) != Some(b":\\") || !dos.as_bytes()[0].is_ascii_alphabetic() {
            return Err(denied());
        }
        let base = PathBuf::from(dos);
        let relative = if requested.is_absolute() {
            requested.strip_prefix(&base).map_err(|_| denied())?
        } else {
            requested
        };
        let mut directories = vec![root.try_clone()?];
        let mut expected = canonical_root;
        for component in relative.components() {
            let name = match component {
                Component::CurDir => continue,
                Component::Normal(name) => name,
                _ => return Err(denied()),
            };
            let mut wide = checked_directory_name(name.to_str().ok_or_else(denied)?)?;
            let next = open_child(
                directories.last().ok_or_else(denied)?,
                &mut wide,
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_DIRECTORY_FILE,
            )?;
            if info(&next, true)?.dwVolumeSerialNumber != metadata.dwVolumeSerialNumber {
                return Err(denied());
            }
            expected.push(name);
            if final_path(&next)? != expected {
                return Err(denied());
            }
            directories.push(next);
        }
        if final_path(directories.last().ok_or_else(denied)?)? != expected {
            return Err(denied());
        }
        Ok(Self {
            _directories: directories,
            path: expected,
        })
    }
}

/// Retain the existing Go-compatible exclusive one-byte owner lock.
/// The caller supplies an existing synchronous file handle whose identity
/// and private ACL were independently checked. Never creates a lock file.
pub struct OwnerLock {
    _file: File,
}

impl OwnerLock {
    /// Acquire only the established Go-compatible lock in the pinned state root.
    /// Missing or unsafe lock files must be handled by the installer, not startup.
    pub(crate) fn acquire_in(directory: &File) -> io::Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_WRITE,
        };
        check_private_acl(directory, false)?;
        let root = info(directory, true)?;
        let mut name: Vec<u16> = ".worker-log-owner.lock".encode_utf16().collect();
        let file = open_child(
            directory,
            &mut name,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_NON_DIRECTORY_FILE,
        )?;
        if info(&file, false)?.dwVolumeSerialNumber != root.dwVolumeSerialNumber {
            return Err(denied());
        }
        check_private_acl(&file, false)?;
        Self::acquire(file)
    }

    pub fn acquire(file: File) -> io::Result<Self> {
        use windows_sys::Win32::{
            Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx},
            System::IO::OVERLAPPED,
        };
        info(&file, false)?;
        let mut offset = OVERLAPPED::default();
        // SAFETY: the synchronous owned handle and offset are valid for the call.
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut offset,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_read_and_owner_lock_on_disposable_files() {
        use ring::rand::{SecureRandom, SystemRandom};
        use std::{fs, os::windows::fs::OpenOptionsExt, path::PathBuf};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                for name in ["state.json", "alias.json", "owner.lock"] {
                    let _ = fs::remove_file(self.0.join(name));
                }
                let _ = fs::remove_dir(self.0.join("child"));
                let _ = fs::remove_dir(&self.0);
            }
        }
        let mut nonce = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("random fixture");
        let name: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("worker-rust-windows-test-{name}"));
        fs::create_dir(&path).expect("new disposable directory");
        let fixture = Fixture(path);
        fs::write(fixture.0.join("state.json"), b"synthetic").expect("fixture");
        fs::create_dir(fixture.0.join("child")).expect("fixture child");
        let directory = fs::OpenOptions::new()
            .read(true)
            .share_mode(3) // read/write sharing, never delete
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&fixture.0)
            .expect("fixture directory");
        {
            use std::path::Path;
            let cwd = PinnedCwd::beneath(&directory, Path::new("child")).unwrap();
            assert!(cwd.path().ends_with("child"));
            assert!(PinnedCwd::beneath(&directory, Path::new(".")).is_ok());
            assert!(PinnedCwd::beneath(&directory, Path::new("..")).is_err());
            assert!(PinnedCwd::beneath(&directory, Path::new("missing")).is_err());
            assert!(PinnedCwd::beneath(&directory, Path::new("state.json")).is_err());
        }
        assert_eq!(
            &*read_private_child(&directory, "state.json", 128).unwrap(),
            b"synthetic"
        );
        assert!(read_private_child(&directory, "state.json", 2).is_err());
        assert!(read_private_child(&directory, "missing.json", 128).is_err());
        fs::hard_link(fixture.0.join("state.json"), fixture.0.join("alias.json"))
            .expect("hardlink");
        assert!(read_private_child(&directory, "state.json", 128).is_err());
        assert!(read_private_child(&directory, "alias.json", 128).is_err());
        fs::write(fixture.0.join("owner.lock"), b"").expect("lock fixture");
        let open_lock = || {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fixture.0.join("owner.lock"))
                .unwrap()
        };
        let owner = OwnerLock::acquire(open_lock()).expect("first owner");
        assert!(OwnerLock::acquire(open_lock()).is_err());
        drop(owner);
        assert!(OwnerLock::acquire(open_lock()).is_ok());
    }

    #[test]
    fn rejects_ambiguous_windows_names() {
        for name in [
            "", ".", "..", "a/b", "a\\b", "C:foo", "a:stream", "NUL.txt", "COM1", "LPT9", "foo.",
            "foo ", "a\0b",
        ] {
            assert!(checked_name(name).is_err(), "{name:?}");
        }
        assert!(checked_name("config.json").is_ok());
        assert!(checked_name("state.json").is_ok());
        for name in ["Program Files", ".mcp_worker", "Dữ liệu"] {
            assert!(checked_directory_name(name).is_ok(), "{name:?}");
        }
        for name in [
            "", ".", "..", "foo.", "foo ", "a:stream", "CONIN$", "COM¹", "a/b", "a\\b",
        ] {
            assert!(checked_directory_name(name).is_err(), "{name:?}");
        }
    }
}
