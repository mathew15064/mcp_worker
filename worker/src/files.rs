//! Linux descriptor-anchored file operations. No symlink fallback.
use std::{
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

use ring::rand::{SecureRandom, SystemRandom};

use crate::resource::Cancellation;

pub use crate::protocol::{MAX_ARTIFACT, MAX_FILE_WRITE};

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub struct Root {
    directory: File,
}

fn path_denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "WORKER_PATH_DENIED")
}

fn c_path(path: &OsStr) -> io::Result<CString> {
    CString::new(path.as_bytes()).map_err(|_| path_denied())
}

fn checked_relative(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || !path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(path_denied());
    }
    Ok(())
}

fn open_at(parent: i32, path: &OsStr, flags: i32, resolve: u64) -> io::Result<File> {
    let path = c_path(path)?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: pointers refer to initialized C-compatible objects for the syscall duration.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent,
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returns a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn child_open(parent: &File, path: &OsStr, flags: i32) -> io::Result<File> {
    open_at(
        parent.as_raw_fd(),
        path,
        flags,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

fn check_owner_lock_metadata(info: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !info.is_file() || info.uid() != uid || info.nlink() != 1 || info.mode() & 0o7777 != 0o600 {
        return Err(path_denied());
    }
    Ok(())
}

impl Root {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(path_denied());
        }
        let directory = open_at(
            libc::AT_FDCWD,
            path.as_os_str(),
            libc::O_RDONLY | libc::O_DIRECTORY,
            RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        )?;
        Ok(Self { directory })
    }

    pub(crate) fn sync_private_directory(&self)->io::Result<()> {
        self.directory.sync_all()
    }

    pub fn directory(&self, relative: &Path) -> io::Result<File> {
        checked_relative(relative)?;
        child_open(
            &self.directory,
            relative.as_os_str(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
    }

    /// Inspect a relative entry without following even its final symlink.
    /// Missing entries are distinct from unsafe intermediate components.
    pub(crate) fn inspect_entry(&self, relative: &Path) -> io::Result<Option<File>> {
        checked_relative(relative)?;
        match child_open(
            &self.directory,
            relative.as_os_str(),
            libc::O_PATH | libc::O_NOFOLLOW,
        ) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Linux readlinkat on a pinned symlink descriptor, never its target.
    pub(crate) fn link_target(file: &File) -> io::Result<std::path::PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        if !file.metadata()?.file_type().is_symlink() {
            return Err(path_denied());
        }
        let mut bytes = vec![0_u8; 4096];
        // SAFETY: the empty C string selects the O_PATH symlink descriptor;
        // bytes provides the writable buffer for the duration of readlinkat.
        let length = unsafe {
            libc::readlinkat(
                file.as_raw_fd(),
                c"".as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize == bytes.len() {
            return Err(path_denied());
        }
        bytes.truncate(length as usize);
        Ok(std::ffi::OsString::from_vec(bytes).into())
    }

    /// Acquire the Go-compatible owner lock without following or truncating it.
    /// The lock file is deliberately retained when the descriptor is dropped.
    pub(crate) fn lock_worker_owner(&self, create_if_missing: bool) -> io::Result<File> {
        let name = OsStr::new(".worker-log-owner.lock");
        let (file, created) = match child_open(&self.directory, name, libc::O_PATH) {
            Ok(anchored) => {
                let before = anchored.metadata()?;
                check_owner_lock_metadata(&before)?;
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(format!("/proc/self/fd/{}", anchored.as_raw_fd()))?;
                use std::os::unix::fs::MetadataExt;
                let opened = file.metadata()?;
                if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
                    return Err(path_denied());
                }
                (file, false)
            }
            Err(error) if create_if_missing && error.kind() == io::ErrorKind::NotFound => {
                let name = c_path(name)?;
                // SAFETY: pinned directory, single-component name and exclusive
                // creation. No existing file is opened or truncated here.
                let fd = unsafe {
                    libc::openat(
                        self.directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_RDWR
                            | libc::O_CLOEXEC,
                        0o600 as libc::mode_t,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: successful openat returns an owned descriptor.
                (unsafe { File::from_raw_fd(fd) }, true)
            }
            Err(error) => return Err(error),
        };
        self.check_worker_owner(&file)?;
        // SAFETY: valid owned descriptor; nonblocking advisory lock matches Go.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "WORKER_NATIVE_OWNER_BUSY",
                ));
            }
            return Err(error);
        }
        self.check_worker_owner(&file)?;
        if created {
            file.sync_all()?;
            self.directory.sync_all()?;
        }
        Ok(file)
    }

    pub(crate) fn check_worker_owner(&self, file: &File) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        let named = child_open(
            &self.directory,
            OsStr::new(".worker-log-owner.lock"),
            libc::O_PATH,
        )?
        .metadata()?;
        check_owner_lock_metadata(&opened)?;
        check_owner_lock_metadata(&named)?;
        if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
            return Err(path_denied());
        }
        Ok(())
    }

    /// Private state read: inspect the pinned inode before reopening for I/O.
    pub(crate) fn read_private(
        &self,
        name: &str,
        limit: usize,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.read_owned(name, limit, false)
    }

    pub(crate) fn read_release_executable(
        &self,
        name: &str,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.read_owned(name, crate::release::MAX_RELEASE_ARTIFACT, true)
    }

    fn read_owned(
        &self,
        name: &str,
        limit: usize,
        executable: bool,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        use std::os::unix::fs::MetadataExt;
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(path_denied());
        }
        let anchored = child_open(&self.directory, OsStr::new(name), libc::O_PATH)?;
        let before = anchored.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let valid = |info: &std::fs::Metadata| {
            info.is_file()
                && info.uid() == uid
                && info.nlink() == 1
                && if executable {
                    info.mode() & 0o7777 == 0o500
                } else {
                    matches!(info.mode() & 0o7777, 0o600 | 0o400)
                }
                && info.len() <= limit as u64
        };
        if !valid(&before) {
            return Err(path_denied());
        }
        let mut file = File::open(format!("/proc/self/fd/{}", anchored.as_raw_fd()))?;
        let opened = file.metadata()?;
        if !valid(&opened) || (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err(path_denied());
        }
        // Allocate once, with an extra byte to detect a growing file.
        let capacity = usize::try_from(before.len())
            .ok()
            .and_then(|size| size.checked_add(1))
            .ok_or_else(path_denied)?;
        let mut bytes = zeroize::Zeroizing::new(vec![0_u8; capacity]);
        let mut length = 0;
        while length < bytes.len() {
            match file.read(&mut bytes[length..]) {
                Ok(0) => break,
                Ok(count) => length += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        let after = file.metadata()?;
        let named = child_open(&self.directory, OsStr::new(name), libc::O_PATH)?.metadata()?;
        let unchanged = |info: &std::fs::Metadata| {
            valid(info)
                && (
                    info.dev(),
                    info.ino(),
                    info.len(),
                    info.mtime(),
                    info.mtime_nsec(),
                    info.ctime(),
                    info.ctime_nsec(),
                ) == (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                )
        };
        if length > limit
            || length as u64 != before.len()
            || !unchanged(&after)
            || !unchanged(&named)
        {
            return Err(path_denied());
        }
        bytes.truncate(length);
        Ok(bytes)
    }

    pub(crate) fn remove_private(&self, name: &str, limit: usize) -> io::Result<()> {
        match self.read_private(name, limit) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        let name = c_path(OsStr::new(name))?;
        // SAFETY: fixed single-component name in an owned private directory;
        // unlinkat does not follow the final symlink.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()
    }

    pub(crate) fn remove_release_executable(
        &self,
        name: &str,
        expected_sha256: &str,
    ) -> io::Result<()> {
        match self.read_release_executable(name) {
            Ok(bytes) if crate::release::hash(&bytes) == expected_sha256 => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            _ => return Err(path_denied()),
        }
        let name = c_path(OsStr::new(name))?;
        // SAFETY: verified private executable, fixed name under pinned root.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()
    }

    pub fn collect(
        &self,
        relative: &Path,
        max_bytes: usize,
        cancellation: &Cancellation,
    ) -> io::Result<Vec<u8>> {
        cancellation.check()?;
        checked_relative(relative)?;
        // Inspect an O_PATH descriptor before opening for I/O; special files
        // (including devices and FIFOs) are rejected without activating them.
        let anchored = child_open(&self.directory, relative.as_os_str(), libc::O_PATH)?;
        let metadata = anchored.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ARTIFACT_NOT_FILE",
            ));
        }
        let limit = max_bytes.clamp(1, MAX_ARTIFACT);
        if metadata.len() > limit as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ARTIFACT_TOO_LARGE",
            ));
        }
        // Linux procfs reopens exactly the already inspected inode, not the
        // user-supplied pathname. Fail closed if procfs is unavailable.
        let mut file = File::open(format!("/proc/self/fd/{}", anchored.as_raw_fd()))?;
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 32768];
        loop {
            cancellation.check()?;
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            if bytes.len() + count > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ARTIFACT_TOO_LARGE",
                ));
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        cancellation.check()?;
        Ok(bytes)
    }

    pub fn write(
        &self,
        relative: &Path,
        bytes: &[u8],
        create_dirs: bool,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        self.write_atomic(
            relative,
            bytes,
            create_dirs,
            cancellation,
            false,
            MAX_FILE_WRITE,
        )
    }

    /// Private release fixture bytes only; does not widen the MCP file limit.
    pub(crate) fn write_release_bytes(
        &self,
        name: &str,
        bytes: &[u8],
        cancellation: &Cancellation,
        exclusive: bool,
    ) -> io::Result<()> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(path_denied());
        }
        self.write_atomic(
            Path::new(name),
            bytes,
            false,
            cancellation,
            exclusive,
            crate::release::MAX_RELEASE_ARTIFACT,
        )
    }

    /// Stage a private executable once; no replacement of an existing slot.
    pub(crate) fn write_release_executable(
        &self,
        name: &str,
        bytes: &[u8],
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        self.write_release_bytes(name, bytes, cancellation, true)?;
        let anchored = child_open(&self.directory, OsStr::new(name), libc::O_PATH)?;
        let before = anchored.metadata()?;
        let file = File::open(format!("/proc/self/fd/{}", anchored.as_raw_fd()))?;
        let opened = file.metadata()?;
        if !before.is_file()
            || before.nlink() != 1
            || before.mode() & 0o7777 != 0o600
            || before.uid() != unsafe { libc::geteuid() }
            || (before.dev(), before.ino()) != (opened.dev(), opened.ino())
            || crate::release::hash(&self.read_private(name, crate::release::MAX_RELEASE_ARTIFACT)?)
                != crate::release::hash(bytes)
        {
            return Err(path_denied());
        }
        cancellation.check()?;
        // SAFETY: descriptor pinned to our newly created regular file.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        file.sync_all()?;
        self.directory.sync_all()?;
        if crate::release::hash(&self.read_release_executable(name)?) != crate::release::hash(bytes)
        {
            return Err(path_denied());
        }
        Ok(())
    }

    fn write_atomic(
        &self,
        relative: &Path,
        bytes: &[u8],
        create_dirs: bool,
        cancellation: &Cancellation,
        exclusive: bool,
        limit: usize,
    ) -> io::Result<()> {
        cancellation.check()?;
        checked_relative(relative)?;
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FILE_TOO_LARGE",
            ));
        }
        let name = relative.file_name().ok_or_else(path_denied)?;
        let mut directory = self.directory.try_clone()?;
        let parent = relative.parent().ok_or_else(path_denied)?;
        for part in parent.components() {
            cancellation.check()?;
            let Component::Normal(part) = part else {
                continue;
            };
            let next = child_open(&directory, part, libc::O_RDONLY | libc::O_DIRECTORY);
            directory = match next {
                Ok(next) => next,
                Err(error) if create_dirs && error.kind() == io::ErrorKind::NotFound => {
                    let component = c_path(part)?;
                    // SAFETY: owned directory fd and valid NUL-terminated path.
                    let result =
                        unsafe { libc::mkdirat(directory.as_raw_fd(), component.as_ptr(), 0o700) };
                    if result != 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::AlreadyExists {
                            return Err(error);
                        }
                    }
                    child_open(&directory, part, libc::O_RDONLY | libc::O_DIRECTORY)?
                }
                Err(error) => return Err(error),
            };
        }
        let name = c_path(name)?;
        let mode = target_mode(&directory, &name)?;
        let mut random = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random unavailable"))?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let temporary = c_path(OsStr::new(&format!(".mcp-worker-write-{suffix}")))?;
        // SAFETY: descriptor and path are valid; exclusive create never follows a symlink.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: descriptor is newly owned.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let mut staged = StagedFile {
            directory: &directory,
            name: temporary,
            committed: false,
        };
        // SAFETY: descriptor is owned; preserve only ordinary permission bits.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for chunk in bytes.chunks(32768) {
            cancellation.check()?;
            file.write_all(chunk)?;
        }
        file.sync_all()?;
        cancellation.check()?;
        target_mode(&directory, &name)?;
        // SAFETY: both names are single components relative to the same anchored directory.
        if unsafe {
            if exclusive {
                libc::renameat2(
                    directory.as_raw_fd(),
                    staged.name.as_ptr(),
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } else {
                libc::renameat(
                    directory.as_raw_fd(),
                    staged.name.as_ptr(),
                    directory.as_raw_fd(),
                    name.as_ptr(),
                )
            }
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        staged.committed = true;
        directory.sync_all()
    }
}

fn target_mode(directory: &File, name: &CString) -> io::Result<libc::mode_t> {
    let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid directory fd, path and output buffer.
    let result = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            info.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(0o600);
        }
        return Err(error);
    }
    // SAFETY: successful fstatat initialized the result.
    let info = unsafe { info.assume_init() };
    if info.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(path_denied());
    }
    Ok(info.st_mode & 0o777)
}

struct StagedFile<'a> {
    directory: &'a File,
    name: CString,
    committed: bool,
}

impl Drop for StagedFile<'_> {
    fn drop(&mut self) {
        if !self.committed {
            // SAFETY: owned temporary single-component name, anchored directory remains alive.
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}

/// Approved roots opened once. First matching configured root wins, as in Go.
pub struct Roots {
    entries: Vec<(std::path::PathBuf, Root)>,
    relative_base: std::path::PathBuf,
    go_config: Option<(Vec<String>, std::path::PathBuf)>,
}

impl Roots {
    pub fn open(paths: &[std::path::PathBuf], relative_base: &Path) -> io::Result<Self> {
        if paths.is_empty()
            || !relative_base.is_absolute()
            || relative_base
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err(path_denied());
        }
        let mut entries = Vec::new();
        for path in paths {
            entries.push((path.clone(), Root::open(path)?));
        }
        Ok(Self {
            entries,
            relative_base: relative_base.to_owned(),
            go_config: None,
        })
    }

    /// Go permits the current OS user's filesystem when its allowlist is
    /// empty. Keep descriptor anchoring and exclude private enrollment state
    /// from path-bearing operations. This does not sandbox shell commands.
    pub(crate) fn open_go_compatible(
        configured: &[String],
        cwd: &Path,
        private_home: &Path,
    ) -> io::Result<Self> {
        let mut paths = Vec::new();
        for configured_path in configured {
            let path = Path::new(configured_path.trim());
            if path.as_os_str().is_empty() {
                continue;
            }
            let absolute = if path.is_absolute() {
                path.to_owned()
            } else {
                cwd.join(path)
            };
            let canonical = absolute.canonicalize()?;
            if !paths.contains(&canonical) {
                paths.push(canonical);
            }
        }
        let base = paths.first().cloned().unwrap_or_else(|| cwd.to_owned());
        if paths.is_empty() {
            paths.push(std::path::PathBuf::from("/"));
        }
        let mut roots = Self::open(&paths, &base)?;
        roots.go_config = Some((configured.to_vec(), private_home.to_owned()));
        Ok(roots)
    }

    /// Keep the originally opened roots across transport reconnects, as Go does.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        let mut entries = Vec::with_capacity(self.entries.len());
        for (path, root) in &self.entries {
            entries.push((
                path.clone(),
                Root {
                    directory: root.directory.try_clone()?,
                },
            ));
        }
        Ok(Self {
            entries,
            relative_base: self.relative_base.clone(),
            go_config: self.go_config.clone(),
        })
    }

    pub(crate) fn matches_go_config(&self, configured: &[String], private_home: &Path) -> bool {
        self.go_config
            .as_ref()
            .is_some_and(|(roots, home)| roots == configured && home == private_home)
    }

    /// Require the same ordered roots as the loaded fixture config and keep
    /// the private state directory outside the configured file-operation roots.
    pub(crate) fn matches_fixture_config(
        &self,
        configured: &[String],
        private_home: &Path,
    ) -> bool {
        self.go_config.is_none()
            && self.entries.len() == configured.len()
            && self
                .entries
                .iter()
                .zip(configured)
                .all(|((base, _), expected)| {
                    base == Path::new(expected)
                        && !base.starts_with(private_home)
                        && !private_home.starts_with(base)
                })
            && self
                .entries
                .iter()
                .any(|(base, _)| self.relative_base.starts_with(base))
    }

    pub fn resolve(
        &self,
        path: &Path,
    ) -> io::Result<(&Root, std::path::PathBuf, std::path::PathBuf)> {
        if path.as_os_str().is_empty()
            || path.components().any(|part| part == Component::ParentDir)
            || path.as_os_str().as_bytes().contains(&0)
        {
            return Err(path_denied());
        }
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            self.relative_base.join(path)
        };
        if self
            .go_config
            .as_ref()
            .is_some_and(|(_, home)| absolute.starts_with(home))
        {
            return Err(path_denied());
        }
        for (base, root) in &self.entries {
            if let Ok(relative) = absolute.strip_prefix(base) {
                let relative = if relative.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    relative
                };
                return Ok((root, relative.to_owned(), absolute));
            }
        }
        Err(path_denied())
    }

    pub fn write(
        &self,
        path: &Path,
        bytes: &[u8],
        create_dirs: bool,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        let (root, relative, _) = self.resolve(path)?;
        root.write(&relative, bytes, create_dirs, cancellation)
    }

    pub fn collect(
        &self,
        path: &Path,
        max_bytes: usize,
        cancellation: &Cancellation,
    ) -> io::Result<Artifact> {
        self.collect_with_options(path, max_bytes, false, cancellation)
    }

    pub fn collect_with_options(
        &self,
        path: &Path,
        max_bytes: usize,
        include_base64: bool,
        cancellation: &Cancellation,
    ) -> io::Result<Artifact> {
        const MAX_IMAGE_BASE64_BYTES: usize = 2_500_000;
        let effective_max = if include_base64 {
            max_bytes.min(MAX_IMAGE_BASE64_BYTES)
        } else {
            max_bytes
        };
        let (root, relative, absolute) = self.resolve(path)?;
        let bytes = root.collect(&relative, effective_max, cancellation)?;
        let mime_type = artifact_mime(path, &bytes);
        if include_base64 {
            if !is_supported_image_mime(&mime_type) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UNSUPPORTED_IMAGE_TYPE",
                ));
            }
            if bytes.len() > MAX_IMAGE_BASE64_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ARTIFACT_TOO_LARGE",
                ));
            }
        }
        let is_text = !include_base64
            && (mime_type.starts_with("text/")
                || ["json", "javascript", "xml"]
                    .iter()
                    .any(|kind| mime_type.contains(kind))
                || !bytes.contains(&0));
        let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
        let (width, height) = if include_base64 {
            parse_image_dimensions(&mime_type, &bytes)
                .map(|(w, h)| (Some(w), Some(h)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let encoded_base64 = if include_base64 {
            use base64::Engine as _;
            Some(base64::engine::general_purpose::STANDARD.encode(&bytes))
        } else {
            None
        };
        let artifact = Artifact {
            path: path.to_string_lossy().into_owned(),
            real_path: absolute.to_string_lossy().into_owned(),
            size: bytes.len() as u64,
            mime_type,
            sha256: digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            is_text,
            text: if is_text {
                Some(String::from_utf8_lossy(&bytes).into_owned())
            } else {
                None
            },
            base64: encoded_base64,
            width,
            height,
        };
        cancellation.check()?;
        // Reject results that cannot fit the current transport; do not silently truncate.
        let mut budget = WireBudget(crate::protocol::MAX_MESSAGE_BYTES - 4096);
        if serde_json::to_writer(&mut budget, &artifact).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ARTIFACT_TOO_LARGE",
            ));
        }
        Ok(artifact)
    }
}

#[derive(Debug, serde::Serialize)]
pub struct Artifact {
    pub path: String,
    pub real_path: String,
    pub size: u64,
    pub mime_type: String,
    pub sha256: String,
    pub is_text: bool,
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

fn is_supported_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/webp" | "image/gif"
    )
}

pub(crate) fn parse_image_dimensions(mime: &str, bytes: &[u8]) -> Option<(u32, u32)> {
    match mime {
        "image/png" => {
            if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
                let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
                return Some((w, h));
            }
            None
        }
        "image/gif" => {
            if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
                let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
                let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
                return Some((w, h));
            }
            None
        }
        "image/jpeg" => {
            if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
                return None;
            }
            let mut i = 2;
            while i + 4 < bytes.len() {
                if bytes[i] != 0xFF {
                    i += 1;
                    continue;
                }
                while i < bytes.len() && bytes[i] == 0xFF {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                let marker = bytes[i];
                i += 1;
                if marker == 0xD9 || marker == 0xDA {
                    break;
                }
                if matches!(marker, 0x01 | 0xD0..=0xD8) {
                    continue;
                }
                if i + 2 > bytes.len() {
                    break;
                }
                let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
                if seg_len < 2 || i + seg_len > bytes.len() {
                    break;
                }
                if matches!(
                    marker,
                    0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
                ) && seg_len >= 7
                {
                    let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
                    let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                    return Some((w, h));
                }
                i += seg_len;
            }
            None
        }
        "image/webp" => {
            if bytes.len() < 30 || !bytes.starts_with(b"RIFF") || &bytes[8..12] != b"WEBP" {
                return None;
            }
            match &bytes[12..16] {
                b"VP8 " if bytes.len() >= 30 => {
                    let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
                    let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
                    Some((w, h))
                }
                b"VP8L" if bytes.len() >= 25 => {
                    let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
                    let w = (bits & 0x3FFF) + 1;
                    let h = ((bits >> 14) & 0x3FFF) + 1;
                    Some((w, h))
                }
                b"VP8X" if bytes.len() >= 30 => {
                    let w = (u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0])) + 1;
                    let h = (u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0])) + 1;
                    Some((w, h))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn artifact_mime(path: &Path, bytes: &[u8]) -> String {
    // Check image magic bytes first so extensionless or renamed images are detected accurately.
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png".to_owned();
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return "image/jpeg".to_owned();
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return "image/webp".to_owned();
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif".to_owned();
    }
    let extension = path
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = match extension.as_str() {
        "txt" | "log" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "pdf" => "application/pdf",
        _ if bytes.starts_with(b"%PDF-") => "application/pdf",
        _ if bytes
            .iter()
            .take(512)
            .all(|byte| !matches!(byte, 0..=8 | 11 | 14..=26 | 28..=31)) =>
        {
            "text/plain; charset=utf-8"
        }
        _ => "application/octet-stream",
    };
    mime.to_owned()
}

// Count encoded bytes without allocating another large JSON buffer.
struct WireBudget(usize);
impl Write for WireBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wire budget exceeded",
            ));
        }
        self.0 -= bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
