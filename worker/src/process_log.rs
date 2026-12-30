//! Descriptor-owned, append-only managed log. Paths never come from job input.
use std::{
    ffi::CString,
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt},
    },
    path::Path,
};

use crate::files::Root;
use serde::Serialize;

pub const LOG_LIMIT: u64 = 16 * 1024 * 1024;
pub const STATUS_TAIL_BYTES: u64 = 256 * 1024;
pub const CURSOR_LIMIT: u64 = 512 * 1024;

pub struct LogDirectory(File, std::path::PathBuf);

impl LogDirectory {
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = Root::open(path)?.directory(Path::new("."))?;
        let metadata = directory.metadata()?;
        // SAFETY: geteuid has no preconditions.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private log directory required",
            ));
        }
        Ok(Self(directory, path.to_path_buf()))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.1
    }

    pub(crate) fn create(&self, id: &str) -> io::Result<ProcessLog> {
        let name =
            CString::new(format!("{id}.log")).map_err(|_| io::Error::other("invalid log name"))?;
        let directory = self.0.try_clone()?;
        // SAFETY: generated single component, valid anchored directory descriptor.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returns a newly owned fd.
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(ProcessLog {
            file,
            directory,
            name,
            written: 0,
            limited: false,
            removal_attempted: false,
        })
    }
}

pub(crate) struct ProcessLog {
    file: File,
    directory: File,
    name: CString,
    written: u64,
    limited: bool,
    removal_attempted: bool,
}

#[derive(Debug, Serialize)]
pub struct LogPage {
    pub process_id: String,
    pub cursor: u64,
    pub next_cursor: u64,
    pub text: String,
    pub eof: bool,
    pub truncated: bool,
    pub log_limit_reached: bool,
}

impl ProcessLog {
    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let keep = bytes.len().min((LOG_LIMIT - self.written) as usize);
        self.limited |= keep < bytes.len();
        let mut offset = 0;
        while offset < keep {
            let count = self.file.write(&bytes[offset..keep])?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            offset += count;
            self.written += count as u64;
        }
        Ok(())
    }

    pub(crate) fn limited(&self) -> bool {
        self.limited
    }

    pub(crate) fn page(&self, id: &str, cursor: i64, max_bytes: i64) -> io::Result<LogPage> {
        let cursor = (cursor.max(0) as u64).min(self.written);
        let end = self
            .written
            .min(cursor + max_bytes.clamp(1, CURSOR_LIMIT as i64) as u64);
        let mut bytes = vec![0; (end - cursor) as usize];
        self.file.read_exact_at(&mut bytes, cursor)?;
        Ok(LogPage {
            process_id: id.to_owned(),
            cursor,
            next_cursor: end,
            text: String::from_utf8_lossy(&bytes).into_owned(),
            eof: end == self.written,
            truncated: end < self.written,
            log_limit_reached: self.limited,
        })
    }

    pub(crate) fn tail(&self, lines: usize) -> io::Result<(String, bool)> {
        let start = self.written.saturating_sub(STATUS_TAIL_BYTES);
        let mut bytes = vec![0; (self.written - start) as usize];
        self.file.read_exact_at(&mut bytes, start)?;
        let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
        let rows: Vec<&str> = text.split('\n').collect();
        let lines = lines.clamp(1, 1000);
        if rows.len() > lines {
            return Ok((rows[rows.len() - lines..].join("\n"), false));
        }
        Ok((text, start > 0))
    }
}

impl ProcessLog {
    pub(crate) fn remove(&mut self) -> io::Result<()> {
        if self.removal_attempted {
            return Err(io::Error::other("log removal already attempted"));
        }
        self.removal_attempted = true;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: valid descriptor, name and output.
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(error);
        }
        let metadata = self.file.metadata()?;
        // SAFETY: successful fstatat initialized stat.
        let stat = unsafe { stat.assume_init() };
        if stat.st_ino != metadata.ino() || stat.st_dev != metadata.dev() {
            return Err(io::Error::other("log path identity changed"));
        }
        // SAFETY: generated name in the private anchored directory.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcessLog {
    fn drop(&mut self) {
        if !self.removal_attempted {
            let _ = self.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::DirBuilder,
        io::{Seek, SeekFrom},
        os::unix::fs::DirBuilderExt,
    };

    #[test]
    fn prefix_limit_preserves_cursor_and_drops_excess() {
        let path = std::env::temp_dir()
            .canonicalize()
            .expect("temp")
            .join(format!("worker-rust-log-limit-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("private directory");
        {
            let directory = LogDirectory::open(&path).expect("directory");
            let mut log = directory.create("synthetic").expect("log");
            // Sparse file near the boundary: only four actual bytes written.
            log.file.set_len(LOG_LIMIT - 2).expect("sparse file");
            log.file.seek(SeekFrom::End(0)).expect("seek");
            log.written = LOG_LIMIT - 2;
            log.append(b"ABCD").expect("append");
            log.append(b"EF").expect("discard");
            assert_eq!(log.file.metadata().expect("metadata").len(), LOG_LIMIT);
            let page = log
                .page("synthetic", (LOG_LIMIT - 2) as i64, 100)
                .expect("page");
            assert_eq!(page.text, "AB");
            assert_eq!(page.next_cursor, LOG_LIMIT);
            assert!(page.log_limit_reached && page.eof && !page.truncated);
        }
        std::fs::remove_dir(path).expect("cleanup");
    }
}
