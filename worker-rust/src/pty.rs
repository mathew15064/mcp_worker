//! Owned Linux PTY sessions, driven by the existing single-owner registry.
//! No external terminal attachment. Process groups are not a sandbox.
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;

use crate::{
    containment::{DelegatedScopes, WorkloadScope},
    execution::{child_exited, nonblocking},
    files::Roots,
    lifecycle::DISABLE_CLEANUP_TIMEOUT_MS,
    protocol::WorkerMessage,
    resource::Cancellation,
};

pub const MAX_SESSIONS: usize = 64;
pub const HISTORY_BYTES: usize = 1024 * 1024;
pub const ATTACH_BYTES: usize = 64 * 1024;
pub const INPUT_BYTES: usize = 64 * 1024;
const MAX_STREAMS: usize = 128;

#[derive(Debug, Serialize)]
pub struct ShellInfo {
    pub session_key: String,
    pub pid: u32,
    pub shell: String,
    pub cwd: String,
    pub state: &'static str,
    pub pane_count: u32,
    pub target_pane: &'static str,
    pub pane_current_command: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StreamChunk {
    pub data: String,
    pub history_lost: bool,
}

struct History {
    bytes: VecDeque<u8>,
    end: u64,
}

impl History {
    fn new() -> Self {
        Self {
            bytes: VecDeque::new(),
            end: 0,
        }
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.end = self
            .end
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("SHELL_HISTORY_OVERFLOW"))?;
        let drop = self
            .bytes
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(HISTORY_BYTES);
        self.bytes.drain(..drop.min(self.bytes.len()));
        self.bytes.extend(
            bytes
                .iter()
                .skip(bytes.len().saturating_sub(HISTORY_BYTES))
                .copied(),
        );
        Ok(())
    }

    fn read(&self, cursor: &mut u64) -> StreamChunk {
        let start = self.end - self.bytes.len() as u64;
        let lost = *cursor < start;
        *cursor = (*cursor).max(start).min(self.end);
        let offset = (*cursor - start) as usize;
        let bytes: Vec<u8> = self
            .bytes
            .iter()
            .skip(offset)
            .take(ATTACH_BYTES)
            .copied()
            .collect();
        *cursor += bytes.len() as u64;
        StreamChunk {
            data: STANDARD.encode(bytes),
            history_lost: lost,
        }
    }
}

struct Session {
    child: Child,
    scope: Option<WorkloadScope>,
    master: Option<File>,
    history: History,
    cwd: String,
    cancellation: Cancellation,
    cleanup_deadline: Option<Instant>,
    cleanup_failed: bool,
    close_reason: &'static str,
}

fn denied(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, code)
}

fn size(cols: u32, rows: u32) -> libc::winsize {
    libc::winsize {
        ws_row: rows.clamp(2, 200) as u16,
        ws_col: cols.clamp(2, 500) as u16,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 200 && !key.chars().any(|ch| ch < ' ' || ch == '\u{7f}')
}

impl Session {
    fn start(
        roots: &Roots,
        cwd: &Path,
        cols: u32,
        rows: u32,
        cancellation: Cancellation,
        startup: &Cancellation,
        scopes: Option<&DelegatedScopes>,
    ) -> io::Result<Self> {
        startup.check()?;
        cancellation.check()?;
        let (root, relative, absolute) = roots.resolve(cwd)?;
        let directory = root.directory(&relative)?;
        let mut master_fd = -1;
        let mut slave_fd = -1;
        let dimensions = size(cols, rows);
        // SAFETY: valid output pointers and winsize, no name/termios output requested.
        if unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &dimensions,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openpty returned two owned descriptors.
        let master = unsafe { File::from_raw_fd(master_fd) };
        let slave = unsafe { File::from_raw_fd(slave_fd) };
        for fd in [master_fd, slave_fd] {
            // SAFETY: both descriptors are owned.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        nonblocking(&master)?;
        let mut command = Command::new("/bin/sh");
        command
            .arg("-i")
            .env("TERM", "xterm-256color")
            .env_remove("ENV")
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: child hook only uses async-signal-safe syscalls; fd 0 is the new slave.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0
                    || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0
                    || libc::fchdir(directory.as_raw_fd()) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let scope = scopes.map(DelegatedScopes::create).transpose()?;
        if let Some(scope) = scope.as_ref() {
            scope.attach(&mut command)?;
        }
        startup.check()?;
        cancellation.check()?;
        let child = command.spawn()?;
        Ok(Self {
            child,
            scope,
            master: Some(master),
            history: History::new(),
            cwd: absolute.to_string_lossy().into_owned(),
            cancellation,
            cleanup_deadline: None,
            cleanup_failed: false,
            close_reason: "shell-exited",
        })
    }

    fn resize(&self, cols: u32, rows: u32) -> io::Result<()> {
        if self.cleanup_deadline.is_some() || self.cancellation.cancelled() {
            return Err(denied("SHELL_CLOSED"));
        }
        let master = self.master.as_ref().ok_or_else(|| denied("SHELL_CLOSED"))?;
        let dimensions = size(cols, rows);
        // SAFETY: valid terminal descriptor and winsize.
        if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &dimensions) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn drain(&mut self) -> io::Result<()> {
        let Some(master) = self.master.as_mut() else {
            return Ok(());
        };
        let mut buffer = [0_u8; 32768];
        for _ in 0..8 {
            match master.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => self.history.append(&buffer[..count])?,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::EIO) =>
                {
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn input(&mut self, bytes: &[u8], cancellation: &Cancellation) -> io::Result<()> {
        cancellation.check()?;
        self.cancellation.check()?;
        if self.cleanup_deadline.is_some() {
            return Err(denied("SHELL_CLOSED"));
        }
        let master = self.master.as_mut().ok_or_else(|| denied("SHELL_CLOSED"))?;
        // No hidden retry of partially submitted terminal input.
        match master.write(bytes) {
            Ok(count) if count == bytes.len() => Ok(()),
            Ok(_) => Err(io::Error::other("SHELL_INPUT_PARTIAL")),
            Err(error) => Err(error),
        }
    }

    fn begin_cleanup(&mut self) -> io::Result<()> {
        if self.cleanup_deadline.is_some() {
            return if self.cleanup_failed {
                Err(io::Error::other("WORKER_CLEANUP_FAILED"))
            } else {
                Ok(())
            };
        }
        self.cleanup_deadline =
            Some(Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS));
        let result = (|| {
            if let Some(scope) = self.scope.as_mut() {
                return scope.kill();
            }
            child_exited(&self.child)?;
            let pid = i32::try_from(self.child.id()).map_err(io::Error::other)?;
            if pid <= 1 {
                return Err(io::Error::other("invalid PTY leader"));
            }
            // SAFETY: owned, unreaped session leader. Never signal after reap.
            if unsafe { libc::kill(-pid, libc::SIGKILL) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            Ok(())
        })();
        self.cleanup_failed = result.is_err();
        let output = self.drain();
        self.master.take(); // hang up the owned terminal
        output?;
        result
    }

    fn tick(&mut self) -> io::Result<bool> {
        if self.cancellation.cancelled() {
            self.close_reason = "cancelled";
            self.begin_cleanup()?;
        }
        self.drain()?;
        if child_exited(&self.child)? {
            for _ in 0..4 {
                self.drain()?;
            }
            self.begin_cleanup()?;
            if let Some(scope) = self.scope.as_mut()
                && !scope.drain()?
            {
                return Ok(false);
            }
            self.child.wait()?;
            return Ok(true);
        }
        if self
            .cleanup_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WORKER_CLEANUP_FAILED",
            ));
        }
        Ok(false)
    }
}

struct Attachment {
    key: String,
    generation: u64,
    cursor: u64,
}

struct ClosedAttachment {
    generation: u64,
    cursor: u64,
    history: Arc<History>,
    reason: &'static str,
}

#[derive(Debug)]
pub struct StreamEvent {
    pub message: WorkerMessage,
    pub history_lost: bool,
}

#[derive(Default)]
pub(crate) struct Sessions {
    sessions: BTreeMap<String, Session>,
    streams: BTreeMap<String, Attachment>,
    generation: Option<u64>,
    retired_generation: u64,
    closed: BTreeMap<String, ClosedAttachment>,
}

impl Sessions {
    pub(crate) fn len(&self) -> usize {
        self.sessions.len()
    }

    pub(crate) fn open(
        &mut self,
        roots: &Roots,
        request: &ShellRequest<'_>,
        cancellation: Cancellation,
        startup: &Cancellation,
        scopes: Option<&DelegatedScopes>,
    ) -> io::Result<ShellInfo> {
        startup.check()?;
        cancellation.check()?;
        let key = request.key.trim();
        if !valid_key(key) {
            return Err(denied("SHELL_SESSION_INVALID"));
        }
        if !request.allow_shell {
            return Err(denied("WORKER_SHELL_DISABLED"));
        }
        if !self.sessions.contains_key(key) {
            if self.sessions.len() >= MAX_SESSIONS {
                return Err(denied("SHELL_SESSION_LIMIT"));
            }
            let session = Session::start(
                roots,
                request.cwd,
                request.cols,
                request.rows,
                cancellation,
                startup,
                scopes,
            )?;
            self.sessions.insert(key.to_owned(), session);
            // Retain ownership on late spawn, close only the newly created shell.
            if startup.cancelled() {
                self.sessions
                    .get_mut(key)
                    .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?
                    .begin_cleanup()?;
                startup.check()?;
            }
        }
        let session = self
            .sessions
            .get(key)
            .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?;
        if session.cleanup_deadline.is_some() || session.cancellation.cancelled() {
            return Err(denied("SHELL_CLOSED"));
        }
        self.info(key)
    }

    pub(crate) fn info(&self, key: &str) -> io::Result<ShellInfo> {
        let session = self
            .sessions
            .get(key)
            .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?;
        Ok(ShellInfo {
            session_key: key.to_owned(),
            pid: session.child.id(),
            shell: "/bin/sh".into(),
            cwd: session.cwd.clone(),
            state: if session.cleanup_deadline.is_some() {
                "CLOSED"
            } else {
                "RUNNING"
            },
            pane_count: 1,
            target_pane: "shell",
            pane_current_command: "sh",
        })
    }

    /// Validate before creating any shell for a stream-open request.
    pub(crate) fn validate_attachment(&self, stream: &str, generation: u64) -> io::Result<()> {
        if generation == 0
            || generation <= self.retired_generation
            || self.generation.is_some_and(|current| current != generation)
            || !valid_key(stream)
            || self.streams.contains_key(stream)
            || self.closed.contains_key(stream)
            || self.streams.len() + self.closed.len() >= MAX_STREAMS
        {
            return Err(denied("SHELL_STREAM_INVALID"));
        }
        Ok(())
    }

    pub(crate) fn attach(
        &mut self,
        key: &str,
        stream: &str,
        generation: u64,
        cols: u32,
        rows: u32,
    ) -> io::Result<StreamChunk> {
        self.validate_attachment(stream, generation)?;
        let session = self
            .sessions
            .get(key)
            .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?;
        session.resize(cols, rows)?;
        let mut cursor = session.history.end.saturating_sub(ATTACH_BYTES as u64);
        let chunk = session.history.read(&mut cursor);
        self.generation = Some(generation);
        self.streams.insert(
            stream.to_owned(),
            Attachment {
                key: key.to_owned(),
                generation,
                cursor,
            },
        );
        Ok(chunk)
    }

    fn attachment(&self, stream: &str, generation: u64) -> io::Result<&Attachment> {
        self.streams
            .get(stream)
            .filter(|attachment| attachment.generation == generation)
            .ok_or_else(|| denied("SHELL_STREAM_NOT_FOUND"))
    }

    pub(crate) fn read_stream(&mut self, stream: &str, generation: u64) -> io::Result<StreamChunk> {
        let attachment = self
            .streams
            .get_mut(stream)
            .filter(|attachment| attachment.generation == generation)
            .ok_or_else(|| denied("SHELL_STREAM_NOT_FOUND"))?;
        let session = self
            .sessions
            .get(&attachment.key)
            .ok_or_else(|| denied("SHELL_CLOSED"))?;
        Ok(session.history.read(&mut attachment.cursor))
    }

    pub(crate) fn next_event(
        &mut self,
        stream: &str,
        generation: u64,
    ) -> io::Result<Option<StreamEvent>> {
        if let Some(closed) = self.closed.get_mut(stream) {
            if closed.generation != generation {
                return Err(denied("SHELL_STREAM_NOT_FOUND"));
            }
            let chunk = closed.history.read(&mut closed.cursor);
            if !chunk.data.is_empty() {
                return Ok(Some(StreamEvent {
                    message: WorkerMessage::StreamOutput {
                        stream_id: stream.to_owned(),
                        data: chunk.data,
                    },
                    history_lost: chunk.history_lost,
                }));
            }
            let reason = closed.reason;
            self.closed.remove(stream);
            return Ok(Some(StreamEvent {
                message: WorkerMessage::StreamClosed {
                    stream_id: stream.to_owned(),
                    reason: reason.to_owned(),
                },
                history_lost: chunk.history_lost,
            }));
        }
        let chunk = self.read_stream(stream, generation)?;
        if chunk.data.is_empty() {
            return Ok(None);
        }
        Ok(Some(StreamEvent {
            message: WorkerMessage::StreamOutput {
                stream_id: stream.to_owned(),
                data: chunk.data,
            },
            history_lost: chunk.history_lost,
        }))
    }

    pub(crate) fn input(
        &mut self,
        key: &str,
        bytes: &[u8],
        submit: bool,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > INPUT_BYTES {
            return Err(denied("INVALID_INPUT"));
        }
        let session = self
            .sessions
            .get_mut(key)
            .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?;
        let mut data = bytes.to_vec();
        if submit {
            data.push(b'\n');
        }
        session.input(&data, cancellation)
    }

    pub(crate) fn stream_input(
        &mut self,
        stream: &str,
        generation: u64,
        encoded: &str,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        if encoded.len() > INPUT_BYTES.div_ceil(3) * 4 {
            return Err(denied("INVALID_INPUT"));
        }
        let key = self.attachment(stream, generation)?.key.clone();
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| denied("INVALID_INPUT"))?;
        self.input(&key, &bytes, false, cancellation)
    }

    pub(crate) fn resize(
        &self,
        stream: &str,
        generation: u64,
        cols: u32,
        rows: u32,
    ) -> io::Result<()> {
        let key = &self.attachment(stream, generation)?.key;
        self.sessions
            .get(key)
            .ok_or_else(|| denied("SHELL_CLOSED"))?
            .resize(cols, rows)
    }

    pub(crate) fn detach(&mut self, stream: &str, generation: u64) -> io::Result<()> {
        if let Some(closed) = self.closed.get_mut(stream) {
            if closed.generation != generation {
                return Err(denied("SHELL_STREAM_NOT_FOUND"));
            }
            closed.cursor = closed.history.end;
            closed.reason = "detached";
            return Ok(());
        }
        let attachment = self.attachment(stream, generation)?;
        let cursor = attachment.cursor;
        self.streams.remove(stream);
        self.closed.insert(
            stream.to_owned(),
            ClosedAttachment {
                generation,
                cursor,
                history: Arc::new(History {
                    bytes: VecDeque::new(),
                    end: cursor,
                }),
                reason: "detached",
            },
        );
        Ok(())
    }

    pub(crate) fn detach_generation(&mut self, generation: u64) {
        self.retired_generation = self.retired_generation.max(generation);
        if self.generation.is_some_and(|current| current <= generation) {
            self.streams.clear();
            self.closed.clear();
            self.generation = None;
        }
    }

    pub(crate) fn history(&self, key: &str, lines: usize) -> io::Result<ShellRead> {
        let session = self
            .sessions
            .get(key)
            .ok_or_else(|| denied("SHELL_SESSION_NOT_FOUND"))?;
        let bytes: Vec<u8> = session.history.bytes.iter().copied().collect();
        let text = strip_csi(&String::from_utf8_lossy(&bytes));
        let text = text.replace('\r', "");
        let mut rows: Vec<&str> = text.split('\n').collect();
        if rows.last() == Some(&"") {
            rows.pop();
        }
        let count = rows.len();
        let lines = lines.clamp(1, 10000).min(count);
        Ok(ShellRead {
            text: rows[count - lines..].join("\n"),
            lines,
            truncated: count > lines || session.history.end > session.history.bytes.len() as u64,
            target_pane: "shell",
            pane_current_command: "sh",
        })
    }

    pub(crate) fn tick(&mut self) -> io::Result<()> {
        let mut closed = Vec::new();
        let mut failure = None;
        for (key, session) in &mut self.sessions {
            match session.tick() {
                Ok(true) => closed.push(key.clone()),
                Ok(false) => {}
                Err(error) => failure = Some(error),
            }
        }
        for key in closed {
            if let Some(session) = self.sessions.remove(&key) {
                let history = Arc::new(session.history);
                let ids: Vec<String> = self
                    .streams
                    .iter()
                    .filter(|(_, attachment)| attachment.key == key)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in ids {
                    if let Some(attachment) = self.streams.remove(&id) {
                        self.closed.insert(
                            id,
                            ClosedAttachment {
                                generation: attachment.generation,
                                cursor: attachment.cursor,
                                history: history.clone(),
                                reason: session.close_reason,
                            },
                        );
                    }
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn cleanup(&mut self) -> io::Result<()> {
        let mut failure = None;
        for session in self.sessions.values_mut() {
            if session.cleanup_deadline.is_none() {
                session.close_reason = "worker-cleanup";
            }
            if let Err(error) = session.begin_cleanup() {
                failure = Some(error);
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

pub struct ShellRequest<'a> {
    pub key: &'a str,
    pub cwd: &'a Path,
    pub allow_shell: bool,
    pub cols: u32,
    pub rows: u32,
}

#[derive(Debug, Serialize)]
pub struct ShellRead {
    pub text: String,
    pub lines: usize,
    pub truncated: bool,
    pub target_pane: &'static str,
    pub pane_current_command: &'static str,
}

fn strip_csi(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut copied = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"\x1b[") {
            let mut end = index + 2;
            while bytes
                .get(end)
                .is_some_and(|byte| (b'0'..=b'?').contains(byte))
            {
                end += 1;
            }
            while bytes
                .get(end)
                .is_some_and(|byte| (b' '..=b'/').contains(byte))
            {
                end += 1;
            }
            if bytes
                .get(end)
                .is_some_and(|byte| (b'@'..=b'~').contains(byte))
            {
                output.push_str(&text[copied..index]);
                index = end + 1;
                copied = index;
                continue;
            }
        }
        index += 1;
    }
    output.push_str(&text[copied..]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn go_csi_grammar_preserves_incomplete_sequences() {
        assert_eq!(strip_csi("a\x1b[31mred\x1b[0m\u{1f642}"), "ared\u{1f642}");
        assert_eq!(strip_csi("a\x1b[12 $zx"), "ax");
        assert_eq!(strip_csi("a\x1b[12"), "a\x1b[12");
        assert_eq!(strip_csi("a\x1b[ 1m"), "a\x1b[ 1m");
    }

    #[test]
    fn bounded_history_and_lagging_cursor() {
        let mut history = History::new();
        for _ in 0..33 {
            history.append(&[b'a'; 32768]).expect("history");
        }
        assert_eq!(history.bytes.len(), HISTORY_BYTES);
        let mut cursor = 0;
        let chunk = history.read(&mut cursor);
        assert!(chunk.history_lost);
        assert_eq!(
            STANDARD.decode(chunk.data).expect("bytes").len(),
            ATTACH_BYTES
        );
        assert_eq!(strip_csi("\x1b[31mred\x1b[0m"), "red");
    }
}
