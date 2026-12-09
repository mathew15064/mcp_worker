//! DEV-only tmux server. No caller-provided socket, default socket, or generic
//! command interface. The foreground server remains an owned child.
use std::{
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use crate::{
    containment::{DelegatedScopes, WorkloadScope},
    execution::{child_exited, nonblocking},
    resource::Cancellation,
    tmux::{Inspection, inspect_args, inspect_panes, read_tail, validate_session},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;

const TMUX: &str = "/usr/bin/tmux";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;
const INPUT_LIMIT: usize = 64 * 1024;

#[derive(Debug, Serialize)]
pub struct TmuxAction {
    pub code: &'static str,
    pub target_pane: String,
    pub pane_current_command: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TmuxRead {
    pub text: String,
    pub lines: usize,
    pub truncated: bool,
    pub target_pane: String,
    pub pane_current_command: Option<String>,
}

pub struct PrivateTmux {
    directory: PathBuf,
    directory_identity: (u64, u64),
    socket_identity: Option<(u64, u64)>,
    server: Option<Child>,
    scope: Option<WorkloadScope>,
    client: Option<Child>,
    session: String,
    pane: Option<String>,
    stopping: bool,
    uncertain: bool,
}

impl PrivateTmux {
    /// Only starts a new disposable server; never adopts an existing server.
    pub fn start(session: &str, cancellation: &Cancellation) -> io::Result<Self> {
        Self::start_scoped(session, cancellation, None)
    }

    pub(crate) fn start_scoped(
        session: &str,
        cancellation: &Cancellation,
        scopes: Option<&DelegatedScopes>,
    ) -> io::Result<Self> {
        let session = validate_session(session)?.to_owned();
        // tmux interprets dots in session names; refuse ambiguous names in DEV.
        if session.starts_with('-') || session.contains('.') {
            return Err(io::Error::other("INVALID_TMUX_SESSION"));
        }
        cancellation.check()?;
        let directory = std::env::temp_dir()
            .canonicalize()?
            .join(format!("brw-tmux-{}", random_hex()?));
        DirBuilder::new().mode(0o700).create(&directory)?;
        let metadata = fs::symlink_metadata(&directory)?;
        let mut owner = Self {
            directory,
            directory_identity: (metadata.dev(), metadata.ino()),
            socket_identity: None,
            server: None,
            scope: None,
            client: None,
            session,
            pane: None,
            stopping: false,
            uncertain: false,
        };
        owner.check_directory()?;
        owner.scope = scopes.map(DelegatedScopes::create).transpose()?;
        let mut command = owner.command();
        command
            .arg("-D")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(scope) = owner.scope.as_ref() {
            scope.attach(&mut command)?;
        }
        owner.server = Some(command.spawn()?);
        let deadline = Instant::now() + COMMAND_TIMEOUT;
        loop {
            cancellation.check()?;
            owner.check_directory()?;
            if child_exited(
                owner
                    .server
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing server"))?,
            )? {
                return Err(io::Error::other("TMUX_START_FAILED"));
            }
            match fs::symlink_metadata(owner.socket()) {
                Ok(metadata) => {
                    if !metadata.file_type().is_socket() || metadata.uid() != metadata_uid() {
                        return Err(io::Error::other("TMUX_SOCKET_CHANGED"));
                    }
                    owner.socket_identity = Some((metadata.dev(), metadata.ino()));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("TMUX_START_TIMEOUT"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let args = vec![
            "new-session".into(),
            "-d".into(),
            "-s".into(),
            owner.session.clone(),
            "-c".into(),
            owner.directory.to_string_lossy().into_owned(),
            "/bin/sh".into(),
        ];
        owner.run(&args, &[], cancellation)?;
        let reported_pid = owner.run(
            &["display-message".into(), "-p".into(), "#{pid}".into()],
            &[],
            cancellation,
        )?;
        if reported_pid.trim().parse::<u32>().ok() != owner.pid() {
            return Err(io::Error::other("TMUX_SERVER_IDENTITY_CHANGED"));
        }
        let info = owner.inspect_raw(cancellation)?;
        owner.pane = Some(info.single_pane()?.to_owned());
        Ok(owner)
    }

    fn socket(&self) -> PathBuf {
        self.directory.join("server.sock")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(TMUX);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.directory)
            // Match the explicit private pane shell, not the account login shell.
            .env("SHELL", "/bin/sh")
            .env("TERM", "xterm-256color")
            .env("LANG", "C.UTF-8")
            .arg("-S")
            .arg(self.socket())
            .arg("-f")
            .arg("/dev/null");
        command
    }

    fn check_directory(&self) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.directory)?;
        if !metadata.is_dir()
            || metadata.uid() != metadata_uid()
            || metadata.mode() & 0o077 != 0
            || (metadata.dev(), metadata.ino()) != self.directory_identity
        {
            return Err(io::Error::other("TMUX_DIRECTORY_CHANGED"));
        }
        Ok(())
    }

    fn verify_socket(&self) -> io::Result<()> {
        self.check_directory()?;
        let child = self
            .server
            .as_ref()
            .ok_or_else(|| io::Error::other("TMUX_SERVER_CLOSED"))?;
        if self.stopping || self.uncertain || child_exited(child)? {
            return Err(io::Error::other("TMUX_SERVER_CLOSED"));
        }
        let metadata = fs::symlink_metadata(self.socket())?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != metadata_uid()
            || Some((metadata.dev(), metadata.ino())) != self.socket_identity
        {
            return Err(io::Error::other("TMUX_SOCKET_CHANGED"));
        }
        Ok(())
    }

    fn run(
        &mut self,
        args: &[String],
        input: &[u8],
        cancellation: &Cancellation,
    ) -> io::Result<String> {
        cancellation.check()?;
        self.verify_socket()?;
        let mut command = self.command();
        command.arg("-N").args(args);
        if self.client.is_some() {
            self.uncertain = true;
            return Err(io::Error::other("TMUX_CLIENT_CLEANUP_PENDING"));
        }
        if let Some(scope) = self.scope.as_ref() {
            scope.attach(&mut command)?;
        }
        match run_client(command, input, cancellation, &mut self.client) {
            Ok(output) => Ok(output),
            Err(error) => {
                // Never automatically repeat an uncertain mutation.
                self.uncertain = true;
                Err(error)
            }
        }
    }

    fn inspect_raw(&mut self, cancellation: &Cancellation) -> io::Result<Inspection> {
        let args = inspect_args(&self.session)?;
        inspect_panes(&self.run(&args, &[], cancellation)?)
    }

    pub fn inspect(&mut self, cancellation: &Cancellation) -> io::Result<Inspection> {
        let info = self.inspect_raw(cancellation)?;
        if info.single_pane()?
            != self
                .pane
                .as_deref()
                .ok_or_else(|| io::Error::other("TMUX_TARGET_MISSING"))?
        {
            return Err(io::Error::other("TMUX_PANE_CHANGED"));
        }
        Ok(info)
    }

    pub fn send(
        &mut self,
        text: &[u8],
        submit: bool,
        cancellation: &Cancellation,
    ) -> io::Result<TmuxAction> {
        if text.is_empty() || text.len() > INPUT_LIMIT {
            return Err(io::Error::other("INVALID_INPUT"));
        }
        let info = self.inspect(cancellation)?;
        let pane = info.single_pane()?.to_owned();
        let buffer = format!("brw-{}", random_hex()?);
        let mutation = (|| -> io::Result<()> {
            self.run(
                &[
                    "load-buffer".into(),
                    "-b".into(),
                    buffer.clone(),
                    "-".into(),
                ],
                text,
                cancellation,
            )?;
            // Recheck the exact original pane before the second mutation.
            self.inspect(cancellation)?;
            self.run(
                &[
                    "paste-buffer".into(),
                    "-b".into(),
                    buffer,
                    "-t".into(),
                    pane.clone(),
                    "-d".into(),
                ],
                &[],
                cancellation,
            )?;
            if submit {
                self.inspect(cancellation)?;
                self.run(
                    &[
                        "send-keys".into(),
                        "-t".into(),
                        pane.clone(),
                        "Enter".into(),
                    ],
                    &[],
                    cancellation,
                )?;
            }
            Ok(())
        })();
        if let Err(error) = mutation {
            self.uncertain = true;
            return Err(error);
        }
        Ok(TmuxAction {
            code: "INPUT_SENT",
            target_pane: pane,
            pane_current_command: info.pane_current_command,
        })
    }

    pub fn read(&mut self, lines: usize, cancellation: &Cancellation) -> io::Result<TmuxRead> {
        let info = self.inspect(cancellation)?;
        let output = self.run(&info.capture_args()?, &[], cancellation)?;
        let (text, lines, truncated) = read_tail(&output, lines);
        let result = TmuxRead {
            text,
            lines,
            truncated,
            target_pane: info.single_pane()?.to_owned(),
            pane_current_command: info.pane_current_command,
        };
        // Avoid oversize JSON even when terminal bytes expand during escaping.
        if serde_json::to_vec(&result).map_err(io::Error::other)?.len()
            > crate::protocol::MAX_MESSAGE_BYTES - 4096
        {
            return Err(io::Error::other("CAPTURE_TOO_LARGE"));
        }
        Ok(result)
    }

    pub fn interrupt(&mut self, cancellation: &Cancellation) -> io::Result<TmuxAction> {
        let info = self.inspect(cancellation)?;
        self.run(&info.interrupt_args()?, &[], cancellation)?;
        Ok(TmuxAction {
            code: "INTERRUPT_SENT",
            target_pane: info.single_pane()?.to_owned(),
            pane_current_command: info.pane_current_command,
        })
    }

    pub(crate) fn session(&self) -> &str {
        &self.session
    }

    pub fn pid(&self) -> Option<u32> {
        self.server.as_ref().map(Child::id)
    }

    pub(crate) fn begin_cleanup(&mut self) -> io::Result<()> {
        if let Some(scope) = self.scope.as_mut() {
            self.stopping = true;
            return scope.kill();
        }
        if self.stopping {
            return Ok(());
        }
        self.stopping = true;
        if let Some(child) = self.server.as_ref()
            && !child_exited(child)?
        {
            // SAFETY: unreaped direct server child, not a caller-provided PID.
            if unsafe { libc::kill(child.id() as i32, libc::SIGTERM) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn tick(&mut self) -> io::Result<bool> {
        if self.uncertain && !self.stopping {
            return Err(io::Error::other("TMUX_MUTATION_UNCERTAIN"));
        }
        let client_drained = poll_client(&mut self.client)?;
        if let Some(child) = self.server.as_mut() {
            if !child_exited(child)? {
                return Ok(false);
            }
            let status = child.wait()?;
            self.server.take();
            if !self.stopping {
                self.begin_cleanup()?;
                return Err(io::Error::other("TMUX_SERVER_EXIT_UNCERTAIN"));
            }
            if self.scope.is_none() && !status.success() {
                return Err(io::Error::other("TMUX_SERVER_EXIT_UNCERTAIN"));
            }
        }
        if !client_drained {
            return Ok(false);
        }
        if let Some(scope) = self.scope.as_mut() {
            return scope.drain();
        }
        Ok(true)
    }
}

impl Drop for PrivateTmux {
    fn drop(&mut self) {
        let _ = self.begin_cleanup();
        let deadline = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < deadline {
            match self.tick() {
                Ok(true) => break,
                Ok(false) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
        // Do not unlink an active/uncertain server socket or other paths.
        if self.server.is_none() && self.client.is_none() && self.check_directory().is_ok() {
            if let Ok(metadata) = fs::symlink_metadata(self.socket())
                && Some((metadata.dev(), metadata.ino())) == self.socket_identity
            {
                let _ = fs::remove_file(self.socket());
            }
            let _ = fs::remove_dir(&self.directory);
        }
    }
}

fn metadata_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn random_hex() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("random unavailable"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

// Own the client and its pipes. No shell interpolation or default socket.
fn run_client(
    mut command: Command,
    input: &[u8],
    cancellation: &Cancellation,
    owned_client: &mut Option<Child>,
) -> io::Result<String> {
    if owned_client.is_some() {
        return Err(io::Error::other("TMUX_CLIENT_CLEANUP_PENDING"));
    }
    let (stdout, stdout_writer) = std::io::pipe()?;
    let (stderr, stderr_writer) = std::io::pipe()?;
    let (stdin_reader, stdin) = std::io::pipe()?;
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    nonblocking(&stdin)?;
    command
        .stdin(Stdio::from(stdin_reader))
        .stdout(Stdio::from(stdout_writer))
        .stderr(Stdio::from(stderr_writer));
    cancellation.check()?;
    *owned_client = Some(command.spawn()?);
    drop(command);
    let child = owned_client
        .as_mut()
        .ok_or_else(|| io::Error::other("missing client"))?;
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let mut stdout = stdout;
    let mut stderr = stderr;
    let mut output = Vec::new();
    let mut errors = Vec::new();
    let mut input_offset = 0;
    let mut writer = Some(stdin);
    let result = loop {
        if let Err(error) = cancellation.check() {
            break Err(error);
        }
        if Instant::now() >= deadline {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TMUX_COMMAND_TIMEOUT",
            ));
        }
        if let Some(stdin) = writer.as_mut() {
            if input_offset == input.len() {
                writer.take();
            } else {
                match stdin.write(&input[input_offset..]) {
                    Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => input_offset += count,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => break Err(error),
                }
            }
        }
        if let Err(error) = drain(&mut stdout, &mut output) {
            break Err(error);
        }
        if let Err(error) = drain(&mut stderr, &mut errors) {
            break Err(error);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let final_output = (|| -> io::Result<()> {
                    for _ in 0..16 {
                        drain(&mut stdout, &mut output)?;
                        drain(&mut stderr, &mut errors)?;
                    }
                    Ok(())
                })();
                if let Err(error) = final_output {
                    break Err(error);
                }
                if !status.success() || input_offset != input.len() {
                    break Err(io::Error::other("TMUX_COMMAND_FAILED"));
                }
                break Ok(String::from_utf8_lossy(&output).into_owned());
            }
            Ok(None) => {}
            Err(error) => break Err(error),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if result.is_err() {
        // Signal only a still-owned direct client, once. If wait status is
        // uncertain or reaping misses the short window, retain the handle.
        if let Ok(None) = child.try_wait() {
            let _ = child.kill();
        }
        let cleanup = Instant::now() + Duration::from_millis(250);
        loop {
            match poll_client(owned_client) {
                Ok(true) => break,
                Ok(false) if Instant::now() < cleanup => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                _ => break,
            }
        }
    } else {
        // Success means try_wait already returned a completed status.
        owned_client.take();
    }
    result
}

fn poll_client(client: &mut Option<Child>) -> io::Result<bool> {
    let Some(child) = client.as_mut() else {
        return Ok(true);
    };
    if child.try_wait()?.is_some() {
        client.take();
        return Ok(true);
    }
    Ok(false)
}

fn drain(reader: &mut impl Read, output: &mut Vec<u8>) -> io::Result<()> {
    let mut bytes = [0_u8; 8192];
    for _ in 0..8 {
        match reader.read(&mut bytes) {
            Ok(0) => break,
            Ok(count) => {
                if output.len() + count > OUTPUT_LIMIT {
                    return Err(io::Error::other("TMUX_OUTPUT_LIMIT"));
                }
                output.extend_from_slice(&bytes[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaced_private_socket_is_refused() {
        let cancellation = Cancellation::default();
        let mut server = PrivateTmux::start("identity", &cancellation).expect("private server");
        let socket = server.socket();
        let saved = server.directory.join("saved.sock");
        fs::rename(&socket, &saved).expect("fixture rename");
        // A regular file must never be treated as a tmux socket.
        fs::write(&socket, b"synthetic").expect("replacement");
        let result = server.inspect(&cancellation);
        fs::remove_file(&socket).expect("remove fixture");
        fs::rename(&saved, &socket).expect("restore original");
        assert_eq!(
            result.expect_err("socket must be rejected").to_string(),
            "TMUX_SOCKET_CHANGED"
        );
        assert_eq!(
            server.inspect(&cancellation).expect("original").pane_count,
            1
        );
    }

    #[test]
    fn cancelled_client_is_reaped_or_retained_for_cleanup() {
        let generation = Cancellation::default();
        let cancel = generation.child_until(Instant::now() + Duration::from_millis(50));
        let mut command = Command::new("/bin/sleep");
        command.arg("1");
        let mut client = None;
        let result = run_client(command, &[], &cancel, &mut client);
        assert_eq!(
            result.expect_err("cancelled").to_string(),
            "WORKER_JOB_TIMEOUT"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !poll_client(&mut client).expect("owned wait") {
            assert!(Instant::now() < deadline, "client cleanup");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(client.is_none());
        assert!(generation.check().is_ok());
    }

    #[test]
    fn bounded_client_rejects_output_overflow() {
        let mut output = vec![0_u8; OUTPUT_LIMIT];
        let error = drain(&mut &b"x"[..], &mut output).expect_err("overflow");
        assert_eq!(error.to_string(), "TMUX_OUTPUT_LIMIT");
        assert_eq!(output.len(), OUTPUT_LIMIT);
    }
}
