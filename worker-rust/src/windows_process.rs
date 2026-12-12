//! Windows DEV owned-process primitives. No shell, remote admission, or service startup.
//! The caller must already have qualified the executable, cwd and local policy.
use std::{
    fs::File,
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr, thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, HANDLE, HANDLE_FLAG_INHERIT,
        SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Pipes::{CreatePipe, PeekNamedPipe},
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, DeleteProcThreadAttributeList,
            EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
    },
};

use crate::{lifecycle::DISABLE_CLEANUP_TIMEOUT_MS, resource::Cancellation};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "WORKER_PROCESS_INPUT_INVALID")
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller transfers a newly returned, unique Win32 handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: the null-list call only obtains the required size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut bytes) };
        if bytes == 0 || bytes > 1024 * 1024 {
            return Err(io::Error::other("WORKER_JOB_ATTRIBUTE_SIZE_INVALID"));
        }
        let mut storage = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: storage is aligned and at least bytes long.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(storage))
    }

    fn raw(&mut self) -> *mut std::ffi::c_void {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: only successfully initialized lists construct this type.
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

/// Owns a private unnamed job and its initial process handle, never a PID lookup.
pub struct OwnedProcess {
    job: OwnedHandle,
    process: OwnedHandle,
}

impl OwnedProcess {
    /// Start a trusted local executable with trusted argument text.
    /// The executable is explicit, never found through PATH. There is no shell.
    /// Job assignment occurs during creation, before the primary thread can run.
    pub fn start(
        application: &Path,
        arguments: &str,
        cwd: &Path,
        cancel: &Cancellation,
    ) -> io::Result<Self> {
        Self::start_inner(application, arguments, cwd, cancel, None)
    }

    fn start_inner(
        application: &Path,
        arguments: &str,
        cwd: &Path,
        cancel: &Cancellation,
        stdio: Option<&[HANDLE; 3]>,
    ) -> io::Result<Self> {
        cancel.check()?;
        if !application.is_absolute() || !cwd.is_absolute() || arguments.contains('\0') {
            return Err(invalid());
        }
        let mut exe: Vec<u16> = application.as_os_str().encode_wide().collect();
        let mut directory: Vec<u16> = cwd.as_os_str().encode_wide().collect();
        if exe.contains(&0) || exe.contains(&34) || directory.contains(&0) || exe.is_empty() {
            return Err(invalid());
        }
        let mut command = vec![34_u16];
        command.extend_from_slice(&exe);
        command.extend([34, 32]);
        command.extend(arguments.encode_utf16());
        if command.len() >= 32_767 {
            return Err(invalid());
        }
        command.push(0);
        exe.push(0);
        directory.push(0);

        // SAFETY: null security attributes give a non-inheritable, unnamed handle.
        let job = owned(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) })?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the owned job and initialized limit structure are valid.
        if unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // No breakaway flags, no post-creation assignment fallback.
        let handles = [job.as_raw_handle()];
        let mut attributes = Attributes::new(if stdio.is_some() { 2 } else { 1 })?;
        // SAFETY: handles remains valid through CreateProcessW and attribute deletion.
        if unsafe {
            UpdateProcThreadAttribute(
                attributes.raw(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        if let Some(handles) = stdio {
            // SAFETY: all three handles stay alive through creation. Only these
            // handles may be inherited, never the job or enrollment handles.
            if unsafe {
                UpdateProcThreadAttribute(
                    attributes.raw(),
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    size_of_val(handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = handles[0];
            startup.StartupInfo.hStdOutput = handles[1];
            startup.StartupInfo.hStdError = handles[2];
        }
        startup.lpAttributeList = attributes.raw();
        let mut process = PROCESS_INFORMATION::default();
        cancel.check()?;
        // SAFETY: strings and attributes remain live; inheritance is restricted to the explicit list.
        if unsafe {
            CreateProcessW(
                exe.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                i32::from(stdio.is_some()),
                CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                ptr::null(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut process,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let thread = owned(process.hThread)?;
        let process = owned(process.hProcess)?;
        let child = Self { job, process };
        // On any early return the private job closes and terminates its members.
        cancel.check()?;
        // SAFETY: this is the newly created suspended primary thread.
        if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
            return Err(io::Error::other("WORKER_PROCESS_RESUME_FAILED"));
        }
        Ok(child)
    }

    pub fn active_processes(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: owned job and writable accounting structure.
        if unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    pub fn exit_code(&self) -> io::Result<Option<u32>> {
        // SAFETY: owned process handle; zero timeout makes this nonblocking.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: valid handle and writable exit-code output.
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Terminate only this owned job and require observed empty accounting.
    pub fn stop(&self) -> io::Result<()> {
        if self.active_processes()? != 0 {
            // SAFETY: this job was created privately and is owned by this instance.
            if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let deadline = Instant::now() + Duration::from_millis(DISABLE_CLEANUP_TIMEOUT_MS);
        loop {
            if self.active_processes()? == 0 && self.exit_code()?.is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("WORKER_PROCESS_DRAIN_UNCONFIRMED"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: both outputs are writable; default handles are non-inheritable.
    if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((File::from(owned(read)?), File::from(owned(write)?)))
}

fn inheritable(file: &File) -> io::Result<()> {
    // SAFETY: this is a private pipe handle, not a shared Worker handle.
    if unsafe {
        SetHandleInformation(
            file.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Capture {
    file: File,
    bytes: Vec<u8>,
    truncated: bool,
    eof: bool,
    limit: usize,
}

impl Capture {
    fn new(file: File, limit: usize) -> Self {
        Self {
            file,
            bytes: Vec::new(),
            truncated: false,
            eof: false,
            limit,
        }
    }

    // Single reader; read only bytes already present. Bound work per pump.
    fn pump(&mut self) -> io::Result<()> {
        for _ in 0..8 {
            if self.eof {
                return Ok(());
            }
            let mut available = 0;
            // SAFETY: owned synchronous pipe; query only, no blocking read.
            if unsafe {
                PeekNamedPipe(
                    self.file.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut available,
                    ptr::null_mut(),
                )
            } == 0
            {
                let error = io::Error::last_os_error();
                if matches!(error.raw_os_error(), Some(code) if code == ERROR_BROKEN_PIPE as i32 || code == ERROR_PIPE_NOT_CONNECTED as i32)
                {
                    self.eof = true;
                    return Ok(());
                }
                return Err(error);
            }
            if available == 0 {
                return Ok(());
            }
            let mut buffer = [0_u8; 8192];
            let length = buffer.len().min(available as usize);
            let n = self.file.read(&mut buffer[..length])?;
            if n == 0 {
                self.eof = true;
                return Ok(());
            }
            let keep = n.min(self.limit.saturating_sub(self.bytes.len()));
            self.bytes.extend_from_slice(&buffer[..keep]);
            self.truncated |= keep < n;
        }
        Ok(())
    }
}

#[derive(Debug, serde::Serialize)]
pub struct CapturedResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

fn memory_check() -> io::Result<()> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut snapshot = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: correctly sized writable snapshot.
    if unsafe { GlobalMemoryStatusEx(&mut snapshot) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if snapshot.ullTotalPhys == 0
        || (crate::resource::MemorySnapshot {
            total_bytes: snapshot.ullTotalPhys,
            available_bytes: snapshot.ullAvailPhys,
        })
        .emergency()
    {
        return Err(io::Error::other("WORKER_MEMORY_EMERGENCY"));
    }
    Ok(())
}

/// Local execution primitive. Caller must validate executable, cwd, permissions
/// and resource admission. No implicit shell or remote authorization.
pub fn execute_captured(
    application: &Path,
    arguments: &str,
    cwd: &Path,
    timeout: Duration,
    max_output: usize,
    cancel: &Cancellation,
) -> io::Result<CapturedResult> {
    cancel.check()?;
    memory_check()?;
    let started = Instant::now();
    let timeout = timeout.clamp(Duration::from_millis(100), Duration::from_secs(300));
    let limit = max_output.clamp(1, crate::protocol::MAX_STREAM_BYTES);
    let (stdout_read, stdout_write) = pipe()?;
    let (stderr_read, stderr_write) = pipe()?;
    let (stdin_read, stdin_write) = pipe()?;
    drop(stdin_write); // immediate EOF, no inherited input
    for file in [&stdin_read, &stdout_write, &stderr_write] {
        inheritable(file)?;
    }
    let handles = [
        stdin_read.as_raw_handle(),
        stdout_write.as_raw_handle(),
        stderr_write.as_raw_handle(),
    ];
    let process = OwnedProcess::start_inner(application, arguments, cwd, cancel, Some(&handles))?;
    drop((stdin_read, stdout_write, stderr_write));
    let mut stdout = Capture::new(stdout_read, limit);
    let mut stderr = Capture::new(stderr_read, limit);
    let outcome = (|| {
        let mut last_sample = Instant::now();
        loop {
            if last_sample.elapsed() >= Duration::from_millis(crate::resource::MEMORY_SAMPLE_MS) {
                memory_check()?;
                last_sample = Instant::now();
            }
            if started.elapsed() >= timeout || cancel.cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "WORKER_JOB_TIMEOUT",
                ));
            }
            stdout.pump()?;
            stderr.pump()?;
            if let Some(code) = process.exit_code()? {
                // Stop descendants before final drain, including inherited pipe writers.
                process.stop()?;
                while !stdout.eof || !stderr.eof {
                    if started.elapsed() >= timeout || cancel.cancelled() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "WORKER_JOB_TIMEOUT",
                        ));
                    }
                    stdout.pump()?;
                    stderr.pump()?;
                    if !stdout.eof || !stderr.eof {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                return Ok(CapturedResult {
                    exit_code: code as i32,
                    stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr.bytes).into_owned(),
                    duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    stdout_truncated: stdout.truncated,
                    stderr_truncated: stderr.truncated,
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
    })();
    if outcome.is_err() {
        process.stop()?;
    }
    outcome
}

/// Local DEV shell adapter. The caller must have checked the operation grant,
/// shell permission, and resolved cwd against its trusted roots. PowerShell's
/// ordinary execution policy is unchanged.
pub fn execute_workspace(
    command: &str,
    trusted_cwd: &Path,
    timeout: Duration,
    max_output: usize,
    cancel: &Cancellation,
) -> io::Result<CapturedResult> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    cancel.check()?;
    if command.trim().is_empty()
        || command.len() > crate::protocol::MAX_COMMAND_BYTES
        || command.contains('\0')
    {
        return Err(invalid());
    }
    let mut directory = vec![0_u16; 32768];
    // SAFETY: writable buffer with the supplied capacity.
    let length =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if length == 0 || length >= directory.len() {
        return Err(io::Error::other("WORKER_SYSTEM_DIRECTORY_INVALID"));
    }
    let shell = PathBuf::from(OsString::from_wide(&directory[..length]))
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let encoded = STANDARD.encode(
        command
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let args = format!("-NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}");
    execute_captured(&shell, &args, trusted_cwd, timeout, max_output, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Explicitly ignored so ordinary test runs never start a long-lived fixture.
    #[test]
    #[ignore]
    fn sleep_fixture() {
        thread::sleep(Duration::from_secs(30));
    }

    #[test]
    #[ignore]
    fn descendant_fixture() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "windows_process::tests::sleep_fixture",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("fixture child");
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn owned_job_drains_descendants() {
        let exe = std::env::current_exe().unwrap();
        let child = OwnedProcess::start(
            &exe,
            "--ignored --exact windows_process::tests::descendant_fixture",
            exe.parent().unwrap(),
            &Cancellation::default(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.active_processes().unwrap() < 2 {
            assert!(
                Instant::now() < deadline,
                "descendant did not join owned job"
            );
            thread::sleep(Duration::from_millis(10));
        }
        child.stop().unwrap();
        assert_eq!(child.active_processes().unwrap(), 0);
    }

    #[test]
    #[ignore]
    fn output_fixture() {
        use std::io::Write;
        std::io::stdout().write_all(&vec![b'a'; 65536]).unwrap();
        std::io::stderr().write_all(&vec![b'b'; 65536]).unwrap();
    }

    #[test]
    fn captured_output_is_bounded_and_timeout_stops_job() {
        let exe = std::env::current_exe().unwrap();
        let cwd = exe.parent().unwrap();
        let result = execute_captured(
            &exe,
            "--ignored --exact windows_process::tests::output_fixture --nocapture",
            cwd,
            Duration::from_secs(10),
            256,
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout.len(), 256);
        assert_eq!(result.stderr.len(), 256);
        assert!(result.stdout_truncated && result.stderr_truncated);
        let error = execute_captured(
            &exe,
            "--ignored --exact windows_process::tests::sleep_fixture",
            cwd,
            Duration::from_millis(300),
            256,
            &Cancellation::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "WORKER_JOB_TIMEOUT");
    }

    #[test]
    fn owned_job_stops_fixture_and_rejects_cancelled_start() {
        let exe = std::env::current_exe().unwrap();
        let cwd = exe.parent().unwrap();
        let args = "--ignored --exact windows_process::tests::sleep_fixture";
        let cancelled = Cancellation::default();
        cancelled.cancel();
        assert!(OwnedProcess::start(&exe, args, cwd, &cancelled).is_err());

        let child = OwnedProcess::start(&exe, args, cwd, &Cancellation::default()).unwrap();
        assert_eq!(child.active_processes().unwrap(), 1);
        assert_eq!(child.exit_code().unwrap(), None);
        child.stop().unwrap();
        assert_eq!(child.active_processes().unwrap(), 0);
        assert!(child.exit_code().unwrap().is_some());
    }
}
