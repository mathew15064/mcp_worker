//! Local DEV enrollment for a new, empty private directory. The existing
//! owner-managed approval remains mandatory before the Worker may connect.
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn denied() -> io::Error {
    io::Error::other("DEV enrollment refused; check private directory and inputs")
}

#[derive(Serialize)]
struct Request<'a> {
    token: &'a str,
    name: &'a str,
    public_key: &'a str,
    capabilities: [&'a str; 1],
    create_profile: bool,
    profile_name: &'a str,
}
#[derive(Deserialize)]
struct Response {
    worker_id: String,
    name: String,
    connect_path: String,
    profile: Profile,
}
#[derive(Deserialize)]
struct Profile {
    name: String,
}

#[derive(Serialize)]
struct Config<'a> {
    server_url: &'a str,
    worker_name: &'a str,
    profile_name: &'a str,
    tmux_session: &'a str,
    tmux_created_by_worker: bool,
    allowed_roots: [&'a str; 1],
    allow_shell: bool,
    allow_insecure_http: bool,
    max_job_ms: i64,
    updated_at: &'a str,
}
#[derive(Serialize)]
struct State<'a> {
    private_key: &'a str,
    public_key: &'a str,
    worker_id: &'a str,
    name: &'a str,
    server_url: &'a str,
    enrolled_at: &'a str,
}

fn utc(seconds: u64) -> io::Result<String> {
    let mut days = seconds / 86400;
    let time = seconds % 86400;
    let mut year = 1970_u32;
    let leap = |y: u32| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    while year < 10000 {
        let count = if leap(year) { 366 } else { 365 };
        if days < count {
            break;
        }
        days -= count;
        year += 1;
    }
    if year == 10000 {
        return Err(denied());
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1;
    for count in months {
        if days < count {
            break;
        }
        days -= count;
        month += 1;
    }
    Ok(format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}Z",
        days + 1,
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 90
        && name.trim() == name
        && !name.chars().any(char::is_control)
}
fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
}
fn fingerprint(config: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(config)
        .map_err(|_| denied())?
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    Ok(crate::release::sha256(text.as_bytes()))
}

#[cfg(target_os = "linux")]
fn private_home(path: &Path) -> io::Result<(PathBuf, Vec<File>)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let canonical = fs::canonicalize(path)?;
    if canonical != path || !path.is_absolute() {
        return Err(denied());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(denied());
    }
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        if !m.is_dir() || (m.uid() != 0 && m.uid() != uid) || m.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    Ok((canonical, vec![file]))
}
#[cfg(windows)]
fn private_home(path: &Path) -> io::Result<(PathBuf, Vec<File>)> {
    use crate::lifecycle::windows::{canonical_dos, pin_directories, private_acl};
    let canonical = canonical_dos(path)?;
    let pins = pin_directories(&canonical, false)?;
    private_acl(pins.last().ok_or_else(denied)?, true)?;
    Ok((canonical, pins))
}

#[cfg(target_os = "linux")]
fn new_private(_home: &Path, directory: &File, name: &str) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(name).map_err(|_| denied())?;
    // SAFETY: pinned directory, constant single-component name, no overwrite.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
#[cfg(windows)]
fn new_private(home: &Path, directory: &File, name: &str) -> io::Result<File> {
    use std::{
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACL,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
        },
    };
    let file = OpenOptions::new()
        .create_new(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(home.join(name))?;
    let mut acl: *mut ACL = ptr::null_mut();
    let mut sd = ptr::null_mut();
    // Copy only the already verified private directory DACL and protect it
    // before any secret bytes are written.
    let result = unsafe {
        GetSecurityInfo(
            directory.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if sd.is_null() || acl.is_null() {
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        return Err(denied());
    }
    let result = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null(),
        )
    };
    unsafe {
        LocalFree(sd);
    }
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    crate::lifecycle::windows::identity(&file, false)?;
    crate::lifecycle::windows::private_acl(&file, true)?;
    Ok(file)
}

#[allow(deprecated)] // Match the existing Updater ring TLS provider.
fn request_client() -> io::Result<reqwest::blocking::Client> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        roots.add(cert).map_err(|_| denied())?;
    }
    if roots.is_empty() {
        return Err(denied());
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| denied())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    reqwest::blocking::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| denied())
}

/// Token on stdin only. The owner provisions an empty private home and
/// explicit workspace; this command never reads or migrates an old state.
pub fn execute(args: &[OsString]) -> io::Result<()> {
    enroll(args, EnrollmentRole::Execution)
}

/// DEV-only maintenance identity. Never grant shell or reuse an existing home.
#[cfg(target_os = "linux")]
pub fn execute_maintenance(args: &[OsString]) -> io::Result<()> {
    enroll(args, EnrollmentRole::DevMaintenance)
}

/// Local bootstrap for a separately enrolled non-root observation agent.
/// The one-use Gateway grant does not authorize the service to start.
#[cfg(target_os = "linux")]
pub fn execute_owner_maintenance(args: &[OsString]) -> io::Result<()> {

    if unsafe { libc::geteuid() } == 0 {
        return Err(denied());
    }
    enroll(args, EnrollmentRole::OwnerMaintenance)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnrollmentRole {
    Execution,
    #[cfg(target_os = "linux")]
    DevMaintenance,
    #[cfg(target_os = "linux")]
    OwnerMaintenance,
}

impl EnrollmentRole {
    fn maintenance(self) -> bool {
        self != Self::Execution
    }

    fn validate_origin(self, origin: &str) -> io::Result<()> {

        crate::config::UpdateOrigin::new(origin)?;
        #[cfg(target_os = "linux")]
        if self == Self::DevMaintenance
            && url::Url::parse(origin).map_err(|_| denied())?.host_str() != Some("127.0.0.1") {
            return Err(denied());
        }
        Ok(())
    }
}

fn enrollment_capability(maintenance: bool) -> &'static str {
    if maintenance {
        "artifact.collect"
    } else {
        "workspace.exec"
    }
}

fn enroll(args: &[OsString], role: EnrollmentRole) -> io::Result<()> {
    let maintenance=role.maintenance();
    if args.len() != 4 {
        return Err(io::Error::other(
            "usage: dev-enroll, dev-maintenance-enroll or owner-maintenance-enroll HOME HTTPS_ORIGIN NAME WORKSPACE (one-time token on stdin)",
        ));
    }
    let (home, pins) = private_home(Path::new(&args[0]))?;
    let directory = pins.last().ok_or_else(denied)?;
    #[cfg(target_os = "linux")]
    if role == EnrollmentRole::OwnerMaintenance {
        use std::os::unix::fs::MetadataExt;
        for parent in home.ancestors().skip(1) {
            let metadata=fs::symlink_metadata(parent)?;
            if !metadata.is_dir() || metadata.uid()!=0 || metadata.mode() & 0o022 != 0 {
                return Err(denied());
            }
        }
    }
    if fs::read_dir(&home)?.next().is_some() {
        return Err(io::Error::other(
            "DEV enrollment home must be empty; no retry or overwrite",
        ));
    }
    let origin = args[1]
        .to_str()
        .filter(|s| s.is_ascii() && !s.ends_with('/'))
        .ok_or_else(denied)?;
    role.validate_origin(origin)?;
    let name = args[2]
        .to_str()
        .filter(|s| valid_name(s))
        .ok_or_else(denied)?;
    let workspace = Path::new(&args[3]);
    let canonical = fs::canonicalize(workspace)?;
    #[cfg(target_os = "linux")]
    if canonical != workspace {
        return Err(denied());
    }
    #[cfg(windows)]
    if crate::lifecycle::windows::canonical_dos(workspace)? != canonical {
        return Err(denied());
    }
    if !canonical.is_dir() || canonical.starts_with(&home) || home.starts_with(&canonical) {
        return Err(denied());
    }
    let root = workspace.to_str().ok_or_else(denied)?;
    let mut token = Zeroizing::new(Vec::new());
    io::stdin().lock().take(128).read_until(b'\n', &mut token)?;
    if token.pop() != Some(b'\n') {
        return Err(denied());
    }
    if token.last() == Some(&b'\r') {
        token.pop();
    }
    if token.len() != 53
        || !token.starts_with(b"br_enroll_")
        || !token
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-'))
    {
        return Err(denied());
    }
    let token_text = std::str::from_utf8(&token).map_err(|_| denied())?;
    let client = request_client()?;
    let mut seed = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(seed.as_mut())
        .map_err(|_| denied())?;
    let pair = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).map_err(|_| denied())?;
    let mut der = Zeroizing::new(vec![
        0x30, 0x2e, 0x02, 0x01, 0, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]);
    der.extend_from_slice(seed.as_ref());
    let private = Zeroizing::new(pem("PRIVATE KEY", &der));
    let mut public_der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0,
    ];
    public_der.extend_from_slice(pair.public_key().as_ref());
    let public = pem("PUBLIC KEY", &public_der);
    let lock = new_private(&home, directory, ".worker-log-owner.lock")?;
    lock.try_lock().map_err(io::Error::other)?;
    // Keep the newly generated private key recoverable if the one-time HTTP
    // request consumes its grant but the reply or subsequent write fails.
    let mut pending = new_private(&home, directory, "enrollment-pending.pem")?;
    pending.write_all(private.as_bytes())?;
    pending.sync_all()?;
    #[cfg(target_os = "linux")]
    directory.sync_all()?;
    let body = serde_json::to_vec(&Request {
        token: token_text,
        name,
        public_key: &public,
        capabilities: [enrollment_capability(maintenance)],
        create_profile: true,
        profile_name: name,
    })
    .map_err(|_| denied())?;
    let response = client
        .post(format!("{origin}/worker/v1/enroll"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .map_err(|_| {
            io::Error::other("Enrollment transport failed; pending key retained, do not retry")
        })?;
    if response.status() != reqwest::StatusCode::CREATED {
        return Err(io::Error::other(format!(
            "Enrollment HTTP {}; pending key retained, do not retry",
            response.status().as_u16()
        )));
    }
    let mut bytes = Vec::new();
    response.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(denied());
    }
    let response: Response = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if !valid_id(&response.worker_id)
        || !valid_name(&response.name)
        || !valid_name(&response.profile.name)
        || response.connect_path != "/worker/v1/connect"
    {
        return Err(denied());
    }
    let now = utc(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())?;
    let config = serde_json::to_vec(&Config {
        server_url: origin,
        worker_name: &response.name,
        profile_name: &response.profile.name,
        tmux_session: "",
        tmux_created_by_worker: false,
        allowed_roots: [root],
        allow_shell: !maintenance,
        allow_insecure_http: false,
        max_job_ms: 300000,
        updated_at: &now,
    })
    .map_err(|_| denied())?;
    let state = Zeroizing::new(
        serde_json::to_vec(&State {
            private_key: &private,
            public_key: &public,
            worker_id: &response.worker_id,
            name: &response.name,
            server_url: origin,
            enrolled_at: &now,
        })
        .map_err(|_| denied())?,
    );
    let mut state_file = new_private(&home, directory, "state.json")?;
    state_file.write_all(&state)?;
    state_file.sync_all()?;
    let mut config_file = new_private(&home, directory, "config.json")?;
    config_file.write_all(&config)?;
    config_file.sync_all()?;
    drop((state_file, config_file, pending));
    fs::remove_file(home.join("enrollment-pending.pem"))?;
    #[cfg(target_os = "linux")]
    directory.sync_all()?;
    println!(
        "DEV_ENROLLED worker_id={} config_sha256={} public_key_sha256={}",
        response.worker_id,
        fingerprint(&config)?,
        crate::release::sha256(public.as_bytes())
    );
    println!("Owner approval required before startup; no service started.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_wire_and_utc() {
        assert_eq!(utc(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1709251200).unwrap(), "2024-03-01T00:00:00Z");
        assert!(valid_id("11111111-2222-4333-8444-555555555555"));
        assert!(!valid_id("invalid"));
        let data = serde_json::to_value(Request {
            token: "synthetic",
            name: "fixture",
            public_key: "fixture",
            capabilities: ["workspace.exec"],
            create_profile: true,
            profile_name: "fixture",
        })
        .unwrap();
        assert_eq!(data["capabilities"], serde_json::json!(["workspace.exec"]));
        assert_eq!(data["create_profile"], true);
        assert_eq!(enrollment_capability(false), "workspace.exec");
        assert_eq!(enrollment_capability(true), "artifact.collect");
        #[cfg(target_os = "linux")]
        {
            assert!(EnrollmentRole::DevMaintenance.validate_origin("https://127.0.0.1:9443").is_ok());
            assert!(EnrollmentRole::DevMaintenance.validate_origin("https://example.invalid").is_err());
            assert!(EnrollmentRole::OwnerMaintenance.validate_origin("https://example.invalid").is_ok());
            assert!(EnrollmentRole::OwnerMaintenance.validate_origin("http://example.invalid").is_err());
            assert!(EnrollmentRole::OwnerMaintenance.validate_origin("https://example.invalid/path").is_err());
            assert!(EnrollmentRole::OwnerMaintenance.maintenance());
        }
    }
}
