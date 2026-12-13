//! Private personal download channel. Legacy signed public endpoints remain gated.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant,SystemTime};

use axum::{Json,Router};
use axum::extract::{ConnectInfo,Path,State};
use axum::http::{HeaderMap,HeaderValue,StatusCode,header};
use axum::response::{IntoResponse,Response};
use axum::routing::get;
use chrono::{DateTime,Utc};
use tokio::sync::{Mutex,Semaphore};

use crate::auth::enrollment_limiter::EnrollmentLimiter;
use crate::database::runtime::DatabaseRuntime;
use crate::services::{worker_enrollment_http_service,worker_lifecycle_service};
use crate::services::personal_worker_bundle::PersonalWorkerBundle;

#[derive(Clone)]
pub(crate) struct InstallerStatus {
    pub personal:Option<serde_json::Value>,
    pub rust:Option<serde_json::Value>,
}

// Separate owner-managed channel. The script requires an independently reviewed
// manifest pin and a local OS-owner approval; it cannot adopt signed trust.
const RUST_INSTALLER:&str = include_str!("../installers/rust-linux.sh");
const RUST_COMMIT:&str = "aa0392e4d81e2901c1781c63f240da99cd17fcb2";
const RUST_MANIFEST:&str = "64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad";

pub(crate) fn rust_installer_status(origin:&str) -> Option<serde_json::Value> {

    let url=url::Url::parse(origin).ok()?;
    if url.scheme()!="https" || url.host_str().is_none() || !url.username().is_empty()
        || url.password().is_some() || url.path()!="/" || url.query().is_some()
        || url.fragment().is_some() || url.origin().ascii_serialization()!=origin
        || !origin.strip_prefix("https://")?.bytes().all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b)) {
        return None;
    }
    Some(serde_json::json!({"available":true,"origin":origin,"platform":"linux/amd64",
        "channel":"owner-managed","version":"3.0.5","updaterVersion":"0.1.3",
        "commit":RUST_COMMIT,"manifestSha256":RUST_MANIFEST,
        "installerSha256":hex::encode(ring::digest::digest(&ring::digest::SHA256,RUST_INSTALLER.as_bytes()).as_ref())}))
}

struct Distribution {
    database:Arc<DatabaseRuntime>,
    origin:String,
    bundle:Option<Arc<PersonalWorkerBundle>>,
    limiter:Mutex<EnrollmentLimiter>,
    slots:Arc<Semaphore>,
}

/// router
///
/// @description Mount a separate terminal channel; never reuse the signed-public
/// approval flag or accept browser cookies as terminal authorization.
pub(crate) fn router(database:Arc<DatabaseRuntime>,origin:String,bundle:Option<Arc<PersonalWorkerBundle>>) -> Router {

    let state = Arc::new(Distribution {
        database,origin,bundle,
        limiter:Mutex::new(EnrollmentLimiter::new()),slots:Arc::new(Semaphore::new(2)),
    });
    Router::new()
        .route("/worker/owner-managed/install-linux-amd64.sh",get(rust_linux_installer))
        .route("/worker/personal/install-linux.sh",get(linux_installer))
        .route("/worker/personal/install-macos.sh",get(macos_installer))
        .route("/worker/personal/install-windows.ps1",get(windows_installer))
        .route("/worker/personal/manifest",get(manifest))
        .route("/worker/personal/artifact/{commit}/{sha256}/{file}",get(artifact))
        .with_state(state)
}

async fn rust_linux_installer(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>) -> Response {

    installer(state,peer,"rust-linux-amd64").await
}

/// linux_installer
///
/// @description Public script contains no secret; artifact authorization is
/// still required. Never redirect or use the incoming Host header for trust.
async fn linux_installer(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>) -> Response {

    installer(state,peer,"linux").await
}

async fn macos_installer(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>) -> Response {

    installer(state,peer,"macos").await
}

async fn windows_installer(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>) -> Response {

    installer(state,peer,"windows").await
}

/// installer
///
/// @description Apply identical policy and download admission to all scripts.
async fn installer(state:Arc<Distribution>,peer:SocketAddr,platform:&'static str) -> Response {

    if !state.limiter.lock().await.check(peer.ip(),Instant::now()).allowed {
        return failure(StatusCode::TOO_MANY_REQUESTS,"RATE_LIMITED");
    }
    let rust = platform=="rust-linux-amd64";
    let bundle = state.bundle.clone();
    if rust {
        if rust_installer_status(&state.origin).is_none() {
            return failure(StatusCode::SERVICE_UNAVAILABLE,"OWNER_MANAGED_INSTALLER_UNAVAILABLE");
        }
    } else if bundle.is_none() {
        return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE");
    }
    let Some(database) = state.database.connection() else {return failure(StatusCode::SERVICE_UNAVAILABLE,"DATABASE_UNAVAILABLE");};
    {
        let mut connection=database.lock().await;
        if !matches!(worker_enrollment_http_service::personal_enrollment_enabled(&mut connection).await,Ok(true)) {
            return failure(StatusCode::FORBIDDEN,"PERSONAL_ENROLLMENT_DISABLED");
        }
    }
    let Ok(slot)=state.slots.clone().try_acquire_owned() else {return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_DOWNLOAD_BUSY");};
    if rust {
        return (StatusCode::OK,[(header::CONTENT_TYPE,"text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL,"no-store"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],RUST_INSTALLER).into_response();
    }
    let Some(bundle)=bundle else {return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE");};
    let origin=state.origin.clone();
    let result=tokio::task::spawn_blocking(move || {
        let script=match platform {
            "linux"=>bundle.linux_installer(&origin),
            "macos"=>bundle.native_installer(&origin,false),
            "windows"=>bundle.native_installer(&origin,true),
            _=>None,
        };
        (script,slot)
    }).await;
    let Ok((Some(script),_slot))=result else {return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE");};
    let content_type=if platform=="windows" {"text/plain; charset=utf-8"} else {"text/x-shellscript; charset=utf-8"};
    (StatusCode::OK,[(header::CONTENT_TYPE,content_type),
        (header::CACHE_CONTROL,"no-store"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],script).into_response()
}

async fn manifest(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>,headers:HeaderMap) -> Response {

    if let Err(response) = admit(&state,peer,&headers).await { return response; }
    let Some(bundle) = state.bundle.clone() else { return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE"); };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else { return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_DOWNLOAD_BUSY"); };
    let origin = state.origin.clone();
    let result = tokio::task::spawn_blocking(move || (bundle.personal_manifest(&origin),slot)).await;
    let Ok((Some(manifest),slot)) = result else { return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE"); };
    if let Err(response) = authorize(&state,&headers).await { return response; }
    drop(slot);
    (StatusCode::OK,[(header::CACHE_CONTROL,"no-store, private"),(header::VARY,"Authorization")],Json(manifest)).into_response()
}

async fn artifact(State(state):State<Arc<Distribution>>,ConnectInfo(peer):ConnectInfo<SocketAddr>,headers:HeaderMap,
    Path((commit,sha256,file)):Path<(String,String,String)>) -> Response {

    if let Err(response) = admit(&state,peer,&headers).await { return response; }
    let Some(bundle) = state.bundle.clone() else { return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE"); };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else { return failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_DOWNLOAD_BUSY"); };
    let origin = state.origin.clone();
    let name = file.clone();
    let result = tokio::task::spawn_blocking(move || (bundle.read_artifact(&origin,&commit,&sha256,&file),slot)).await;
    let Ok((Some(bytes),slot)) = result else { return failure(StatusCode::NOT_FOUND,"PERSONAL_ARTIFACT_UNAVAILABLE"); };
    if let Err(response) = authorize(&state,&headers).await { return response; }
    let Ok(attachment) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) else {
        return failure(StatusCode::NOT_FOUND,"PERSONAL_ARTIFACT_UNAVAILABLE");
    };
    // Hold the slot while hashing and while the response stream is alive.
    // Small chunks respect transport backpressure; a dropped body drops its slot.
    let stream = futures_util::stream::unfold((axum::body::Bytes::from(bytes),slot),|(mut remaining,slot)| async move {
        if remaining.is_empty() { return None; }
        let chunk = remaining.split_to(remaining.len().min(64*1024));
        Some((Ok::<_,std::convert::Infallible>(chunk),(remaining,slot)))
    });
    let body = axum::body::Body::from_stream(stream);
    (StatusCode::OK,[
        (header::CONTENT_TYPE,HeaderValue::from_static("application/octet-stream")),
        (header::CONTENT_DISPOSITION,attachment),
        (header::CACHE_CONTROL,HeaderValue::from_static("no-store, private")),
        (header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff")),
        (header::VARY,HeaderValue::from_static("Authorization")),
    ],body).into_response()
}

async fn admit(state:&Distribution,peer:SocketAddr,headers:&HeaderMap) -> Result<(),Response> {

    if state.bundle.is_none() || !state.origin.starts_with("https://") {
        return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"PERSONAL_BUNDLE_UNAVAILABLE"));
    }
    if !state.limiter.lock().await.check(peer.ip(),Instant::now()).allowed {
        return Err(failure(StatusCode::TOO_MANY_REQUESTS,"RATE_LIMITED"));
    }
    authorize(state,headers).await
}

async fn authorize(state:&Distribution,headers:&HeaderMap) -> Result<(),Response> {

    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let token = values.next().and_then(|value|value.to_str().ok()).and_then(|value|value.strip_prefix("Bearer "))
        .filter(|_|values.next().is_none()).ok_or_else(||failure(StatusCode::UNAUTHORIZED,"UNAUTHORIZED"))?;
    let Some(database) = state.database.connection() else { return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"DATABASE_UNAVAILABLE")); };
    let mut connection = database.lock().await;
    if !matches!(worker_enrollment_http_service::personal_enrollment_enabled(&mut connection).await,Ok(true)) {
        return Err(failure(StatusCode::FORBIDDEN,"PERSONAL_ENROLLMENT_DISABLED"));
    }
    let now = DateTime::<Utc>::from(SystemTime::now());
    worker_lifecycle_service::authorize_personal_download(&mut connection,token,now).await
        .map_err(|_|failure(StatusCode::UNAUTHORIZED,"UNAUTHORIZED"))
}

fn failure(status:StatusCode,code:&'static str) -> Response {

    (status,[(header::CACHE_CONTROL,"no-store, private")],Json(serde_json::json!({"code":code}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body,to_bytes};
    use axum::http::Request;
    use chrono::TimeDelta;
    use laravel::db::sqlx::{self,Connection,SqliteConnection};
    use ring::digest::{digest,SHA256};
    use std::fs;
    use tower::ServiceExt;
    use crate::services::worker_lifecycle_service::{EnrollmentGrant,EnrollmentType};

    const COMMIT:&str = "702d72bf369e47dfff446fc90a141e0ef2c763da";
    const ORIGIN:&str = "https://fixture.invalid";
    const FILE:&str = "worker_mcp-linux-amd64";
    const FILES:[&str;8] = ["worker_mcp-darwin-amd64","worker_mcp-darwin-arm64","worker_mcp-linux-386",
        "worker_mcp-linux-amd64","worker_mcp-linux-arm64","worker_mcp-linux-armv7",
        "worker_mcp-windows-amd64.exe","worker_mcp-windows-arm64.exe"];

    fn sha(bytes:&[u8]) -> String {

        hex::encode(digest(&SHA256,bytes).as_ref())
    }

    fn fixture_bundle(directory:&std::path::Path) -> (PersonalWorkerBundle,String,String) {

        let mut sums = String::new();
        for file in FILES {
            let bytes = format!("non-executable synthetic artifact {file}");
            fs::write(directory.join(file),&bytes).expect("fixture artifact");
            sums.push_str(&format!("{}  {file}\n",sha(bytes.as_bytes())));
        }
        let metadata = format!("version=2.4.0\ncommit={COMMIT}\n");
        fs::write(directory.join("WORKER_RELEASE"),&metadata).expect("metadata");
        sums.push_str(&format!("{}  WORKER_RELEASE\n",sha(metadata.as_bytes())));
        fs::write(directory.join("SHA256SUMS"),&sums).expect("manifest");
        let manifest_sha=sha(sums.as_bytes());
        let bundle = PersonalWorkerBundle::pinned_personal(directory.to_owned(),COMMIT.to_owned(),manifest_sha.clone()).expect("pinned fixture");
        let artifact_sha=sha(format!("non-executable synthetic artifact {FILE}").as_bytes());
        (bundle,manifest_sha,artifact_sha)
    }

    async fn database() -> SqliteConnection {

        let mut connection=SqliteConnection::connect("sqlite::memory:").await.expect("disposable database");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("schema");
        sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at)
            VALUES ('owner-fixture','owner-fixture','synthetic','user','active','2026-12-06','2026-12-06')")
            .execute(&mut connection).await.expect("synthetic owner");
        connection
    }

    async fn issue(connection:&mut SqliteConnection,mode:EnrollmentType,owner:Option<&str>,now:DateTime<Utc>) -> worker_lifecycle_service::IssuedEnrollment {

        worker_lifecycle_service::issue_token(connection,&EnrollmentGrant {owner_user_id:owner,enrollment_type:mode,ttl_seconds:60},now)
            .await.expect("synthetic enrollment")
    }

    async fn request(router:&Router,path:&str,token:Option<&str>,peer:u8) -> Response {

        let mut builder=Request::builder().uri(path);
        if let Some(token)=token { builder=builder.header(header::AUTHORIZATION,format!("Bearer {token}")); }
        let mut request=builder.body(Body::empty()).expect("request");
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192,0,2,peer],4000))));
        router.clone().oneshot(request).await.expect("route")
    }

    #[tokio::test]
    async fn personal_channel_authorization_integrity_and_revocation() {

        let directory=tempfile::tempdir().expect("disposable bundle");
        let (bundle,manifest_sha,artifact_sha)=fixture_bundle(directory.path());
        let now=DateTime::<Utc>::from(SystemTime::now());
        let mut connection=database().await;
        let admin=issue(&mut connection,EnrollmentType::Legacy,None,now).await;
        let owner=issue(&mut connection,EnrollmentType::Personal,Some("owner-fixture"),now).await;
        let expired=issue(&mut connection,EnrollmentType::Legacy,None,now-TimeDelta::minutes(2)).await;
        let hosted=issue(&mut connection,EnrollmentType::Personal,Some("owner-fixture"),now).await;
        laravel::db::sqlx::query("UPDATE worker_enrollment_tokens SET enrollment_type='hosted' WHERE id=?")
            .bind(&hosted.id).execute(&mut connection).await.expect("historical hosted grant");
        let runtime=Arc::new(DatabaseRuntime::for_tests(connection));
        let route=router(runtime.clone(),ORIGIN.to_owned(),Some(Arc::new(bundle)));
        let manifest_path="/worker/personal/manifest";
        let artifact_path=format!("/worker/personal/artifact/{COMMIT}/{artifact_sha}/{FILE}");
        for token in [None,Some("invalid"),Some(expired.token.as_str()),Some(hosted.token.as_str())] {
            assert_eq!(request(&route,manifest_path,token,10).await.status(),StatusCode::UNAUTHORIZED);
        }
        for token in [admin.token.as_str(),owner.token.as_str()] {
            let response=request(&route,manifest_path,Some(token),10).await;
            assert_eq!(response.status(),StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store, private");
            let bytes=to_bytes(response.into_body(),4096).await.expect("manifest body");
            let manifest:serde_json::Value=serde_json::from_slice(&bytes).expect("manifest JSON");
            assert_eq!(manifest["manifestSha256"],manifest_sha);
            assert_eq!(manifest["distribution"],"PERSONAL_HTTPS_SHA256");
            assert_eq!(manifest["artifacts"].as_array().expect("artifacts").len(),8);
        }
        let response=request(&route,&artifact_path,Some(owner.token.as_str()),10).await;
        assert_eq!(response.status(),StatusCode::OK);
        let bytes=to_bytes(response.into_body(),4096).await.expect("artifact bytes");
        assert_eq!(sha(&bytes),artifact_sha);
        let wrong_hash=format!("/worker/personal/artifact/{COMMIT}/{}/{FILE}","0".repeat(64));
        assert_eq!(request(&route,&wrong_hash,Some(owner.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        let wrong_commit=format!("/worker/personal/artifact/{}/{artifact_sha}/{FILE}","0".repeat(40));
        assert_eq!(request(&route,&wrong_commit,Some(owner.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        let invalid_file=format!("/worker/personal/artifact/{COMMIT}/{artifact_sha}/WORKER_RELEASE");
        assert_eq!(request(&route,&invalid_file,Some(owner.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        {
            let mut connection=runtime.connection().expect("DB").lock().await;
            let used:i64=sqlx::query_scalar("SELECT count(*) FROM worker_enrollment_tokens WHERE used_at IS NOT NULL")
                .fetch_one(&mut *connection).await.expect("token count");
            assert_eq!(used,0,"downloads must not consume enrollment");
            assert!(crate::repositories::worker_enrollment_repository::consume_token(&mut connection,&owner.id,&now.to_rfc3339())
                .await.expect("fixture consume"));
        }
        assert_eq!(request(&route,&artifact_path,Some(owner.token.as_str()),10).await.status(),StatusCode::UNAUTHORIZED);
        let path=directory.path().join(FILE);
        let saved=directory.path().join("saved-fixture");
        fs::rename(&path,&saved).expect("fixture rename");
        std::os::unix::fs::symlink(&saved,&path).expect("fixture symlink");
        assert_eq!(request(&route,&artifact_path,Some(admin.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        fs::remove_file(&path).expect("remove fixture symlink");
        fs::hard_link(&saved,&path).expect("fixture hardlink");
        assert_eq!(request(&route,&artifact_path,Some(admin.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        fs::remove_file(&path).expect("remove fixture hardlink");
        fs::rename(saved,path).expect("restore fixture");
        fs::write(directory.path().join(FILE),"tampered fixture").expect("tamper");
        assert_eq!(request(&route,&artifact_path,Some(admin.token.as_str()),10).await.status(),StatusCode::NOT_FOUND);
        fs::write(directory.path().join("SHA256SUMS"),"tampered manifest").expect("tamper manifest");
        assert_eq!(request(&route,manifest_path,Some(admin.token.as_str()),10).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        {
            let mut connection=runtime.connection().expect("DB").lock().await;
            sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled','false','2026-12-06')")
                .execute(&mut *connection).await.expect("disable policy");
        }
        assert_eq!(request(&route,manifest_path,Some(admin.token.as_str()),10).await.status(),StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rust_script_is_independent_of_legacy_bundle_and_policy_bound() {

        let runtime=Arc::new(DatabaseRuntime::for_tests(database().await));
        let route=router(runtime.clone(),ORIGIN.to_owned(),None);
        let path="/worker/owner-managed/install-linux-amd64.sh";
        let status=rust_installer_status(ORIGIN).expect("HTTPS status");
        assert_eq!(status["platform"],"linux/amd64");
        assert_eq!(status["channel"],"owner-managed");
        assert_eq!(status["version"],"3.0.5");
        assert_eq!(status["updaterVersion"],"0.1.3");
        assert_eq!(status["commit"],RUST_COMMIT);
        assert_eq!(status["manifestSha256"],RUST_MANIFEST);
        let response=request(&route,path,None,20).await;
        assert_eq!(response.status(),StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        assert_eq!(response.headers()[header::X_CONTENT_TYPE_OPTIONS],"nosniff");
        let bytes=to_bytes(response.into_body(),65536).await.expect("Rust installer");
        assert_eq!(&bytes[..],RUST_INSTALLER.as_bytes());
        assert_eq!(status["installerSha256"],sha(&bytes));
        assert!(RUST_INSTALLER.contains(&format!("artifact_commit={RUST_COMMIT}")));
        assert!(RUST_INSTALLER.contains(&format!("manifest_sha={RUST_MANIFEST}")));
        assert!(RUST_INSTALLER.contains("Independently verified manifest SHA-256:"));
        assert!(RUST_INSTALLER.contains("Type the Worker UUID to approve"));
        assert_eq!(request(&route,"/worker/personal/install-linux.sh",None,20).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(request(&route,"/worker/owner-managed/install-windows.ps1",None,20).await.status(),StatusCode::NOT_FOUND);
        for origin in ["http://fixture.invalid","https://user@fixture.invalid","https://fixture.invalid/path","https://fixture.invalid?bad=1"] {
            assert!(rust_installer_status(origin).is_none());
            let invalid=router(runtime.clone(),origin.to_owned(),None);
            assert_eq!(request(&invalid,path,None,21).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        }
        {
            let mut connection=runtime.connection().expect("DB").lock().await;
            sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled','false','2026-12-06')")
                .execute(&mut *connection).await.expect("disable policy");
        }
        assert_eq!(request(&route,path,None,20).await.status(),StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn linux_script_is_pinned_and_separate_from_signed_gate() {

        let directory=tempfile::tempdir().expect("bundle");
        let (bundle,_,artifact_sha)=fixture_bundle(directory.path());
        let runtime=Arc::new(DatabaseRuntime::for_tests(database().await));
        let route=router(runtime.clone(),ORIGIN.to_owned(),Some(Arc::new(bundle)));
        let response=request(&route,"/worker/personal/install-linux.sh",None,13).await;
        assert_eq!(response.status(),StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
        let bytes=to_bytes(response.into_body(),65536).await.expect("installer");
        let script=std::str::from_utf8(&bytes).expect("script UTF8");
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains(&format!("origin='{ORIGIN}'")));
        assert!(script.contains(&format!("commit='{COMMIT}'")));
        assert!(script.contains(&format!("hash_amd64='{artifact_sha}'")));
        assert!(script.contains("sha256sum -c -"));
        assert!(script.contains("--personal-install"));
        assert!(!script.contains("/worker/dist/"));
        {
            let mut connection=runtime.connection().expect("DB").lock().await;
            sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled','false','2026-12-06')")
                .execute(&mut *connection).await.expect("disable");
        }
        assert_eq!(request(&route,"/worker/personal/install-linux.sh",None,13).await.status(),StatusCode::FORBIDDEN);
        let route=router(runtime,ORIGIN.to_owned(),None);
        assert_eq!(request(&route,"/worker/personal/install-linux.sh",None,13).await.status(),StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn native_scripts_are_pinned_and_policy_bound() {

        let directory=tempfile::tempdir().expect("bundle");
        let (bundle,_,_)=fixture_bundle(directory.path());
        let runtime=Arc::new(DatabaseRuntime::for_tests(database().await));
        let route=router(runtime.clone(),ORIGIN.to_owned(),Some(Arc::new(bundle)));
        for (path,platform,marker) in [
            ("/worker/personal/install-macos.sh","worker_mcp-darwin-arm64","launchctl bootstrap"),
            ("/worker/personal/install-windows.ps1","worker_mcp-windows-arm64.exe","Register-ScheduledTask"),
        ] {
            let response=request(&route,path,None,14).await;
            assert_eq!(response.status(),StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL],"no-store");
            let bytes=to_bytes(response.into_body(),65536).await.expect("installer");
            let script=std::str::from_utf8(&bytes).expect("script UTF8");
            assert!(script.contains(&format!("origin='{ORIGIN}'")));
            assert!(script.contains(&format!("commit='{COMMIT}'")));
            assert!(script.contains(&sha(format!("non-executable synthetic artifact {platform}").as_bytes())));
            assert!(script.contains(marker));
            assert!(script.contains("--personal-install --no-start"));
            assert!(script.contains("personal-stage --version"));
            assert!(script.contains("personal-artifact-sha256"));
            assert!(script.contains("personal-recovery"));
            assert!(script.contains("connection test"));
            assert!(!script.contains("/worker/dist/"));
        }
        {
            let mut connection=runtime.connection().expect("DB").lock().await;
            sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('workers.personal_enrollment.enabled','false','2026-12-06')")
                .execute(&mut *connection).await.expect("disable");
        }
        for path in ["/worker/personal/install-macos.sh","/worker/personal/install-windows.ps1"] {
            assert_eq!(request(&route,path,None,14).await.status(),StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn channel_is_disabled_and_rate_limit_is_bounded() {

        let directory=tempfile::tempdir().expect("bundle");
        let (bundle,_,_)=fixture_bundle(directory.path());
        let runtime=Arc::new(DatabaseRuntime::for_tests(database().await));
        let route=router(runtime.clone(),ORIGIN.to_owned(),None);
        assert_eq!(request(&route,"/worker/personal/manifest",None,11).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        let route=router(runtime.clone(),"http://127.0.0.1".to_owned(),Some(Arc::new(bundle)));
        assert_eq!(request(&route,"/worker/personal/manifest",None,11).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        let (bundle,_,_)=fixture_bundle(directory.path());
        let route=router(runtime,ORIGIN.to_owned(),Some(Arc::new(bundle)));
        for _ in 0..crate::auth::enrollment_limiter::REQUESTS_PER_WINDOW {
            assert_eq!(request(&route,"/worker/personal/manifest",None,11).await.status(),StatusCode::UNAUTHORIZED);
        }
        assert_eq!(request(&route,"/worker/personal/manifest",None,11).await.status(),StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(request(&route,"/worker/personal/manifest",None,12).await.status(),StatusCode::UNAUTHORIZED);
    }
}
