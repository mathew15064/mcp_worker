//! Gateway executable entrypoints: explicit production ENV or isolated HTTPS development.
//! Both modes use the same canonical router and database ownership rules.
use std::io;
use std::net::{IpAddr,SocketAddr};
use std::os::unix::fs::{MetadataExt,PermissionsExt};
use std::path::{Path,PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool,Ordering};
use std::time::{Duration,SystemTime};

use axum::body::Body;
use axum::extract::{Request,State};
use axum::http::{Method,StatusCode,header,HeaderValue};
use axum::middleware::{self,Next};
use axum::response::{IntoResponse,Response};
use axum::serve::{Listener,ListenerExt};
use chrono::{DateTime,Utc};
use serde::Deserialize;
use tokio::net::{TcpListener,TcpStream};
use tokio_rustls::{TlsAcceptor,rustls,server::TlsStream};
use zeroize::{Zeroize,Zeroizing};

use crate::auth::{admin_identity_service::AdminIdentity,memory_session_store::MemorySessionStore,passkey_bindings::PasskeyBindings,session_security::SessionSigner};
use crate::database::runtime::DatabaseRuntime;
use crate::oauth_consent_controller::{FixtureConsentEndpoint,signed_session_cookie};
use crate::services::{ui_state_service,admin_settings_service};
use crate::services::personal_worker_bundle::PersonalWorkerBundle;
use crate::repositories::settings_repository;
use crate::worker_controller::WorkerEndpoint;

const MAX_CONFIG_BYTES:u64 = 64*1024;
const MAX_ASSET_BYTES:u64 = 32*1024*1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevConfig {
    port:u16,
    admin_username:String,
    admin_password:String,
    session_secret:String,
    application_key:Option<String>,
    #[serde(default)]
    passkeys_enabled:bool,
    #[serde(default)]
    pair_trial:Option<DevPairTrial>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevPairTrial {
    port:u16,
    approval_sha256:String,
    owner_user_id:Option<String>,
    #[serde(default)]
    mcp_client_id:Option<String>,
    #[serde(default)]
    signed_acceptance_sha256:Option<String>,
}

struct BrowserDocuments {
    passkeys:Arc<crate::passkey_controller::PasskeyEndpoint>,
    shared:Arc<FixtureConsentEndpoint>,
    worker:Arc<WorkerEndpoint>,
    admin:AdminIdentity,
    public_dir:PathBuf,
    policy_slots:tokio::sync::Semaphore,
    personal_installer:crate::personal_worker_distribution::InstallerStatus,
    stopping:AtomicBool,
    local_http_cookie:bool,
    trusted_proxy:Option<IpAddr>,
}

pub struct DevTlsListener {
    listener:TcpListener,
    acceptor:TlsAcceptor,
}

impl DevTlsListener {

    pub fn new(listener:TcpListener,acceptor:TlsAcceptor) -> Self {

        Self {listener,acceptor}
    }
}

impl Listener for DevTlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io,Self::Addr) {

        loop {
            let Ok((stream,address)) = self.listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(3),self.acceptor.accept(stream)).await {
                return (stream,address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {

        self.listener.local_addr()
    }
}

/// run
///
/// @description Explicit loopback-only HTTPS development mode.
/// The directory is caller-owned disposable data; no real secrets or DB mounts.
#[tokio::main]
pub async fn run(directory:PathBuf) -> ExitCode {

    match serve(&directory).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Development gateway: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(directory:&Path) -> Result<(),&'static str> {

    let now = DateTime::<Utc>::from(SystemTime::now()).to_rfc3339();
    let database = DatabaseRuntime::open_owned_dev(directory,&now).await
        .map_err(|_| "database startup or exclusive ownership refused")?;
    let config_bytes = Zeroizing::new(read_local_file(directory,"config.json",MAX_CONFIG_BYTES,true)
        .ok_or("missing or invalid private config")?);
    let config:DevConfig = serde_json::from_slice(&config_bytes).map_err(|_| "invalid config")?;
    if config.session_secret.len()<32 {
        return Err("session secret must contain at least 32 bytes");
    }
    laravel_core::tls::install_crypto_provider();
    let cert = rustls::pki_types::CertificateDer::from(read_local_file(directory,"tls-cert.der",MAX_CONFIG_BYTES,false)
        .ok_or("missing certificate")?);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(read_local_file(directory,"tls-key.der",MAX_CONFIG_BYTES,true)
        .ok_or("missing private TLS key")?);
    let tls = rustls::ServerConfig::builder().with_no_client_auth()
        .with_single_cert(vec![cert],key.into()).map_err(|_| "invalid TLS certificate/key")?;
    let listener = TcpListener::bind(("127.0.0.1",config.port)).await.map_err(|_| "loopback bind failed")?;
    let address = listener.local_addr().map_err(|_| "listener address unavailable")?;
    let origin = format!("https://{address}");
    run_gateway(database,config,listener,GatewaySettings {
        tls:Some(tls),origin,public_dir:directory.join("public"),dev_directory:Some(directory),
        local_http_cookie:false,max_sessions:None,login_policy:None,trusted_proxy:None,personal_bundle:None,
        cluster:None,
    }).await
}

/// healthcheck
///
/// @description A bounded local HTTP probe without a Node runtime or external service.
pub fn healthcheck() -> bool {

    probe_runtime("/healthz")
}

/// readycheck
/// @description Probe actual readiness rather than liveness for installer startup.
pub fn readycheck() -> bool {

    probe_runtime("/readyz")
}

fn probe_runtime(path:&str) -> bool {

    use std::io::{BufRead,BufReader,Write};
    let Ok(port) = std::env::var("PORT").unwrap_or_else(|_| "80".to_owned()).parse::<u16>() else {
        return false;
    };
    let address = SocketAddr::from(([127,0,0,1],port));
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&address,Duration::from_secs(2)) else {
        return false;
    };
    if stream.set_read_timeout(Some(Duration::from_secs(2))).is_err()
        || stream.set_write_timeout(Some(Duration::from_secs(2))).is_err()
        || write!(stream,"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
    let Ok(bytes) = reader.fill_buf() else { return false; };
    bytes.starts_with(b"HTTP/1.1 200 ")
}

/// initialize_production
/// @description Explicit fresh-volume initialization; serve never creates a database.
#[tokio::main]
pub async fn initialize_production() -> ExitCode {

    let Ok(mut config) = crate::production_config::read() else {
        eprintln!("Fresh SQLite initialization refused: invalid production configuration");
        return ExitCode::FAILURE;
    };
    let now = DateTime::<Utc>::from(SystemTime::now()).to_rfc3339_opts(chrono::SecondsFormat::Millis,true);
    let result = DatabaseRuntime::initialize_fresh_production(&config.directory,&config.admin_username,&config.admin_password,&now).await;
    config.admin_password.zeroize();
    config.session_secret.zeroize();
    config.application_key.zeroize();
    if result.is_err() {
        eprintln!("Fresh SQLite initialization refused; existing files preserved");
        return ExitCode::FAILURE;
    }
    println!("Fresh SQLite initialized.");
    ExitCode::SUCCESS
}

/// run_production
///
/// @description Explicit ENV-configured HTTP backend behind the owner's TLS terminator.
#[tokio::main]
pub async fn run_production() -> ExitCode {

    match serve_production().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Production gateway: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve_production() -> Result<(),&'static str> {

    let config = crate::production_config::read()?;
    let public_dir = PathBuf::from("/app/public");
    if !asset_response(&public_dir,"ui/index.html",true,true).await.status().is_success() {
        return Err("required React assets unavailable");
    }
    laravel_core::tls::install_crypto_provider();
    let listener = TcpListener::bind(config.address).await.map_err(|_| "production bind failed")?;
    let now = DateTime::<Utc>::from(SystemTime::now()).to_rfc3339();
    let database = match &config.cluster {
        Some(_) => DatabaseRuntime::open_shared_production(&config.directory,&now).await
            .map_err(|_| "database startup or cluster lease refused")?,
        None => DatabaseRuntime::open_owned_production(&config.directory,&now).await
            .map_err(|_| "database startup or exclusive ownership refused")?,
    };
    {
        let mut connection = database.connection().ok_or("database unavailable")?.lock().await;
        admin_settings_service::seed_production_mcp_defaults(&mut connection,&config.mcp_defaults,DateTime::<Utc>::from(SystemTime::now())).await
            .map_err(|_| "invalid persisted MCP origin or settings startup refused")?;
    }
    let gateway_config = DevConfig {
        port:config.address.port(),
        admin_username:config.admin_username,
        admin_password:config.admin_password,
        session_secret:config.session_secret,
        application_key:Some(config.application_key),
        passkeys_enabled:config.passkeys_enabled,
        pair_trial:None,
    };
    run_gateway(database,gateway_config,listener,GatewaySettings {
        tls:None,origin:config.origin,public_dir,dev_directory:None,
        local_http_cookie:config.local_http_cookie,max_sessions:config.max_sessions,
        login_policy:Some((config.login_limit,Duration::from_millis(config.login_window_ms))),
        trusted_proxy:config.trusted_proxy,personal_bundle:config.personal_bundle,
        cluster:config.cluster,
    }).await
}

struct GatewaySettings<'a> {
    tls:Option<rustls::ServerConfig>,
    origin:String,
    public_dir:PathBuf,
    dev_directory:Option<&'a Path>,
    local_http_cookie:bool,
    max_sessions:Option<usize>,
    login_policy:Option<(u32,Duration)>,
    trusted_proxy:Option<IpAddr>,
    personal_bundle:Option<PersonalWorkerBundle>,
    cluster:Option<Arc<crate::services::cluster_service::ClusterConfig>>,
}

async fn run_gateway(database:DatabaseRuntime,mut config:DevConfig,listener:TcpListener,
    settings:GatewaySettings<'_>) -> Result<(),&'static str> {

    let GatewaySettings {tls,origin,public_dir,dev_directory,local_http_cookie,max_sessions,
        login_policy,trusted_proxy,personal_bundle,cluster}=settings;

    let signer = SessionSigner::new(&config.session_secret).map_err(|_| "invalid session configuration")?;
    let bindings = PasskeyBindings::new(&config.session_secret).map_err(|_| "invalid identity configuration")?;
    let admin = AdminIdentity::new(&config.admin_username,&config.admin_password,&bindings)
        .map_err(|_| "invalid administrator configuration")?;
    config.admin_password.zeroize();
    config.session_secret.zeroize();
    if let Some(application_key) = config.application_key.as_deref() {
        crate::services::application_key_service::read_key(Some(application_key),None)
            .map_err(|_| "invalid application key")?;
    }

    let worker = WorkerEndpoint::new_with_cluster(database,config.application_key.clone(),cluster).await.ok_or("Worker startup refused")?;
    // Optional, explicitly provisioned one-shot maintenance listener. It
    // is never mounted on the canonical router or enabled in production.
    let pair_listener = if let Some(pair)=config.pair_trial.take() {
        let directory=dev_directory.ok_or("pair trial requires DEV directory")?;
        let tls=tls.as_ref().ok_or("pair trial requires DEV TLS")?.clone();
        if pair.port==0 || pair.approval_sha256.len()!=64
            || !pair.approval_sha256.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || pair.owner_user_id.as_ref().is_some_and(|owner|owner.is_empty() || owner.len()>128) {
            return Err("invalid local pair trial configuration");
        }
        let listener=TcpListener::bind(("127.0.0.1",pair.port)).await.map_err(|_|"pair trial bind failed")?;
        let approval=directory.join("pair-approval.json");
        let admission=if let Some(client)=pair.mcp_client_id.as_ref() {
            Some(worker.provision_mcp_pair(pair.owner_user_id.clone(),client.clone(),approval.clone(),
                pair.approval_sha256.clone(),pair.signed_acceptance_sha256.clone()).await.map_err(|_|"MCP pair provisioning refused")?)
        } else {None};
        let signed_approval=if let Some(pin)=pair.signed_acceptance_sha256.as_ref() {
            if admission.is_none() || pin.len()!=64 || !pin.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err("invalid signed acceptance provisioning");
            }
            Some((directory.join("pair-acceptance.json"),pin.clone()))
        } else {None};
        Some((listener,tls,approval,pair,admission,signed_approval))
    } else { None };
    let mut context = FixtureConsentEndpoint::with_worker(&worker,MemorySessionStore::new(max_sessions),signer,origin.clone(),300);
    context.application_key = config.application_key.clone().map(Zeroizing::new);
    let shared = Arc::new(context);
    let router = crate::gateway_router::canonical_gateway_router(shared.clone(),admin.clone(),worker.clone(),config.application_key,login_policy)
        .ok_or("canonical gateway composition refused")?;
    let personal_bundle = personal_bundle.map(Arc::new);
    let personal_installer = crate::personal_worker_distribution::InstallerStatus {
        personal:personal_bundle.as_ref().and_then(|bundle|bundle.personal_installer_status(&origin)),
        rust:crate::personal_worker_distribution::rust_installer_status(&origin),
    };
    let router = router.merge(crate::personal_worker_distribution::router(shared.database.clone(),origin.clone(),personal_bundle));
    let passkeys=Arc::new(crate::passkey_controller::PasskeyEndpoint::new(shared.clone(),admin.clone(),bindings,config.passkeys_enabled).ok_or("invalid passkey configuration")?);
    let documents = Arc::new(BrowserDocuments {passkeys:passkeys.clone(),shared,worker:worker.clone(),admin,public_dir,policy_slots:tokio::sync::Semaphore::new(8),personal_installer,stopping:AtomicBool::new(false),local_http_cookie,trusted_proxy});
    let router = router
        .merge(crate::passkey_controller::router(passkeys))
        .layer(middleware::from_fn_with_state(documents.clone(),browser_document))
        .layer(middleware::from_fn_with_state(documents.clone(),runtime_boundary));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "shutdown signal unavailable")?;
    let (shutdown_tx,shutdown_rx) = tokio::sync::oneshot::channel();
    let mut server = tokio::spawn(async move {
        if let Some(tls) = tls {
            let listener = DevTlsListener::new(listener,TlsAcceptor::from(Arc::new(tls)));
            axum::serve(listener.tap_io(|_| {}),router.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async { let _ = shutdown_rx.await; }).await
        } else {
            axum::serve(listener,router.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async { let _ = shutdown_rx.await; }).await
        }
    });
    let pair_task=pair_listener.map(|(listener,tls,approval,pair,admission,signed_approval)| {
        let worker=worker.clone();
        tokio::spawn(async move {
            let scope=pair.owner_user_id.as_deref().map_or(
                crate::repositories::worker_repository::WorkerScope::Admin,
                crate::repositories::worker_repository::WorkerScope::Owner);
            println!("DEV_PAIR_LISTENING https://127.0.0.1:{}",pair.port);
            match worker.serve_pair_trial_with_admission(listener,tls,scope,crate::services::worker_execution_service::PinnedApproval {path:&approval,sha256:&pair.approval_sha256},admission,signed_approval).await {
                Ok(())=>println!("DEV_PAIR_RECONNECT_OBSERVED"),
                Err(_)=>eprintln!("DEV_PAIR_REFUSED_OR_EXPIRED"),
            }
        })
    });
    if dev_directory.is_some() {
        println!("Development gateway listening on {origin}; readiness remains fail-closed until conversion acceptance");
    } else {
        println!("Production gateway listening; runtime readiness available at /readyz");
    }
    tokio::select! {
        result = &mut server => {
            if let Some(task)=pair_task.as_ref() { task.abort(); }
            let _ = worker.shutdown().await;
            result.map_err(|_| "listener task failed")?.map_err(|_| "listener failed")?;
            return Err("listener stopped unexpectedly");
        }
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    if let Some(task)=pair_task { task.abort(); let _=task.await; }
    documents.stopping.store(true,Ordering::Release);
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(10),worker.shutdown()).await
        .map_err(|_| "Worker shutdown timed out")?.map_err(|_| "presence repair incomplete")?;
    if !worker.wait_for_socket_drain().await {
        return Err("Worker socket drain incomplete");
    }
    tokio::time::timeout(Duration::from_secs(10),server).await
        .map_err(|_| "listener shutdown timed out")?.map_err(|_| "listener task failed")?
        .map_err(|_| "listener shutdown failed")?;

    Ok(())
}

/// runtime_boundary
///
/// @description Reject admission during shutdown. Keep secure cookies except for
/// explicit local HTTP mode; forwarded headers never decide cookie security.
async fn runtime_boundary(State(documents):State<Arc<BrowserDocuments>>,mut request:Request,next:Next) -> Response {

    if documents.stopping.load(Ordering::Acquire) {
        return unavailable("GATEWAY_STOPPING");
    }
    if let Some(proxy) = documents.trusted_proxy {
        let peer = request.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>().map(|info| info.0);
        if let Some(peer) = peer.filter(|peer| peer.ip()==proxy) {
            let mut forwarded = request.headers().get_all("x-forwarded-for").iter();
            let address = forwarded.next().and_then(|value| value.to_str().ok()).and_then(|value| value.trim().parse::<IpAddr>().ok());
            if let Some(address) = address.filter(|_| forwarded.next().is_none()) {
                request.extensions_mut().insert(axum::extract::ConnectInfo(SocketAddr::new(address,peer.port())));
            }
        }
    }
    let mut response = next.run(request).await;
    if documents.local_http_cookie {
        let cookies:Vec<HeaderValue> = response.headers().get_all(header::SET_COOKIE).iter().cloned().collect();
        if !cookies.is_empty() {
            response.headers_mut().remove(header::SET_COOKIE);
            for cookie in cookies {
                let value = cookie.to_str().ok().filter(|value| value.starts_with("mcp_worker.sid="))
                    .and_then(|value| HeaderValue::from_str(&value.replace("; Secure;",";")).ok())
                    .unwrap_or(cookie);
                response.headers_mut().append(header::SET_COOKIE,value);
            }
        }
    }
    response
}

/// browser_document
///
/// @description Mirror the Node browser-only entrypoint. Never intercept POST,
/// JSON API requests or OAuth/MCP protocol traffic. Use current DB identity,
/// not cookie contents alone; do not consume one-time UI secrets.
async fn browser_document(State(documents):State<Arc<BrowserDocuments>>,mut request:Request,next:Next) -> Response {

    if let Err(response)=crate::passkey_controller::revalidate_session(&documents.passkeys,request.headers()).await {return response;}
    request.extensions_mut().insert(documents.personal_installer.clone());
    let path = request.uri().path();
    // Settings must affect the running application, not only its UI.
    if matches!(path,"/mcp"|"/oauth/register"|"/oauth/authorize"|"/oauth/token"|"/oauth/revoke"
        |"/.well-known/oauth-protected-resource"|"/.well-known/oauth-protected-resource/mcp"
        |"/.well-known/oauth-authorization-server") {
        let Ok(_slot) = documents.policy_slots.try_acquire() else {
            return unavailable("MCP_BUSY");
        };
        let Some(database) = documents.shared.database.connection() else { return unavailable("DATABASE_UNAVAILABLE"); };
        let mut connection = database.lock().await;
        match settings_repository::get(&mut connection,"mcp.enabled").await {
            Ok(None) => {}
            Ok(Some(value)) if matches!(value.as_str(),"true"|"1") => {}
            Ok(Some(_)) => {
                let body = if path=="/mcp" {
                    serde_json::json!({"error":"MCP disabled","code":"MCP_DISABLED","message":"MCP disabled"})
                } else {
                    serde_json::json!({"error":"temporarily_unavailable","error_description":"MCP is disabled.","code":"MCP_DISABLED"})
                };
                return (StatusCode::SERVICE_UNAVAILABLE,[(header::CACHE_CONTROL,"no-store")],axum::Json(body)).into_response();
            }
            Err(_) => return unavailable("DATABASE_UNAVAILABLE"),
        }
    }
    let head = request.method()==Method::HEAD;
    if (head || request.method()==Method::GET) && let Some(asset) = path.strip_prefix("/assets/") {
        let decoded = percent_encoding::percent_decode_str(asset).decode_utf8();
        let Ok(decoded) = decoded else { return crate::worker_distribution_gate::not_found(); };
        return asset_response(&documents.public_dir,&decoded,head,false).await;
    }
    let html = request.headers().get(header::ACCEPT).and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("text/html"));
    let required_role = if path=="/admin" || path.starts_with("/admin/") {
        Some("admin")
    } else if path=="/account" || path.starts_with("/account/") {
        Some("user")
    } else {
        None
    };
    let public_page = matches!(path,"/login"|"/register"|"/registration-pending"|"/oauth/authorize");
    let legacy=crate::legacy_auth_html::requested(&documents.shared.database,request.headers());
    let legacy_page=legacy && !html && crate::legacy_auth_html::legacy_page_path(path);
    let legacy_redirect=legacy && !html && matches!(path,"/account/profile"|"/admin/settings"|"/admin/telegram");
    if request.method()==Method::POST && crate::legacy_auth_html::found_redirect(path) {
        let mut response=next.run(request).await;
        if response.status()==StatusCode::SEE_OTHER && response.headers().contains_key(header::LOCATION) {
            *response.status_mut()=StatusCode::FOUND;
        }
        return response;
    }
    if request.method()!=Method::GET || !(legacy_page || legacy_redirect || (html && (public_page || required_role.is_some()))) {
        return next.run(request).await;
    }
    if let Some(role) = required_role {
        let mut sessions = documents.shared.sessions.lock().await;
        let cookie = signed_session_cookie(request.headers());
        let session_id = cookie.as_deref().and_then(|cookie| documents.shared.signer.verify(cookie).ok());
        let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        let mut allowed = false;
        if let Some(session_id) = session_id && let Some(payload) = sessions.get(session_id,now) {
            let Some(database) = documents.shared.database.connection() else { return unavailable("DATABASE_UNAVAILABLE"); };
            let mut connection = database.lock().await;
            let identity = ui_state_service::current_identity(&mut connection,&payload,Some(&documents.admin)).await;
            let Ok(identity) = identity else { return unavailable("DATABASE_UNAVAILABLE"); };
            let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
            allowed = identity.is_some_and(|identity| identity.role==role) && sessions.get(session_id,now).is_some();
        }
        if !allowed {
            let target = request.uri().path_and_query().map(|path| path.as_str()).unwrap_or(path);
            let query = url::form_urlencoded::Serializer::new(String::new()).append_pair("returnTo",target).finish();
            let mut response = (StatusCode::FOUND,[(header::CACHE_CONTROL,"no-store")]).into_response();
            if let Ok(location) = HeaderValue::from_str(&format!("/login?{query}")) {
                response.headers_mut().insert(header::LOCATION,location);
                return response;
            }
            return unavailable("UI_REDIRECT_UNAVAILABLE");
        }
    }
    if legacy_page {
        let view=request.uri().path_and_query().map(|value|value.as_str()).unwrap_or(path);
        return crate::browser_auth_controller::legacy_page(documents.shared.clone(),documents.admin.clone(),documents.worker.clone(),
            request.headers(),view).await;
    }
    if legacy_redirect {return next.run(request).await;}
    asset_response(&documents.public_dir,"ui/index.html",false,true).await
}

async fn asset_response(public_dir:&Path,relative:&str,head:bool,document:bool) -> Response {

    let path = public_dir.join(relative);
    let valid_relative = !relative.is_empty() && !relative.contains('\\') && !relative.chars().any(char::is_control)
        && Path::new(relative).components().all(|part| matches!(part,std::path::Component::Normal(_)));
    let valid_file = valid_relative && path.canonicalize().ok().as_ref()==Some(&path)
        && public_dir.canonicalize().ok().as_deref()==Some(public_dir);
    if !valid_file {
        return if document { unavailable("UI_ASSETS_UNAVAILABLE") } else { crate::worker_distribution_gate::not_found() };
    }
    let Ok(metadata) = std::fs::symlink_metadata(&path) else { return crate::worker_distribution_gate::not_found(); };
    if !metadata.is_file() || metadata.nlink()!=1 || metadata.len()>MAX_ASSET_BYTES {
        return crate::worker_distribution_gate::not_found();
    }
    let content_type = match path.extension().and_then(|value| value.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js"|"mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json"|"map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "webp" => "image/webp",
        "jpg"|"jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    };
    let body = if head {
        Body::empty()
    } else {
        let Ok(bytes) = tokio::fs::read(&path).await else { return unavailable("UI_ASSETS_UNAVAILABLE"); };
        if bytes.len() as u64!=metadata.len() {
            return unavailable("UI_ASSETS_UNAVAILABLE");
        }
        Body::from(bytes)
    };
    let mut response = Response::new(body);
    response.headers_mut().insert(header::CONTENT_TYPE,HeaderValue::from_static(content_type));
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static(if document {"no-store"} else {"public, max-age=3600"}));
    response.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff"));
    if let Ok(length) = HeaderValue::from_str(&metadata.len().to_string()) {
        response.headers_mut().insert(header::CONTENT_LENGTH,length);
    }

    response
}

fn read_local_file(directory:&Path,name:&str,max_bytes:u64,private:bool) -> Option<Vec<u8>> {

    let path = directory.join(name);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.nlink()!=1 || metadata.len()>max_bytes
        || (private && metadata.permissions().mode()&0o077!=0) {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() as u64!=metadata.len() {
        return None;
    }

    Some(bytes)
}

fn unavailable(code:&'static str) -> Response {

    (StatusCode::SERVICE_UNAVAILABLE,[(header::CACHE_CONTROL,"no-store")],
        axum::Json(serde_json::json!({"code":code,"error":"Development application unavailable"}))).into_response()
}
