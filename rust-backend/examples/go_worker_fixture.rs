// Explicit disposable integration harness. Run only in the network-none
// development container with the exact baseline Go binary in target/.
#[path = "../tests/fixtures/mcp_response.rs"]
mod mcp_response;

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::serve::{Listener, ListenerExt};
use chrono::{DateTime, Utc};
use laravel::db::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, rustls, server::TlsStream};

use app::database::{connection::{self, DatabaseState}, runtime::DatabaseRuntime};
use app::auth::{admin_identity_service::AdminIdentity, memory_session_store::MemorySessionStore, passkey_bindings::PasskeyBindings, session_security::SessionSigner};
use app::oauth_consent_controller::FixtureConsentEndpoint;
use app::auth::{oauth_resource_service,password_service};
use app::repositories::mcp_oauth_repository::{self,NewClient};
use app::repositories::worker_repository::WorkerScope;
use app::services::worker_connection_broker::{JobOutcome, JobRequest};
use app::services::worker_stream_service::{StreamCommand, StreamEvent, StreamRequest};
use app::worker_controller::WorkerEndpoint;

struct FixtureTlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listener for FixtureTlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {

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

struct DisposableChild(Child);

impl Drop for DisposableChild {

    fn drop(&mut self) {

        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl(directory: &Path, args: &[&str]) {

    let status = Command::new("openssl").current_dir(directory)
        .args(args).stdout(Stdio::null()).stderr(Stdio::null())
        .status().expect("run fixture openssl");
    assert!(status.success(),"fixture certificate/key generation failed");
}

fn private_json(path: &Path, value: Value) {

    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(path).expect("create private fixture file");
    let bytes = serde_json::to_vec(&value).expect("encode fixture");
    file.write_all(&bytes).expect("write private fixture");
}

#[tokio::main]
async fn main() {

    let coding_tools = std::env::args().any(|argument| argument=="--coding-tools");
    let binary = std::env::current_dir().expect("working directory").join("target/go-worker-fixture");
    assert!(binary.is_file(),"build the exact baseline Go fixture first");
    let directory = tempfile::tempdir().expect("disposable identity directory");
    let root = directory.path();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).expect("fixture workspace");

    openssl(root,&["req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca-key.pem","-out","ca-cert.pem","-days","1","-subj","/CN=Disposable fixture CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(root,&["req","-new","-newkey","rsa:2048","-nodes","-keyout","tls-key.pem","-out","tls.csr","-subj","/CN=127.0.0.1"]);
    std::fs::write(root.join("tls.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").expect("fixture certificate extensions");
    openssl(root,&["x509","-req","-in","tls.csr","-CA","ca-cert.pem","-CAkey","ca-key.pem","-CAcreateserial","-out","tls-cert.pem","-days","1","-extfile","tls.ext"]);
    openssl(root,&["x509","-in","tls-cert.pem","-outform","DER","-out","tls-cert.der"]);
    openssl(root,&["pkcs8","-topk8","-nocrypt","-in","tls-key.pem","-outform","DER","-out","tls-key.der"]);
    openssl(root,&["genpkey","-algorithm","ED25519","-out","worker-key.pem"]);
    openssl(root,&["pkey","-in","worker-key.pem","-pubout","-out","worker-public.pem"]);

    laravel_core::tls::install_crypto_provider();
    let cert = rustls::pki_types::CertificateDer::from(std::fs::read(root.join("tls-cert.der")).expect("fixture certificate"));
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(std::fs::read(root.join("tls-key.der")).expect("fixture TLS key"));
    let tls = rustls::ServerConfig::builder().with_no_client_auth()
        .with_single_cert(vec![cert],key.into()).expect("fixture TLS configuration");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind isolated listener");
    let address = listener.local_addr().expect("fixture address");
    let url = format!("https://{address}");

    let public_key = std::fs::read_to_string(root.join("worker-public.pem")).expect("fixture public key");
    let private_key = std::fs::read_to_string(root.join("worker-key.pem")).expect("fixture private key");
    let database_directory = root.join("database");
    std::fs::create_dir(&database_directory).expect("create disposable database directory");
    std::fs::set_permissions(&database_directory,std::fs::Permissions::from_mode(0o700)).expect("private database directory");
    let database_directory = database_directory.canonicalize().expect("canonical fixture directory");
    let now = DateTime::<Utc>::from(SystemTime::now());
    let applied_at = now.to_rfc3339();
    let options = SqliteConnectOptions::new().filename(database_directory.join("mcp_worker.sqlite")).create_if_missing(true);
    SqliteConnection::connect_with(&options).await.expect("create new disposable database").close().await.expect("close empty database");
    let DatabaseState::Ready(mut connection) = connection::open_existing_fixture(&database_directory,&applied_at).await.expect("activate file database") else {
        panic!("disposable database must activate");
    };
    let password_hash = password_service::hash_new_password("synthetic-owner-password").await.expect("fixture password hash");
    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,principal_id,created_at,updated_at) VALUES ('owner-fixture','fixture',?,'user','active','principal:user:owner-fixture','2026-12-04','2026-12-04')")
        .bind(password_hash).execute(&mut connection).await.expect("seed fixture owner");

    // Keep the pre-startup stale presence check on a separate synthetic
    // identity, never on the Worker that will enroll through HTTPS.
    let foreign_password = password_service::hash_new_password("synthetic-foreign-password").await.expect("foreign password hash");
    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,principal_id,created_at,updated_at) VALUES ('foreign-fixture','foreign',?,'user','active','principal:user:foreign-fixture','2026-12-04','2026-12-04')")
        .bind(foreign_password).execute(&mut connection).await.expect("seed foreign fixture");
    let signature_fixture:Value = serde_json::from_str(include_str!("../tests/fixtures/worker-connect.json")).expect("synthetic public key");
    let stale_id = "33333333-3333-4333-8333-333333333333";
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at) VALUES (?,'Stale fixture',?,'[]','foreign-fixture','personal',?,?)")
        .bind(stale_id).bind(signature_fixture["public_key"].as_str().expect("fixture public key"))
        .bind(&applied_at).bind(&applied_at).execute(&mut connection).await.expect("seed stale foreign fixture");

    seed_fixture_client(&mut connection,&url,now).await;
    sqlx::query("UPDATE workers SET status='online',last_seen_at=? WHERE id=?")
        .bind(&applied_at).bind(stale_id).execute(&mut connection).await.expect("simulate stale presence");
    connection.close().await.expect("close previous fixture connection");
    let DatabaseState::Ready(connection) = connection::open_existing_fixture(&database_directory,&applied_at).await.expect("reopen activated file") else {
        panic!("activated database must reopen");
    };
    // Only this harness owns the newly created temporary database. Do not
    // promote arbitrary FixtureReady or environment-supplied paths.
    let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("exclusive fixture startup");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let presence:(String,Option<String>) = sqlx::query_as("SELECT status,last_seen_at FROM workers WHERE id=?")
        .bind(stale_id).fetch_one(&mut *connection).await.expect("recovered worker row");
    assert_eq!(presence,("offline".to_owned(),Some(applied_at.clone())),"startup reconciles presence without inventing heartbeat");
    let journal:String = sqlx::query_scalar("PRAGMA journal_mode").fetch_one(&mut *connection).await.expect("journal mode");
    let foreign_keys:i64 = sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&mut *connection).await.expect("foreign keys");
    assert_eq!((journal.as_str(),foreign_keys),("wal",1));
    drop(connection);
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(&context,MemorySessionStore::new(None),
        SessionSigner::new("synthetic-startup-signing-key").expect("fixture signer"),url.clone(),300));
    let bindings = PasskeyBindings::new("synthetic-startup-binding-key").expect("fixture bindings");
    let admin = AdminIdentity::new("fixture-admin","synthetic-startup-password",&bindings).expect("fixture admin");
    let router = app::gateway_router::canonical_fixture_router(shared,admin,context.clone()).expect("canonical startup router");
    let certificate = reqwest::Certificate::from_pem(&std::fs::read(root.join("ca-cert.pem")).expect("fixture CA"))
        .expect("parse fixture CA");
    let client = reqwest::Client::builder().tls_certs_only([certificate]).no_proxy()
        .redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
        .timeout(Duration::from_secs(12)).build().expect("trusted fixture HTTPS client");
    let listener = FixtureTlsListener {listener,acceptor:TlsAcceptor::from(Arc::new(tls))};
    let (shutdown_tx,shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener.tap_io(|_| {}),router.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async { let _ = shutdown_rx.await; })
            .await.expect("serve canonical loopback HTTPS/WSS");
    });
    let (admin_cookie,admin_csrf) = verify_canonical_startup(&client,&url).await;
    let access = verify_http_oauth(&client,&url).await;
    let (owner_cookie,owner_csrf) = fixture_login(&client,&url,"fixture","synthetic-owner-password","/account/workers").await;
    let (foreign_cookie,foreign_csrf) = fixture_login(&client,&url,"foreign","synthetic-foreign-password","/account/workers").await;
    let worker_id = verify_http_enrollment(&client,&url,&context,&owner_cookie,&owner_csrf,&public_key).await;
    verify_go_cli_login(&client,&url,&context,&owner_cookie,&owner_csrf,&binary,root).await;
    private_json(&root.join("state.json"),json!({
        "private_key":private_key,"public_key":public_key,"worker_id":worker_id,
        "name":"Go fixture","server_url":url,"enrolled_at":DateTime::<Utc>::from(SystemTime::now()).to_rfc3339(),
    }));
    private_json(&root.join("config.json"),json!({
        "server_url":url,"worker_name":"Go fixture","profile_name":"","tmux_session":"",
        "allowed_roots":[workspace],"allow_shell":true,"allow_insecure_http":false,"max_job_ms":30000,
    }));
    println!("PASS: activated file SQLite reopens, reconciles stale presence and serves canonical HTTPS gateway");
    let log = std::fs::File::create(root.join("go-fixture.log")).expect("fixture log");
    let mut child = DisposableChild(Command::new(binary).arg("run")
        .env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME",root).env("MCP_WORKER_WORKER_HOME",root)
        .env("SSL_CERT_FILE",root.join("ca-cert.pem"))
        .current_dir(&workspace).stdin(Stdio::null()).stdout(Stdio::null()).stderr(log)
        .spawn().expect("start baseline Go Worker"));

    let scope = WorkerScope::Owner("owner-fixture");
    let job = tokio::time::timeout(Duration::from_secs(8),async {
        loop {
            assert!(child.0.try_wait().expect("check fixture child").is_none(),"Go Worker exited before job");
            let request = JobRequest {
                operation:"workspace.exec",
                payload:json!({"command":"printf '%s' 'go-worker-fixture-ok'","cwd":workspace,"timeout_ms":5000}).as_object().expect("fixture payload").clone(),
                timeout_ms:5000,
            };
            match context.enqueue_authorized_job(&worker_id,&scope,request).await {
                Ok(job) => break job,
                Err(app::worker_controller::EnqueueError::Offline) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(error) => panic!("fixture enqueue failed: {error:?}"),
            }
        }
    }).await.expect("Go WSS registration deadline");
    let outcome = tokio::time::timeout(Duration::from_secs(8),job.outcome).await.expect("job result deadline").expect("connected Go result");
    let JobOutcome::Success(result) = outcome else { panic!("Go execution did not succeed"); };
    assert_eq!(result["exit_code"],0);
    assert_eq!(result["stdout"],"go-worker-fixture-ok");
    println!("PASS: unchanged Go Worker signed WSS workspace.exec round-trip");
    verify_http_worker_actions(&client,&url,&context,&worker_id,(&owner_cookie,&owner_csrf),(&foreign_cookie,&foreign_csrf)).await;
    let profile_session = ProfileLifecycleSession {
        client:&client, url:&url, context:&context, worker_id:&worker_id,
        owner_cookie:&owner_cookie, owner_csrf:&owner_csrf, foreign_cookie:&foreign_cookie,
    };
    verify_http_profile_lifecycle(&profile_session).await;

    let result = call_fixture_tool(&client,&url,&access,"workspace_exec",json!({
        "worker":worker_id,"command":"printf '%s' 'https-mcp-fixture-ok'","cwd":workspace,"timeout_ms":5000,
    })).await;
    assert_eq!(result["exit_code"],0);
    assert_eq!(result["stdout"],"https-mcp-fixture-ok");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let rows:Vec<(String,i64,String,i64)> = laravel::db::sqlx::query_as(
        "SELECT result,http_status,response_payload,response_truncated FROM mcp_request_audit WHERE tool_name='workspace_exec'"
    ).fetch_all(&mut *connection).await.expect("completed SSE audit");
    assert_eq!(rows.len(),1,"one audit after real HTTPS response drain");
    assert_eq!((rows[0].0.as_str(),rows[0].1,rows[0].3),("SUCCESS",200,0));
    let audit:Value = serde_json::from_str(&rows[0].2).expect("normalized audit");
    assert_eq!(audit["result"]["structuredContent"],"[REDACTED]");
    assert!(!rows[0].2.contains("https-mcp-fixture-ok"));
    drop(connection);
    println!("PASS: verified HTTPS MCP workspace_exec to unchanged Go WSS Worker and completed SSE audit");

    // A task-augmented request must not silently execute as an ordinary call,
    // even while the enrolled disposable Worker is online and authorized.
    let marker = workspace.join("unexpected-task-dispatch.txt");
    let body = json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{
        "name":"workspace_exec","arguments":{
            "worker":worker_id,"cwd":workspace,"command":"printf fixture > unexpected-task-dispatch.txt","timeout_ms":5000
        },"task":{"ttl":1000}
    }});
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let before:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("initial execution audit count");
    drop(connection);
    let denied = send_fixture_rpc(&client,&url,&access,body).await;
    assert_eq!(denied["id"],17);
    assert_eq!(denied["error"]["code"],-32602,"unsupported task must be rejected");
    assert!(denied.get("result").is_none());
    assert!(!marker.exists(),"unsupported task must not execute on the online Worker");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let after:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit")
        .fetch_one(&mut *connection).await.expect("final execution audit count");
    assert_eq!(after,before,"denial must not dispatch");
    let rows:Vec<(String,i64,String,i64)> = sqlx::query_as(
        "SELECT result,http_status,response_payload,response_truncated FROM mcp_request_audit WHERE tool_name='workspace_exec'"
    ).fetch_all(&mut *connection).await.expect("SSE audit rows");
    assert_eq!(rows.len(),2,"one completed audit per request");
    let rejected:Vec<_> = rows.iter().filter(|row| {
        let payload:Value = serde_json::from_str(&row.2).expect("audit JSON");
        payload["id"]==17 && payload["error"]["code"]==-32602
    }).collect();
    assert_eq!(rejected.len(),1,"exactly one completed task-denial audit");
    assert_eq!((rejected[0].0.as_str(),rejected[0].1,rejected[0].3),("SUCCESS",200,0));
    assert!(!rejected[0].2.contains("unexpected-task-dispatch.txt"));
    drop(connection);
    println!("PASS: actual HTTPS SSE task denial prevents online Go Worker dispatch and audits once");

    let fixture_file = workspace.join("fixture.txt");
    std::fs::write(&fixture_file,"first\nsecond\nthird\n").expect("write disposable fixture text");
    let result = call_fixture_tool(&client,&url,&access,"artifact_collect",json!({"worker":worker_id,"path":fixture_file,"max_bytes":4096})).await;
    assert_eq!(result["text"],"first\nsecond\nthird\n");
    assert_eq!(result["size"],19);
    assert_eq!(result["sha256"],oauth_resource_service::hash_token("first\nsecond\nthird\n"));
    let result = call_fixture_tool(&client,&url,&access,"file_read",json!({"worker":worker_id,"path":fixture_file,"start_line":2,"end_line":2})).await;
    assert_eq!(result["text"],"second");
    assert_eq!(result["total_lines"],4);
    println!("PASS: verified HTTPS MCP artifact_collect and file_read to unchanged Go Worker");
    verify_file_mutations(&client,&url,&access,&worker_id,&workspace).await;

    let check = call_fixture_tool(&client,&url,&access,"check_run",json!({
        "worker":worker_id,"cwd":workspace,"command":"test -f fixture.txt","timeout_ms":5000,"tail_lines":10,
    })).await;
    assert_eq!(check["status"],"PASS");
    assert_eq!(check["exit_code"],0);
    let check = call_fixture_tool(&client,&url,&access,"check_run",json!({
        "worker":worker_id,"cwd":workspace,"command":"test -f absent-fixture.txt","timeout_ms":5000,"tail_lines":10,
    })).await;
    assert_eq!(check["status"],"FAIL");
    assert_eq!(check["exit_code"],1);
    println!("PASS: verified HTTPS MCP check_run reports actual success and failure");

    let started = call_fixture_tool(&client,&url,&access,"process_start",json!({
        "worker":worker_id,"cwd":workspace,"command":"printf '%s\\n' 'fixture-process-output'; exec sleep 30",
    })).await;
    let managed_id = started["process_id"].as_str().expect("fixture managed process ID");
    assert_eq!(started["state"],"RUNNING");
    let status = call_fixture_tool(&client,&url,&access,"process_status",json!({
        "worker":worker_id,"process_id":managed_id,"lines":10,
    })).await;
    assert_eq!(status["state"],"RUNNING");
    let logs = tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            let logs = call_fixture_tool(&client,&url,&access,"process_logs",json!({
                "worker":worker_id,"process_id":managed_id,"cursor":0,"max_bytes":4096,
            })).await;
            if logs["text"].as_str().is_some_and(|text| text.contains("fixture-process-output")) {
                break logs;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("managed process log deadline");
    assert!(logs["next_cursor"].as_u64().expect("log cursor")>0);
    let stopped = call_fixture_tool(&client,&url,&access,"process_stop",json!({
        "worker":worker_id,"process_id":managed_id,"force":false,"grace_ms":1000,"lines":10,
    })).await;
    assert_eq!(stopped["state"],"EXITED");
    assert_eq!(stopped["forced"],false);
    println!("PASS: verified HTTPS MCP managed process start/status/logs/stop");

    let identity = call_fixture_tool(&client,&url,&access,"runtime_info",json!({})).await;
    assert_eq!(identity["backend"],"rust");
    assert_eq!(identity["tool_count"],15);
    let fleet = call_fixture_tool(&client,&url,&access,"terminal_list",json!({})).await;
    let terminals = fleet["terminals"].as_array().expect("fixture fleet");
    assert_eq!(terminals.len(),1);
    assert_eq!(terminals[0]["id"],worker_id);
    assert_eq!(terminals[0]["status"],"online");
    println!("PASS: verified HTTPS MCP runtime_info and owner terminal_list");

    if coding_tools {
        verify_coding_tools(&client,&url,&access,&worker_id,&workspace).await;
    } else {
        println!("SKIP: actual Git/ripgrep MCP checks require --coding-tools and explicit fixture mounts");
    }




    let mut stream = context.open_authorized_stream(&worker_id,&scope,StreamRequest {
        session_key:"go-fixture-shell",cols:80,rows:24,
    }).await.expect("open disposable Go PTY");
    tokio::time::timeout(Duration::from_secs(6),async {
        loop {
            match stream.events.recv().await.expect("PTY event") {
                StreamEvent::Connected => break,
                StreamEvent::Output(_) => {},
                _ => panic!("PTY did not connect"),
            }
        }
    }).await.expect("PTY connect deadline");

    context.send_stream_command(&stream.handle,&scope,StreamCommand::Resize {cols:100,rows:30})
        .await.expect("resize Go PTY");
    context.send_stream_command(&stream.handle,&scope,StreamCommand::Input(
        b"printf '%s%s\\n' 'go-stream-' 'verified'\n".to_vec()
    )).await.expect("send benign PTY input");
    tokio::time::timeout(Duration::from_secs(6),async {
        let mut output = Vec::new();
        loop {
            match stream.events.recv().await.expect("PTY output") {
                StreamEvent::Output(chunk) => {
                    output.extend_from_slice(&chunk.bytes);
                    assert!(output.len() <= 64*1024,"bounded fixture PTY output");
                    if output.windows(b"go-stream-verified".len()).any(|window| window==b"go-stream-verified") {
                        break;
                    }
                }
                _ => panic!("PTY closed before expected output"),
            }
        }
    }).await.expect("PTY output deadline");

    context.send_stream_command(&stream.handle,&scope,StreamCommand::Close).await.expect("detach Go PTY");
    tokio::time::timeout(Duration::from_secs(6),async {
        loop {
            match stream.events.recv().await.expect("PTY close event") {
                StreamEvent::Closed(Some(reason)) if reason=="detached" => break,
                StreamEvent::Output(_) => {},
                _ => panic!("unexpected PTY close response"),
            }
        }
    }).await.expect("PTY detach deadline");
    println!("PASS: unchanged Go Worker WSS PTY input/output/resize frame/detach");

    let request = JobRequest {
        operation:"process.start",
        payload:json!({"command":"exec sleep 120","cwd":workspace}).as_object().expect("fixture process payload").clone(),
        timeout_ms:5000,
    };
    let process = context.enqueue_authorized_job(&worker_id,&scope,request).await.expect("start disposable process");
    let outcome = tokio::time::timeout(Duration::from_secs(8),process.outcome).await.expect("process start deadline").expect("process result");
    let JobOutcome::Success(result) = outcome else { panic!("process.start failed"); };
    assert_eq!(result["state"],"RUNNING");
    let process_id = result["process_id"].as_str().expect("managed process id");
    let pid = result["pid"].as_u64().expect("managed process pid");
    let proc_path = std::path::PathBuf::from(format!("/proc/{pid}"));
    assert!(proc_path.exists(),"disposable managed process must be alive before revocation");

    let request = JobRequest {
        operation:"process.status",
        payload:json!({"process_id":process_id}).as_object().expect("status payload").clone(),
        timeout_ms:5000,
    };
    let status_job = context.enqueue_authorized_job(&worker_id,&scope,request).await.expect("query process");
    let outcome = tokio::time::timeout(Duration::from_secs(8),status_job.outcome).await.expect("status deadline").expect("status result");
    let JobOutcome::Success(status) = outcome else { panic!("process.status failed"); };
    assert_eq!(status["state"],"RUNNING");
    println!("PASS: actual managed process is running before revocation");

    let disable_url = format!("{url}/admin/users/owner-fixture/disable");
    let denied = client.post(&disable_url).header("cookie",&owner_cookie).form(&[("_csrf",owner_csrf.as_str())]).send().await.expect("non-admin disable");
    assert_eq!(denied.status().as_u16(),403);
    let denied = client.post(&disable_url).header("cookie",&admin_cookie).form(&[("_csrf","invalid")]).send().await.expect("admin bad CSRF");
    assert_eq!(denied.status().as_u16(),403);
    assert!(proc_path.exists(),"rejected mutations leave workload alive");
    let response = client.post(&disable_url).header("cookie",&admin_cookie).form(&[("_csrf",admin_csrf.as_str())]).send().await.expect("admin disables owner");
    assert_eq!(response.status().as_u16(),303);
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let owner_status:String = sqlx::query_scalar("SELECT status FROM users WHERE id='owner-fixture'")
        .fetch_one(&mut *connection).await.expect("owner status");
    assert_eq!(owner_status,"disabled");
    drop(connection);
    let denied = client.post(format!("{url}/mcp")).bearer_auth(access.as_str()).header("content-type","application/json")
        .header("accept","application/json, text/event-stream").body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string()).send().await.expect("disabled owner grant");
    assert_eq!(denied.status().as_u16(),401);
    println!("PASS: canonical admin HTTP owner disable revokes MCP authority");
    let status = tokio::time::timeout(Duration::from_secs(25),async {
        loop {
            if let Some(status) = child.0.try_wait().expect("check fixture child") {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("authoritative close must stop Go Worker");
    assert!(status.success(),"Go Worker did not stop cleanly");
    let logs = std::fs::read_to_string(root.join("go-fixture.log")).expect("read disposable log");
    assert!(logs.contains("server revoked Worker authority; stopping workloads."));
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let presence: String = sqlx::query_scalar("SELECT status FROM workers WHERE id=?")
        .bind(&worker_id).fetch_one(&mut *connection).await.expect("read presence");
    assert_eq!(presence,"offline");
    drop(connection);
    println!("PASS: owner revocation closes WSS and stops unchanged Go Worker");
    let reaped = tokio::time::timeout(Duration::from_secs(5),async {
        while proc_path.exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await;
    if reaped.is_err() {
        // Only print process state and parent PID, never command arguments.
        let stat = std::fs::read_to_string(proc_path.join("stat")).unwrap_or_default();
        let mut fields = stat.rsplit_once(')').map(|(_,fields)| fields).unwrap_or("").split_whitespace();
        let state = fields.next().unwrap_or("unknown");
        let parent = fields.next().unwrap_or("unknown");
        eprintln!("FAIL: fixture managed process {pid} remains after revocation; state={state}, parent={parent}");
    }
    reaped.expect("managed process must be reaped after revocation");
    println!("PASS: owner revocation terminates and reaps actual managed process");
    // Stop HTTP admission and drain the generation-bound upgrade callbacks.
    // Normal server shutdown is not a remote workload revocation; the real
    // Go child was already stopped and reaped through the owner gate above.
    let stalled_tls = TcpStream::connect(address).await.expect("pending TLS handshake");
    shutdown_tx.send(()).expect("request graceful listener shutdown");
    assert_eq!(tokio::time::timeout(Duration::from_secs(10),context.shutdown()).await.expect("broker shutdown deadline"),Ok(()));
    assert!(context.wait_for_socket_drain().await,"all admitted Worker socket tasks drained");
    tokio::time::timeout(Duration::from_secs(10),server).await
        .expect("graceful HTTP shutdown deadline").expect("listener task joined");
    drop(stalled_tls);
    assert!(matches!(tokio::time::timeout(Duration::from_secs(2),TcpStream::connect(address)).await,Ok(Err(_))),
        "closed listener must refuse new TCP connections");
    assert_eq!(context.reconcile_presence().await,0);
    assert!(!context.worker_online(&worker_id).await);
    println!("PASS: canonical HTTPS listener joins gracefully and drains Worker socket tasks");
}

/// verify_canonical_startup
///
/// @description Exercise real startup health, fail-closed readiness, login
/// session/CSRF and signed distribution gate through the same TLS listener.
async fn verify_canonical_startup(client:&reqwest::Client,url:&str) -> (String,String) {

    let health = client.get(format!("{url}/healthz")).send().await.expect("canonical health");
    assert_eq!(health.status().as_u16(),200);
    let health:Value = serde_json::from_slice(&health.bytes().await.expect("health body")).expect("health JSON");
    assert_eq!(health["mode"],"dev-canonical-fixture");
    assert_eq!(health["database"],"test-sqlite");
    let ready = client.get(format!("{url}/readyz")).send().await.expect("canonical readiness");
    assert_eq!(ready.status().as_u16(),503,"unfinished gateway must remain unready");
    let ready:Value = serde_json::from_slice(&ready.bytes().await.expect("readiness body")).expect("readiness JSON");
    assert_eq!(ready["ready"],false);
    let distribution = client.get(format!("{url}/worker/dist/WORKER_RELEASE")).send().await.expect("signed distribution gate");
    assert_eq!(distribution.status().as_u16(),503);
    let distribution:Value = serde_json::from_slice(&distribution.bytes().await.expect("distribution body")).expect("distribution JSON");
    assert_eq!(distribution["code"],"WORKER_SIGNED_RELEASE_PENDING");
    let page = client.get(format!("{url}/login")).send().await.expect("fixture login page");
    assert_eq!(page.status().as_u16(),200);
    let cookie = page.headers()["set-cookie"].to_str().expect("signed session cookie").split(';').next().expect("cookie pair").to_owned();
    let page:Value = serde_json::from_slice(&page.bytes().await.expect("login body")).expect("login JSON");
    let csrf = page["csrfToken"].as_str().expect("login csrf");
    let denied = client.post(format!("{url}/login")).header("cookie",&cookie)
        .form(&[("username","fixture-admin"),("password","synthetic-startup-password"),("_csrf","invalid")])
        .send().await.expect("invalid CSRF");
    assert_eq!(denied.status().as_u16(),403);
    let login = client.post(format!("{url}/login")).header("cookie",&cookie)
        .form(&[("username","fixture-admin"),("password","synthetic-startup-password"),("_csrf",csrf)])
        .send().await.expect("authenticated login");
    assert_eq!(login.status().as_u16(),302);
    let authenticated = login.headers()["set-cookie"].to_str().expect("rotated session").split(';').next().expect("cookie pair").to_owned();
    assert_ne!(authenticated,cookie,"login rotates session");
    let page = client.get(format!("{url}/api/ui/state?view=%2Fadmin%2Fusers")).header("cookie",&authenticated)
        .send().await.expect("authenticated UI projection");
    assert_eq!(page.status().as_u16(),200);
    let page:Value = serde_json::from_slice(&page.bytes().await.expect("UI body")).expect("UI JSON");
    assert_eq!(page["fixtureOnly"],true);
    assert!(page.get("data").is_some());
    let csrf = page["csrfToken"].as_str().expect("admin CSRF").to_owned();

    (authenticated,csrf)
}

/// fixture_login
///
/// @description Open a separate real browser session for an existing fixture user.
async fn fixture_login(client:&reqwest::Client,url:&str,username:&str,password:&str,view:&str) -> (String,String) {

    let response = client.get(format!("{url}/login")).send().await.expect("login page");
    let cookie = response.headers()["set-cookie"].to_str().expect("cookie").split(';').next().expect("pair").to_owned();
    let page = fixture_json(response,200).await;
    let csrf = page["csrfToken"].as_str().expect("login csrf");
    let response = client.post(format!("{url}/login")).header("cookie",cookie).header("accept","application/json")
        .form(&[("username",username),("password",password),("_csrf",csrf)]).send().await.expect("fixture login");
    let cookie = response.headers()["set-cookie"].to_str().expect("rotated cookie").split(';').next().expect("pair").to_owned();
    let _ = fixture_json(response,200).await;
    let query = serde_urlencoded::to_string([("view",view)]).expect("view query");
    let response = client.get(format!("{url}/api/ui/state?{query}")).header("cookie",&cookie).send().await.expect("authenticated view");
    let page = fixture_json(response,200).await;
    let csrf = page["csrfToken"].as_str().expect("session csrf").to_owned();

    (cookie,csrf)
}

/// verify_http_enrollment
///
/// @description Issue one owner token, verify its hash-only persistence,
/// consume it over the protocol endpoint and reject replay.
async fn verify_http_enrollment(client:&reqwest::Client,url:&str,context:&WorkerEndpoint,cookie:&str,csrf:&str,public_key:&str) -> String {

    let endpoint = format!("{url}/account/workers/enrollment");
    let denied = client.post(&endpoint).form(&[("_csrf",csrf)]).send().await.expect("anonymous enrollment");
    assert_eq!(denied.status().as_u16(),401);
    let denied = client.post(&endpoint).header("cookie",cookie).form(&[("_csrf","invalid")]).send().await.expect("bad CSRF");
    assert_eq!(denied.status().as_u16(),403);
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_enrollment_tokens").fetch_one(&mut *connection).await.expect("token count");
    assert_eq!(count,0);
    drop(connection);

    // A programmatic caller explicitly asks for JSON, matching the baseline
    // rule that only `Accept: application/json` receives the 201 body; a
    // browser form submit gets the 303 session handoff.
    let response = client.post(&endpoint).header("cookie",cookie).header("accept","application/json")
        .form(&[("_csrf",csrf),("ttl_seconds","600")]).send().await.expect("issue enrollment");
    assert_eq!(response.headers()["cache-control"],"no-store");
    let body = fixture_json(response,201).await;
    assert_eq!(body["enrollment"]["owner_user_id"],"owner-fixture");
    let token = zeroize::Zeroizing::new(body["enrollment"]["token"].as_str().expect("enrollment token").to_owned());
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let stored:(String,String,Option<String>) = sqlx::query_as("SELECT token_hash,owner_user_id,used_at FROM worker_enrollment_tokens")
        .fetch_one(&mut *connection).await.expect("stored token");
    assert_eq!(stored,(oauth_resource_service::hash_token(&token),"owner-fixture".to_owned(),None));
    drop(connection);
    let body = json!({"token":token.as_str(),"name":"Go fixture","public_key":public_key,
        "capabilities":["workspace.exec","artifact.collect","file.write","process.start","process.status","process.logs","process.stop","shell.attach"]});
    let endpoint = format!("{url}/worker/v1/enroll");
    let response = client.post(&endpoint).header("content-type","application/json").body(body.to_string()).send().await.expect("enroll worker");
    assert_eq!(response.headers()["cache-control"],"no-store");
    let enrolled = fixture_json(response,201).await;
    assert_eq!(enrolled["connect_path"],"/worker/v1/connect");
    assert_eq!(enrolled["name"],"Go fixture");
    let worker_id = enrolled["worker_id"].as_str().expect("worker id").to_owned();
    assert!(uuid::Uuid::parse_str(&worker_id).is_ok());
    let response = client.post(&endpoint).header("content-type","application/json").body(body.to_string()).send().await.expect("replay enrollment");
    assert_eq!(fixture_json(response,401).await["code"],"WORKER_ENROLLMENT_INVALID");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE owner_user_id='owner-fixture'").fetch_one(&mut *connection).await.expect("owner worker count");
    assert_eq!(count,1);
    let used:Option<String> = sqlx::query_scalar("SELECT used_at FROM worker_enrollment_tokens").fetch_one(&mut *connection).await.expect("consumed token");
    assert!(used.is_some());
    drop(connection);
    println!("PASS: canonical HTTPS owner enrollment, hash-only token storage and single-use replay rejection");

    worker_id
}

/// CliLogin
///
/// @description One baseline Go CLI `login` invocation. Grouping the paths and
/// the single-use token keeps the same-typed arguments from being swapped and
/// makes the cleared environment explicit at the call site.
struct CliLogin<'a> {
    binary:&'a Path,
    server_url:&'a str,
    home:&'a Path,
    worker_name:&'a str,
    profile_name:Option<&'a str>,
    enrollment_token:&'a str,
    ca_certificate:&'a Path,
    log_path:&'a Path,
}

/// run_go_cli_login
///
/// @description Spawn the exact baseline Go `login` command against the
/// isolated HTTPS listener with a cleared environment. The one-time token is
/// passed only through the documented MCP_WORKER_WORKER_ENROLLMENT_TOKEN
/// variable and the CA is trusted through SSL_CERT_FILE, so no credential or
/// trust path leaks onto the command line. The child's stdout and stderr are
/// captured to one private log; the wait is bounded and the child is reaped by
/// the disposable guard on every exit path.
async fn run_go_cli_login(login:&CliLogin<'_>) -> ExitStatus {

    let log = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
        .open(login.log_path).expect("create CLI login log");
    let log_stderr = log.try_clone().expect("clone CLI login log");
    let mut command = Command::new(login.binary);
    command.arg("login")
        .arg("--server").arg(login.server_url)
        .arg("--name").arg(login.worker_name);
    if let Some(profile_name) = login.profile_name {
        command.arg("--profile").arg(profile_name);
    }
    command.arg("--no-start")
        .env_clear()
        .env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME",login.home)
        .env("MCP_WORKER_WORKER_HOME",login.home)
        .env("SSL_CERT_FILE",login.ca_certificate)
        .env("MCP_WORKER_WORKER_ENROLLMENT_TOKEN",login.enrollment_token)
        .current_dir(login.home).stdin(Stdio::null()).stdout(log).stderr(log_stderr);
    let mut child = DisposableChild(command.spawn().expect("start baseline Go CLI login"));
    tokio::time::timeout(Duration::from_secs(30),async {
        loop {
            if let Some(status) = child.0.try_wait().expect("poll CLI login child") {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("Go CLI login deadline")
}

/// read_private_fixture_json
///
/// @description Read one Go CLI JSON file after requiring the atomic writer's
/// 0600 private mode, so a world-readable credential file fails here rather
/// than passing silently.
fn read_private_fixture_json(path:&Path) -> Value {

    let mode = std::fs::metadata(path).expect("CLI file metadata").permissions().mode() & 0o777;
    assert_eq!(mode,0o600,"CLI writes {} with private mode",path.display());
    let bytes = std::fs::read(path).expect("read CLI file");
    serde_json::from_slice(&bytes).expect("decode CLI JSON")
}

/// owner_worker_count
///
/// @description Count the fixture owner's Worker rows for the CLI fleet
/// invariants. Every CLI assertion compares real persisted rows, never the
/// files the CLI wrote about itself.
async fn owner_worker_count(connection:&mut SqliteConnection) -> i64 {

    sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE owner_user_id='owner-fixture'")
        .fetch_one(connection).await.expect("owner worker count")
}

/// enrollment_token_count
///
/// @description Count every enrollment token row. Replay and already-logged-in
/// refusals must not leave a new token behind.
async fn enrollment_token_count(connection:&mut SqliteConnection) -> i64 {

    sqlx::query_scalar("SELECT COUNT(*) FROM worker_enrollment_tokens")
        .fetch_one(connection).await.expect("enrollment token count")
}

/// verify_go_cli_login
///
/// @description Enroll a second Worker through the unchanged Go CLI `login`
/// over the canonical HTTPS listener, prove the private state/config and the
/// server rows agree, then exercise the already-logged-in and consumed-token
/// refusals. The CLI-created Worker is force-removed through the real owner
/// route afterwards so the single-Worker fleet assertions that follow keep
/// observing their original state instead of being weakened.
async fn verify_go_cli_login(
    client:&reqwest::Client,
    url:&str,
    context:&WorkerEndpoint,
    cookie:&str,
    csrf:&str,
    binary:&Path,
    root:&Path,
) {

    let ca_certificate = root.join("ca-cert.pem");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let workers_before = owner_worker_count(&mut connection).await;
    let tokens_before = enrollment_token_count(&mut connection).await;
    drop(connection);
    assert_eq!((workers_before,tokens_before),(1,1),"CLI slice starts from one enrolled Worker and one used token");

    // A second one-time personal token through the real owner session.
    let response = client.post(format!("{url}/account/workers/enrollment")).header("cookie",cookie)
        .header("accept","application/json")
        .form(&[("_csrf",csrf),("ttl_seconds","600")]).send().await.expect("issue CLI enrollment");
    let body = fixture_json(response,201).await;
    assert_eq!(body["enrollment"]["owner_user_id"],"owner-fixture");
    let token = zeroize::Zeroizing::new(body["enrollment"]["token"].as_str().expect("CLI enrollment token").to_owned());
    assert!(token.starts_with("br_enroll_"),"personal token keeps the enrollment prefix");
    assert_eq!(token.len(),"br_enroll_".len()+43,"personal token carries a 43-character secret");
    let token_hash = oauth_resource_service::hash_token(token.as_str());
    let expected_stored:(String,Option<String>,String) = (token_hash.clone(),None,"personal".to_owned());
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let stored:(String,Option<String>,String) = sqlx::query_as(
        "SELECT token_hash,used_at,enrollment_type FROM worker_enrollment_tokens WHERE token_hash=?"
    ).bind(&token_hash).fetch_one(&mut *connection).await.expect("stored CLI token");
    assert_eq!(stored,expected_stored,"second token stored hash-only and unconsumed");
    assert_eq!(enrollment_token_count(&mut connection).await,2,"issuing the CLI token adds exactly one row");
    drop(connection);

    let cli_home = root.join("cli-home");
    std::fs::create_dir(&cli_home).expect("create CLI home");
    std::fs::set_permissions(&cli_home,std::fs::Permissions::from_mode(0o700)).expect("private CLI home");
    let login = CliLogin {
        binary, server_url:url, home:&cli_home, worker_name:"Go CLI fixture",
        profile_name:Some("Go CLI fixture"), enrollment_token:token.as_str(),
        ca_certificate:&ca_certificate, log_path:&cli_home.join("login.log"),
    };
    let status = run_go_cli_login(&login).await;
    assert!(status.success(),"CLI login must exit successfully");
    let log = std::fs::read_to_string(cli_home.join("login.log")).expect("read CLI login log");
    assert!(log.contains("enrolled worker="),"CLI reports the enrolled Worker");
    assert!(log.contains("enrollment complete"),"CLI stops after enrollment with --no-start");

    let state = read_private_fixture_json(&cli_home.join("state.json"));
    let config = read_private_fixture_json(&cli_home.join("config.json"));
    assert_eq!(state["name"],"Go CLI fixture");
    assert_eq!(state["server_url"],url);
    let cli_worker_id = state["worker_id"].as_str().expect("CLI state worker id").to_owned();
    assert!(uuid::Uuid::parse_str(&cli_worker_id).is_ok(),"CLI state carries a UUID Worker id");
    assert_eq!(config["server_url"],url);
    assert_eq!(config["worker_name"],"Go CLI fixture");
    assert_eq!(config["profile_name"],"Go CLI fixture");
    assert_eq!(config["allow_shell"],true,"login defaults shell execution on");
    assert_eq!(config["allowed_roots"],json!([]),"login without --roots records no allowed roots");

    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let row:Option<(String,String,Option<String>,String,String,String)> = sqlx::query_as(
        "SELECT id,name,owner_user_id,execution_mode,capabilities_json,public_key FROM workers
         WHERE name='Go CLI fixture' AND owner_user_id='owner-fixture'"
    ).fetch_optional(&mut *connection).await.expect("CLI worker row");
    let (cli_id,cli_name,cli_owner,cli_mode,cli_capabilities,cli_public_key) = row.expect("CLI enrollment created one Worker row");
    assert_eq!(cli_id,cli_worker_id,"state and server agree on the Worker id");
    assert_eq!(cli_name,"Go CLI fixture");
    assert_eq!(cli_owner.as_deref(),Some("owner-fixture"));
    assert_eq!(cli_mode,"personal","personal token enrolls a personal Worker");
    assert_eq!(state["public_key"].as_str(),Some(cli_public_key.as_str()),"server stores the CLI identity key");
    let capabilities:Value = serde_json::from_str(&cli_capabilities).expect("CLI capabilities JSON");
    assert_eq!(capabilities,json!(["artifact.collect","file.write","process.logs","process.start","process.status",
        "process.stop","shell.attach","shell.inspect","shell.interrupt","shell.read","shell.send","workspace.exec"]));
    let used_at:Option<String> = sqlx::query_scalar("SELECT used_at FROM worker_enrollment_tokens WHERE token_hash=?")
        .bind(&token_hash).fetch_one(&mut *connection).await.expect("consumed CLI token");
    assert!(used_at.is_some(),"CLI login consumes the one-time token");
    let profile:(String,String) = sqlx::query_as("SELECT name,worker_id FROM worker_profiles WHERE worker_id=?")
        .bind(&cli_worker_id).fetch_one(&mut *connection).await.expect("CLI worker profile");
    assert_eq!(profile,("Go CLI fixture".to_owned(),cli_worker_id.clone()));
    assert_eq!(owner_worker_count(&mut connection).await,2,"CLI enrollment adds exactly one owner Worker");
    drop(connection);
    println!("PASS: unchanged Go CLI login enrolls through canonical HTTPS and persists private state");

    // A second login from the same home must refuse before any network call.
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let workers_before_repeat = owner_worker_count(&mut connection).await;
    let tokens_before_repeat = enrollment_token_count(&mut connection).await;
    drop(connection);
    let repeat = CliLogin {
        binary, server_url:url, home:&cli_home, worker_name:"Go CLI fixture",
        profile_name:Some("Go CLI fixture"), enrollment_token:token.as_str(),
        ca_certificate:&ca_certificate, log_path:&cli_home.join("login-again.log"),
    };
    let status = run_go_cli_login(&repeat).await;
    assert!(!status.success(),"a second login in the same home must fail");
    assert_eq!(status.code(),Some(1),"CLI failure exits with status 1");
    let log = std::fs::read_to_string(cli_home.join("login-again.log")).expect("read repeat login log");
    assert!(log.contains("WORKER_ALREADY_LOGGED_IN"),"repeat login reports the existing enrollment");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    assert_eq!(owner_worker_count(&mut connection).await,workers_before_repeat,"repeat login adds no Worker");
    assert_eq!(enrollment_token_count(&mut connection).await,tokens_before_repeat,"repeat login issues no token");
    drop(connection);
    println!("PASS: Go CLI login refuses a second enrollment in the same home with WORKER_ALREADY_LOGGED_IN");

    // The consumed token must not enroll a second, fresh home.
    let cli_replay = root.join("cli-replay");
    std::fs::create_dir(&cli_replay).expect("create CLI replay home");
    std::fs::set_permissions(&cli_replay,std::fs::Permissions::from_mode(0o700)).expect("private CLI replay home");
    let replay = CliLogin {
        binary, server_url:url, home:&cli_replay, worker_name:"Go CLI replay",
        profile_name:None, enrollment_token:token.as_str(),
        ca_certificate:&ca_certificate, log_path:&cli_replay.join("login.log"),
    };
    let status = run_go_cli_login(&replay).await;
    assert!(!status.success(),"a consumed token must not enroll a fresh home");
    assert_eq!(status.code(),Some(1),"CLI replay exits with status 1");
    assert!(!cli_replay.join("state.json").exists(),"failed replay writes no private state");
    assert!(!cli_replay.join("config.json").exists(),"failed replay writes no config");
    let log = std::fs::read_to_string(cli_replay.join("login.log")).expect("read CLI replay log");
    assert!(log.contains("WORKER_ENROLLMENT_INVALID"),"consumed token is rejected as invalid");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    assert_eq!(owner_worker_count(&mut connection).await,workers_before_repeat,"replay adds no Worker");
    assert_eq!(enrollment_token_count(&mut connection).await,tokens_before_repeat,"replay issues no token");
    drop(connection);
    println!("PASS: consumed personal token cannot enroll a fresh CLI home and issues no state");

    // Remove only the CLI-created record through the real owner route. The
    // remaining checks assert a one-Worker fleet, so this preserves their
    // meaning instead of deleting or weakening them.
    let response = client.post(format!("{url}/account/workers/{cli_worker_id}/force-remove"))
        .header("cookie",cookie).form(&[("_csrf",csrf)]).send().await.expect("cleanup CLI Worker");
    assert_eq!(response.status().as_u16(),303,"force-remove redirects after deleting the CLI record");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    assert_eq!(owner_worker_count(&mut connection).await,1,"cleanup restores the single-Worker fleet");
    let profiles:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE worker_id=?")
        .bind(&cli_worker_id).fetch_one(&mut *connection).await.expect("CLI profile cleanup");
    assert_eq!(profiles,0,"the Worker profile row is removed with the CLI Worker");
    drop(connection);
}

/// verify_http_worker_actions
///
/// @description Assert owner isolation and actual persisted rename without
/// interrupting the signed connection; negative mutations must not disable it.
async fn verify_http_worker_actions(client:&reqwest::Client,url:&str,context:&WorkerEndpoint,worker_id:&str,owner_session:(&str,&str),foreign_session:(&str,&str)) {

    let (owner_cookie,owner_csrf)=owner_session;
    let (foreign_cookie,foreign_csrf)=foreign_session;

    let endpoint = format!("{url}/account/workers/connection-status");
    let owner = fixture_json(client.get(&endpoint).header("cookie",owner_cookie).send().await.expect("owner fleet"),200).await;
    let workers = owner["workers"].as_array().expect("owner workers");
    assert_eq!(workers.len(),1);
    assert_eq!(workers[0]["id"],worker_id);
    assert_eq!(workers[0]["connected"],true);
    let foreign = fixture_json(client.get(&endpoint).header("cookie",foreign_cookie).send().await.expect("foreign fleet"),200).await;
    let workers = foreign["workers"].as_array().expect("foreign workers");
    assert_eq!(workers.len(),1);
    assert_ne!(workers[0]["id"],worker_id);
    let foreign_worker_id = workers[0]["id"].as_str().expect("foreign Worker id");
    for (action,enabled) in [("disable",0_i64),("enable",1_i64)] {
        let response = client.post(format!("{url}/account/workers/{foreign_worker_id}/{action}"))
            .header("cookie",foreign_cookie).form(&[("_csrf",foreign_csrf)]).send().await.expect("own offline lifecycle");
        assert_eq!(response.status().as_u16(),303);
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        let row:(i64,String) = sqlx::query_as("SELECT enabled,status FROM workers WHERE id=?")
            .bind(foreign_worker_id).fetch_one(&mut *connection).await.expect("own Worker status");
        assert_eq!(row,(enabled,"offline".to_owned()));
    }
    let endpoint = format!("{url}/account/workers/{worker_id}/disable");
    let denied = client.post(&endpoint).header("cookie",foreign_cookie).form(&[("_csrf",foreign_csrf)]).send().await.expect("cross owner disable");
    assert_eq!(denied.status().as_u16(),404);
    let denied = client.post(&endpoint).header("cookie",owner_cookie).form(&[("_csrf","invalid")]).send().await.expect("wrong CSRF disable");
    assert_eq!(denied.status().as_u16(),403);
    assert!(context.worker_online(worker_id).await);
    let response = client.post(format!("{url}/account/workers/{worker_id}/edit")).header("cookie",owner_cookie)
        .form(&[("_csrf",owner_csrf),("name","Renamed Go fixture")]).send().await.expect("owner rename");
    assert_eq!(response.status().as_u16(),303);
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let row:(String,i64,String) = sqlx::query_as("SELECT name,enabled,status FROM workers WHERE id=?").bind(worker_id).fetch_one(&mut *connection).await.expect("worker row");
    assert_eq!(row,("Renamed Go fixture".to_owned(),1,"online".to_owned()));
    drop(connection);
    assert!(context.worker_online(worker_id).await);
    println!("PASS: canonical HTTPS owner fleet isolation, own offline disable/enable, rejected foreign/CSRF disable and live rename");
}

/// ProfileLifecycleSession
///
/// @description One already-authenticated owner browser session, its exact
/// online Worker, and the separate foreign session. Grouping the paths and the
/// same-typed cookies keeps the owner and foreign credentials from being
/// swapped at the call site. The foreign profile id is discovered from the
/// database, not trusted from a response.
struct ProfileLifecycleSession<'a> {
    client:&'a reqwest::Client,
    url:&'a str,
    context:&'a WorkerEndpoint,
    worker_id:&'a str,
    owner_cookie:&'a str,
    owner_csrf:&'a str,
    foreign_cookie:&'a str,
}

/// owner_profile_count
///
/// @description Count the profiles reachable from the fixture owner's Workers.
/// Ownership is resolved from the joined Worker row, so a profile row cannot be
/// counted for an owner that does not own its Worker.
async fn owner_profile_count(connection:&mut SqliteConnection) -> i64 {

    sqlx::query_scalar(
        "SELECT COUNT(*) FROM worker_profiles p JOIN workers w ON w.id = p.worker_id
         WHERE w.owner_user_id = 'owner-fixture'"
    ).fetch_one(connection).await.expect("owner profile count")
}

/// verify_http_profile_lifecycle
///
/// @description Prove the canonical owner profile route end to end over the
/// real TLS listener: CSRF and owner-scope refusals first, then one persisted
/// create visible through the owner's `/api/ui/state` projection, a refused
/// foreign delete, and a persisted delete that restores the exact prior count.
/// Every assertion reads actual SQLite rows or the real read contract; response
/// codes alone never stand in for persistence.
async fn verify_http_profile_lifecycle(session:&ProfileLifecycleSession<'_>) {

    let client = session.client;
    let url = session.url;
    let context = session.context;
    let worker_id = session.worker_id;
    let owner_cookie = session.owner_cookie;
    let owner_csrf = session.owner_csrf;
    let create_url = format!("{url}/account/workers/profiles");

    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let owner_before = owner_profile_count(&mut connection).await;
    let foreign_rows:Vec<String> = sqlx::query_scalar("SELECT id FROM workers WHERE owner_user_id='foreign-fixture'")
        .fetch_all(&mut *connection).await.expect("foreign Worker rows");
    assert_eq!(foreign_rows.len(),1,"exactly one foreign Worker for the isolation check");
    let foreign_worker_id = foreign_rows[0].clone();
    drop(connection);

    // Negative control: a wrong CSRF token must not write, even though the
    // target Worker is online and owned by this session.
    let denied = client.post(&create_url).header("cookie",owner_cookie).form(&[
        ("_csrf","invalid"),("worker_id",worker_id),("name","HTTPS Target"),
        ("description","refused create"),("enabled","true"),
    ]).send().await.expect("wrong CSRF profile create");
    assert_eq!(denied.status().as_u16(),403);
    // Negative control: a Worker owned by another user is a uniform 404 for
    // this owner, so live transport state is never revealed and nothing is
    // inserted for either owner.
    let denied = client.post(&create_url).header("cookie",owner_cookie).form(&[
        ("_csrf",owner_csrf),("worker_id",foreign_worker_id.as_str()),("name","Foreign Target"),
        ("description","cross-owner create"),("enabled","true"),
    ]).send().await.expect("foreign Worker profile create");
    assert_eq!(denied.status().as_u16(),404);
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    assert_eq!(owner_profile_count(&mut connection).await,owner_before,"rejected creates persist no owner profile");
    let foreign_name_count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE name='Foreign Target'")
        .fetch_one(&mut *connection).await.expect("foreign target count");
    assert_eq!(foreign_name_count,0,"the foreign Worker create inserted no row");
    drop(connection);
    println!("PASS: canonical HTTPS profile create refuses wrong CSRF and a foreign Worker without persisting rows");

    // Positive create through the real owner form route while the Worker is
    // connected at its current generation.
    let created = client.post(&create_url).header("cookie",owner_cookie).form(&[
        ("_csrf",owner_csrf),("worker_id",worker_id),("name","HTTPS Target"),
        ("description","Canonical TLS target"),("enabled","true"),
    ]).send().await.expect("owner profile create");
    assert_eq!(created.status().as_u16(),303,"profile create redirects");
    assert_eq!(created.headers()["location"],"/account/workers");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    assert_eq!(owner_profile_count(&mut connection).await,owner_before+1,"create adds exactly one owner profile");
    let rows:Vec<(String,String,i64,Option<String>)> = sqlx::query_as(
        "SELECT p.id,p.worker_id,p.enabled,p.description FROM worker_profiles p
         JOIN workers w ON w.id = p.worker_id
         WHERE p.name = 'HTTPS Target' AND w.owner_user_id = 'owner-fixture'"
    ).fetch_all(&mut *connection).await.expect("created profile rows");
    assert_eq!(rows.len(),1,"exactly one persisted profile carries the unique name");
    let (profile_id, profile_worker_id, profile_enabled, profile_description) = rows[0].clone();
    assert_eq!(profile_worker_id,worker_id,"the profile belongs to the online Worker");
    assert_eq!(profile_enabled,1,"the submitted enabled=true is persisted");
    assert_eq!(profile_description.as_deref(),Some("Canonical TLS target"));
    drop(connection);

    // The workers read contract exposes the owner's fleet (and the baseline
    // does NOT add a profile array here; the baseline only carries profiles on
    // /admin and /admin/onboarding). Prove owner scoping from that fleet view
    // and prove the created profile from its persisted row, so this does not
    // pin a non-parity field.
    let query = serde_urlencoded::to_string([("view","/account/workers")]).expect("workers view query");
    let page = client.get(format!("{url}/api/ui/state?{query}")).header("cookie",owner_cookie)
        .send().await.expect("owner workers view");
    let page = fixture_json(page,200).await;
    assert!(page["data"]["profiles"].is_null(),"workers view keeps the baseline shape");
    let owner_workers = page["data"]["workers"].as_array().expect("owner fleet");
    assert_eq!(owner_workers.len(),1,"owner sees exactly their own enrolled Worker");
    assert_eq!(owner_workers[0]["id"],worker_id);
    // The same read under the foreign session must not list this Worker.
    let foreign_page = client.get(format!("{url}/api/ui/state?{query}")).header("cookie",session.foreign_cookie)
        .send().await.expect("foreign workers view");
    let foreign_page = fixture_json(foreign_page,200).await;
    let foreign_workers = foreign_page["data"]["workers"].as_array().expect("foreign fleet");
    assert!(foreign_workers.iter().all(|worker| worker["id"]!=worker_id),
        "the created Worker is invisible to the other owner");

    // Seed one foreign-owned profile directly so the refused delete provably
    // targets an existing row rather than a missing one.
    let foreign_profile_id = "44444444-4444-4444-8444-444444444444";
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    sqlx::query("INSERT INTO worker_profiles (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
                 VALUES (?, 'Foreign seeded profile', 'foreign row', ?, '', 1, '2026-12-04', '2026-12-04')")
        .bind(foreign_profile_id).bind(foreign_worker_id.as_str())
        .execute(&mut *connection).await.expect("seed foreign profile");
    drop(connection);
    let delete_url = format!("{url}/account/workers/profiles/{profile_id}/delete");
    let denied = client.post(format!("{url}/account/workers/profiles/{foreign_profile_id}/delete"))
        .header("cookie",owner_cookie).form(&[("_csrf",owner_csrf)]).send().await.expect("foreign profile delete");
    assert_eq!(denied.status().as_u16(),404,"a foreign profile is not found for this owner");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let foreign_exists:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE id=?")
        .bind(foreign_profile_id).fetch_one(&mut *connection).await.expect("foreign profile row");
    assert_eq!(foreign_exists,1,"the refused delete left the foreign row intact");
    assert_eq!(owner_profile_count(&mut connection).await,owner_before+1,"refused delete changed no owner row");
    drop(connection);
    println!("PASS: canonical HTTPS profile delete refuses a foreign profile without deleting the row");

    // Positive delete of the owner's own profile.
    let deleted = client.post(&delete_url).header("cookie",owner_cookie)
        .form(&[("_csrf",owner_csrf)]).send().await.expect("owner profile delete");
    assert_eq!(deleted.status().as_u16(),303,"profile delete redirects");
    assert_eq!(deleted.headers()["location"],"/account/workers");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let own_exists:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE id=?")
        .bind(&profile_id).fetch_one(&mut *connection).await.expect("deleted profile row");
    assert_eq!(own_exists,0,"the owner profile row is gone");
    assert_eq!(owner_profile_count(&mut connection).await,owner_before,"delete restores the exact prior owner count");
    let foreign_exists:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE id=?")
        .bind(foreign_profile_id).fetch_one(&mut *connection).await.expect("foreign profile survives");
    assert_eq!(foreign_exists,1,"the owner delete cannot remove the foreign row");
    drop(connection);
    println!("PASS: canonical HTTPS worker profile create/list/delete persists through the real owner routes");
}

const FIXTURE_CLIENT:&str = "synthetic-go-mcp-client";
const FIXTURE_SECRET:&str = "synthetic-go-mcp-secret";
const FIXTURE_VERIFIER:&str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FIXTURE_CHALLENGE:&str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const FIXTURE_SCOPE:&str = "mcp_worker.read mcp_worker.terminal offline_access";

/// seed_fixture_client
///
/// @description Seed only the existing owner-bound confidential client.
/// Authorization codes and tokens must subsequently traverse HTTPS.
async fn seed_fixture_client(connection:&mut SqliteConnection,url:&str,now:DateTime<Utc>) {

    let redirect_json = serde_json::to_string(&[format!("{url}/fixture-callback")]).expect("fixture redirect");
    let created_at = now.to_rfc3339();
    let hash = oauth_resource_service::hash_token(FIXTURE_SECRET);
    mcp_oauth_repository::create_client(connection,&NewClient {
        id:"synthetic-go-mcp-record",client_id:FIXTURE_CLIENT,client_secret_hash:&hash,is_public:false,
        display_name:"Disposable HTTPS integration",principal_id:"principal:user:owner-fixture",
        profile_id:"synthetic-go-mcp-profile",owner_user_id:Some("owner-fixture"),
        redirect_uris_json:&redirect_json,allowed_scopes_json:r#"["mcp_worker.read","mcp_worker.terminal","offline_access"]"#,
        created_at:&created_at,
    }).await.expect("create synthetic scoped confidential client");
}

/// fixture_json
///
/// @description Check status before decoding a bounded fixture response.
async fn fixture_json(mut response:reqwest::Response,status:u16) -> Value {

    assert_eq!(response.status().as_u16(),status);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.expect("fixture JSON chunk") {
        assert!(bytes.len()+chunk.len()<=1024*1024,"bounded fixture JSON");
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).expect("fixture JSON")
}

/// verify_http_oauth
///
/// @description Follow the existing React request contract over actual TLS.
/// Exercise owner login, consent, code exchange, rotation and cross-client
/// revocation, then retain the valid owner token for the Go coding checks.
async fn verify_http_oauth(client:&reqwest::Client,url:&str) -> zeroize::Zeroizing<String> {

    let redirect = format!("{url}/fixture-callback");
    let resource = format!("{url}/mcp");
    let state = "fixture state +&";
    let query = serde_urlencoded::to_string([
        ("client_id",FIXTURE_CLIENT),("redirect_uri",&redirect),("resource",&resource),
        ("response_type","code"),("scope",FIXTURE_SCOPE),("state",state),
        ("code_challenge",FIXTURE_CHALLENGE),("code_challenge_method","S256"),
    ]).expect("authorization query");
    let view = format!("/oauth/authorize?{query}");
    let ui_url = |view:&str| format!("{url}/api/ui/state?{}",serde_urlencoded::to_string([("view",view)]).expect("UI query"));
    let anonymous = client.get(ui_url("/login")).header("accept","application/json").send().await.expect("React login state");
    let cookie = anonymous.headers()["set-cookie"].to_str().expect("anonymous cookie").split(';').next().expect("cookie pair").to_owned();
    let login = fixture_json(anonymous,200).await;
    assert!(login["role"].is_null());
    let csrf = login["csrfToken"].as_str().expect("anonymous CSRF");
    let response = client.post(format!("{url}/login")).header("accept","application/json").header("cookie",&cookie)
        .form(&[("username","fixture"),("password","synthetic-owner-password"),("_csrf",csrf),("returnTo",&view)])
        .send().await.expect("React JSON login");
    let owner_cookie = response.headers()["set-cookie"].to_str().expect("owner cookie").split(';').next().expect("cookie pair").to_owned();
    assert_ne!(cookie,owner_cookie);
    let login = fixture_json(response,200).await;
    assert_eq!(login["redirectTo"],view);
    let old_session = client.get(ui_url("/account")).header("cookie",&cookie).send().await.expect("old session");
    assert_eq!(old_session.status().as_u16(),401);
    let preview = client.get(ui_url(&view)).header("cookie",&owner_cookie).header("accept","application/json").send().await.expect("React consent state");
    assert_eq!(preview.headers()["cache-control"],"no-store, private");
    let preview = fixture_json(preview,200).await;
    assert_eq!(preview["role"],"user");
    assert_eq!(preview["identity"]["id"],"owner-fixture");
    assert_eq!(preview["runtime"]["toolCount"],15);
    assert_eq!(preview["endpoint"],resource);
    let csrf = preview["csrfToken"].as_str().expect("owner CSRF");
    let consent = &preview["data"]["consent"];
    let mut form = Vec::new();
    for key in ["client_id","redirect_uri","scope","state","code_challenge","code_challenge_method","resource"] {
        form.push((key,consent[key].as_str().expect("React consent field")));
    }
    assert_eq!(consent["client_id"],FIXTURE_CLIENT);
    assert_eq!(consent["redirectUri"],redirect);
    assert_eq!(consent["state"],state);
    assert_eq!(consent["code_challenge"],FIXTURE_CHALLENGE);
    assert_eq!(consent["scopes"],json!(["mcp_worker.read","mcp_worker.terminal","offline_access"]));
    form.push(("action","allow"));
    let mut invalid_form = form.clone();
    invalid_form.push(("_csrf","invalid"));
    let denied = client.post(format!("{url}/oauth/authorize")).header("cookie",&owner_cookie).form(&invalid_form).send().await.expect("CSRF denial");
    assert_eq!(denied.status().as_u16(),403);
    form.push(("_csrf",csrf));
    let consent = client.post(format!("{url}/oauth/authorize")).header("cookie",&owner_cookie).form(&form).send().await.expect("owner consent");
    assert_eq!(consent.status().as_u16(),302);
    let location = url::Url::parse(consent.headers()["location"].to_str().expect("callback")).expect("callback URL");
    assert_eq!(location.origin(),url::Url::parse(url).expect("issuer").origin());
    assert_eq!(location.path(),"/fixture-callback");
    let fields:std::collections::HashMap<_,_> = location.query_pairs().into_owned().collect();
    assert_eq!(fields.get("state").map(String::as_str),Some(state));
    assert_eq!(fields.get("iss").map(String::as_str),Some(url));
    let code = zeroize::Zeroizing::new(fields.get("code").expect("authorization code").clone());
    let token_url = format!("{url}/oauth/token");
    let exchange = [("grant_type","authorization_code"),("client_id",FIXTURE_CLIENT),("client_secret",FIXTURE_SECRET),
        ("code",code.as_str()),("redirect_uri",&redirect),("resource",&resource),("code_verifier",FIXTURE_VERIFIER)];
    let mut invalid_exchange = exchange;
    invalid_exchange[6].1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let invalid = client.post(&token_url).form(&invalid_exchange).send().await.expect("wrong PKCE");
    assert_eq!(fixture_json(invalid,400).await["error"],"invalid_grant");
    let response = client.post(&token_url).form(&exchange).send().await.expect("code exchange");
    assert_eq!(response.headers()["cache-control"],"no-store");
    let tokens = fixture_json(response,200).await;
    let first = zeroize::Zeroizing::new(tokens["access_token"].as_str().expect("access").to_owned());
    let refresh = zeroize::Zeroizing::new(tokens["refresh_token"].as_str().expect("refresh").to_owned());
    let replay = client.post(&token_url).form(&exchange).send().await.expect("code replay");
    assert_eq!(fixture_json(replay,400).await["error"],"invalid_grant");
    let first_identity = call_fixture_tool(client,url,&first,"runtime_info",json!({})).await;
    assert_eq!(first_identity["tool_count"],15);
    let rotation = client.post(&token_url).form(&[("grant_type","refresh_token"),("client_id",FIXTURE_CLIENT),
        ("client_secret",FIXTURE_SECRET),("refresh_token",refresh.as_str()),("resource",&resource)]).send().await.expect("refresh");
    let tokens = fixture_json(rotation,200).await;
    let access = zeroize::Zeroizing::new(tokens["access_token"].as_str().expect("rotated access").to_owned());
    assert_ne!(access.as_str(),first.as_str());
    assert_ne!(tokens["refresh_token"].as_str(),Some(refresh.as_str()));
    let replacement_refresh = zeroize::Zeroizing::new(tokens["refresh_token"].as_str().expect("replacement refresh").to_owned());
    // Baseline replay revokes the refresh family, not already issued access
    // tokens. Preserve that distinction for the subsequent Go coding checks.
    for token in [&refresh,&replacement_refresh] {
        let response = client.post(&token_url).form(&[("grant_type","refresh_token"),("client_id",FIXTURE_CLIENT),
            ("client_secret",FIXTURE_SECRET),("refresh_token",token.as_str()),("resource",&resource)])
            .send().await.expect("refresh family replay");
        assert_eq!(fixture_json(response,400).await["error"],"invalid_grant");
    }

    let registration = client.post(format!("{url}/oauth/register")).header("content-type","application/json")
        .body(json!({"client_name":"Foreign fixture","redirect_uris":[redirect],"scope":"mcp_worker.read offline_access","token_endpoint_auth_method":"none",
            "grant_types":["authorization_code","refresh_token"],"response_types":["code"]}).to_string()).send().await.expect("public registration");
    let foreign = fixture_json(registration,201).await;
    assert!(foreign.get("client_secret").is_none());
    let foreign_id = foreign["client_id"].as_str().expect("foreign client");
    let revoke_url = format!("{url}/oauth/revoke");
    let response = client.post(&revoke_url).form(&[("client_id",foreign_id),("token",access.as_str())]).send().await.expect("foreign revoke");
    assert_eq!(response.status().as_u16(),200);
    let identity = call_fixture_tool(client,url,&access,"runtime_info",json!({})).await;
    assert_eq!(identity["tool_count"],15,"foreign revoke cannot affect owner grant");
    let response = client.post(&revoke_url).form(&[("client_id",FIXTURE_CLIENT),("client_secret",FIXTURE_SECRET),("token",first.as_str()),("token_type_hint","access_token")]).send().await.expect("owner revoke first access");
    assert_eq!(response.status().as_u16(),200);
    let response = client.post(format!("{url}/mcp")).bearer_auth(first.as_str()).header("content-type","application/json")
        .header("accept","application/json, text/event-stream").body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string()).send().await.expect("revoked access");
    assert_eq!(fixture_json(response,401).await["code"],"REVOKED_TOKEN");
    let activity = client.get(ui_url("/account/activity")).header("cookie",&owner_cookie).send().await.expect("React activity");
    let activity = fixture_json(activity,200).await;
    let logs = activity["data"]["logs"].as_array().expect("owner audit rows");
    assert_eq!(logs.len(),2);
    assert!(!activity.to_string().contains(access.as_str()));
    let logout = client.post(format!("{url}/logout")).header("cookie",&owner_cookie).form(&[("_csrf",csrf)]).send().await.expect("logout");
    assert_eq!(logout.status().as_u16(),302);
    assert!(logout.headers()["set-cookie"].to_str().expect("expired cookie").contains("Max-Age=0"));
    let denied = client.get(ui_url("/account/activity")).header("cookie",&owner_cookie).send().await.expect("destroyed session");
    assert_eq!(denied.status().as_u16(),401);
    println!("PASS: canonical HTTPS OAuth PKCE, refresh, scoped revoke and React-shaped browser session lifecycle");

    access
}

async fn call_fixture_tool(client:&reqwest::Client,url:&str,access:&str,name:&str,arguments:Value) -> Value {

    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let decoded = send_fixture_rpc(client,url,access,body).await;
    assert_ne!(decoded["result"]["isError"],true,"fixture MCP error: {}",decoded["result"]["content"]);
    assert!(decoded.get("error").is_none(),"fixture MCP protocol error");
    decoded["result"]["structuredContent"].clone()
}

/// send_fixture_rpc
///
/// @description Drain the actual bounded HTTPS SSE response, including
/// protocol errors, before checking the completed request audit.
async fn send_fixture_rpc(client:&reqwest::Client,url:&str,access:&str,body:Value) -> Value {

    let mut response = client.post(format!("{url}/mcp")).bearer_auth(access)
        .header("content-type","application/json").header("accept","application/json, text/event-stream")
        .header("mcp-protocol-version","2025-03-26").body(body.to_string()).send().await.expect("trusted HTTPS fixture request");
    assert_eq!(response.status().as_u16(),200);
    let media = response.headers()["content-type"].to_str().expect("content type").to_owned();
    assert!(media.starts_with("text/event-stream"),"real HTTPS SSE");
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.expect("fixture response chunk") {
        assert!(bytes.len()+chunk.len()<=65536,"bounded integration response");
        bytes.extend_from_slice(&chunk);
    }
    mcp_response::decode_response(&media,&bytes)
}

async fn verify_coding_tools(client:&reqwest::Client,url:&str,access:&str,worker_id:&str,workspace:&Path) {

    let search = call_fixture_tool(client,url,access,"code_search",json!({
        "worker":worker_id,"cwd":workspace,"query":"SECOND","glob":"fixture.txt","case_sensitive":false,
    })).await;
    assert_eq!(search["match_count"],1);
    assert_eq!(search["truncated"],false);
    assert_eq!(search["matches"][0]["line"],2);
    assert_eq!(search["matches"][0]["column"],1);
    assert_eq!(search["matches"][0]["text"],"second");
    let missing = call_fixture_tool(client,url,access,"code_search",json!({
        "worker":worker_id,"cwd":workspace,"query":"absent-needle","glob":"fixture.txt",
    })).await;
    assert_eq!(missing["match_count"],0);
    assert_eq!(missing["truncated"],false);
    println!("PASS: verified HTTPS MCP code_search with actual ripgrep and no-match result");

    assert!(Path::new("/fixture-git").is_dir(),"read-only development Git fixture mount required");
    let repository = workspace.join("git-fixture");
    let status = Command::new("git")
        .args(["clone","--shared","--single-branch","--branch","dev/laravel-rust-v4","/fixture-git"])
        .arg(&repository).stdout(Stdio::null()).stderr(Stdio::null()).status().expect("clone disposable baseline");
    assert!(status.success(),"clone fixture");
    let snapshot = call_fixture_tool(client,url,access,"repo_snapshot",json!({
        "worker":worker_id,"repo":repository,"base":"HEAD",
    })).await;
    assert_eq!(snapshot["head"],"702d72bf369e47dfff446fc90a141e0ef2c763da");
    assert_eq!(snapshot["base_sha"],snapshot["head"]);
    assert_eq!(snapshot["dirty"],false);

    // Stage a rename only in this disposable clone; never create a commit.
    std::fs::rename(repository.join("README.md"),repository.join("fixture -> renamed.md")).expect("rename fixture");
    let status = Command::new("git").current_dir(&repository)
        .args(["add","-A","--","README.md","fixture -> renamed.md"]).status().expect("stage fixture rename");
    assert!(status.success());
    let snapshot = call_fixture_tool(client,url,access,"repo_snapshot",json!({
        "worker":worker_id,"repo":repository,
    })).await;
    assert_eq!(snapshot["dirty"],true);
    assert_eq!(snapshot["changed_files"],json!([{"path":"fixture -> renamed.md","status":"R "}]));
    let diff = call_fixture_tool(client,url,access,"git_diff",json!({
        "worker":worker_id,"repo":repository,"base":"HEAD","max_diff_bytes":65536,
    })).await;
    assert_eq!(diff["file_count"],1);
    assert_eq!(diff["files"],json!([{"path":"fixture -> renamed.md","status":"R100","additions":0,"deletions":0}]));
    assert!(diff["diff"].as_str().expect("actual diff").contains("rename from README.md"));
    assert_eq!(diff["diff_truncated"],false);
    println!("PASS: verified HTTPS MCP repo_snapshot and git_diff on disposable baseline clone");
}

async fn verify_file_mutations(client:&reqwest::Client,url:&str,access:&str,worker_id:&str,workspace:&Path) {

    let path = workspace.join("mutation-fixture").join("test.txt");
    let initial = "alpha\r\nbeta\nalpha\n";
    let initial_hash = oauth_resource_service::hash_token(initial);
    let result = call_fixture_tool(client,url,access,"file_write",json!({
        "worker":worker_id,"path":path,"content":initial,"create_dirs":true,
    })).await;
    assert_eq!(result["success"],true);
    assert_eq!(result["sha256"],initial_hash);
    assert_eq!(result["size"],initial.len());
    assert_eq!(result["created_dirs"],true);
    assert_eq!(std::fs::read_to_string(&path).expect("actual created file"),initial);
    let updated = "omega\r\nbeta\nomega\n";
    let updated_hash = oauth_resource_service::hash_token(updated);
    let result = call_fixture_tool(client,url,access,"file_patch",json!({
        "worker":worker_id,"path":path,"old_text":"alpha","new_text":"omega","expected_count":2,
        "expected_sha256":initial_hash.to_uppercase(),
    })).await;
    assert_eq!(result["success"],true);
    assert_eq!(result["before_sha256"],initial_hash);
    assert_eq!(result["after_sha256"],updated_hash);
    assert_eq!(result["replacements"],2);
    assert_eq!(std::fs::read_to_string(&path).expect("actual patched file"),updated);
    let denied = send_fixture_rpc(client,url,access,json!({"jsonrpc":"2.0","id":41,"method":"tools/call","params":{
        "name":"file_write","arguments":{"worker":worker_id,"path":path,"content":"must not overwrite","expected_sha256":initial_hash}
    }})).await;
    assert_eq!(denied["result"]["isError"],true);
    assert!(denied["result"]["content"][0]["text"].as_str().expect("error").starts_with("FILE_CHANGED:"));
    assert_eq!(std::fs::read_to_string(&path).expect("stale guard did not mutate"),updated);
    let denied = send_fixture_rpc(client,url,access,json!({"jsonrpc":"2.0","id":42,"method":"tools/call","params":{
        "name":"file_patch","arguments":{"worker":worker_id,"path":path,"old_text":"omega","new_text":"x","expected_count":1}
    }})).await;
    assert_eq!(denied["result"]["isError"],true);
    assert!(denied["result"]["content"][0]["text"].as_str().expect("error").starts_with("PATCH_CONTEXT_MISMATCH:"));
    assert_eq!(std::fs::read_to_string(&path).expect("context mismatch did not mutate"),updated);
    let symlink = workspace.join("mutation-symlink");
    std::os::unix::fs::symlink(&path,&symlink).expect("disposable symlink");
    let denied = send_fixture_rpc(client,url,access,json!({"jsonrpc":"2.0","id":43,"method":"tools/call","params":{
        "name":"file_write","arguments":{"worker":worker_id,"path":symlink,"content":"must not follow symlink"}
    }})).await;
    assert_eq!(denied["result"]["isError"],true);
    assert!(std::fs::symlink_metadata(&symlink).expect("symlink preserved").file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&path).expect("symlink target unchanged"),updated);
    let final_content = "verified replacement\n";
    let result = call_fixture_tool(client,url,access,"file_write",json!({
        "worker":worker_id,"path":path,"content":final_content,"expected_sha256":updated_hash
    })).await;
    assert_eq!(result["sha256"],oauth_resource_service::hash_token(final_content));
    assert_eq!(std::fs::read_to_string(&path).expect("actual guarded replacement"),final_content);
    println!("PASS: real HTTPS file_write/file_patch, stale hash/count/symlink denials and exact Go readback");
}
