//! Actual executable integration, not an in-process Router substitute.
//! Optional built UI and unchanged Go binary are explicit test inputs.
#[path="fixtures/mcp_response.rs"]
mod mcp_response;

use std::fs::{self,File};
use std::os::unix::fs::{PermissionsExt,symlink};
use std::path::{Path,PathBuf};
use std::process::{Child,Command,ExitStatus,Stdio};
use std::time::Duration;
use reqwest::{Client,Response};
use serde_json::{Value,json};
use zeroize::Zeroizing;

const ADMIN_PASSWORD:&str = "synthetic-conversion-admin";
const USER_PASSWORD:&str = "synthetic-conversion-owner";
const VERIFIER:&str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE:&str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SCOPE:&str = "mcp_worker.read mcp_worker.terminal offline_access";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {

        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_exit(child:&mut ChildGuard) -> ExitStatus {

    tokio::time::timeout(Duration::from_secs(25),async {
        loop {
            if let Some(status) = child.0.try_wait().expect("poll child") {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("child exit deadline")
}

async fn terminate(child:&mut ChildGuard) {

    let status = Command::new("kill").args(["-TERM",&child.0.id().to_string()]).status().expect("signal own child");
    assert!(status.success());
    assert!(wait_exit(child).await.success(),"graceful process exit");
}

fn openssl(root:&Path,args:&[&str]) {

    assert!(Command::new("openssl").current_dir(root).args(args)
        .stdout(Stdio::null()).stderr(Stdio::null()).status().expect("openssl").success());
}

fn write_private(path:&Path,bytes:&[u8]) {

    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(path).expect("create private file");
    file.write_all(bytes).expect("write private file");
}

fn start_child(root:&Path) -> ChildGuard {

    let log = File::create(root.join("gateway.log")).expect("gateway log");
    let child = Command::new(env!("CARGO_BIN_EXE_mcp-worker-v4-poc")).arg("dev-serve").arg(root)
        .env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin").env("HOME",root)
        .stdout(log.try_clone().expect("log clone")).stderr(log).stdin(Stdio::null())
        .spawn().expect("start actual backend executable");

    ChildGuard(child)
}

async fn start_gateway(root:&Path) -> (ChildGuard,String) {

    let mut child = start_child(root);
    let origin = tokio::time::timeout(Duration::from_secs(10),async {
        loop {
            let log = fs::read_to_string(root.join("gateway.log")).expect("read startup log");
            if let Some(origin) = log.lines().find_map(|line| line.strip_prefix("Development gateway listening on ")
                .and_then(|line| line.split_once(';')).map(|(origin,_)| origin.to_owned())) {
                return origin;
            }
            assert!(child.0.try_wait().expect("poll server").is_none(),"gateway startup failed: {log}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }).await.expect("gateway startup deadline");

    (child,origin)
}

async fn response_json(response:Response,status:u16) -> Value {

    assert_eq!(response.status().as_u16(),status,"unexpected HTTP status");
    serde_json::from_slice(&response.bytes().await.expect("body")).expect("JSON")
}

fn cookie(response:&Response) -> String {

    response.headers()["set-cookie"].to_str().expect("session cookie").split(';').next().expect("cookie pair").to_owned()
}

async fn ui(client:&Client,origin:&str,session:&str,view:&str) -> Value {

    let query = serde_urlencoded::to_string([("view",view)]).expect("view query");
    let response = client.get(format!("{origin}/api/ui/state?{query}")).header("cookie",session)
        .header("accept","application/json").send().await.expect("UI API");
    response_json(response,200).await
}

async fn login(client:&Client,origin:&str,username:&str,password:&str,view:&str) -> (String,String) {

    let response = client.get(format!("{origin}/api/ui/state?view=%2Flogin")).send().await.expect("login state");
    let anonymous = cookie(&response);
    let state = response_json(response,200).await;
    assert!(state["role"].is_null());
    let csrf = state["csrfToken"].as_str().expect("anonymous CSRF");
    let denied = client.post(format!("{origin}/login")).header("cookie",&anonymous).header("accept","application/json")
        .form(&[("username",username),("password",password),("_csrf","wrong")]).send().await.expect("CSRF denial");
    assert_eq!(denied.status().as_u16(),403);
    let response = client.post(format!("{origin}/login")).header("cookie",&anonymous).header("accept","application/json")
        .form(&[("username",username),("password",password),("_csrf",csrf)]).send().await.expect("login");
    let session = cookie(&response);
    assert_ne!(session,anonymous);
    let _ = response_json(response,200).await;
    let page = ui(client,origin,&session,view).await;
    let csrf = page["csrfToken"].as_str().expect("authenticated CSRF").to_owned();

    (session,csrf)
}

async fn rpc(client:&Client,origin:&str,access:&str,method:&str,params:Value) -> Value {
    let result=rpc_raw(client,origin,access,method,params).await;
    assert_ne!(result["isError"],true,"MCP tool must succeed: {result}");
    result
}

async fn rpc_raw(client:&Client,origin:&str,access:&str,method:&str,params:Value) -> Value {

    let response = client.post(format!("{origin}/mcp")).bearer_auth(access)
        .header("accept","application/json, text/event-stream").header("content-type","application/json")
        .header("mcp-protocol-version","2025-03-26")
        .body(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string())
        .send().await.expect("actual executable MCP");
    assert_eq!(response.status().as_u16(),200);
    let media = response.headers()["content-type"].to_str().expect("SSE").to_owned();
    assert!(media.starts_with("text/event-stream"));
    let result = mcp_response::decode_response(&media,&response.bytes().await.expect("SSE body"));
    assert!(result.get("error").is_none());

    result["result"].clone()
}

async fn owner_token(client:&Client,origin:&str,session:&str,csrf:&str) -> Zeroizing<String> {

    let redirect = format!("{origin}/conversion-callback");
    let resource = format!("{origin}/mcp");
    let response = client.post(format!("{origin}/account/clients")).header("cookie",session).form(&[
        ("_csrf",csrf),("display_name","Conversion client"),("redirect_uris",&redirect),("scopes",SCOPE)
    ]).send().await.expect("actual client creation");
    assert_eq!(response.status().as_u16(),302);
    let page = ui(client,origin,session,"/account/clients").await;
    let id = page["secret"]["clientId"].as_str().expect("created client ID");
    let secret = Zeroizing::new(page["secret"]["clientSecret"].as_str().expect("one-time secret").to_owned());
    assert!(ui(client,origin,session,"/account/clients").await["secret"].is_null());

    let query = serde_urlencoded::to_string([
        ("client_id",id),("redirect_uri",&redirect),("resource",&resource),("response_type","code"),
        ("scope",SCOPE),("state","conversion-state"),("code_challenge",CHALLENGE),("code_challenge_method","S256")
    ]).expect("consent query");
    let legacy=client.get(format!("{origin}/oauth/authorize?{query}")).header("cookie",session).header("accept","*/*")
        .send().await.expect("legacy consent form");
    assert_eq!(legacy.status().as_u16(),200);
    assert!(legacy.headers()["content-type"].to_str().expect("legacy media").starts_with("text/html"));
    let html=legacy.text().await.expect("consent document");
    assert!(html.contains("Authorize MCP Access"));
    assert!(html.contains("Conversion client"));
    assert!(html.contains(r#"name="_csrf""#));
    assert!(html.contains(r#"name="action" value="allow""#));
    assert!(html.contains(r#"name="code_challenge_method" value="S256""#));
    let preview = ui(client,origin,session,&format!("/oauth/authorize?{query}")).await;
    let consent = &preview["data"]["consent"];
    let mut form = Vec::new();
    for field in ["client_id","redirect_uri","scope","state","code_challenge","code_challenge_method","resource"] {
        form.push((field,consent[field].as_str().expect("consent field")));
    }
    form.extend([("action","allow"),("_csrf",csrf)]);
    let response = client.post(format!("{origin}/oauth/authorize")).header("cookie",session).form(&form)
        .send().await.expect("consent");
    assert_eq!(response.status().as_u16(),302);
    let callback = url::Url::parse(response.headers()["location"].to_str().expect("callback")).expect("URL");
    let fields:std::collections::HashMap<_,_> = callback.query_pairs().into_owned().collect();
    assert_eq!(fields["state"],"conversion-state");
    let response = client.post(format!("{origin}/oauth/token")).form(&[
        ("grant_type","authorization_code"),("client_id",id),("client_secret",secret.as_str()),
        ("code",&fields["code"]),("redirect_uri",&redirect),("resource",&resource),("code_verifier",VERIFIER)
    ]).send().await.expect("PKCE exchange");
    let tokens = response_json(response,200).await;
    assert_eq!(tokens["expires_in"],123);

    Zeroizing::new(tokens["access_token"].as_str().expect("access token").to_owned())
}

async fn verify_go(client:&Client,origin:&str,owner_session:(&str,&str),access:&str,root:&Path,binary:&Path,admin_session:(&str,&str)) {

    let (session,csrf)=owner_session;

    let home = root.join("go-home");
    let user_home = root.join("user-home");
    fs::create_dir(&user_home).expect("disposable user home");
    let workspace = root.join("workspace");
    fs::create_dir(&home).expect("private Go home");
    fs::set_permissions(&home,fs::Permissions::from_mode(0o700)).expect("restrict Go home");
    fs::create_dir(&workspace).expect("disposable workspace");
    let response = client.post(format!("{origin}/account/workers/enrollment")).header("cookie",session)
        .header("accept","application/json").form(&[("_csrf",csrf),("ttl_seconds","600")])
        .send().await.expect("personal enrollment");
    let enrollment = response_json(response,201).await;
    let token = Zeroizing::new(enrollment["enrollment"]["token"].as_str().expect("one-use token").to_owned());
    let log = File::create(home.join("login.log")).expect("private log");
    let mut login = ChildGuard(Command::new(binary).args(["login","--server",origin,"--name","Conversion Worker","--roots",
        workspace.to_str().expect("workspace path"),"--no-start"])
        .env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin").env("HOME",&user_home)
        .env("MCP_WORKER_WORKER_HOME",&home).env("SSL_CERT_FILE",root.join("ca-cert.pem"))
        .env("MCP_WORKER_WORKER_ENROLLMENT_TOKEN",token.as_str()).current_dir(&workspace)
        .stdout(log.try_clone().expect("log clone")).stderr(log).stdin(Stdio::null())
        .spawn().expect("unchanged Go login"));
    assert!(wait_exit(&mut login).await.success(),"actual Go CLI enrollment");
    let state:Value = serde_json::from_slice(&fs::read(home.join("state.json")).expect("private state")).expect("Go state");
    let worker_id = state["worker_id"].as_str().expect("enrolled Worker ID");
    let log = File::create(home.join("worker.log")).expect("worker log");
    let mut worker = ChildGuard(Command::new(binary).arg("run").env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME",&user_home).env("MCP_WORKER_WORKER_HOME",&home).env("SSL_CERT_FILE",root.join("ca-cert.pem"))
        .current_dir(&workspace).stdout(log.try_clone().expect("log clone")).stderr(log).stdin(Stdio::null())
        .spawn().expect("unchanged Go WSS process"));
    tokio::time::timeout(Duration::from_secs(12),async {
        loop {
            assert!(worker.0.try_wait().expect("worker process").is_none(),"Go worker exited");
            let response = client.get(format!("{origin}/account/workers/connection-status")).header("cookie",session)
                .send().await.expect("fleet status");
            let fleet = response_json(response,200).await;
            if fleet["workers"].as_array().expect("fleet").iter().any(|row| row["id"]==worker_id && row["connected"]==true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }).await.expect("actual WSS registration");
    let response=client.get(format!("{origin}/account/workers/connection-status?check={worker_id}"))
        .header("cookie",session).send().await.expect("actual Go Ping/Pong");
    let fleet=response_json(response,200).await;
    assert_eq!(fleet["probe"]["id"],worker_id);
    assert_eq!(fleet["probe"]["ok"],true);
    assert!(fleet["probe"]["reason"].is_null());
    assert!(fleet["probe"]["latency_ms"].as_u64().expect("measured Pong latency")<1500);
    let response=client.get(format!("{origin}/admin/workers/connection-status?check={worker_id}"))
        .header("cookie",admin_session.0).send().await.expect("foreign scope probe");
    assert!(response_json(response,200).await["probe"].is_null());
    println!("PASS: actual unchanged Go WSS Ping/Pong through React status API; foreign scope not probed");

    let result = rpc(client,origin,access,"tools/call",json!({"name":"workspace_exec","arguments":{
        "worker":worker_id,"cwd":workspace,"command":"printf %s conversion-ok","timeout_ms":5000
    }})).await;
    assert_eq!(result["structuredContent"]["stdout"],"conversion-ok");
    let file = workspace.join("convert.txt");
    let result = rpc(client,origin,access,"tools/call",json!({"name":"file_write","arguments":{
        "worker":worker_id,"path":file,"content":"actual backend conversion\n"
    }})).await;
    assert_eq!(result["structuredContent"]["success"],true);
    assert_eq!(fs::read_to_string(&file).expect("actual file"),"actual backend conversion\n");
    println!("PASS: executable HTTPS OAuth -> unchanged Go CLI/WSS -> actual workspace_exec and file_write");
    let result=rpc(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker_id,"timeout_ms":10000,
        "code":format!("const cwd={}; let count=0; for(let i=0;i<2;i++){{const r=tools.workspace_exec({{cwd,command:'printf %s code-mode-ok',timeout_ms:2000}}); if(r.stdout==='code-mode-ok')count++;}} return {{count}};",serde_json::to_string(&workspace).expect("workspace path JSON"))
    }})).await;
    assert_eq!(result["structuredContent"],json!({"value":{"count":2},"tool_calls":2}));
    println!("PASS: Code Mode actual HTTPS -> authorized dispatcher -> two unchanged Go WSS jobs");
    let denied=rpc_raw(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker_id,"code":"tools.workspace_exec({worker:'22222222-2222-4222-8222-222222222222',command:'printf fixture'}); return 1;"
    }})).await;
    assert_eq!(denied["isError"],true);
    assert!(denied.to_string().contains("CODE_MODE_TOOL_DENIED"));
    let denied=rpc_raw(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":"22222222-2222-4222-8222-222222222222","code":"return tools.workspace_exec({command:'printf fixture'});"
    }})).await;
    assert_eq!(denied["isError"],true);
    assert!(denied.to_string().contains("PROFILE_NOT_FOUND"));
    println!("PASS: Code Mode denies cross-Worker argument override and unowned/missing UUID");
    {
        use laravel::db::sqlx::{self,Connection,SqliteConnection,sqlite::SqliteConnectOptions};
        let options=SqliteConnectOptions::new().filename(root.join("mcp_worker.sqlite")).busy_timeout(Duration::from_secs(3));
        let mut db=SqliteConnection::connect_with(&options).await.expect("disposable alias fixture");
        let alias="22222222-2222-4222-8222-222222222222";
        sqlx::query("INSERT INTO worker_profiles (id,name,worker_id,tmux_session,created_at,updated_at) VALUES ('code-mode-alias-fixture',?,?,'fixture','2026-12-04','2026-12-04')").bind(alias).bind(worker_id).execute(&mut db).await.expect("UUID-looking profile alias");
        let legacy=rpc(client,origin,access,"tools/call",json!({"name":"workspace_exec","arguments":{"profile":alias,"cwd":workspace,"command":"printf %s legacy-ok"}})).await;
        assert_eq!(legacy["structuredContent"]["stdout"],"legacy-ok");
        let strict=rpc_raw(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{"worker":alias,"code":"return tools.workspace_exec({command:'printf fixture'});"}})).await;
        assert_eq!(strict["isError"],true);
        assert!(strict.to_string().contains("PROFILE_NOT_FOUND"));
        assert_eq!(sqlx::query("DELETE FROM worker_profiles WHERE id='code-mode-alias-fixture'").execute(&mut db).await.expect("remove disposable alias").rows_affected(),1);
        println!("PASS: Code Mode strict UUID lookup denies alias fallback while legacy tools retain it");
    }
    let aggregate=rpc_raw(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker_id,"timeout_ms":10000,
        "code":format!("const cwd={}; for(let i=0;i<3;i++){{tools.workspace_exec({{cwd,command:'yes x | head -c 200000',timeout_ms:2000}});}} return 1;",serde_json::to_string(&workspace).unwrap())
    }})).await;
    assert_eq!(aggregate["isError"],true);
    assert!(aggregate.to_string().contains("CODE_MODE_LIMIT"),"{aggregate}");
    println!("PASS: aggregate intermediate output limit across actual WSS jobs");


    let marker=workspace.join("code-mode-mutation.txt");
    let denied=rpc_raw(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker_id,"timeout_ms":1500,
        "code":format!("tools.file_write({{path:{},content:'committed once'}}); while(true){{}}",serde_json::to_string(&marker).unwrap())
    }})).await;
    assert_eq!(denied["isError"],true);
    assert!(denied.to_string().contains("CODE_MODE_OUTCOME_UNKNOWN"));
    assert_eq!(fs::read_to_string(&marker).expect("committed mutation"),"committed once");
    println!("PASS: workflow timeout after write preserves committed effects and reports uncertainty");

    let result=rpc(client,origin,access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker_id,"code":"return {ok:true};"
    }})).await;
    assert_eq!(result["structuredContent"]["value"]["ok"],true);
    println!("PASS: canceled/timed-out workflow releases runner admission");


    let remove = format!("{origin}/account/workers/{worker_id}/remove");
    let response = client.post(&remove).header("cookie",session).form(&[("_csrf","wrong")])
        .send().await.expect("remote remove CSRF");
    assert_eq!(response.status().as_u16(),403);
    let response = client.post(format!("{origin}/admin/workers/{worker_id}/remove")).header("cookie",admin_session.0)
        .form(&[("_csrf",admin_session.1)]).send().await.expect("cross-scope remote remove");
    assert_eq!(response.status().as_u16(),404);
    // Running the original read-only fixture binary outside an installer
    // current directory must be rejected by the unchanged Go safety check.
    let response = client.post(&remove).header("cookie",session).form(&[("_csrf",csrf)])
        .send().await.expect("unsafe remote uninstall refused");
    assert_eq!(response.status().as_u16(),409);
    assert!(home.join("state.json").is_file() && binary.is_file());
    let fleet = ui(client,origin,session,"/account/workers").await;
    assert!(fleet["data"]["workers"].as_array().expect("fleet").iter().any(|row|row["id"]==worker_id));
    terminate(&mut worker).await;
    tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            let fleet = ui(client,origin,session,"/account/workers").await;
            if fleet["data"]["workers"].as_array().expect("fleet").iter().any(|row|row["id"]==worker_id && row["connected"]==false) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("original worker disconnected");
    let response = client.post(&remove).header("cookie",session).form(&[("_csrf",csrf)])
        .send().await.expect("offline remove refused");
    assert_eq!(response.status().as_u16(),409);

    // Only this disposable copy, its installation directory and its private
    // Worker home may be removed. The read-only source binary is untouched.
    let install = root.join("isolated-install");
    let current = install.join("current");
    fs::create_dir_all(&current).expect("disposable installer directory");
    let installed_binary = current.join("worker_mcp");
    fs::copy(binary,&installed_binary).expect("copy unchanged Go executable");
    fs::set_permissions(&installed_binary,fs::Permissions::from_mode(0o700)).expect("private executable");
    fs::write(home.join("install-root"),install.to_str().expect("install path")).expect("disposable install marker");
    let log = File::create(root.join("installed-worker.log")).expect("private worker log");
    let mut installed = ChildGuard(Command::new(&installed_binary).arg("run").env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME",&user_home).env("MCP_WORKER_WORKER_HOME",&home).env("SSL_CERT_FILE",root.join("ca-cert.pem"))
        .current_dir(&workspace).stdout(log.try_clone().expect("log clone")).stderr(log).stdin(Stdio::null())
        .spawn().expect("disposable installed Worker"));
    tokio::time::timeout(Duration::from_secs(12),async {
        loop {
            assert!(installed.0.try_wait().expect("installed Worker status").is_none(),"installed Worker exited early");
            let fleet = ui(client,origin,session,"/account/workers").await;
            if fleet["data"]["workers"].as_array().expect("fleet").iter().any(|row|row["id"]==worker_id && row["connected"]==true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }).await.expect("installed Worker connects");
    let response = client.post(&remove).header("cookie",session).form(&[("_csrf",csrf)])
        .send().await.expect("acknowledged remote uninstall");
    assert_eq!(response.status().as_u16(),302);
    assert!(wait_exit(&mut installed).await.success(),"unchanged Go self-uninstall exits successfully");
    assert!(!install.exists() && !home.exists());
    assert!(binary.is_file() && file.is_file() && user_home.is_dir());
    let fleet = ui(client,origin,session,"/account/workers").await;
    assert!(!fleet["data"]["workers"].as_array().expect("fleet").iter().any(|row|row["id"]==worker_id));
    assert!(fleet["flash"]["success"].as_str().expect("flash").contains("Worker removed remotely"));
    println!("PASS: real Go remote uninstall: CSRF/cross-scope/offline/unsafe denied; acknowledged disposable install removed and server row deleted");
}

#[tokio::test]
async fn actual_dev_executable_serves_existing_ui_and_protected_backend() {

    let directory = tempfile::tempdir_in("/tmp").expect("private directory");
    let root = directory.path();
    fs::set_permissions(root,fs::Permissions::from_mode(0o700)).expect("private directory");
    File::create(root.join("mcp_worker.sqlite")).expect("explicit empty disposable database");
    write_private(&root.join("config.json"),json!({"port":0,"admin_username":"fixture-admin",
        "admin_password":ADMIN_PASSWORD,"session_secret":"synthetic-conversion-session-secret-32",
        "application_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }).to_string().as_bytes());
    openssl(root,&["req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca-key.pem","-out","ca-cert.pem","-days","1",
        "-subj","/CN=Conversion test CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(root,&["req","-new","-newkey","rsa:2048","-nodes","-keyout","tls-key.pem","-out","tls.csr","-subj","/CN=127.0.0.1"]);
    fs::write(root.join("tls.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").expect("certificate extensions");
    openssl(root,&["x509","-req","-in","tls.csr","-CA","ca-cert.pem","-CAkey","ca-key.pem","-CAcreateserial","-out","tls-cert.pem","-days","1","-extfile","tls.ext"]);
    openssl(root,&["x509","-in","tls-cert.pem","-outform","DER","-out","tls-cert.der"]);
    openssl(root,&["pkcs8","-topk8","-nocrypt","-in","tls-key.pem","-outform","DER","-out","tls-key.der"]);
    fs::set_permissions(root.join("tls-key.der"),fs::Permissions::from_mode(0o600)).expect("private TLS key");
    let public_dir = root.join("public");
    let ui_dir = public_dir.join("ui");
    fs::create_dir_all(&ui_dir).expect("public directory");
    let actual_ui = std::env::var_os("MCP_WORKER_DEV_UI_TEST_DIR").map(PathBuf::from);
    if let Some(source) = actual_ui.as_ref() {
        assert!(source.join("index.html").is_file());
        assert!(Command::new("cp").arg("-R").arg(source.join(".")).arg(&ui_dir).status().expect("copy build").success());
    } else {
        fs::write(ui_dir.join("index.html"),"<html><script src=\"/assets/ui/main.js\"></script></html>").expect("document fixture");
        fs::write(ui_dir.join("main.js"),"/* document fixture */").expect("asset fixture");
    }
    symlink(root.join("config.json"),public_dir.join("private.json")).expect("negative asset symlink");
    let (mut gateway,origin) = start_gateway(root).await;
    let duplicate = Command::new(env!("CARGO_BIN_EXE_mcp-worker-v4-poc")).arg("dev-serve").arg(root)
        .stdout(Stdio::null()).stderr(Stdio::null()).status().expect("duplicate process");
    assert!(!duplicate.success(),"exclusive dev ownership");
    laravel_core::tls::install_crypto_provider();
    let certificate = reqwest::Certificate::from_pem(&fs::read(root.join("ca-cert.pem")).expect("CA")).expect("CA parse");
    let client = Client::builder().tls_certs_only([certificate]).no_proxy().redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never()).timeout(Duration::from_secs(10)).build().expect("verified TLS client");
    let health = response_json(client.get(format!("{origin}/healthz")).send().await.expect("health"),200).await;
    assert_eq!(health["database"],"dev-owned");
    assert_eq!(client.get(format!("{origin}/readyz")).send().await.expect("readiness").status().as_u16(),503);
    assert_eq!(client.get(format!("{origin}/poc/ws")).send().await.expect("old POC not mounted").status().as_u16(),404);
    assert_eq!(client.get(format!("{origin}/mcp")).send().await.expect("MCP requires bearer").status().as_u16(),401);
    let response = client.get(format!("{origin}/login")).header("accept","text/html").send().await.expect("browser login");
    assert_eq!(response.status().as_u16(),200);
    assert!(response.headers()["content-type"].to_str().expect("media").starts_with("text/html"));
    assert_eq!(response.headers()["cache-control"],"no-store");
    let html = fs::read_to_string(ui_dir.join("index.html")).expect("built document");
    assert_eq!(response.bytes().await.expect("document").as_ref(),html.as_bytes());
    let asset_urls = regex::Regex::new(r#"(?:src|href)="(/assets/[^"]+)""#).expect("asset path expression");
    let mut count = 0;
    for capture in asset_urls.captures_iter(&html) {
        let path = &capture[1];
        let asset = client.get(format!("{origin}{path}")).send().await.expect("asset request");
        assert_eq!(asset.status().as_u16(),200,"{path}");
        assert_eq!(asset.headers()["cache-control"],"public, max-age=3600");
        assert_eq!(asset.bytes().await.expect("asset bytes").as_ref(),fs::read(public_dir.join(path.strip_prefix("/assets/").expect("prefix"))).expect("source bytes"));
        count += 1;
    }
    assert!(count>0);
    assert_eq!(client.get(format!("{origin}/assets/private.json")).send().await.expect("symlink denial").status().as_u16(),404);
    if actual_ui.is_some() {
        println!("PASS: unchanged actual Vite build HTML and {count} referenced assets served over executable HTTPS");
    }
    let denied = client.get(format!("{origin}/admin/workers?check=x")).header("accept","text/html").send().await.expect("admin guard");
    assert_eq!(denied.status().as_u16(),302);
    assert!(denied.headers()["location"].to_str().expect("location").starts_with("/login?returnTo="));
    let config = response_json(client.get(format!("{origin}/api/passkeys/config")).send().await.expect("passkey config"),200).await;
    assert_eq!(config,json!({"enabled":false,"origin":"","rpId":""}));
    assert_eq!(client.post(format!("{origin}/api/passkeys/login/options")).send().await.expect("disabled passkeys").status().as_u16(),503);

    for (path,expected) in [("/login","Welcome back"),("/register","Create an account"),("/registration-pending","Registration received")] {
        let response=client.get(format!("{origin}{path}")).header("accept","*/*").send().await.expect("legacy public page");
        assert_eq!(response.status().as_u16(),200);
        assert!(response.headers()["content-type"].to_str().expect("HTML media").starts_with("text/html"));
        assert!(response.text().await.expect("legacy document").contains(expected));
    }
    let (admin,admin_csrf) = login(&client,&origin,"fixture-admin",ADMIN_PASSWORD,"/admin/users").await;
    for path in ["/admin","/admin/onboarding","/admin/users","/admin/workers","/admin/clients","/admin/audit"] {
        let response=client.get(format!("{origin}{path}")).header("cookie",&admin).header("accept","*/*").send().await.expect("legacy protected page");
        assert_eq!(response.status().as_u16(),200);
        assert!(response.headers()["content-type"].to_str().expect("HTML media").starts_with("text/html"));
        assert!(response.text().await.expect("legacy protected document").contains(r#"name="_csrf""#));
    }
    let response=client.post(format!("{origin}/admin/clients")).header("cookie",&admin).header("accept","text/html")
        .form(&[("_csrf",admin_csrf.as_str()),("display_name","Admin UI fixture"),("redirect_uris","https://example.invalid/callback"),("scopes","mcp_worker.read")])
        .send().await.expect("Admin browser create");
    assert_eq!(response.status().as_u16(),302);
    assert_eq!(response.headers()["location"],"/admin/clients");
    let page=ui(&client,&origin,&admin,"/admin/clients").await;
    assert!(page["secret"].is_object());
    let row_id=page["data"]["clients"].as_array().expect("client rows").iter()
        .find(|row|row["display_name"]=="Admin UI fixture").expect("created row")["id"].as_str().expect("row id");
    assert!(ui(&client,&origin,&admin,"/admin/clients").await["secret"].is_null());
    let response=client.post(format!("{origin}/admin/clients/{row_id}/rotate")).header("cookie",&admin).header("accept","text/html")
        .form(&[("_csrf",admin_csrf.as_str())]).send().await.expect("Admin browser rotate");
    assert_eq!(response.status().as_u16(),302);
    let page=client.get(format!("{origin}/admin/clients")).header("cookie",&admin).header("accept","*/*").send().await.expect("legacy client page");
    assert!(page.text().await.expect("legacy client document").contains("Client secret created"));
    assert!(ui(&client,&origin,&admin,"/admin/clients").await["secret"].is_null());
    println!("PASS: executable legacy HTML routes and Admin create/rotate one-time handoff");

    let overview=ui(&client,&origin,&admin,"/admin").await;
    let runtime=&overview["runtime"];
    let started=runtime["startedAt"].as_str().expect("runtime startup time");
    assert!(chrono::DateTime::parse_from_rfc3339(started).is_ok());
    assert_eq!(runtime["nodeEnv"],"development");
    assert_eq!(runtime["toolCount"],16);
    assert_eq!(runtime.as_object().expect("runtime metadata").len(),6);
    assert_eq!(ui(&client,&origin,&admin,"/admin/settings/runtime").await["runtime"],*runtime);

    for path in ["/admin","/admin/onboarding","/admin/workers"] {
        assert_eq!(client.get(format!("{origin}{path}")).header("accept","text/html").header("cookie",&admin)
            .send().await.expect("admin document").status().as_u16(),200);
    }
    let response = client.post(format!("{origin}/admin/users")).header("cookie",&admin)
        .form(&[("_csrf",admin_csrf.as_str()),("username","conversion-owner"),("password",USER_PASSWORD),("display_name","Conversion Owner")])
        .send().await.expect("create real user");
    assert_eq!(response.status().as_u16(),303);
    let (owner,owner_csrf) = login(&client,&origin,"conversion-owner",USER_PASSWORD,"/account").await;
    for path in ["/account","/account/connect","/account/tools","/account/activity","/account/workers"] {
        assert_eq!(client.get(format!("{origin}{path}")).header("accept","text/html").header("cookie",&owner)
            .send().await.expect("owner document").status().as_u16(),200);
    }
    assert_eq!(client.get(format!("{origin}/admin")).header("accept","text/html").header("cookie",&owner)
        .send().await.expect("cross role").status().as_u16(),302);
    let settings = format!("{origin}/admin/settings/mcp");
    for enabled in ["false","true"] {
        let response = client.post(&settings).header("cookie",&admin).form(&[
            ("_csrf",admin_csrf.as_str()),("enabled",enabled),("public_base_url",origin.as_str()),
            ("access_token_ttl_seconds","123"),("refresh_token_ttl_seconds","7200"),
            ("auth_code_ttl_seconds","77"),("rate_limit_per_minute","120")
        ]).send().await.expect("save live MCP setting");
        assert_eq!(response.status().as_u16(),302);
        let response = client.get(format!("{origin}/mcp")).send().await.expect("live enable policy");
        assert_eq!(response.status().as_u16(),if enabled=="false" {503} else {401});
        let response = client.get(format!("{origin}/.well-known/oauth-authorization-server")).send().await.expect("discovery policy");
        assert_eq!(response.status().as_u16(),if enabled=="false" {503} else {200});
    }
    for (role,session,csrf) in [("admin",admin.as_str(),admin_csrf.as_str()),("account",owner.as_str(),owner_csrf.as_str())] {
        let page = ui(&client,&origin,session,&format!("/{role}/workers")).await;
        assert!(page["data"].get("devWorker").is_none());
        let download = format!("{origin}/{role}/dev-worker/invalid/invalid/worker");
        for cookie in [Some(session),None] {
            let mut request = client.post(&download).form(&[("_csrf",csrf)]);
            if let Some(cookie)=cookie {request=request.header("cookie",cookie);}
            assert_eq!(request.send().await.expect("retired download").status().as_u16(),404);
        }
    }
    assert_eq!(client.post(format!("{origin}/admin/hosted")).header("cookie",&admin)
        .form(&[("_csrf",admin_csrf.as_str()),("enabled","true")]).send().await.expect("retired hosted").status().as_u16(),404);
    let public = client.get(format!("{origin}/worker/dist/worker_mcp-linux-amd64"))
        .send().await.expect("public release gate stays closed");
    assert_eq!(response_json(public,503).await["code"],"WORKER_SIGNED_RELEASE_PENDING");
    println!("PASS: retired Dev and Hosted routes absent; public signed distribution stays closed");

    // A synthetically malformed token exercises the real provider boundary
    // without transmitting credentials or messages outside the container.
    for (route,session,csrf) in [("/admin/settings/telegram",admin.as_str(),admin_csrf.as_str()),
        ("/account/telegram",owner.as_str(),owner_csrf.as_str())] {
        let response = client.post(format!("{origin}{route}")).header("cookie",session)
            .form(&[("_csrf",csrf),("enabled","true"),("chat_id","123"),("bot_token","synthetic invalid token")])
            .send().await.expect("save encrypted synthetic Telegram settings");
        assert_eq!(response.status().as_u16(),302);
        let response = client.post(format!("{origin}{route}/test")).header("cookie",session)
            .form(&[("_csrf",csrf)]).send().await.expect("actual Telegram provider boundary");
        assert_eq!(response.status().as_u16(),302);
        let page = ui(&client,&origin,session,route).await;
        assert_eq!(page["flash"]["success"],"");
        assert_eq!(page["flash"]["error"],"Telegram test failed: delivery unavailable or rejected.");
        assert!(!page.to_string().contains("synthetic invalid token"));
    }
    println!("PASS: actual admin/account Telegram delivery routes reject invalid synthetic credentials without leaking tokens");
    let response = client.post(format!("{origin}/admin/settings/turnstile/test")).header("cookie",&admin)
        .form(&[("_csrf",admin_csrf.as_str()),("site_key","1x00000000000000000000AA"),
            ("secret_key","1x0000000000000000000000000000000AA"),("cf-turnstile-response","")])
        .send().await.expect("actual Turnstile config test");
    assert_eq!(response.status().as_u16(),303);
    let page = ui(&client,&origin,&admin,"/admin/settings/turnstile").await;
    assert_eq!(page["flash"]["error"],"Turnstile challenge validation failed.");
    assert_eq!(page["flash"]["success"],"");

    let access = owner_token(&client,&origin,&owner,&owner_csrf).await;
    let catalog = rpc(&client,&origin,&access,"tools/list",json!({})).await;
    assert_eq!(catalog["tools"].as_array().expect("tool list").len(),16);
    let result = rpc(&client,&origin,&access,"tools/call",json!({"name":"runtime_info","arguments":{}})).await;
    assert_eq!(result["structuredContent"]["tool_count"],16);
    println!("PASS: actual executable admin/user session, browser role checks, PKCE and protected 16-tool catalog");
    let result=rpc(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":"00000000-0000-0000-0000-000000000000",
        "code":"const r=tools.runtime_info(); const t=tools.terminal_list(); return {backend:r.backend, tools:r.tool_count, terminals:t.terminals.length};"
    }})).await;
    assert_eq!(result["structuredContent"]["value"]["backend"],"rust");
    assert_eq!(result["structuredContent"]["value"]["tools"],16);
    assert_eq!(result["structuredContent"]["tool_calls"],2);
    println!("PASS: actual executable Code Mode discovery and structured output");
    let parallel=rpc(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":"00000000-0000-0000-0000-000000000000",
        "code":"return tools.parallel([{name:'runtime_info'},{name:'terminal_list'}]);"
    }})).await;
    assert_eq!(parallel["structuredContent"]["tool_calls"],2);
    assert_eq!(parallel["structuredContent"]["value"][0]["backend"],"rust");
    assert!(parallel["structuredContent"]["value"][1]["terminals"].is_array());
    let denied=rpc_raw(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":"00000000-0000-0000-0000-000000000000",
        "code":"return tools.parallel([{name:'runtime_info'},{name:'workspace_exec',arguments:{command:'true'}}]);"
    }})).await;
    assert_eq!(denied["isError"],true);
    assert!(denied.to_string().contains("CODE_MODE_PARALLEL_TOOL_NOT_ALLOWED"),"{denied}");
    assert!(denied.to_string().contains("sequentially"),"{denied}");
    println!("PASS: parallel batch rejects non-read-only tools with an actionable sequential hint");
    let worker="00000000-0000-0000-0000-000000000000";
    for (code,timeout,expected) in [
        ("while(true){}",150,"CODE_MODE_TIMEOUT"),
        ("for(let i=0;i<21;i++)tools.terminal_list(); return 1;",10000,"CODE_MODE_LIMIT"),
        ("return 'x'.repeat(200000);",10000,"CODE_MODE_RUNNER_FAILED"),
        ("throw new Error('fixture');",10000,"CODE_MODE_SCRIPT_ERROR"),
    ] {
        let result=rpc_raw(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
            "worker":worker,"timeout_ms":timeout,"code":code
        }})).await;
        assert_eq!(result["isError"],true);
        assert!(result.to_string().contains(expected),"{result}");
    }
    println!("PASS: real MCP wall deadline, 20-call and output limits");
    {
        use laravel::db::sqlx::{self,Connection,SqliteConnection,sqlite::SqliteConnectOptions};
        let options=SqliteConnectOptions::new().filename(root.join("mcp_worker.sqlite")).busy_timeout(Duration::from_secs(3));
        let mut db=SqliteConnection::connect_with(&options).await.expect("disposable audit DB");
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit WHERE mcp_method='code_mode/subcall' AND json_extract(request_payload,'$.phase')='completed'").fetch_one(&mut db).await.expect("subcall audit");
        assert!(count>=22,"expected 2 discovery and 20 bounded calls: {count}");
        let bad:i64=sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit WHERE mcp_method='code_mode/subcall' AND (request_payload LIKE '%terminal_list();%' OR response_payload LIKE '%fixture-admin%')").fetch_one(&mut db).await.expect("metadata only");
        assert_eq!(bad,0);
        // Clone only the disposable grant with a distinct token to avoid
        // revoking the primary fixture credential used by the other tests.
        let hash=app::auth::oauth_resource_service::hash_token("synthetic-code-mode-revoke");
        let primary=app::auth::oauth_resource_service::hash_token(&access);
        sqlx::query("INSERT INTO mcp_oauth_access_tokens (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at) SELECT 'code-mode-revoke-fixture',?,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at FROM mcp_oauth_access_tokens WHERE token_hash=?").bind(hash).bind(primary).execute(&mut db).await.expect("disposable token");
        let call=rpc_raw(&client,&origin,"synthetic-code-mode-revoke","tools/call",json!({"name":"code_mode","arguments":{
            "worker":worker,"timeout_ms":5000,"code":"tools.terminal_list(); const end=Date.now()+900; while(Date.now()<end){}; return tools.terminal_list();"
        }}));
        tokio::pin!(call);
        let revoke=async {
            tokio::time::timeout(Duration::from_secs(3),async {
                loop {
                    let seen:i64=sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit WHERE mcp_method='code_mode/subcall' AND json_extract(request_payload,'$.phase')='completed'").fetch_one(&mut db).await.expect("poll audit");
                    if seen>count {break;}
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("first subcall completed");
            let concurrent=rpc_raw(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
                "worker":worker,"code":"return 1;"
            }})).await;
            assert_eq!(concurrent["structuredContent"]["value"],1,"{concurrent}");
            println!("PASS: concurrent Code Mode runner admission");
            sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='code-mode-revoke-fixture'").execute(&mut db).await.expect("revoke disposable token");
        };
        let (result,())=tokio::join!(call,revoke);
        assert_eq!(result["isError"],true);
        assert!(result.to_string().contains("UNAUTHORIZED"),"{result}");
        let after:i64=sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit WHERE mcp_method='code_mode/subcall' AND json_extract(request_payload,'$.phase')='completed'").fetch_one(&mut db).await.expect("final count");
        assert_eq!(after,count+1,"second subcall must not dispatch after revocation");
        assert_eq!(sqlx::query("DELETE FROM mcp_oauth_access_tokens WHERE id='code-mode-revoke-fixture' AND revoked_at IS NOT NULL").execute(&mut db).await.expect("remove revoked disposable token").rows_affected(),1);
        println!("PASS: per-subcall audit metadata and live token revocation between calls");
    }


    if let Some(binary) = std::env::var_os("MCP_WORKER_DEV_GO_TEST_BIN").map(PathBuf::from) {
        assert!(binary.is_file());
        verify_go(&client,&origin,(&owner,&owner_csrf),&access,root,&binary,(&admin,&admin_csrf)).await;
    }
    // Lower the existing live setting after earlier successful subcalls.
    // The same OAuth client must retain its budget across requests.
    let response=client.post(&settings).header("cookie",&admin).form(&[
        ("_csrf",admin_csrf.as_str()),("enabled","true"),("public_base_url",origin.as_str()),
        ("access_token_ttl_seconds","123"),("refresh_token_ttl_seconds","7200"),
        ("auth_code_ttl_seconds","77"),("rate_limit_per_minute","1")
    ]).send().await.expect("lower subcall budget");
    assert_eq!(response.status().as_u16(),302);
    let denied=rpc_raw(&client,&origin,&access,"tools/call",json!({"name":"code_mode","arguments":{
        "worker":worker,"code":"return tools.terminal_list();"
    }})).await;
    assert_eq!(denied["isError"],true);
    assert!(denied.to_string().contains("CODE_MODE_RATE_LIMIT"),"{denied}");
    assert_eq!(rpc(&client,&origin,&access,"tools/call",json!({"name":"runtime_info","arguments":{}})).await["structuredContent"]["app_version"],env!("CARGO_PKG_VERSION"));
    println!("PASS: live rolling client budget retains prior subcalls and legacy tool is unaffected");
    // Change all runtime settings while this same executable is listening.
    let configured_base = "https://conversion.example.invalid";
    let response = client.post(&settings).header("cookie",&admin).form(&[
        ("_csrf",admin_csrf.as_str()),("enabled","true"),("public_base_url",configured_base),
        ("access_token_ttl_seconds","123"),("refresh_token_ttl_seconds","7200"),
        ("auth_code_ttl_seconds","77"),("rate_limit_per_minute","2")
    ]).send().await.expect("change live runtime settings");
    assert_eq!(response.status().as_u16(),302);
    let metadata = response_json(client.get(format!("{origin}/.well-known/oauth-authorization-server"))
        .send().await.expect("live issuer"),200).await;
    assert_eq!(metadata["issuer"],configured_base);
    assert_eq!(metadata["token_endpoint"],format!("{configured_base}/oauth/token"));
    let page = ui(&client,&origin,&owner,"/account").await;
    assert_eq!(page["endpoint"],format!("{configured_base}/mcp"));
    let response = client.get(format!("{origin}/mcp")).bearer_auth(access.as_str())
        .send().await.expect("old resource denied");
    assert_eq!(response.status().as_u16(),401);
    assert!(response.headers()["www-authenticate"].to_str().expect("challenge").contains(configured_base));
    assert_eq!(response_json(response,401).await["code"],"INVALID_RESOURCE");
    // One successful token request already consumed this window. A setting
    // change must not reset the counter, even if the request itself is invalid.
    let response = client.post(format!("{origin}/oauth/token")).form(&[("grant_type","invalid")])
        .send().await.expect("second request");
    assert_ne!(response.status().as_u16(),429);
    assert_eq!(response.headers()["ratelimit-limit"],"2");
    assert_eq!(response.headers()["ratelimit-remaining"],"0");
    let response = client.post(format!("{origin}/oauth/token")).form(&[("grant_type","invalid")])
        .send().await.expect("third request denied");
    assert_eq!(response.status().as_u16(),429);
    println!("PASS: live issuer/resource, old token denial, token TTL and rate limit without counter reset");
    terminate(&mut gateway).await;
    let (mut reopened,origin) = start_gateway(root).await;
    let (owner,_) = login(&client,&origin,"conversion-owner",USER_PASSWORD,"/account").await;
    assert_eq!(ui(&client,&origin,&owner,"/account") .await["role"],"user");
    terminate(&mut reopened).await;
    println!("PASS: executable shuts down, releases lease and reopens persisted user data");
    // Seed an explicitly synthetic enabled challenge in the stopped, disposable
    // database to test the enabled login/register rejection path. This is not
    // a successful provider verification and does not write a fingerprint.
    use laravel::db::sqlx::{Connection,SqliteConnection,sqlite::SqliteConnectOptions};
    use app::services::application_key_service;
    use app::repositories::settings_repository::{self,Setting};
    let options = SqliteConnectOptions::new().filename(root.join("mcp_worker.sqlite"));
    let mut connection = SqliteConnection::connect_with(&options).await.expect("open stopped disposable DB");
    // Assert actual persisted lifetimes, not just the public settings view.
    for (query,expected) in [
        ("SELECT created_at,expires_at FROM mcp_oauth_authorization_codes",77),
        ("SELECT created_at,expires_at FROM mcp_oauth_access_tokens",123),
        ("SELECT created_at,expires_at FROM mcp_oauth_refresh_tokens",7200),
    ] {
        let rows:Vec<(String,String)> = laravel::db::sqlx::query_as(query).fetch_all(&mut connection).await.expect("persisted token lifetime");
        assert_eq!(rows.len(),1);
        for (created,expires) in rows {
            let created = chrono::DateTime::parse_from_rfc3339(&created).expect("created time");
            let expires = chrono::DateTime::parse_from_rfc3339(&expires).expect("expiry time");
            assert_eq!((expires-created).num_seconds(),expected);
        }
    }
    println!("PASS: persisted authorization code/access/refresh lifetimes match live settings");
    assert!(settings_repository::get(&mut connection,"turnstile.verified_fingerprint").await.expect("fingerprint read").unwrap_or_default().is_empty());
    let key = application_key_service::read_key(Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),None).expect("fixture key");
    let envelope = application_key_service::encrypt_string(&key,"1x0000000000000000000000000000000AA",
        "mcp_worker:turnstile-secret:v1","enc:v1").expect("synthetic challenge secret");
    for (key,value) in [("turnstile.enabled","true".to_owned()),("turnstile.site_key","1x00000000000000000000AA".to_owned()),
        ("turnstile.secret_key",envelope)] {
        settings_repository::set(&mut connection,&Setting {key:key.to_owned(),value,updated_at:"2026-12-06T00:00:00.000Z".to_owned()})
            .await.expect("fixture setting");
    }
    connection.close().await.expect("close fixture before startup");
    let (mut challenge_gateway,origin) = start_gateway(root).await;
    let response = client.get(format!("{origin}/api/ui/state?view=%2Flogin")).send().await.expect("enabled UI challenge");
    let anonymous = cookie(&response);
    let page = response_json(response,200).await;
    assert_eq!(page["turnstile"],json!({"enabled":true,"siteKey":"1x00000000000000000000AA"}));
    let csrf = page["csrfToken"].as_str().expect("CSRF");
    let response = client.post(format!("{origin}/login")).header("cookie",&anonymous).header("accept","application/json")
        .form(&[("_csrf",csrf),("username","conversion-owner"),("password",USER_PASSWORD)])
        .send().await.expect("enabled login requires challenge");
    assert_eq!(response.status().as_u16(),403);
    let response = client.post(format!("{origin}/register")).header("cookie",&anonymous).header("accept","application/json")
        .form(&[("_csrf",csrf),("username","must-not-register"),("password","synthetic-password"),("email","test@example.invalid")])
        .send().await.expect("enabled register requires challenge");
    assert_eq!(response.status().as_u16(),400);
    terminate(&mut challenge_gateway).await;
    let mut connection = SqliteConnection::connect_with(&options).await.expect("inspect stopped disposable DB");
    let count:i64 = laravel::db::sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = ?").bind("must-not-register")
        .fetch_one(&mut connection).await.expect("failed challenge created no user");
    assert_eq!(count,0);
    assert_eq!(settings_repository::get(&mut connection,"turnstile.failed").await.expect("failed counter").as_deref(),Some("3"));
    println!("PASS: real Turnstile config/login/register verifier boundary denies missing challenge, records failures, issues no user or fingerprint");

}

const PASSKEY_RP:&str="conversion.example.invalid";

enum FixtureSigningKey {
    Es256(ring::signature::EcdsaKeyPair),
    EdDsa(ring::signature::Ed25519KeyPair),
    Rs256(ring::signature::RsaKeyPair),
}

struct SoftwareAuthenticator {
    key:FixtureSigningKey,
    id:String,
    cose:Vec<u8>,
}

impl SoftwareAuthenticator {

    fn new(tag:u8)->Self {

        use ring::{rand::SystemRandom,signature::{EcdsaKeyPair,KeyPair,ECDSA_P256_SHA256_ASN1_SIGNING}};
        use ciborium::Value as Cbor;
        let rng=SystemRandom::new();
        let pkcs8=EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING,&rng).expect("fixture key");
        let key=EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING,pkcs8.as_ref(),&rng).expect("fixture keypair");
        let point=key.public_key().as_ref();
        let cose=encode_cbor(&Cbor::Map(vec![(1.into(),2.into()),(3.into(),(-7).into()),((-1).into(),1.into()),
            ((-2).into(),Cbor::Bytes(point[1..33].to_vec())),((-3).into(),Cbor::Bytes(point[33..].to_vec()))]));
        Self {key:FixtureSigningKey::Es256(key),id:b64(&[tag;32]),cose}
    }

    fn eddsa(tag:u8)->Self {

        use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
        use ciborium::Value as Cbor;
        let pkcs8=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("fixture Ed25519 key");
        let key=Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("fixture Ed25519 keypair");
        let cose=encode_cbor(&Cbor::Map(vec![(1.into(),1.into()),(3.into(),(-8).into()),((-1).into(),6.into()),
            ((-2).into(),Cbor::Bytes(key.public_key().as_ref().to_vec()))]));
        Self {key:FixtureSigningKey::EdDsa(key),id:b64(&[tag;32]),cose}
    }

    fn rs256(tag:u8,root:&Path)->Self {

        use ciborium::Value as Cbor;
        use ring::signature::RsaKeyPair;
        openssl(root,&["genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048",
            "-pkeyopt","rsa_keygen_pubexp:65537","-out","fixture-rsa.pem"]);
        openssl(root,&["pkcs8","-topk8","-nocrypt","-in","fixture-rsa.pem","-outform","DER","-out","fixture-rsa.der"]);
        let modulus=Command::new("openssl").current_dir(root)
            .args(["rsa","-in","fixture-rsa.pem","-noout","-modulus"]).output().expect("fixture modulus");
        assert!(modulus.status.success());
        let text=String::from_utf8(modulus.stdout).expect("modulus text");
        let bytes=hex::decode(text.trim().strip_prefix("Modulus=").expect("modulus")).expect("modulus bytes");
        assert_eq!(bytes.len(),256);
        let key=RsaKeyPair::from_pkcs8(&fs::read(root.join("fixture-rsa.der")).expect("fixture key DER"))
            .expect("fixture RSA keypair");
        let cose=encode_cbor(&Cbor::Map(vec![(1.into(),3.into()),(3.into(),(-257).into()),
            ((-1).into(),Cbor::Bytes(bytes)),((-2).into(),Cbor::Bytes(vec![1,0,1]))]));
        Self {key:FixtureSigningKey::Rs256(key),id:b64(&[tag;32]),cose}
    }

    fn registration(&self,options:&Value,origin:&str)->Value {

        use ciborium::Value as Cbor;
        use base64::{Engine,engine::general_purpose::URL_SAFE_NO_PAD};
        let id=URL_SAFE_NO_PAD.decode(&self.id).expect("fixture credential ID");
        let mut auth=authenticator_data(0x45,9);
        auth.extend_from_slice(&[0u8;16]);
        auth.extend_from_slice(&(id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&id);
        auth.extend_from_slice(&self.cose);
        let attestation=encode_cbor(&Cbor::Map(vec![
            (Cbor::Text("fmt".into()),Cbor::Text("none".into())),
            (Cbor::Text("authData".into()),Cbor::Bytes(auth)),
            (Cbor::Text("attStmt".into()),Cbor::Map(vec![]))]));
        let data=json!({"type":"webauthn.create","challenge":options["challenge"],"origin":origin,"crossOrigin":false});
        json!({"id":self.id,"rawId":self.id,"type":"public-key","response":{
            "clientDataJSON":b64(data.to_string().as_bytes()),"attestationObject":b64(&attestation),"transports":["internal"]},
            "clientExtensionResults":{}})
    }

    fn assertion(&self,options:&Value,origin:&str,handle:&str,flags:u8,count:u32)->Value {

        use ring::{rand::SystemRandom,digest::{digest,SHA256}};
        let auth=authenticator_data(flags,count);
        let data=json!({"type":"webauthn.get","challenge":options["challenge"],"origin":origin,"crossOrigin":false}).to_string();
        let mut message=auth.clone();
        message.extend_from_slice(digest(&SHA256,data.as_bytes()).as_ref());
        let signature=match &self.key {
            FixtureSigningKey::Es256(key)=>key.sign(&SystemRandom::new(),&message).expect("real DER signature").as_ref().to_vec(),
            FixtureSigningKey::EdDsa(key)=>key.sign(&message).as_ref().to_vec(),
            FixtureSigningKey::Rs256(key)=>{
                let mut signature=vec![0;key.public().modulus_len()];
                key.sign(&ring::signature::RSA_PKCS1_SHA256,&SystemRandom::new(),&message,&mut signature).expect("real RSA signature");
                signature
            }
        };
        json!({"id":self.id,"rawId":self.id,"type":"public-key","response":{
            "clientDataJSON":b64(data.as_bytes()),"authenticatorData":b64(&auth),"signature":b64(signature.as_ref()),
            "userHandle":handle},"clientExtensionResults":{}})
    }
}

fn encode_cbor(value:&ciborium::Value)->Vec<u8> {

    let mut bytes=Vec::new();
    ciborium::into_writer(value,&mut bytes).expect("fixture CBOR");
    bytes
}

fn b64(bytes:&[u8])->String {

    use base64::{Engine,engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(bytes)
}

fn authenticator_data(flags:u8,counter:u32)->Vec<u8> {

    let mut bytes=ring::digest::digest(&ring::digest::SHA256,PASSKEY_RP.as_bytes()).as_ref().to_vec();
    bytes.push(flags);
    bytes.extend_from_slice(&counter.to_be_bytes());
    bytes
}

async fn passkey_request(client:&Client,origin:&str,session:&str,csrf:&str,method:reqwest::Method,path:&str,body:Value)->Response {

    client.request(method,format!("{origin}/api/passkeys{path}")).header("cookie",session).header("origin",origin)
        .header("x-csrf-token",csrf).header("content-type","application/json").body(body.to_string()).send().await.expect("passkey HTTP")
}

async fn anonymous(client:&Client,origin:&str)->(String,String) {

    let response=client.get(format!("{origin}/api/ui/state?view=%2Flogin")).send().await.expect("anonymous");
    let session=cookie(&response);
    let body=response_json(response,200).await;
    (session,body["csrfToken"].as_str().expect("csrf").to_owned())
}

async fn passkey_options(client:&Client,origin:&str,session:&str,csrf:&str)->Value {

    response_json(passkey_request(client,origin,session,csrf,reqwest::Method::POST,"/login/options",json!({})).await,200).await
}

async fn passkey_register(client:&Client,origin:&str,session:&str,csrf:&str,password:&str,key:&SoftwareAuthenticator)->(String,String) {

    let options=response_json(passkey_request(client,origin,session,csrf,reqwest::Method::POST,"/register/options",
        json!({"password":password})).await,200).await;
    assert_eq!(options["options"]["rp"]["id"],PASSKEY_RP);
    assert_eq!(options["options"]["authenticatorSelection"]["userVerification"],"required");
    assert_eq!(options["options"]["authenticatorSelection"]["residentKey"],"required");
    assert_eq!(options["options"]["attestation"],"none");
    let handle=options["options"]["user"]["id"].as_str().expect("opaque handle").to_owned();
    assert_eq!(handle.len(),43);
    let credential=key.registration(&options["options"],origin);
    let result=response_json(passkey_request(client,origin,session,csrf,reqwest::Method::POST,"/register/verify",
        json!({"requestId":options["requestId"],"name":"Test authenticator","credential":credential})).await,201).await;
    (result["id"].as_str().expect("registered row").to_owned(),handle)
}

async fn assert_passkey_denied(client:&Client,origin:&str,session:&str,csrf:&str,options:&Value,credential:Value) {

    let response=passkey_request(client,origin,session,csrf,reqwest::Method::POST,"/login/verify",
        json!({"requestId":options["requestId"],"credential":credential})).await;
    assert_eq!(response.status().as_u16(),401);
    assert!(response.headers().get("set-cookie").is_none());
}

async fn start_passkey_gateway()->(tempfile::TempDir,ChildGuard,Client,String,String,String) {

    let directory=tempfile::tempdir_in("/tmp").expect("private directory");
    let root=directory.path();
    fs::set_permissions(root,fs::Permissions::from_mode(0o700)).expect("permissions");
    File::create(root.join("mcp_worker.sqlite")).expect("disposable database");
    write_private(&root.join("config.json"),json!({"port":0,"admin_username":"fixture-admin","admin_password":ADMIN_PASSWORD,
        "session_secret":"synthetic-conversion-session-secret-32","passkeys_enabled":true}).to_string().as_bytes());
    openssl(root,&["req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca-key.pem","-out","ca-cert.pem","-days","1",
        "-subj","/CN=Passkey test CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(root,&["req","-new","-newkey","rsa:2048","-nodes","-keyout","tls-key.pem","-out","tls.csr","-subj","/CN=conversion.example.invalid"]);
    fs::write(root.join("tls.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:conversion.example.invalid\n").expect("TLS SAN");
    openssl(root,&["x509","-req","-in","tls.csr","-CA","ca-cert.pem","-CAkey","ca-key.pem","-CAcreateserial","-out","tls-cert.pem","-days","1","-extfile","tls.ext"]);
    openssl(root,&["x509","-in","tls-cert.pem","-outform","DER","-out","tls-cert.der"]);
    openssl(root,&["pkcs8","-topk8","-nocrypt","-in","tls-key.pem","-outform","DER","-out","tls-key.der"]);
    fs::set_permissions(root.join("tls-key.der"),fs::Permissions::from_mode(0o600)).expect("private TLS");
    let (gateway,local)=start_gateway(root).await;
    laravel_core::tls::install_crypto_provider();
    let certificate=reqwest::Certificate::from_pem(&fs::read(root.join("ca-cert.pem")).expect("CA")).expect("CA parse");
    let address:std::net::SocketAddr=local.strip_prefix("https://").expect("loopback URL").parse().expect("local address");
    let client=Client::builder().tls_certs_only([certificate]).no_proxy().resolve(PASSKEY_RP,address)
        .redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build().expect("verified TLS");
    let config=response_json(client.get(format!("{local}/api/passkeys/config")).send().await.expect("IP config"),200).await;
    assert_eq!(config["enabled"],false);
    let origin=format!("https://{PASSKEY_RP}:{}",address.port());
    let (admin,admin_csrf)=login(&client,&origin,"fixture-admin",ADMIN_PASSWORD,"/admin/users").await;
    let response=client.post(format!("{origin}/admin/settings/mcp")).header("cookie",&admin).form(&[
        ("_csrf",admin_csrf.as_str()),("enabled","true"),("public_base_url",origin.as_str()),
        ("access_token_ttl_seconds","123"),("refresh_token_ttl_seconds","7200"),
        ("auth_code_ttl_seconds","77"),("rate_limit_per_minute","120")]).send().await.expect("DNS origin setting");
    assert_eq!(response.status().as_u16(),302);
    let config=response_json(client.get(format!("{origin}/api/passkeys/config")).send().await.expect("enabled config"),200).await;
    assert_eq!(config,json!({"enabled":true,"origin":origin,"rpId":PASSKEY_RP}));
    (directory,gateway,client,origin,admin,admin_csrf)
}

#[tokio::test]
async fn actual_executable_webauthn_registration_assertion_and_revocation() {

    let (directory,mut gateway,client,origin,admin,admin_csrf)=start_passkey_gateway().await;
    let root=directory.path();
    let response=client.post(format!("{origin}/admin/users")).header("cookie",&admin)
        .form(&[("_csrf",admin_csrf.as_str()),("username","conversion-owner"),("password",USER_PASSWORD),("display_name","Conversion Owner")])
        .send().await.expect("create user");
    assert_eq!(response.status().as_u16(),303);
    let (user,user_csrf)=login(&client,&origin,"conversion-owner",USER_PASSWORD,"/account").await;
    let admin_key=SoftwareAuthenticator::new(51);
    let user_key=SoftwareAuthenticator::new(52);
    assert_eq!(passkey_request(&client,&origin,&user,&user_csrf,reqwest::Method::POST,"/register/options",json!({"password":"wrong"})).await.status().as_u16(),403);
    let (admin_id,admin_handle)=passkey_register(&client,&origin,&admin,&admin_csrf,ADMIN_PASSWORD,&admin_key).await;
    let (user_id,user_handle)=passkey_register(&client,&origin,&user,&user_csrf,USER_PASSWORD,&user_key).await;
    assert_ne!(admin_handle,user_handle);
    for (session,id) in [(&admin,&admin_id),(&user,&user_id)] {
        let rows=response_json(client.get(format!("{origin}/api/passkeys/")).header("cookie",session).send().await.expect("list keys"),200).await;
        assert_eq!(rows["data"].as_array().expect("list").len(),1);
        assert_eq!(rows["data"][0]["id"],id.as_str());
        assert_eq!(rows["data"][0]["active"],true);
        assert!(rows["data"][0].get("public_key").is_none());
    }
    println!("PASS: HTTPS registration for admin and user, distinct 32-byte handles, password proof and owner-scoped list");
    assert_eq!(passkey_request(&client,&origin,&user,&user_csrf,reqwest::Method::PATCH,&format!("/{admin_id}"),json!({"name":"foreign"})).await.status().as_u16(),404);
    assert_eq!(passkey_request(&client,&origin,&user,&user_csrf,reqwest::Method::PATCH,&format!("/{user_id}"),json!({"name":"renamed"})).await.status().as_u16(),200);
    let (anon,csrf)=anonymous(&client,&origin).await;
    assert_eq!(client.post(format!("{origin}/api/passkeys/login/options")).header("cookie",&anon).header("x-csrf-token",&csrf)
        .header("origin","https://untrusted.example.invalid").body("{}").send().await.expect("origin denial").status().as_u16(),403);
    assert_eq!(passkey_request(&client,&origin,&anon,"wrong",reqwest::Method::POST,"/login/options",json!({})).await.status().as_u16(),403);
    let options=passkey_options(&client,&origin,&anon,&csrf).await;
    assert_eq!(options["options"]["allowCredentials"],json!([]));
    let (foreign,foreign_csrf)=anonymous(&client,&origin).await;
    assert_passkey_denied(&client,&origin,&foreign,&foreign_csrf,&options,user_key.assertion(&options["options"],&origin,&user_handle,0x05,10)).await;
    // Every negative assertion has a fresh server challenge and real signature.
    for (handle,flags,counter) in [(admin_handle.as_str(),0x05,10),(user_handle.as_str(),0x01,10),(user_handle.as_str(),0x05,9)] {
        let options=passkey_options(&client,&origin,&anon,&csrf).await;
        assert_passkey_denied(&client,&origin,&anon,&csrf,&options,user_key.assertion(&options["options"],&origin,handle,flags,counter)).await;
    }
    let options=passkey_options(&client,&origin,&anon,&csrf).await;
    let mut tampered=user_key.assertion(&options["options"],&origin,&user_handle,0x05,10);
    tampered["response"]["signature"]=json!(b64(&[0;64]));
    assert_passkey_denied(&client,&origin,&anon,&csrf,&options,tampered).await;
    assert_passkey_denied(&client,&origin,&anon,&csrf,&options,user_key.assertion(&options["options"],&origin,&user_handle,0x05,10)).await;
    let options=passkey_options(&client,&origin,&anon,&csrf).await;
    let credential=user_key.assertion(&options["options"],&origin,&user_handle,0x05,10);
    let response=passkey_request(&client,&origin,&anon,&csrf,reqwest::Method::POST,"/login/verify",
        json!({"requestId":options["requestId"],"credential":credential,"returnTo":"/account/clients"})).await;
    assert_eq!(response.status().as_u16(),200);
    let passkey_user=cookie(&response);
    assert_ne!(passkey_user,anon);
    assert_eq!(response_json(response,200).await["redirectTo"],"/account/clients");
    let page=ui(&client,&origin,&passkey_user,"/account").await;
    assert_eq!(page["role"],"user");
    let passkey_csrf=page["csrfToken"].as_str().expect("new CSRF").to_owned();
    assert_ne!(passkey_csrf,csrf);
    assert_eq!(client.get(format!("{origin}/api/passkeys")).header("cookie",&anon).send().await.expect("old cookie denied").status().as_u16(),401);
    let access=owner_token(&client,&origin,&passkey_user,&passkey_csrf).await;
    let result=rpc(&client,&origin,&access,"tools/list",json!({})).await;
    assert_eq!(result["tools"].as_array().expect("tools").len(),16);
    println!("PASS: real signed user assertion, invalid signature/UV/counter/handle/session denied; regenerated cookie and OAuth PKCE");
    let (anon_admin,csrf_admin)=anonymous(&client,&origin).await;
    let options=passkey_options(&client,&origin,&anon_admin,&csrf_admin).await;
    let response=passkey_request(&client,&origin,&anon_admin,&csrf_admin,reqwest::Method::POST,"/login/verify",
        json!({"requestId":options["requestId"],"credential":admin_key.assertion(&options["options"],&origin,&admin_handle,0x05,10)})).await;
    assert_eq!(response.status().as_u16(),200);
    let passkey_admin=cookie(&response);
    assert_eq!(response.headers()["ratelimit-remaining"],"0");
    assert_eq!(response_json(response,200).await["redirectTo"],"/admin");
    let (limited,limited_csrf)=anonymous(&client,&origin).await;
    let options=passkey_options(&client,&origin,&limited,&limited_csrf).await;
    let denied=passkey_request(&client,&origin,&limited,&limited_csrf,reqwest::Method::POST,"/login/verify",
        json!({"requestId":options["requestId"],"credential":admin_key.assertion(&options["options"],&origin,&admin_handle,0x05,11)})).await;
    assert_eq!(denied.status().as_u16(),429);
    assert_eq!(denied.headers()["ratelimit-limit"],"10");
    assert!(denied.headers().contains_key("retry-after"));
    let page=ui(&client,&origin,&passkey_admin,"/admin/users").await;
    assert_eq!(page["role"],"admin");
    let passkey_admin_csrf=page["csrfToken"].as_str().expect("admin csrf").to_owned();
    assert_eq!(passkey_request(&client,&origin,&user,&user_csrf,reqwest::Method::DELETE,&format!("/{user_id}"),json!({"password":USER_PASSWORD})).await.status().as_u16(),200);
    assert_eq!(client.get(format!("{origin}/api/passkeys")).header("cookie",&passkey_user).send().await.expect("revoked session").status().as_u16(),401);
    assert_eq!(client.post(format!("{origin}/account/clients")).header("cookie",&passkey_user).form(&[("_csrf",passkey_csrf.as_str()),("display_name","must-not-create")])
        .send().await.expect("revoked mutation denied").status().as_u16(),401);
    assert_eq!(ui(&client,&origin,&user,"/account").await["role"],"user");
    // Change RP through an authenticated passkey admin session; the commit
    // must invalidate that session but not the independent password session.
    let response=client.post(format!("{origin}/admin/settings/mcp")).header("cookie",&passkey_admin).form(&[
        ("_csrf",passkey_admin_csrf.as_str()),("enabled","true"),("public_base_url","https://different.example.invalid"),
        ("access_token_ttl_seconds","123"),("refresh_token_ttl_seconds","7200"),
        ("auth_code_ttl_seconds","77"),("rate_limit_per_minute","120")]).send().await.expect("passkey admin mutation");
    assert_eq!(response.status().as_u16(),302);
    assert_eq!(client.get(format!("{origin}/api/passkeys")).header("cookie",&passkey_admin).send().await.expect("RP revokes").status().as_u16(),401);
    assert_eq!(ui(&client,&origin,&admin,"/admin/users").await["role"],"admin");
    println!("PASS: actual admin assertion, owner deletion revokes passkey session and mutation; RP change revokes admin session, password sessions preserved");
    terminate(&mut gateway).await;
    use laravel::db::sqlx::{Connection,SqliteConnection,sqlite::SqliteConnectOptions};
    let mut connection=SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(root.join("mcp_worker.sqlite"))).await.expect("stopped database");
    let row=app::repositories::passkey_repository::find_by_credential_id(&mut connection,&admin_key.id).await.expect("read raw COSE").expect("admin key");
    assert_eq!(row.public_key,admin_key.cose);
    assert_eq!(row.counter,10);
    assert_eq!(row.user_handle,admin_handle);
    assert!(row.owner_user_id.is_none());
    assert!(row.last_used_at.is_some());
    assert!(app::repositories::passkey_repository::find_by_credential_id(&mut connection,&user_key.id).await.expect("read deleted credential").is_none());
    println!("PASS: persisted legacy raw COSE bytes, exact handle, counter and last-used; deleted user key absent");
}


// Both tests use a fresh, private gateway, so their rate windows and
// credential counters cannot interfere with one another.
#[tokio::test]
async fn actual_webauthn_eddsa_rs256_and_concurrent_counter() {

    let (directory,mut gateway,client,origin,admin,admin_csrf)=start_passkey_gateway().await;
    let eddsa=SoftwareAuthenticator::eddsa(61);
    let rsa=SoftwareAuthenticator::rs256(62,directory.path());
    let (ed_id,ed_handle)=passkey_register(&client,&origin,&admin,&admin_csrf,ADMIN_PASSWORD,&eddsa).await;
    let (rsa_id,rsa_handle)=passkey_register(&client,&origin,&admin,&admin_csrf,ADMIN_PASSWORD,&rsa).await;
    assert_eq!(ed_handle,rsa_handle);
    for (key,handle) in [(&eddsa,&ed_handle),(&rsa,&rsa_handle)] {
        let (anonymous_session,csrf)=anonymous(&client,&origin).await;
        let options=passkey_options(&client,&origin,&anonymous_session,&csrf).await;
        let mut invalid=key.assertion(&options["options"],&origin,handle,0x05,10);
        invalid["response"]["signature"]=json!(b64(&[0;64]));
        assert_passkey_denied(&client,&origin,&anonymous_session,&csrf,&options,invalid).await;

        let options=passkey_options(&client,&origin,&anonymous_session,&csrf).await;
        let credential=key.assertion(&options["options"],&origin,handle,0x05,10);
        let verified=passkey_request(&client,&origin,&anonymous_session,&csrf,reqwest::Method::POST,
            "/login/verify",json!({"requestId":options["requestId"],"credential":credential})).await;
        assert_eq!(verified.status().as_u16(),200);
        let session=cookie(&verified);
        assert_eq!(ui(&client,&origin,&session,"/admin/users").await["role"],"admin");
    }
    let audit=fs::read_to_string(directory.path().join("gateway.log")).expect("security audit");
    assert!(audit.matches("[PASSKEY_SECURITY] failed unknown").count()>=2);
    println!("PASS: EdDSA and RS256 registration, actual signatures, tamper denial and authenticated admin UI");

    // Two distinct challenges, each correctly signed with the same next
    // counter. Only one assertion may advance the persisted counter.
    let (first,first_csrf)=anonymous(&client,&origin).await;
    let (second,second_csrf)=anonymous(&client,&origin).await;
    let first_options=passkey_options(&client,&origin,&first,&first_csrf).await;
    let second_options=passkey_options(&client,&origin,&second,&second_csrf).await;
    let first_body=json!({"requestId":first_options["requestId"],"credential":eddsa.assertion(&first_options["options"],&origin,&ed_handle,0x05,11)});
    let second_body=json!({"requestId":second_options["requestId"],"credential":eddsa.assertion(&second_options["options"],&origin,&ed_handle,0x05,11)});
    let (first_response,second_response)=tokio::join!(
        passkey_request(&client,&origin,&first,&first_csrf,reqwest::Method::POST,"/login/verify",first_body),
        passkey_request(&client,&origin,&second,&second_csrf,reqwest::Method::POST,"/login/verify",second_body)
    );
    let (winner,loser)=if first_response.status().as_u16()==200 {(first_response,second_response)}else{(second_response,first_response)};
    assert_eq!(winner.status().as_u16(),200);
    assert_eq!(loser.status().as_u16(),401);
    assert!(loser.headers().get("set-cookie").is_none());
    let winning_session=cookie(&winner);

    // Duplicate delivery of one challenge, with a correct RSA signature.
    let (duplicate,duplicate_csrf)=anonymous(&client,&origin).await;
    let options=passkey_options(&client,&origin,&duplicate,&duplicate_csrf).await;
    let body=json!({"requestId":options["requestId"],"credential":rsa.assertion(&options["options"],&origin,&rsa_handle,0x05,11)});
    let (one,two)=tokio::join!(
        passkey_request(&client,&origin,&duplicate,&duplicate_csrf,reqwest::Method::POST,"/login/verify",body.clone()),
        passkey_request(&client,&origin,&duplicate,&duplicate_csrf,reqwest::Method::POST,"/login/verify",body)
    );
    let (winner,loser)=if one.status().as_u16()==200 {(one,two)}else{(two,one)};
    assert_eq!(winner.status().as_u16(),200);
    assert_eq!(loser.status().as_u16(),401);
    assert!(loser.headers().get("set-cookie").is_none());
    let rsa_session=cookie(&winner);
    println!("PASS: concurrent equal counter and duplicate challenge each yield exactly one authenticated session");

    assert_eq!(passkey_request(&client,&origin,&admin,&admin_csrf,reqwest::Method::DELETE,&format!("/{ed_id}"),
        json!({"password":ADMIN_PASSWORD})).await.status().as_u16(),200);
    assert_eq!(client.get(format!("{origin}/api/passkeys/")).header("cookie",&winning_session).send().await.expect("revoked session").status().as_u16(),401);
    assert_eq!(ui(&client,&origin,&rsa_session,"/admin/users").await["role"],"admin");
    assert_eq!(ui(&client,&origin,&admin,"/admin/users").await["role"],"admin");
    terminate(&mut gateway).await;
    use laravel::db::sqlx::{Connection,SqliteConnection,sqlite::SqliteConnectOptions};
    let mut connection=SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(directory.path().join("mcp_worker.sqlite"))).await.expect("stopped database");
    let row=app::repositories::passkey_repository::find_by_credential_id(&mut connection,&rsa.id).await.expect("RSA row").expect("persisted RSA key");
    assert_eq!(row.id,rsa_id);
    assert_eq!(row.public_key,rsa.cose);
    assert_eq!(row.counter,11);
    assert!(app::repositories::passkey_repository::find_by_credential_id(&mut connection,&eddsa.id).await.expect("EdDSA row").is_none());
    println!("PASS: revocation isolated by credential; other passkey and password sessions unaffected");
}
