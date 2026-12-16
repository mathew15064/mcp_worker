#[path = "fixtures/mcp_response.rs"]
mod mcp_response;

use std::time::{Duration, Instant};

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde::Deserialize;

use app::database::migrations;
use app::services::worker_auth_service::{self, ConnectRequest, WorkerAuthError, WorkerAuthService};

#[derive(Deserialize)]
struct Fixture {
    id: String,
    timestamp: String,
    nonce: String,
    public_key: String,
    signature: String,
}

fn fixture() -> Fixture {

    serde_json::from_str(include_str!("fixtures/worker-connect.json")).expect("synthetic Node signature")
}

impl Fixture {

    fn request(&self) -> ConnectRequest<'_> {

        ConnectRequest {
            worker_id: &self.id, timestamp: &self.timestamp,
            nonce: &self.nonce, signature: &self.signature,
        }
    }

    fn now_ms(&self) -> i64 {

        self.timestamp.parse().expect("fixture timestamp")
    }
}

async fn database(fixture: &Fixture) -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture DB");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at) VALUES ('owner-a','fixture','synthetic','user','active','2026-12-04','2026-12-04')")
        .execute(&mut connection).await.expect("seed owner");
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at) VALUES (?,'Fixture',?,'[\"workspace.exec\",\"unknown\",\"workspace.exec\"]','owner-a','2026-12-04','2026-12-04')")
        .bind(&fixture.id).bind(&fixture.public_key).execute(&mut connection).await.expect("seed worker");

    connection
}

#[tokio::test]
async fn independent_node_signature_authenticates_and_replay_is_denied() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let now = Instant::now();
    let request = fixture.request();
    let message = worker_auth_service::canonical_connect_message(&request);
    assert_eq!(message,format!("{}\n{}\n{}\n/worker/v1/connect",fixture.id,fixture.timestamp,fixture.nonce));

    let worker = service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now)
        .await.expect("verify Node signature");
    assert_eq!(worker.worker_id(),fixture.id);
    assert_eq!(worker.owner_user_id(),Some("owner-a"));
    assert_eq!(worker.capabilities(),["workspace.exec"]);
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::Replay)));
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms()+120001,now+Duration::from_secs(121)).await,Err(WorkerAuthError::Expired)));
}

#[tokio::test]
async fn malformed_expired_and_tampered_requests_fail_without_consuming_nonce() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let now = Instant::now();

    let mut request = fixture.request();
    request.nonce = "invalid";
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::InvalidHeaders)));

    request = fixture.request();
    request.nonce = "tampered-nonce-123456";
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::InvalidSignature)));

    request = fixture.request();
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms()-60001,now).await,Err(WorkerAuthError::Expired)));
    assert!(service.authenticate_connect(&mut connection,&request,fixture.now_ms()+60000,now).await.is_ok());
}

#[tokio::test]
async fn disabled_missing_owner_and_disabled_worker_fail_closed() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let now = Instant::now();
    let request = fixture.request();

    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable synthetic owner");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::DisabledOwner)));

    sqlx::query("UPDATE workers SET owner_user_id='missing-owner'")
        .execute(&mut connection).await.expect("missing owner");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::DisabledOwner)));

    sqlx::query("UPDATE workers SET enabled=0")
        .execute(&mut connection).await.expect("disable worker with missing owner");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::DisabledOwner)));

    sqlx::query("UPDATE workers SET owner_user_id='owner-a'")
        .execute(&mut connection).await.expect("restore disabled owner");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::DisabledOwner)));

    sqlx::query("UPDATE users SET status='active' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("restore owner");
    let mut invalid_request = fixture.request();
    invalid_request.nonce = "tampered-nonce-123456";
    assert!(matches!(service.authenticate_connect(&mut connection,&invalid_request,fixture.now_ms(),now).await,Err(WorkerAuthError::InvalidSignature)));
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::DisabledWorker)));

    sqlx::query("UPDATE workers SET enabled=1, owner_user_id=NULL")
        .execute(&mut connection).await.expect("admin owned fixture");
    let admin_worker = service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now)
        .await.expect("admin owned worker");
    assert!(admin_worker.owner_user_id().is_none());
}

#[tokio::test]
async fn malformed_public_key_and_unknown_identity_are_denied() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let now = Instant::now();
    let request = fixture.request();
    sqlx::query("UPDATE workers SET public_key='invalid-key'")
        .execute(&mut connection).await.expect("corrupt fixture public key");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::InvalidPublicKey)));

    sqlx::query("DELETE FROM workers")
        .execute(&mut connection).await.expect("delete fixture identity");
    assert!(matches!(service.authenticate_connect(&mut connection,&request,fixture.now_ms(),now).await,Err(WorkerAuthError::UnknownWorker)));
}

#[tokio::test]
async fn concurrent_requests_share_one_replay_guard() {

    let fixture = fixture();
    let connection = tokio::sync::Mutex::new(database(&fixture).await);
    let service = tokio::sync::Mutex::new(WorkerAuthService::default());

    let attempt = || async {
        let mut service = service.lock().await;
        let mut connection = connection.lock().await;
        service.authenticate_connect(&mut connection,&fixture.request(),fixture.now_ms(),Instant::now()).await
    };
    let (first,second) = tokio::join!(attempt(),attempt());

    assert!(first.is_ok());
    assert!(matches!(second,Err(WorkerAuthError::Replay)));
}

use app::services::worker_connection_broker::{BrokerError, WorkerConnectionBroker};
use app::services::worker_protocol::{self, InboundMessage};

async fn signed_identity(
    service: &mut WorkerAuthService,
    connection: &mut SqliteConnection,
    fixture: &Fixture,
    nonce: &str,
    now: Instant,
) -> worker_auth_service::AuthenticatedWorker {

    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let seed = ring::digest::digest(&ring::digest::SHA256, fixture.id.as_bytes());
    let key = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).expect("synthetic key");
    let mut spki = vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(spki));
    sqlx::query("UPDATE workers SET public_key=? WHERE id=?")
        .bind(pem).bind(&fixture.id).execute(&mut *connection).await.expect("set disposable key");

    let mut request = fixture.request();
    request.nonce = nonce;
    let message = worker_auth_service::canonical_connect_message(&request);
    let signature = STANDARD.encode(key.sign(message.as_bytes()).as_ref());
    request.signature = &signature;

    service.authenticate_connect(connection,&request,fixture.now_ms(),now)
        .await.expect("authenticate disposable worker")
}

#[tokio::test]
async fn replacement_generation_rejects_old_heartbeat_and_disconnect() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();

    let first = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let first = broker.register(first,now).expect("register first").current;
    let replacement = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-second",now).await;
    let replacement = broker.register(replacement,now).expect("replace connection");

    assert_eq!(replacement.replaced.as_ref(),Some(&first));
    assert_ne!(first,replacement.current);
    assert!(!broker.disconnect(&first));

    let message = worker_protocol::decode_message(br#"{"type":"heartbeat","version":"2.1.0","capabilities":["file.write"]}"#)
        .expect("decode heartbeat");
    let InboundMessage::Heartbeat { runtime, capabilities } = message else {
        panic!("expected heartbeat");
    };
    let wall_time = chrono::DateTime::from_timestamp_millis(fixture.now_ms()).expect("fixture time");

    assert_eq!(broker.heartbeat(&first,&capabilities,&runtime,now,wall_time),Err(BrokerError::StaleConnection));
    assert_eq!(broker.available_capabilities(&replacement.current,now),Some(["workspace.exec".to_owned()].as_slice()));
    assert!(broker.is_online(&fixture.id,now));
    broker.heartbeat(&replacement.current,&capabilities,&runtime,now,wall_time).expect("current heartbeat");
    assert!(broker.available_capabilities(&replacement.current,now).expect("current connection").is_empty());
    assert_eq!(broker.runtime_report(&replacement.current,now).expect("report").version.as_deref(),Some("2.1.0"));
}

#[tokio::test]
async fn heartbeat_timeout_prevents_late_revival_and_cleans_generation() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let identity = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let handle = broker.register(identity,now).expect("register").current;
    let cutoff = now + Duration::from_secs(75);
    assert!(broker.is_online(&fixture.id,cutoff));
    assert!(broker.expire_stale(cutoff).is_empty());
    let expired = cutoff + Duration::from_millis(1);
    assert!(!broker.is_online(&fixture.id,expired));

    let message = worker_protocol::decode_message(br#"{"type":"heartbeat"}"#).expect("decode heartbeat");
    let InboundMessage::Heartbeat { runtime, capabilities } = message else {
        panic!("expected heartbeat");
    };
    let wall_time = chrono::DateTime::from_timestamp_millis(fixture.now_ms()).expect("fixture time");
    assert_eq!(broker.heartbeat(&handle,&capabilities,&runtime,expired,wall_time),Err(BrokerError::HeartbeatExpired));
    assert_eq!(broker.expire_stale(expired),vec![handle.clone()]);
    assert!(!broker.disconnect(&handle));
}

#[tokio::test]
async fn owner_disconnect_does_not_remove_admin_owned_worker() {

    let mut fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let identity = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let owner_handle = broker.register(identity,now).expect("register owner").current;

    fixture.id = "22222222-2222-4222-8222-222222222222".into();
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at) VALUES (?,'Admin fixture','placeholder','[]','2026-12-04','2026-12-04')")
        .bind(&fixture.id).execute(&mut connection).await.expect("seed admin-owned fixture");
    let identity = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-second",now).await;
    let admin_handle = broker.register(identity,now).expect("register admin").current;

    assert_eq!(broker.disconnect_owner("owner-a"),vec![owner_handle]);
    assert!(broker.is_online(admin_handle.worker_id(),now));
    assert!(broker.disconnect_owner("owner-a").is_empty());
    assert!(broker.disconnect(&admin_handle));
}

use app::repositories::worker_repository::WorkerScope;
use app::services::worker_connection_broker::{JobRequest, JobOutcome};
use app::services::worker_execution_service::{self as execution, ExecutionError};

fn fixture_job() -> JobRequest<'static> {

    JobRequest {
        operation: "workspace.exec",
        payload: serde_json::Map::new(),
        timeout_ms: 100,
    }
}

#[tokio::test]
async fn maintenance_identity_has_independent_presence_and_read_only_grant() {

    let mut fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let worker = signed_identity(&mut service, &mut connection, &fixture, "synthetic-main-nonce", now).await;
    let worker = broker.register(worker, now).expect("register worker").current;

    fixture.id = "22222222-2222-4222-8222-222222222222".into();
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at) VALUES (?,'Maintenance fixture','placeholder','[\"artifact.collect\"]','owner-a','2026-12-04','2026-12-04')")
        .bind(&fixture.id).execute(&mut connection).await.expect("seed maintenance");
    let maintenance = signed_identity(&mut service, &mut connection, &fixture, "synthetic-maint-nonce", now).await;
    let maintenance = broker.register(maintenance, now).expect("register maintenance").current;
    assert_ne!(worker.worker_id(), maintenance.worker_id());
    assert!(broker.is_online(worker.worker_id(), now));
    assert!(broker.is_online(maintenance.worker_id(), now));

    let message = worker_protocol::decode_message(br#"{"type":"heartbeat","capabilities":["artifact.collect","workspace.exec","file.write"]}"#).unwrap();
    let InboundMessage::Heartbeat { runtime, capabilities } = message else { panic!("expected heartbeat"); };
    let wall_time = chrono::DateTime::from_timestamp_millis(fixture.now_ms()).unwrap();
    broker.heartbeat(&maintenance, &capabilities, &runtime, now, wall_time).unwrap();
    assert_eq!(broker.available_capabilities(&maintenance, now).unwrap(), ["artifact.collect"]);

    let scope = WorkerScope::Owner("owner-a");
    assert!(matches!(
        execution::prepare_authorized_job(&mut connection, &mut broker, &maintenance, &scope, fixture_job(), now).await,
        Err(ExecutionError::Broker(BrokerError::CapabilityDenied))
    ));
    let request = JobRequest {
        operation: "artifact.collect",
        payload: serde_json::Map::new(),
        timeout_ms: 100,
    };
    let pending = execution::prepare_authorized_job(&mut connection, &mut broker, &maintenance, &scope, request, now)
        .await.expect("prepare approved artifact job");
    assert!(broker.disconnect(&worker));
    assert!(!broker.is_online(worker.worker_id(), now));
    assert!(broker.is_online(maintenance.worker_id(), now));
    assert!(broker.complete_job(&maintenance, &pending.job_id, JobOutcome::Success(serde_json::json!("maintenance")), now));
    assert!(matches!(pending.outcome.await.unwrap(), JobOutcome::Success(value) if value == "maintenance"));
    assert!(broker.disconnect(&maintenance));
}

#[tokio::test]
async fn prepared_job_is_generation_bound_and_duplicate_results_are_ignored() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let first = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let first = broker.register(first,now).expect("register").current;
    let pending = execution::prepare_authorized_job(&mut connection,&mut broker,&first,&WorkerScope::Owner("owner-a"),fixture_job(),now)
        .await.expect("prepare fixture job");

    let replacement = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-second",now).await;
    let replacement = broker.register(replacement,now).expect("replace").current;
    assert!(pending.outcome.await.is_err());

    let pending = execution::prepare_authorized_job(&mut connection,&mut broker,&replacement,&WorkerScope::Owner("owner-a"),fixture_job(),now)
        .await.expect("prepare replacement job");

    let wire: serde_json::Value = serde_json::from_slice(&pending.frame).expect("job frame");
    assert_eq!(wire["job_id"],pending.job_id);
    assert_eq!(wire["operation"],"workspace.exec");
    assert_eq!(wire["timeout_ms"],100);

    assert!(!broker.complete_job(&first,&pending.job_id,JobOutcome::Success(serde_json::json!("stale")),now));
    assert!(broker.complete_job(&replacement,&pending.job_id,JobOutcome::Success(serde_json::json!("current")),now));
    assert!(!broker.complete_job(&replacement,&pending.job_id,JobOutcome::Success(serde_json::json!("duplicate")),now));
    assert!(matches!(pending.outcome.await.expect("result"),JobOutcome::Success(value) if value=="current"));
}

#[tokio::test]
async fn timeout_and_dropped_waiter_never_allow_duplicate_or_early_capacity_reuse() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let identity = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let handle = broker.register(identity,now).expect("register").current;

    let scope = WorkerScope::Owner("owner-a");
    let mut pending = Vec::new();
    for _ in 0..16 {
        pending.push(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,fixture_job(),now).await.expect("within quota"));
    }
    let canceled = pending.pop().expect("job");
    let dropped_id = canceled.job_id;
    drop(canceled.outcome);
    assert!(matches!(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,fixture_job(),now).await,
        Err(ExecutionError::Broker(BrokerError::JobCapacity))));

    assert_eq!(broker.expire_jobs(now+Duration::from_millis(2099)),0);
    assert_eq!(broker.expire_jobs(now+Duration::from_millis(2100)),16);
    for job in pending {
        assert!(matches!(job.outcome.await.expect("timeout"),JobOutcome::TimedOut));
    }
    assert!(!broker.complete_job(&handle,&dropped_id,JobOutcome::Success(serde_json::Value::Null),now+Duration::from_millis(2100)));

    let fresh = execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,fixture_job(),now+Duration::from_millis(2100))
        .await.expect("slot released");
    assert!(broker.cancel_unsent_job(&handle,&fresh.job_id));
    assert!(fresh.outcome.await.is_err());
}

#[tokio::test]
async fn current_database_authority_and_scope_are_rechecked_before_job_preparation() {

    let fixture = fixture();
    let mut connection = database(&fixture).await;
    let mut service = WorkerAuthService::default();
    let mut broker = WorkerConnectionBroker::default();
    let now = Instant::now();
    let identity = signed_identity(&mut service,&mut connection,&fixture,"synthetic-nonce-first",now).await;
    let handle = broker.register(identity,now).expect("register").current;

    assert!(matches!(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&WorkerScope::Admin,fixture_job(),now).await,
        Err(ExecutionError::Broker(BrokerError::ForbiddenScope))));

    let scope = WorkerScope::Owner("owner-a");
    let mut denied = fixture_job();
    denied.operation = "file.write";
    assert!(matches!(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,denied,now).await,
        Err(ExecutionError::Broker(BrokerError::CapabilityDenied))));

    sqlx::query("UPDATE workers SET capabilities_json='[]'").execute(&mut connection).await.expect("revoke fixture grants");
    assert!(matches!(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,fixture_job(),now).await,
        Err(ExecutionError::Broker(BrokerError::AuthorityChanged))));
    sqlx::query("UPDATE workers SET capabilities_json='[\"workspace.exec\"]'").execute(&mut connection).await.expect("restore fixture grant");
    sqlx::query("UPDATE users SET status='disabled'").execute(&mut connection).await.expect("disable owner");
    assert!(matches!(execution::prepare_authorized_job(&mut connection,&mut broker,&handle,&scope,fixture_job(),now).await,
        Err(ExecutionError::Broker(BrokerError::AuthorityChanged))));
}

use std::sync::Arc;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{connect_async, WebSocketStream, MaybeTlsStream};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::Request};
use app::database::runtime::DatabaseRuntime;
use app::worker_controller::WorkerEndpoint;

type FixtureSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn websocket_fixture() -> (Arc<WorkerEndpoint>, String, Fixture, tokio::task::JoinHandle<()>) {

    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let mut fixture = fixture();
    let mut connection = database(&fixture).await;
    let key = Ed25519KeyPair::from_seed_unchecked(&[42_u8;32]).expect("fixture key");
    let mut spki = vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    fixture.public_key = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(spki));
    sqlx::query("UPDATE workers SET public_key=? WHERE id=?")
        .bind(&fixture.public_key).bind(&fixture.id).execute(&mut connection).await.expect("seed fixture key");

    let context = WorkerEndpoint::new(DatabaseRuntime::for_tests(connection)).await.expect("explicit disposable context");
    let router = context.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener,router).await.expect("serve loopback fixture");
    });
    let endpoint = format!("ws://{address}/worker/v1/connect");

    (context,endpoint,fixture,server)
}

fn signed_upgrade(endpoint: &str, fixture: &Fixture, nonce: &str) -> Request<()> {
    signed_upgrade_with_seed(endpoint, fixture, nonce, &[42_u8;32])
}

fn signed_upgrade_with_seed(endpoint: &str, fixture: &Fixture, nonce: &str, seed: &[u8;32]) -> Request<()> {

    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::Ed25519KeyPair;

    let key = Ed25519KeyPair::from_seed_unchecked(seed).expect("fixture key");
    let timestamp = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).timestamp_millis().to_string();
    let mut connect = ConnectRequest { worker_id:&fixture.id,timestamp:&timestamp,nonce,signature:"" };
    let message = worker_auth_service::canonical_connect_message(&connect);
    let signature = STANDARD.encode(key.sign(message.as_bytes()).as_ref());
    connect.signature = &signature;
    let mut request = endpoint.into_client_request().expect("upgrade request");

    for (name,value) in [
        ("x-br-worker-id",connect.worker_id),
        ("x-br-worker-timestamp",connect.timestamp),
        ("x-br-worker-nonce",connect.nonce),
        ("x-br-worker-signature",connect.signature),
    ] {
        request.headers_mut().insert(name,value.parse().expect("fixture header"));
    }

    request
}

async fn receive_json<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
) -> serde_json::Value {

    let message = tokio::time::timeout(Duration::from_secs(3),socket.next()).await
        .expect("bounded receive").expect("message").expect("valid message");
    let text = message.into_text().expect("text frame");
    serde_json::from_str(&text).expect("JSON frame")
}

async fn wait_closed(socket: &mut FixtureSocket) {

    tokio::time::timeout(Duration::from_secs(3),async {
        while let Some(message) = socket.next().await {
            match message {
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
    }).await.expect("bounded close");
}


async fn expect_close(socket: &mut FixtureSocket, expected_code: u16, expected_reason: &str) {

    let message = tokio::time::timeout(Duration::from_secs(3), socket.next()).await
        .expect("bounded close").expect("close frame").expect("valid close");
    let Message::Close(Some(frame)) = message else {
        panic!("expected authoritative close frame");
    };
    assert_eq!(u16::from(frame.code),expected_code);
    assert_eq!(frame.reason.as_str(),expected_reason);
}

async fn presence(context: &WorkerEndpoint) -> String {

    let mut connection = context.database().connection().expect("fixture database").lock().await;
    sqlx::query_scalar("SELECT status FROM workers").fetch_one(&mut *connection).await.expect("read presence")
}

#[tokio::test]
async fn actual_pair_reconnect_observation_is_scoped_and_generation_bound() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    async fn report(socket: &mut FixtureSocket, version: &str, pid: u32, sha: &str) {
        socket.send(Message::Text(json!({"type":"heartbeat", "version":version,
            "process_id":pid,"executable_sha256":sha}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(socket).await["type"],"heartbeat_ack");
    }

    let (context,endpoint,main,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let mut second = fixture();
    second.id = "22222222-2222-4222-8222-222222222222".into();
    let seed = [43_u8;32];
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let mut spki = vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
    spki.extend_from_slice(key.public_key().as_ref());
    second.public_key = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(spki));
    {
        let mut db = context.database().connection().unwrap().lock().await;
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at) VALUES (?,'Maintenance',?,'[\"artifact.collect\"]','owner-a','2026-12-04','2026-12-04')")
            .bind(&second.id).bind(&second.public_key).execute(&mut *db).await.unwrap();
    }
    let (mut a,_) = connect_async(signed_upgrade(&endpoint,&main,"pair-main-initial")).await.unwrap();
    let (mut b,_) = connect_async(signed_upgrade_with_seed(&endpoint,&second,"pair-maint-initial",&seed)).await.unwrap();
    assert_eq!(receive_json(&mut a).await["worker_id"],main.id);
    assert_eq!(receive_json(&mut b).await["worker_id"],second.id);
    report(&mut a,"3.0.5",101,&"a".repeat(64)).await;
    report(&mut b,"3.0.5",201,&"b".repeat(64)).await;
    let owner = WorkerScope::Owner("owner-a");
    let wrong = WorkerScope::Owner("owner-b");
    let pin = "c".repeat(64);
    let transaction = uuid::Uuid::new_v4();
    let approval = json!({"transaction":transaction,"target":main.id,"peer":second.id,
        "previous_sha256":"a".repeat(64),"peer_sha256":"b".repeat(64),
        "version":"3.0.6","artifact_sha256":pin});
    let bytes = serde_json::to_vec(&approval).unwrap();
    let hash = |data: &[u8]| -> String { ring::digest::digest(&ring::digest::SHA256,data)
        .as_ref().iter().map(|byte|format!("{byte:02x}")).collect() };
    let approval_pin = hash(&bytes);
    use std::os::unix::fs::PermissionsExt;
    let owner_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(owner_dir.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
    let owner_root = owner_dir.path().canonicalize().unwrap();
    let write_approval = |name: &str, data: &[u8]| {
        let path = owner_root.join(name);
        std::fs::write(&path,data).unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o444)).unwrap();
        path
    };
    let approval_path = write_approval("approved.json",&bytes);
    let writable = owner_root.join("writable.json");
    std::fs::write(&writable,&bytes).unwrap();
    std::fs::set_permissions(&writable,std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(context.begin_pair_reconnect(&owner,&writable,&approval_pin).await.is_err());
    let alias = owner_root.join("alias.json");
    std::os::unix::fs::symlink(&approval_path,&alias).unwrap();
    assert!(context.begin_pair_reconnect(&owner,&alias,&approval_pin).await.is_err());
    assert!(context.begin_pair_reconnect(&wrong,&approval_path,&approval_pin).await.is_err());
    assert!(context.begin_pair_reconnect(&owner,&approval_path,"bad").await.is_err());
    let mut changed = approval.clone();
    changed["peer"] = json!(main.id);
    let changed = serde_json::to_vec(&changed).unwrap();
    let changed_path = write_approval("changed.json",&changed);
    assert!(context.begin_pair_reconnect(&owner,&changed_path,&approval_pin).await.is_err());
    assert!(context.begin_pair_reconnect(&owner,&changed_path,&hash(&changed)).await.is_err());
    let challenge = context.begin_pair_reconnect(&owner,&approval_path,&approval_pin).await.unwrap();
    let wrong_key = Ed25519KeyPair::from_seed_unchecked(&[42_u8;32]).unwrap();
    let wrong_proof = wrong_key.sign(challenge.message().as_bytes());
    assert!(context.authorize_pair_trial(&owner,challenge,wrong_proof.as_ref()).await.is_err());
    let challenge = context.begin_pair_reconnect(&owner,&approval_path,&approval_pin).await.unwrap();
    let proof = key.sign(challenge.message().as_bytes());
    std::fs::set_permissions(&approval_path,std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(context.authorize_pair_trial(&owner,challenge,proof.as_ref()).await.is_err());
    std::fs::set_permissions(&approval_path,std::fs::Permissions::from_mode(0o444)).unwrap();
    let challenge = context.begin_pair_reconnect(&owner,&approval_path,&approval_pin).await.unwrap();
    let proof = key.sign(challenge.message().as_bytes());
    let trial = context.authorize_pair_trial(&owner,challenge,proof.as_ref()).await.unwrap();
    assert!(context.observe_pair_reconnect(&owner,&trial,transaction).await.is_err());
    let (mut a2,_) = connect_async(signed_upgrade(&endpoint,&main,"pair-main-reconnect")).await.unwrap();
    assert_eq!(receive_json(&mut a2).await["worker_id"],main.id);
    expect_close(&mut a,4001,"replaced").await;
    assert!(context.observe_pair_reconnect(&owner,&trial,transaction).await.is_err());
    report(&mut a2,"3.0.6",102,&"d".repeat(64)).await;
    assert!(context.observe_pair_reconnect(&owner,&trial,transaction).await.is_err());
    report(&mut a2,"3.0.6",101,&pin).await;
    assert!(context.observe_pair_reconnect(&owner,&trial,transaction).await.is_err());
    report(&mut a2,"3.0.6",102,&pin).await;
    assert!(context.observe_pair_reconnect(&owner,&trial,uuid::Uuid::new_v4()).await.is_err());
    context.observe_pair_reconnect(&owner,&trial,transaction).await.unwrap();
    assert!(context.observe_pair_reconnect(&wrong,&trial,transaction).await.is_err());

    // The same observation works with the two endpoints reversed. It still
    // cannot authorize the read-only maintenance identity to mutate a service.
    let pin2 = "e".repeat(64);
    let reverse_id = uuid::Uuid::new_v4();
    let bytes = serde_json::to_vec(&json!({"transaction":reverse_id,"target":second.id,"peer":main.id,
        "previous_sha256":"b".repeat(64),"peer_sha256":pin,"version":"3.0.6","artifact_sha256":pin2})).unwrap();
    let reverse_path = write_approval("reverse.json",&bytes);
    let challenge = context.begin_pair_reconnect(&owner,&reverse_path,&hash(&bytes)).await.unwrap();
    let proof = wrong_key.sign(challenge.message().as_bytes());
    let reverse = context.authorize_pair_trial(&owner,challenge,proof.as_ref()).await.unwrap();
    let (mut b2,_) = connect_async(signed_upgrade_with_seed(&endpoint,&second,"pair-maint-reconnect",&seed)).await.unwrap();
    assert_eq!(receive_json(&mut b2).await["worker_id"],second.id);
    expect_close(&mut b,4001,"replaced").await;
    report(&mut b2,"3.0.6",202,&pin2).await;
    context.observe_pair_reconnect(&owner,&reverse,reverse_id).await.unwrap();
    std::fs::set_permissions(&reverse_path,std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(context.observe_pair_reconnect(&owner,&reverse,reverse_id).await.is_err());
    std::fs::set_permissions(&reverse_path,std::fs::Permissions::from_mode(0o444)).unwrap();

    // The local-only trial listener uses the same TLS stack as the Gateway.
    // No production config or enrolled key is loaded.
    use tokio_rustls::rustls::{self, pki_types::{CertificateDer,PrivatePkcs8KeyDer,ServerName}};
    let openssl = |args: &[&str]| {
        assert!(std::process::Command::new("openssl").current_dir(&owner_root).args(args)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().unwrap().success());
    };
    openssl(&["req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca-key.pem","-out","ca-cert.pem","-days","1",
        "-subj","/CN=Pair DEV CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    openssl(&["req","-new","-newkey","rsa:2048","-nodes","-keyout","tls-key.pem","-out","tls.csr","-subj","/CN=127.0.0.1"]);
    std::fs::write(owner_root.join("tls.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").unwrap();
    openssl(&["x509","-req","-in","tls.csr","-CA","ca-cert.pem","-CAkey","ca-key.pem","-CAcreateserial","-out","tls-cert.pem","-days","1","-extfile","tls.ext"]);
    openssl(&["x509","-in","tls-cert.pem","-outform","DER","-out","tls-cert.der"]);
    openssl(&["x509","-in","ca-cert.pem","-outform","DER","-out","ca-cert.der"]);
    openssl(&["pkcs8","-topk8","-nocrypt","-in","tls-key.pem","-outform","DER","-out","tls-key.der"]);
    #[allow(deprecated)] // Preserve the fixture's existing ring TLS provider.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(std::fs::read(owner_root.join("tls-cert.der")).unwrap())],
            PrivatePkcs8KeyDer::from(std::fs::read(owner_root.join("tls-key.der")).unwrap()).into()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(owner_root.join("ca-cert.der")).unwrap())).unwrap();
    let client = Arc::new(rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots).with_no_client_auth());

    // Exercise actual challenge, signature, grant, and reconnect receipt
    // over the one-use TLS endpoint in both directions.
    let router=mcp_fixture_router(&context).await;
    let mut a3: Option<FixtureSocket> = None;
    let mut b3 = None;
    for (target,peer,old_hash,peer_hash,new_hash,signer,nonce,pid) in [
        (&main,&second,pin.clone(),pin2.clone(),"f".repeat(64),&key,"pair-wire-main-reconnect",103),
        (&second,&main,pin2.clone(),"f".repeat(64),"1".repeat(64),&wrong_key,"pair-wire-maint-reconnect",203),
    ] {
        let transaction = uuid::Uuid::new_v4();
        let bytes = serde_json::to_vec(&json!({"transaction":transaction,"target":target.id,"peer":peer.id,
            "previous_sha256":old_hash,"peer_sha256":peer_hash,"version":"3.0.7","artifact_sha256":new_hash})).unwrap();
        let approval_pin = hash(&bytes);
        let path = write_approval(&format!("{transaction}.json"),&bytes);
        let evidence=json!({"transaction":transaction,"target_id":target.id,"peer_id":peer.id,
            "approval_sha256":approval_pin,"artifact_sha256":new_hash,
            "release":{"version":"3.0.7","commit":"a".repeat(40),"manifest_sha256":"b".repeat(64)},
            "key_sha256":"c".repeat(64)});
        let signed_bytes=serde_json::to_vec(&evidence).unwrap();
        let signed_path=write_approval(&format!("{transaction}-acceptance.json"),&signed_bytes);
        let signed_pin=hash(&signed_bytes);
        if target.id==main.id {
            // A live job and then a live stream must each prevent the fence
            // from arming. Existing work is allowed to drain, not cancelled.
            let active=context.enqueue_authorized_job(&main.id,&owner,fixture_job()).await.unwrap();
            let job=receive_json(&mut a2).await;
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            assert!(context.serve_mcp_pair_trial(listener,tls.clone(),WorkerScope::Owner("owner-a"),app::services::worker_execution_service::PinnedApproval {path:&path,sha256:&approval_pin},
                "fixture-client",Some((signed_path.clone(),signed_pin.clone()))).await.is_err());
            a2.send(Message::Text(json!({"type":"result","job_id":job["job_id"],"ok":true,"result":{}}).to_string().into())).await.unwrap();
            assert!(active.outcome.await.is_ok());
            let mut stream=context.open_authorized_stream(&main.id,&owner,stream_request()).await.unwrap();
            assert_eq!(receive_json(&mut a2).await["type"],"stream_open");
            a2.send(Message::Text(json!({"type":"stream_state","stream_id":stream.handle.id(),"state":"CONNECTED"}).to_string().into())).await.unwrap();
            assert!(matches!(stream_event(&mut stream).await,StreamEvent::Connected));
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            assert!(context.serve_mcp_pair_trial(listener,tls.clone(),WorkerScope::Owner("owner-a"),app::services::worker_execution_service::PinnedApproval {path:&path,sha256:&approval_pin},
                "fixture-client",Some((signed_path.clone(),signed_pin.clone()))).await.is_err());
            context.send_stream_command(&stream.handle,&owner,StreamCommand::Close).await.unwrap();
            assert_eq!(receive_json(&mut a2).await["type"],"stream_close");
            a2.send(Message::Text(json!({"type":"stream_closed","stream_id":stream.handle.id(),"reason":"detached"}).to_string().into())).await.unwrap();
            assert!(matches!(stream_event(&mut stream).await,StreamEvent::Closed(_)));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let pair_context = context.clone();
        let tls = tls.clone();
        let server = tokio::spawn(async move {
            pair_context.serve_mcp_pair_trial(listener,tls,WorkerScope::Owner("owner-a"),app::services::worker_execution_service::PinnedApproval {path:&path,sha256:&approval_pin},
                "fixture-client",Some((signed_path,signed_pin))).await
        });
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let stream = tokio_rustls::TlsConnector::from(client.clone())
            .connect(ServerName::try_from("127.0.0.1").unwrap(),tcp).await.unwrap();
        let (mut wire,_) = tokio_tungstenite::client_async(format!("wss://{address}/fixture/updater/connect"),stream).await.unwrap();
        // A signed target must explicitly report its local fence before
        // admission. The broker fence is already installed at provisioning.
        let old_socket=if target.id==main.id {&mut a2} else {&mut b2};
        let old_pid=if target.id==main.id {102} else {202};
        let blocked=json!({"transaction_id":transaction.simple().to_string(),"phase":"blocked"});
        old_socket.send(Message::Text(json!({"type":"heartbeat","version":"3.0.6",
            "process_id":old_pid,"executable_sha256":old_hash,
            "capabilities":[],"pair_maintenance":blocked}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(old_socket).await["type"],"heartbeat_ack");
        assert!(context.enqueue_authorized_job(&target.id,&owner,fixture_job()).await.is_err());
        assert!(context.open_authorized_stream(&target.id,&owner,stream_request()).await.is_err());
        let admitted=synthetic_tool_call(router.clone(),"code_mode",json!({"worker":target.id,"cross_update":transaction})).await;
        assert_eq!(admitted["result"]["structuredContent"]["state"],"admitted");
        let challenge = receive_json(&mut wire).await;
        let message = challenge["message"].as_str().unwrap();
        assert_eq!(challenge["type"],"challenge");
        let fields: Vec<_> = message.split('\n').collect();
        assert_eq!(fields[0],"mcp-pair-trial-v1");
        assert_eq!(fields[1],transaction.to_string());
        assert_eq!(fields[2],target.id);
        assert_eq!(fields[3],peer.id);
        assert_eq!(fields[6],hash(&bytes));
        let executor=if target.id==main.id {&wrong_key} else {&key};
        let signature=hex::encode(executor.sign(message.as_bytes()).as_ref());
        wire.send(Message::Text(json!({"signature":signature}).to_string().into())).await.unwrap();
        let peer_socket=if target.id==main.id {&mut b2} else {a3.as_mut().unwrap()};
        let job=receive_json(peer_socket).await;
        assert_eq!(job["type"],"job");
        assert_eq!(job["operation"],"worker.pair_proof");
        assert_eq!(job["payload"],json!({"message":message}));
        let signature=hex::encode(signer.sign(message.as_bytes()).as_ref());
        peer_socket.send(Message::Text(json!({"type":"result","job_id":job["job_id"],
            "ok":true,"result":{"signature":signature}}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(&mut wire).await,json!({"type":"maintenance_granted","transaction":transaction}));
        let request = if target.id == main.id { signed_upgrade(&endpoint,target,nonce) }
            else { signed_upgrade_with_seed(&endpoint,target,nonce,&seed) };
        let (mut next,_) = connect_async(request).await.unwrap();
        assert_eq!(receive_json(&mut next).await["worker_id"],target.id);
        next.send(Message::Text(json!({"type":"heartbeat","version":"3.0.7","commit":"a".repeat(40),
            "platform":"linux/amd64","process_id":pid,"executable_sha256":new_hash,
            "pair_maintenance":blocked,"capabilities":[]}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(&mut next).await["type"],"heartbeat_ack");
        assert!(context.enqueue_authorized_job(&target.id,&owner,fixture_job()).await.is_err());
        // A forged premature terminal report cannot release the configured
        // fence before signed acceptance is authorized.
        let terminal=json!({"transaction_id":transaction.simple().to_string(),"phase":"accepted",
            "journal_sha256":"d".repeat(64),"recovery_sha256":"e".repeat(64),"acceptance_sha256":"f".repeat(64)});
        next.send(Message::Text(json!({"type":"heartbeat","version":"3.0.7","commit":"a".repeat(40),
            "platform":"linux/amd64","process_id":pid,"executable_sha256":new_hash,
            "pair_maintenance":terminal,"capabilities":["workspace.exec","artifact.collect"]}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(&mut next).await["type"],"heartbeat_ack");
        assert!(context.enqueue_authorized_job(&target.id,&owner,fixture_job()).await.is_err());
        next.send(Message::Text(json!({"type":"heartbeat","version":"3.0.7","commit":"a".repeat(40),
            "platform":"linux/amd64","process_id":pid,"executable_sha256":new_hash,
            "pair_maintenance":blocked,"capabilities":[]}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(&mut next).await["type"],"heartbeat_ack");
        wire.send(Message::Text(json!({"transaction":transaction,"artifact_sha256":new_hash}).to_string().into())).await.unwrap();
        assert_eq!(receive_json(&mut wire).await,json!({"type":"reconnect_observed","transaction":transaction,"accepted":false}));
        let valid=target.id==main.id;
        let mut requested=evidence.clone();
        if !valid {requested["release"]["manifest_sha256"]=json!("0".repeat(64));}
        wire.send(Message::Text(json!({"type":"accept_signed_release","evidence":requested}).to_string().into())).await.unwrap();
        if valid {
            assert_eq!(receive_json(&mut wire).await,json!({"type":"release_accepted","accepted":true,"evidence":evidence}));
            // Authorization alone is still not a durable outcome.
            assert!(context.enqueue_authorized_job(&target.id,&owner,fixture_job()).await.is_err());
            next.send(Message::Text(json!({"type":"heartbeat","version":"3.0.7","commit":"a".repeat(40),
                "platform":"linux/amd64","process_id":pid,"executable_sha256":new_hash,
                "pair_maintenance":terminal,"capabilities":["workspace.exec"]}).to_string().into())).await.unwrap();
            assert_eq!(receive_json(&mut next).await["type"],"heartbeat_ack");
            let probe=context.enqueue_authorized_job(&target.id,&owner,fixture_job()).await.unwrap();
            let dispatched=receive_json(&mut next).await;
            next.send(Message::Text(json!({"type":"result","job_id":dispatched["job_id"],"ok":true,"result":{}}).to_string().into())).await.unwrap();
            assert!(probe.outcome.await.is_ok());
        }
        let outcome=tokio::time::timeout(Duration::from_secs(3),server).await.unwrap().unwrap();
        assert_eq!(outcome.is_ok(),valid);
        if target.id == main.id { a3=Some(next); } else { b3=Some(next); }
    }
    assert!(a3.is_some() && b3.is_some());
    assert!(context.enqueue_authorized_job(&second.id,&owner,fixture_job()).await.is_err());
    {
        let mut db = context.database().connection().unwrap().lock().await;
        sqlx::query("UPDATE workers SET enabled=0 WHERE id=?").bind(&main.id).execute(&mut *db).await.unwrap();
    }
    assert!(context.observe_pair_reconnect(&owner,&reverse,reverse_id).await.is_err());
    server.abort();
    let _ = server.await;
}

// Explicit native DEV integration: only disposable local identities/CA and
// the same in-memory fixture database used by the regular regression suite.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires two independently provisioned disposable DEV services"]
async fn actual_native_owner_pair_trial() {
    use std::{fs,path::PathBuf};
    use tokio_rustls::rustls::{self,pki_types::{CertificateDer,PrivatePkcs8KeyDer}};
    let root=PathBuf::from(std::env::var_os("MCP_TEST_NATIVE_PAIR_ROOT").unwrap()).canonicalize().unwrap();
    assert_eq!(fs::read_to_string(root.join("fixture-only")).unwrap(),"native-owner-pair-dev\n");
    let approval_path=root.join("approval.json");
    let approval_bytes=fs::read(&approval_path).unwrap();
    let approval:serde_json::Value=serde_json::from_slice(&approval_bytes).unwrap();
    let field=|name:&str|approval[name].as_str().unwrap().to_owned();
    let pin=hex::encode(ring::digest::digest(&ring::digest::SHA256,&approval_bytes).as_ref());
    let target=field("target"); let peer=field("peer");
    let old=field("previous_sha256"); let next=field("artifact_sha256"); let peer_hash=field("peer_sha256");
    let fail=std::env::var("MCP_TEST_NATIVE_PAIR_REJECT").unwrap()=="1";
    let mut fixture=fixture();
    fixture.id=target.clone();
    fixture.public_key=fs::read_to_string(root.join("target/worker.pub")).unwrap();
    let mut db=database(&fixture).await;
    sqlx::query("UPDATE workers SET capabilities_json='[\"artifact.collect\"]' WHERE id=?")
        .bind(&target).execute(&mut db).await.unwrap();
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,created_at,updated_at) VALUES (?,'Peer',?,'[\"artifact.collect\"]','owner-a','2026-12-04','2026-12-04')")
        .bind(&peer).bind(fs::read_to_string(root.join("peer/worker.pub")).unwrap()).execute(&mut db).await.unwrap();
    let context=WorkerEndpoint::new(DatabaseRuntime::for_tests(db)).await.unwrap();
    #[allow(deprecated)] // Preserve the fixture's existing ring TLS provider.
    let tls=rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(fs::read(root.join("tls-cert.der")).unwrap())],
            PrivatePkcs8KeyDer::from(fs::read(root.join("tls-key.der")).unwrap()).into()).unwrap();
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();
    let trial_listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trial_address=trial_listener.local_addr().unwrap();
    let router=context.router();
    let worker_tls=tls.clone();
    let server=tokio::spawn(async move {
        let listener=app::gateway::DevTlsListener::new(listener,tokio_rustls::TlsAcceptor::from(Arc::new(worker_tls)));
        axum::serve(listener,router).await.unwrap();
    });
    fs::write(root.join("gateway-origin"),format!("https://{address}")).unwrap();
    fs::write(root.join("trial-origin"),format!("https://{trial_address}")).unwrap();
    let observe=|id:String,hash:String| {
        let context=context.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(25),async {
                loop {
                    if let Some(report)=context.runtime_report(&id).await
                        && report.executable_sha256.as_deref()==Some(hash.as_str())
                        && report.process_id.is_some() && report.connection_id.is_some() {
                        break report;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await.expect("native heartbeat with exact image")
        }
    };
    let before=observe(target.clone(),old.clone()).await;
    let peer_before=observe(peer.clone(),peer_hash.clone()).await;
    fs::write(root.join("peer-pid"),peer_before.process_id.unwrap().to_string()).unwrap();
    fs::write(root.join("gateway-ready"),b"ready").unwrap();
    let result=context.serve_pair_trial(trial_listener,tls,WorkerScope::Owner("owner-a"),&approval_path,&pin).await;
    if fail { assert!(result.is_err(),"revoked approval must deny receipt"); }
    else {
        result.unwrap();
        let current=observe(target.clone(),next.clone()).await;
        assert_ne!(before.process_id,current.process_id);
        assert_ne!(before.connection_id,current.connection_id);
        println!("NATIVE_GATEWAY_CANDIDATE_OK {:?} -> {:?}",before.process_id,current.process_id);
    }
    fs::write(root.join("gateway-result"),b"observed").unwrap();
    let restored=observe(target.clone(),old).await;
    assert_ne!(restored.process_id,before.process_id);
    assert_ne!(restored.connection_id,before.connection_id);
    let peer_after=observe(peer,peer_hash).await;
    assert_eq!(peer_before.process_id,peer_after.process_id);
    assert_eq!(peer_before.connection_id,peer_after.connection_id);
    println!("NATIVE_GATEWAY_RESTORED_OK pid={:?} peer={:?} rejected={fail}",restored.process_id,peer_after.process_id);
    fs::write(root.join("gateway-restored"),b"observed").unwrap();
    // Keep the fixture alive until the local controller has checked the receipt.
    tokio::time::timeout(Duration::from_secs(8),async {
        while !root.join("target-done").exists() { tokio::time::sleep(Duration::from_millis(20)).await; }
    }).await.unwrap();
    server.abort();
    let _=server.await;
}

#[tokio::test]
async fn actual_loopback_upgrade_authentication_heartbeat_and_replacement() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let denied = connect_async(&endpoint).await;
    assert!(matches!(denied,Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status().as_u16()==401));

    let request = signed_upgrade(&endpoint,&fixture,"synthetic-loopback-first");
    let replay_request = request.clone();
    let (mut first,_) = connect_async(request).await.expect("signed connection");
    let connected = receive_json(&mut first).await;
    assert_eq!(connected["type"],"connected");
    assert_eq!(connected["worker_id"],fixture.id);
    assert_eq!(presence(&context).await,"online");

    first.send(Message::Text(r#"{"type":"heartbeat","version":"2.0.0","capabilities":["workspace.exec"]}"#.into())).await.expect("heartbeat");
    assert_eq!(receive_json(&mut first).await["type"],"heartbeat_ack");

    let replay = connect_async(replay_request).await;
    assert!(matches!(replay,Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status().as_u16()==401));

    let (mut replacement,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-loopback-second")).await.expect("replace");
    assert_eq!(receive_json(&mut replacement).await["type"],"connected");
    expect_close(&mut first,4001,"replaced").await;
    assert_eq!(presence(&context).await,"online");

    replacement.send(Message::Close(None)).await.expect("close current connection");
    wait_closed(&mut replacement).await;
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_heartbeat_rechecks_owner_and_closes_revoked_socket() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-owner-revocation")).await.expect("signed connection");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");

    let mut connection = context.database().connection().expect("fixture").lock().await;
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'").execute(&mut *connection).await.expect("revoke owner");
    drop(connection);

    socket.send(Message::Text(r#"{"type":"heartbeat"}"#.into())).await.expect("heartbeat");
    expect_close(&mut socket,4003,"owner-disabled").await;
    assert_eq!(presence(&context).await,"offline");

    let denied = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-owner-reconnect")).await;
    assert!(matches!(denied,Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status().as_u16()==403));
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_socket_job_round_trip_and_timer_cleanup() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-job-roundtrip")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let scope = WorkerScope::Owner("owner-a");
    let job = context.enqueue_authorized_job(&fixture.id,&scope,fixture_job()).await.expect("enqueue");
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["type"],"job");
    assert_eq!(frame["job_id"],job.job_id);
    let result = serde_json::json!({"type":"result","job_id":job.job_id,"ok":true,"result":{"synthetic":true}});
    socket.send(Message::Text(result.to_string().into())).await.expect("send result");
    let outcome = tokio::time::timeout(Duration::from_secs(3),job.outcome).await.expect("bounded result").expect("result");
    assert!(matches!(outcome,JobOutcome::Success(value) if value["synthetic"]==true));

    let pending = context.enqueue_authorized_job(&fixture.id,&scope,fixture_job()).await.expect("enqueue timeout");
    assert_eq!(receive_json(&mut socket).await["job_id"],pending.job_id);
    let outcome = tokio::time::timeout(Duration::from_secs(4),pending.outcome).await.expect("automatic expiration").expect("timeout");
    assert!(matches!(outcome,JobOutcome::TimedOut));

    let pending = context.enqueue_authorized_job(&fixture.id,&scope,fixture_job()).await.expect("enqueue disconnect");
    assert_eq!(receive_json(&mut socket).await["job_id"],pending.job_id);
    socket.send(Message::Close(None)).await.expect("close");
    assert!(tokio::time::timeout(Duration::from_secs(3),pending.outcome).await.expect("bounded cleanup").is_err());
    wait_closed(&mut socket).await;
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_result_after_owner_revocation_cannot_complete_successfully() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-job-revocation")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let job = context.enqueue_authorized_job(&fixture.id,&WorkerScope::Owner("owner-a"),fixture_job()).await.expect("enqueue");
    assert_eq!(receive_json(&mut socket).await["job_id"],job.job_id);
    let mut connection = context.database().connection().expect("fixture").lock().await;
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'").execute(&mut *connection).await.expect("disable fixture");
    drop(connection);
    let result = serde_json::json!({"type":"result","job_id":job.job_id,"ok":true,"result":"must not deliver"});
    socket.send(Message::Text(result.to_string().into())).await.expect("send stale result");
    assert!(tokio::time::timeout(Duration::from_secs(3),job.outcome).await.expect("bounded cleanup").is_err());
    expect_close(&mut socket,4003,"owner-disabled").await;
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_authoritative_close_codes_match_worker_contract() {

    for (statement,code,reason) in [
        ("UPDATE workers SET enabled=0",4003,"worker-disabled"),
        ("UPDATE workers SET capabilities_json='[]'",4003,"worker-capability-revoked"),
        ("UPDATE workers SET public_key='changed-fixture-key'",4003,"worker-identity-changed"),
        ("UPDATE workers SET enabled=0, capabilities_json='[]'",4003,"worker-capability-revoked"),
        ("UPDATE workers SET enabled=0, public_key='changed-fixture-key'",4003,"worker-identity-changed"),
        ("UPDATE workers SET enabled=0, owner_user_id='owner-a'",4003,"owner-disabled"),
        ("DELETE FROM workers",4004,"worker-removed"),
    ] {
        let (context,endpoint,fixture,server) = websocket_fixture().await;
        let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-close-contract")).await.expect("connect");
        assert_eq!(receive_json(&mut socket).await["type"],"connected");
        let mut connection = context.database().connection().expect("fixture").lock().await;
        sqlx::query(statement).execute(&mut *connection).await.expect("change fixture");
        if reason == "owner-disabled" {
            sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
                .execute(&mut *connection).await.expect("disable fixture owner");
        }
        drop(connection);
        socket.send(Message::Text(r#"{"type":"heartbeat"}"#.into())).await.expect("heartbeat");
        expect_close(&mut socket,code,reason).await;
        server.abort();
        let _ = server.await;
    }
}

use app::services::worker_stream_service::{StreamCommand, StreamError, StreamEvent, StreamRequest};

async fn enable_fixture_stream(context: &WorkerEndpoint) {

    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE workers SET capabilities_json='[\"workspace.exec\",\"shell.attach\"]'")
        .execute(&mut *connection).await.expect("enable synthetic stream grant");
}

fn stream_request() -> StreamRequest<'static> {

    StreamRequest { session_key: "fixture-shell", cols: 80, rows: 24 }
}

async fn stream_event(stream: &mut app::services::worker_stream_service::FixtureStream) -> StreamEvent {

    tokio::time::timeout(Duration::from_secs(3),stream.events.recv())
        .await.expect("bounded stream receive").expect("stream event")
}

#[tokio::test]
async fn actual_stream_round_trip_checks_scope_binary_data_and_close() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-roundtrip")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let scope = WorkerScope::Owner("owner-a");

    assert!(matches!(context.open_authorized_stream(&fixture.id,&WorkerScope::Admin,stream_request()).await,Err(StreamError::Forbidden)));
    let mut stream = context.open_authorized_stream(&fixture.id,&scope,stream_request()).await.expect("open stream");
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["type"],"stream_open");
    assert_eq!(frame["operation"],"shell.attach");
    assert_eq!(frame["stream_id"],stream.handle.id());
    assert!(matches!(context.send_stream_command(&stream.handle,&scope,StreamCommand::Input(vec![1])).await,Err(StreamError::InvalidState)));

    let connected = serde_json::json!({"type":"stream_state","stream_id":stream.handle.id(),"state":"CONNECTED"});
    socket.send(Message::Text(connected.to_string().into())).await.expect("stream connected");
    assert!(matches!(stream_event(&mut stream).await,StreamEvent::Connected));

    assert!(matches!(context.send_stream_command(&stream.handle,&WorkerScope::Owner("other"),StreamCommand::Input(vec![1])).await,Err(StreamError::Forbidden)));
    assert!(matches!(context.send_stream_command(&stream.handle,&scope,StreamCommand::Input(vec![])).await,Err(StreamError::InvalidInput)));
    context.send_stream_command(&stream.handle,&scope,StreamCommand::Input(vec![0,255,10])).await.expect("binary input");
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["type"],"stream_input");
    assert_eq!(frame["data"],"AP8K");
    let output = serde_json::json!({"type":"stream_output","stream_id":stream.handle.id(),"data":"AP8K"});
    socket.send(Message::Text(output.to_string().into())).await.expect("binary output");
    assert!(matches!(stream_event(&mut stream).await,StreamEvent::Output(output) if output.bytes==[0,255,10]));

    context.send_stream_command(&stream.handle,&scope,StreamCommand::Resize{cols:120,rows:40}).await.expect("resize");
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["cols"],120);
    assert_eq!(frame["rows"],40);

    context.send_stream_command(&stream.handle,&scope,StreamCommand::Close).await.expect("close");
    assert_eq!(receive_json(&mut socket).await["type"],"stream_close");
    assert!(matches!(context.send_stream_command(&stream.handle,&scope,StreamCommand::Input(vec![1])).await,Err(StreamError::InvalidState)));
    let closed = serde_json::json!({"type":"stream_closed","stream_id":stream.handle.id(),"reason":"detached"});
    socket.send(Message::Text(closed.to_string().into())).await.expect("close acknowledgment");
    assert!(matches!(stream_event(&mut stream).await,StreamEvent::Closed(Some(reason)) if reason=="detached"));
    assert!(stream.events.recv().await.is_none());
    assert!(matches!(context.send_stream_command(&stream.handle,&scope,StreamCommand::Close).await,Err(StreamError::UnknownStream)));
    socket.send(Message::Close(None)).await.expect("disconnect");
    wait_closed(&mut socket).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_stream_replacement_and_capacity_are_generation_bound() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-capacity")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let scope = WorkerScope::Owner("owner-a");
    let mut streams = Vec::new();
    for _ in 0..16 {
        let mut stream = context.open_authorized_stream(&fixture.id,&scope,stream_request()).await.expect("within capacity");
        assert_eq!(receive_json(&mut socket).await["stream_id"],stream.handle.id());
        let connected = serde_json::json!({"type":"stream_state","stream_id":stream.handle.id(),"state":"CONNECTED"});
        socket.send(Message::Text(connected.to_string().into())).await.expect("connected");
        assert!(matches!(stream_event(&mut stream).await,StreamEvent::Connected));
        streams.push(stream);
    }
    assert!(matches!(context.open_authorized_stream(&fixture.id,&scope,stream_request()).await,Err(StreamError::Capacity)));
    let (mut replacement,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-replacement")).await.expect("replace");
    assert_eq!(receive_json(&mut replacement).await["type"],"connected");
    expect_close(&mut socket,4001,"replaced").await;
    for mut stream in streams {
        assert!(stream.events.recv().await.is_none());
        assert!(matches!(context.send_stream_command(&stream.handle,&scope,StreamCommand::Close).await,Err(StreamError::Offline)));
    }

    let stream = context.open_authorized_stream(&fixture.id,&scope,stream_request()).await.expect("replacement capacity");
    assert_eq!(receive_json(&mut replacement).await["stream_id"],stream.handle.id());
    replacement.send(Message::Close(None)).await.expect("close");
    wait_closed(&mut replacement).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_stream_output_backpressure_fails_closed_without_silent_loss() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-pressure")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let mut stream = context.open_authorized_stream(&fixture.id,&WorkerScope::Owner("owner-a"),stream_request()).await.expect("open");
    assert_eq!(receive_json(&mut socket).await["stream_id"],stream.handle.id());
    let connected = serde_json::json!({"type":"stream_state","stream_id":stream.handle.id(),"state":"CONNECTED"});
    socket.send(Message::Text(connected.to_string().into())).await.expect("connected");
    assert!(matches!(stream_event(&mut stream).await,StreamEvent::Connected));

    for _ in 0..9 {
        let output = serde_json::json!({"type":"stream_output","stream_id":stream.handle.id(),"data":"YQ=="});
        socket.send(Message::Text(output.to_string().into())).await.expect("output");
    }
    expect_close(&mut socket,1011,"stream-failed").await;
    for _ in 0..8 {
        assert!(matches!(stream.events.recv().await,Some(StreamEvent::Output(output)) if output.bytes==b"a"));
    }
    assert!(stream.events.recv().await.is_none());
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_stream_missing_open_ack_expires_and_cleans_socket() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-ack-timeout")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let mut stream = context.open_authorized_stream(&fixture.id,&WorkerScope::Owner("owner-a"),stream_request()).await.expect("open");
    assert_eq!(receive_json(&mut socket).await["stream_id"],stream.handle.id());

    let frame = tokio::time::timeout(Duration::from_secs(7),socket.next()).await.expect("ack deadline")
        .expect("close message").expect("valid frame");
    assert!(matches!(frame,Message::Close(Some(frame)) if u16::from(frame.code)==1011 && frame.reason=="stream-failed"));
    assert!(stream.events.recv().await.is_none());
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_stream_capability_narrowing_disconnects_without_authoritative_revocation() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-stream-narrowing")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let mut stream = context.open_authorized_stream(&fixture.id,&WorkerScope::Owner("owner-a"),stream_request()).await.expect("open");
    assert_eq!(receive_json(&mut socket).await["stream_id"],stream.handle.id());
    let connected = serde_json::json!({"type":"stream_state","stream_id":stream.handle.id(),"state":"CONNECTED"});
    socket.send(Message::Text(connected.to_string().into())).await.expect("connected");
    assert!(matches!(stream_event(&mut stream).await,StreamEvent::Connected));

    socket.send(Message::Text(r#"{"type":"heartbeat","capabilities":["workspace.exec"]}"#.into())).await.expect("narrow advertised grant");
    expect_close(&mut socket,1011,"stream-failed").await;
    assert!(stream.events.recv().await.is_none());
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn actual_update_check_is_fixed_admin_control_and_not_general_dispatch() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::query("UPDATE workers SET owner_user_id=NULL,execution_mode='legacy'")
            .execute(&mut *connection).await.expect("admin fixture");
    }
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-update-check")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    assert!(matches!(context.enqueue_authorized_update_check(&fixture.id,&WorkerScope::Admin).await,
        Err(app::worker_controller::EnqueueError::Execution(ExecutionError::Broker(BrokerError::UpdateCheckDenied)))));

    socket.send(Message::Text(r#"{"type":"heartbeat","version":"2.0.0","commit":"702d72bf369e47dfff446fc90a141e0ef2c763da","update_check_protocol":1}"#.into()))
        .await.expect("supported report");
    assert_eq!(receive_json(&mut socket).await["type"],"heartbeat_ack");
    assert!(matches!(context.enqueue_authorized_update_check(&fixture.id,&WorkerScope::Owner("owner-a")).await,
        Err(app::worker_controller::EnqueueError::Execution(ExecutionError::Broker(BrokerError::UpdateCheckDenied)))));

    for operation in ["worker.update_check","worker.self_uninstall"] {
        let mut request = fixture_job();
        request.operation = operation;
        assert!(matches!(context.enqueue_authorized_job(&fixture.id,&WorkerScope::Admin,request).await,
            Err(app::worker_controller::EnqueueError::Execution(ExecutionError::Broker(BrokerError::CapabilityDenied)))));
    }

    let job = context.enqueue_authorized_update_check(&fixture.id,&WorkerScope::Admin).await.expect("fixed control");
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["operation"],"worker.update_check");
    assert_eq!(frame["payload"],serde_json::json!({}));
    assert_eq!(frame["job_id"],job.job_id);
    let result = serde_json::json!({"type":"result","job_id":job.job_id,"ok":true,"result":{"code":"NATIVE_INSTALLER_REQUIRED"}});
    socket.send(Message::Text(result.to_string().into())).await.expect("synthetic result");
    assert!(matches!(tokio::time::timeout(Duration::from_secs(3),job.outcome).await.expect("result timeout").expect("result"),JobOutcome::Success(result) if result["code"]=="NATIVE_INSTALLER_REQUIRED"));

    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::query("UPDATE workers SET execution_mode='hosted'")
            .execute(&mut *connection).await.expect("hosted fixture");
    }
    assert!(matches!(context.enqueue_authorized_update_check(&fixture.id,&WorkerScope::Admin).await,
        Err(app::worker_controller::EnqueueError::Execution(ExecutionError::Broker(BrokerError::UpdateCheckDenied)))));
    socket.send(Message::Close(None)).await.expect("close");
    wait_closed(&mut socket).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn broker_shutdown_rejects_new_upgrades_and_releases_pending_jobs_and_streams() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    enable_fixture_stream(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-shutdown")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let scope = WorkerScope::Owner("owner-a");
    let job = context.enqueue_authorized_job(&fixture.id,&scope,fixture_job()).await.expect("job");
    assert_eq!(receive_json(&mut socket).await["job_id"],job.job_id);
    let mut stream = context.open_authorized_stream(&fixture.id,&scope,stream_request()).await.expect("stream");
    assert_eq!(receive_json(&mut socket).await["stream_id"],stream.handle.id());

    assert!(!context.wait_for_socket_drain().await,"admission still open");
    assert_eq!(context.shutdown().await,Ok(()));
    assert!(tokio::time::timeout(Duration::from_secs(3),job.outcome).await.expect("job cleanup").is_err());
    assert!(tokio::time::timeout(Duration::from_secs(3),stream.events.recv()).await.expect("stream cleanup").is_none());
    expect_close(&mut socket,1001,"server-shutdown").await;
    assert_eq!(presence(&context).await,"offline");
    assert!(matches!(context.enqueue_authorized_job(&fixture.id,&scope,fixture_job()).await,Err(app::worker_controller::EnqueueError::Offline)));
    let denied = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-shutdown-reconnect")).await;
    assert!(matches!(denied,Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status().as_u16()==503));
    assert!(context.wait_for_socket_drain().await,"actual upgraded socket task drains");
    assert_eq!(context.shutdown().await,Ok(()));
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn shutdown_retains_failed_presence_write_for_explicit_reconciliation() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-presence-failure")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql("CREATE TRIGGER reject_offline BEFORE UPDATE OF status ON workers WHEN NEW.status='offline' BEGIN SELECT RAISE(ABORT,'fixture offline failure'); END;")
            .execute(&mut *connection).await.expect("inject failure");
    }
    assert_eq!(context.shutdown().await,Err(1));
    expect_close(&mut socket,1001,"server-shutdown").await;
    assert!(context.wait_for_socket_drain().await,"socket drain does not conceal failed presence repair");
    assert_eq!(presence(&context).await,"online");
    assert_eq!(context.reconcile_presence().await,1);
    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql("DROP TRIGGER reject_offline").execute(&mut *connection).await.expect("remove failure");
    }
    assert_eq!(context.reconcile_presence().await,0);
    assert_eq!(presence(&context).await,"offline");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn failed_disconnect_presence_repair_cannot_mark_replacement_offline() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-repair-first")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql("CREATE TRIGGER reject_offline BEFORE UPDATE OF status ON workers WHEN NEW.status='offline' BEGIN SELECT RAISE(ABORT,'fixture offline failure'); END;")
            .execute(&mut *connection).await.expect("inject failure");
    }
    socket.send(Message::Close(None)).await.expect("disconnect");
    wait_closed(&mut socket).await;
    assert_eq!(context.reconcile_presence().await,1);
    let (mut replacement,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-repair-second")).await.expect("replace");
    assert_eq!(receive_json(&mut replacement).await["type"],"connected");
    {
        let mut connection = context.database().connection().expect("fixture DB").lock().await;
        sqlx::raw_sql("DROP TRIGGER reject_offline").execute(&mut *connection).await.expect("remove failure");
    }
    assert_eq!(context.reconcile_presence().await,0);
    assert_eq!(presence(&context).await,"online");
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut replacement,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

async fn mcp_fixture_router(context: &Arc<WorkerEndpoint>) -> axum::Router {

    let mut connection = context.database().connection().expect("fixture database").lock().await;
    sqlx::raw_sql(
        "UPDATE workers SET execution_mode='personal';
         UPDATE users SET principal_id='principal:user:owner-a' WHERE id='owner-a';
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,display_name,principal_id,profile_id,owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES ('client-row','fixture-client','synthetic','Fixture','principal:user:owner-a','profile-a','owner-a','[]','[\"mcp_worker.terminal\"]','2026-12-04','2026-12-04');"
    ).execute(&mut *connection).await.expect("seed disposable client");
    sqlx::query("INSERT INTO mcp_oauth_access_tokens
        (id,token_hash,client_id,principal_id,owner_user_id,resource,scopes_json,expires_at,created_at)
        VALUES ('fixture-access',?,'fixture-client','principal:user:owner-a','owner-a','https://example.invalid/mcp','[\"mcp_worker.terminal\"]','2099-12-31T00:00:00Z','2026-12-04')")
        .bind(app::auth::oauth_resource_service::hash_token("synthetic-terminal-fixture"))
        .execute(&mut *connection).await.expect("seed disposable grant");
    drop(connection);
    let endpoint = Arc::new(app::mcp_controller::McpEndpoint::with_worker(context.clone(),"https://example.invalid".into()));
    app::mcp_controller::fixture_router(endpoint).expect("fixture MCP route")
}

async fn synthetic_tool_call(router: axum::Router,name: &str,arguments: serde_json::Value) -> serde_json::Value {

    use axum::body::{Body,to_bytes};
    use tower::ServiceExt;
    let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let request = axum::http::Request::builder().method("POST").uri("/mcp")
        .header("host","example.invalid")
        .header("authorization","Bearer synthetic-terminal-fixture")
        .header("content-type","application/json")
        .header("accept","application/json, text/event-stream")
        .header("mcp-protocol-version","2025-03-26")
        .body(Body::from(body.to_string())).expect("fixture request");
    let response = router.oneshot(request).await.expect("invoke SDK");
    assert_eq!(response.status(),200);
    let media = response.headers()["content-type"].to_str().expect("content type").to_owned();
    assert!(media.starts_with("text/event-stream"));
    let bytes = to_bytes(response.into_body(),65536).await.expect("bounded response");
    mcp_response::decode_response(&media,&bytes)
}

async fn synthetic_mcp_call(router: axum::Router,target: serde_json::Value) -> serde_json::Value {

    let mut arguments = target.as_object().expect("target").clone();
    arguments.insert("command".into(),serde_json::json!("fixture-only"));
    arguments.insert("timeout_ms".into(),serde_json::json!(5000));
    synthetic_tool_call(router,"workspace_exec",serde_json::Value::Object(arguments)).await
}

#[tokio::test]
async fn mcp_workspace_synthetic_socket_result_and_audit_preserve_contract() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let router = mcp_fixture_router(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-mcp-roundtrip")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let request = tokio::spawn(synthetic_mcp_call(router,serde_json::json!({"worker":fixture.id,"cwd":"/fixture/a/../b"})));
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["operation"],"workspace.exec");
    assert_eq!(frame["payload"]["cwd"],"/fixture/b");
    // This client only sends a fabricated result; no command is executed.
    let result = serde_json::json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":{
        "exit_code":7,"stdout":"synthetic output","stderr":"","duration_ms":2,
        "stdout_truncated":false,"stderr_truncated":false,
    }});
    socket.send(Message::Text(result.to_string().into())).await.expect("synthetic result");
    let response = tokio::time::timeout(Duration::from_secs(3),request).await.expect("result deadline").expect("handler");
    let content = &response["result"]["structuredContent"];
    assert_eq!(content["success"],true);
    assert_eq!(content["exit_code"],7);
    assert_eq!(content["stdout"],"synthetic output");
    assert_eq!(content["profile"],"Fixture");
    assert_eq!(content["cwd"],"/fixture/b");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE event_type='MCP_WORKSPACE_EXEC' AND outcome='SUCCESS' AND detail_code='EXEC_EXIT_7'")
        .fetch_one(&mut *connection).await.expect("audit");
    assert_eq!(count,1);
    drop(connection);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

/// assert_tool_error
///
/// @description Verify the named error and the text-only MCP tool envelope.
fn assert_tool_error(response: &serde_json::Value, expected: &str) {

    let result = &response["result"];
    assert_eq!(result["isError"],true);
    assert!(result.get("structuredContent").is_none());
    let content = result["content"].as_array().expect("tool error content");
    assert_eq!(content.len(),1);
    assert_eq!(content[0]["type"],"text");
    let text = content[0]["text"].as_str().expect("tool error text");
    let (code,message) = text.split_once(": ").expect("coded tool error");
    assert_eq!(code,expected);
    assert!(!message.is_empty());
}

#[tokio::test]
async fn mcp_cross_update_requires_local_admission_and_excludes_script() {
    let (context,_endpoint,fixture,server)=websocket_fixture().await;
    let router=mcp_fixture_router(&context).await;
    let txn=uuid::Uuid::new_v4();
    let denied=synthetic_tool_call(router.clone(),"code_mode",serde_json::json!({"worker":fixture.id,"cross_update":txn})).await;
    assert_tool_error(&denied,"CROSS_UPDATE_DENIED");
    let mixed=synthetic_tool_call(router,"code_mode",serde_json::json!({"worker":fixture.id,"cross_update":txn,"code":"return 1;"})).await;
    assert_tool_error(&mixed,"INVALID_ARGUMENTS");
    let mut db=context.database().connection().unwrap().lock().await;
    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit WHERE tool_name='cross_update' AND mcp_method='code_mode/subcall' AND result='ERROR'")
        .fetch_one(&mut *db).await.unwrap();
    assert_eq!(count,1);
    drop(db);
    server.abort();
    let _=server.await;
}

#[tokio::test]
async fn mcp_workspace_worker_diagnostics_preserve_error_and_audit_contract() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let cases = [
        (Some("INVALID_PAYLOAD"),"invalid operation payload"),
        (Some("INVALID_INPUT"),"invalid operation input"),
        (Some("WORKER_PATH_DENIED"),"path access denied"),
        (Some("WORKER_SHELL_DISABLED"),"shell execution disabled"),
        (Some("WORKER_BUSY"),"request capacity exhausted"),
        (Some("WORKER_JOB_TIMEOUT"),"reported an operation timeout"),
        (Some("WORKER_COMMAND_TIMEOUT"),"reported an operation timeout"),
        (Some("PROCESS_NOT_FOUND"),"managed process not found"),
        (Some("TMUX_NOT_AVAILABLE"),"tmux unavailable"),
        (Some("WORKER_JOB_FAILED"),"without a specific cause"),
        (Some("UNRECOGNIZED_PRIVATE_CODE"),"without a specific public cause"),
        (None,"without a specific public cause"),
    ];
    for (code,expected) in cases {
        let request = tokio::spawn(synthetic_mcp_call(router.clone(),json!({"worker":fixture.id})));
        let frame = receive_json(&mut socket).await;
        assert_eq!(frame["operation"],"workspace.exec");
        let error = code.map(|code| json!({"code":code,"message":"synthetic private diagnostic"}));
        let result = json!({"type":"result","job_id":frame["job_id"],"ok":false,"error":error});
        socket.send(Message::Text(result.to_string().into())).await.expect("synthetic failure");
        let response = tokio::time::timeout(Duration::from_secs(3),request).await.expect("diagnostic deadline").expect("handler");
        assert_tool_error(&response,"WORKER_EXECUTION_FAILED");
        let message = response["result"]["content"][0]["text"].as_str().expect("diagnostic");
        assert!(message.contains(expected),"{message}");
        assert!(message.contains("Inspect possible effects before repeating"));
        assert!(!message.contains("synthetic private diagnostic"));
        assert!(!message.contains("UNRECOGNIZED_PRIVATE_CODE"));
        assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no retry");
    }
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE event_type='MCP_WORKSPACE_EXEC' AND outcome='FAILED' AND detail_code='WORKER_EXECUTION_FAILED'")
        .fetch_one(&mut *connection).await.expect("stable audit code");
    assert_eq!(count,cases.len() as i64);
    drop(connection);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn mcp_workspace_revoked_grant_cannot_receive_remote_result() {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let router = mcp_fixture_router(&context).await;
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-mcp-revocation")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    let request = tokio::spawn(synthetic_mcp_call(router,serde_json::json!({"worker":fixture.id})));
    let frame = receive_json(&mut socket).await;
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='fixture-access'")
        .execute(&mut *connection).await.expect("revoke synthetic grant");
    drop(connection);
    let result = serde_json::json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":{
        "exit_code":0,"stdout":"private fixture result","stderr":"","duration_ms":2,
        "stdout_truncated":false,"stderr_truncated":false,
    }});
    socket.send(Message::Text(result.to_string().into())).await.expect("synthetic result");
    let response = tokio::time::timeout(Duration::from_secs(3),request).await.expect("result deadline").expect("handler");
    assert_tool_error(&response,"UNAUTHORIZED");
    assert!(!response.to_string().contains("private fixture result"));
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

async fn direct_tools_fixture() -> (Arc<WorkerEndpoint>,axum::Router,FixtureSocket,Fixture,tokio::task::JoinHandle<()>) {

    let (context,endpoint,fixture,server) = websocket_fixture().await;
    let router = mcp_fixture_router(&context).await;
    let mut connection = context.database().connection().expect("fixture").lock().await;
    sqlx::query("UPDATE workers SET capabilities_json='[\"workspace.exec\",\"artifact.collect\",\"file.write\",\"process.start\",\"process.status\",\"process.stop\",\"process.logs\"]'")
        .execute(&mut *connection).await.expect("fixture capability allowlist");
    drop(connection);
    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-direct-tools")).await.expect("connect");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");

    (context,router,socket,fixture,server)
}

#[tokio::test]
async fn direct_artifact_and_process_tools_match_wire_payload_and_result_contract() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let process_id = "brproc-0123456789abcdef";
    let status = json!({
        "process_id":process_id,"pid":123,"state":"RUNNING","exit_code":null,"signal":null,
        "started_at":"2026-12-04T00:00:00Z","exited_at":null,
        "output_tail":"fixture output","output_tail_truncated":false,"log_limit_reached":false,
    });
    let mut stopped = status.clone();
    stopped["state"] = json!("EXITED");
    stopped["exit_code"] = json!(0);
    stopped["exited_at"] = json!("2026-12-04T00:00:01Z");
    stopped["forced"] = json!(false);
    let cases = [
        ("artifact_collect","artifact.collect",json!({"path":"/fixture/../artifact.txt"}),json!({"path":"/artifact.txt","max_bytes":2097152,"run_as":null}),30000,
            json!({"path":"/artifact.txt","real_path":"/artifact.txt","size":7,"mime_type":"text/plain","sha256":"a".repeat(64),"is_text":true,"text":"fixture"}),true,"ARTIFACT_COLLECTED"),
        ("process_start","process.start",json!({"command":"fixture-only","cwd":"/fixture/a/.."}),json!({"command":"fixture-only","cwd":"/fixture","run_as":null}),30000,
            json!({"process_id":process_id,"pid":123,"state":"RUNNING","started_at":"2026-12-04T00:00:00Z"}),true,process_id),
        ("process_status","process.status",json!({"process_id":process_id}),json!({"process_id":process_id,"lines":200}),10000,status,false,"RUNNING"),
        ("process_stop","process.stop",json!({"process_id":process_id,"force":false,"grace_ms":500}),json!({"process_id":process_id,"force":false,"grace_ms":500,"lines":200}),10000,stopped,true,"GRACEFUL"),
        ("process_logs","process.logs",json!({"process_id":process_id,"cursor":10,"max_bytes":1024}),json!({"process_id":process_id,"cursor":10,"max_bytes":1024}),10000,
            json!({"process_id":process_id,"cursor":10,"next_cursor":17,"text":"fixture","eof":true,"truncated":false,"log_limit_reached":false}),false,"EOF"),
    ];

    for (name,operation,mut arguments,payload,timeout,result,success_flag,detail) in cases {
        arguments["worker"] = json!(fixture.id);
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),name,arguments));
        let frame = receive_json(&mut socket).await;
        assert_eq!(frame["operation"],operation);
        assert_eq!(frame["payload"],payload);
        assert_eq!(frame["timeout_ms"],timeout);
        // The synthetic client sends typed fixture data only; no host operation.
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic response");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("bounded response").expect("handler");
        let content = &response["result"]["structuredContent"];
        assert_eq!(content["profile"],"Fixture","{name}: {response}");
        if success_flag {
            assert_eq!(content["success"],true);
        } else {
            assert!(content.get("success").is_none());
        }
        for (field,value) in result.as_object().expect("result fields") {
            assert_eq!(&content[field],value,"{name}: {field}");
        }
        let mut connection = context.database().connection().expect("fixture").lock().await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE event_type=? AND outcome='SUCCESS' AND detail_code=?")
            .bind(format!("MCP_{}",name.to_ascii_uppercase())).bind(detail).fetch_one(&mut *connection).await.expect("audit");
        assert_eq!(count,1);
    }
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn direct_tools_deny_mismatched_process_ids_and_invalid_artifact_results() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let process_id = "brproc-0123456789abcdef";
    let cases = [
        ("process_logs",json!({"worker":fixture.id,"process_id":process_id}),
            json!({"process_id":"brproc-ffffffffffffffff","cursor":0,"next_cursor":1,"text":"x","eof":true,"truncated":false})),
        ("process_logs",json!({"worker":fixture.id,"process_id":process_id}),
            json!({"process_id":process_id,"cursor":10,"next_cursor":1,"text":"x","eof":true,"truncated":false})),
        ("artifact_collect",json!({"worker":fixture.id,"path":"/fixture.txt","max_bytes":1}),
            json!({"path":"/fixture.txt","real_path":"/fixture.txt","size":7,"mime_type":"text/plain","sha256":"a".repeat(64),"is_text":true,"text":"fixture"})),
    ];
    for (name,args,result) in cases {
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),name,args));
        let frame = receive_json(&mut socket).await;
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic response");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("bounded response").expect("handler");
        assert_tool_error(&response,"WORKER_INVALID_RESULT");
    }
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn file_read_preserves_baseline_line_ranges_and_metadata_on_signed_fixture_socket() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let text = "alpha\r\nbeta\n";
    let sha = hex::encode(ring::digest::digest(&ring::digest::SHA256,text.as_bytes()).as_ref());
    let artifact = json!({"path":"/sample.txt","real_path":"/fixture/sample.txt","size":text.len(),
        "mime_type":"text/plain","sha256":sha,"is_text":true,"text":text});
    for (start,end,expected,expected_end,truncated) in [
        (None,None,"alpha\r\nbeta\n",3,false),
        (Some(1),Some(1),"alpha\r",1,true),
        (Some(2),Some(100),"beta\n",3,true),
        (Some(10),Some(12),"",3,true),
    ] {
        let mut arguments = json!({"worker":fixture.id,"path":"/a/../sample.txt"});
        if let Some(line) = start {
            arguments["start_line"] = json!(line);
        }
        if let Some(line) = end {
            arguments["end_line"] = json!(line);
        }
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),"file_read",arguments));
        let frame = receive_json(&mut socket).await;
        assert_eq!(frame["operation"],"artifact.collect");
        assert_eq!(frame["payload"],json!({"path":"/sample.txt","max_bytes":524288,"run_as":null}));
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":artifact});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic artifact");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
        let content = &response["result"]["structuredContent"];
        assert_eq!(content,&json!({"profile":"Fixture","path":"/sample.txt","real_path":"/fixture/sample.txt",
            "sha256":sha,"size":text.len(),"total_lines":3,"start_line":start.unwrap_or(1),
            "end_line":expected_end,"text":expected,"truncated":truncated}));
    }
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE event_type='MCP_FILE_READ' AND outcome='SUCCESS' AND detail_code='FILE_READ'")
        .fetch_one(&mut *connection).await.expect("audit");
    assert_eq!(count,4);
    drop(connection);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn file_read_rejects_binary_and_invalid_ranges_without_returning_payload() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    for (mut arguments,is_text,code) in [
        (json!({}),false,"BINARY_FILE_UNSUPPORTED"),
        (json!({"start_line":2,"end_line":1}),true,"INVALID_LINE_RANGE"),
        (json!({"start_line":3}),true,"INVALID_LINE_RANGE"),
    ] {
        arguments["worker"] = json!(fixture.id);
        arguments["path"] = json!("/sample.txt");
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),"file_read",arguments));
        let frame = receive_json(&mut socket).await;
        let text = if is_text {json!("private fixture")} else {serde_json::Value::Null};
        let artifact = json!({"path":"/sample.txt","real_path":"/fixture/sample.txt","size":15,
            "mime_type":"application/octet-stream","sha256":"a".repeat(64),"is_text":is_text,"text":text});
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":artifact});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic artifact");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
        assert_tool_error(&response,code);
        assert!(!response.to_string().contains("private fixture"));
    }
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn coding_tools_synthetic_results_preserve_bounded_contracts() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let pending = tokio::spawn(synthetic_tool_call(router.clone(),"code_search",json!({
        "worker":fixture.id,"cwd":"/fixture","query":"needle","max_results":1,
    })));
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["operation"],"workspace.exec");
    assert_eq!(frame["payload"]["command"],"rg '--json' '--line-number' '--no-heading' '--max-count' '1' '--fixed-strings' -- 'needle' .");
    assert_eq!(frame["payload"]["max_output_bytes"],2097152);
    let line = json!({"type":"match","data":{"path":{"text":"./fixture.txt"},"line_number":3,
        "lines":{"text":"needle\r\n"},"submatches":[{"start":0}]}});
    let result = json!({"exit_code":0,"stdout":format!("{}\n{}",line,line),"stderr":"","duration_ms":2,
        "stdout_truncated":false,"stderr_truncated":false});
    let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
    socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic result");
    let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
    assert_eq!(response["result"]["structuredContent"],json!({
        "profile":"Fixture","cwd":"/fixture","query":"needle","match_count":1,"truncated":true,
        "matches":[{"file":"./fixture.txt","line":3,"column":1,"text":"needle"}],
    }));

    let pending = tokio::spawn(synthetic_tool_call(router,"check_run",json!({
        "worker":fixture.id,"command":"fixture-check","cwd":"/fixture","tail_lines":10,
    })));
    let frame = receive_json(&mut socket).await;
    assert_eq!(frame["operation"],"workspace.exec");
    assert_eq!(frame["payload"]["timeout_ms"],120000);
    let result = json!({"exit_code":1,"stdout":"not ok 2 - example\n# tests 3\n# pass 2\n# fail 1\n# skipped 0\n",
        "stderr":"Error: fixture\r\n","duration_ms":42,"stdout_truncated":false,"stderr_truncated":true});
    let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
    socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic result");
    let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
    let content = &response["result"]["structuredContent"];
    assert_eq!(content["status"],"FAIL");
    assert_eq!(content["exit_code"],1);
    assert_eq!(content["summary"],json!({"tests":3,"passed":2,"failed":1,"skipped":0,"errors":null,"assertions":null}));
    assert_eq!(content["failures"],json!(["not ok 2 - example","Error: fixture"]));
    assert_eq!(content["stderr_tail"],"Error: fixture");
    assert_eq!(content["stderr_truncated"],true);
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE outcome='SUCCESS' AND ((event_type='MCP_CODE_SEARCH' AND detail_code='MATCHES_1') OR (event_type='MCP_CHECK_RUN' AND detail_code='FAIL'))")
        .fetch_one(&mut *connection).await.expect("audit");
    assert_eq!(count,2);
    drop(connection);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn repo_snapshot_handles_nul_delimited_status_and_rejects_partial_metadata() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let head = "a".repeat(40);
    let base = "b".repeat(40);
    let mut output = ["/fixture","main",&head,"origin/main","2\t3",&base,&base].join("\0");
    output.push('\0');
    output.push_str(" M file with spaces.txt\0R  new -> name.rs\0old.rs\0?? line\nbreak.txt\0");
    for truncated in [false,true] {
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),"repo_snapshot",json!({
            "worker":fixture.id,"repo":"/fixture","base":"origin/main",
        })));
        let frame = receive_json(&mut socket).await;
        assert_eq!(frame["operation"],"workspace.exec");
        assert_eq!(frame["payload"]["max_output_bytes"],524288);
        let result = json!({"exit_code":0,"stdout":output,"stderr":"","duration_ms":2,
            "stdout_truncated":truncated,"stderr_truncated":false});
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic result");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
        let content = &response["result"]["structuredContent"];
        if truncated {
            assert_tool_error(&response,"GIT_OUTPUT_TRUNCATED");
        } else {
            assert_eq!(content,&json!({"profile":"Fixture","repo":"/fixture","root":"/fixture",
                "branch":"main","head":head,"upstream":"origin/main","ahead":2,"behind":3,"dirty":true,
                "base":"origin/main","base_sha":base,"merge_base":base,"changed_files":[
                    {"path":"file with spaces.txt","status":" M"},{"path":"new -> name.rs","status":"R "},
                    {"path":"line\nbreak.txt","status":"??"},
                ]}));
        }
    }

    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn git_diff_single_job_preserves_rename_binary_stats_and_utf8_budget() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let patch = format!("{}éend","x".repeat(1023));
    let names = "R100\0old.txt\0new name.txt\0M\0binary.bin\0";
    let stats = "0\t0\t\0old.txt\0new name.txt\0-\t-\tbinary.bin\0";
    let output = format!("{names}\0\0BR_NUMSTAT\0{stats}\0\0BR_DIFF\0{patch}");
    for (stdout,expected_error) in [(output,None),("M\0incomplete.txt\0".to_owned(),Some("GIT_OUTPUT_TRUNCATED"))] {
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),"git_diff",json!({
            "worker":fixture.id,"repo":"/fixture","base":"HEAD","paths":["new name.txt"],"max_diff_bytes":1024,
        })));
        let frame = receive_json(&mut socket).await;
        assert_eq!(frame["operation"],"workspace.exec");
        assert_eq!(frame["payload"]["max_output_bytes"],525312);
        let result = json!({"exit_code":0,"stdout":stdout,"stderr":"","duration_ms":2,
            "stdout_truncated":false,"stderr_truncated":false});
        let reply = json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
        socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic result");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("deadline").expect("handler");
        let content = &response["result"]["structuredContent"];
        if let Some(code) = expected_error {
            assert_tool_error(&response,code);
        } else {
            assert_eq!(content["file_count"],2);
            assert_eq!(content["files"],json!([
                {"path":"new name.txt","status":"R100","additions":0,"deletions":0},
                {"path":"binary.bin","status":"M","additions":null,"deletions":null},
            ]));
            assert_eq!(content["diff_bytes"],1023);
            assert_eq!(content["diff"],"x".repeat(1023));
            assert_eq!(content["diff_truncated"],true);
        }
    }
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

async fn combined_ui_state(router:&axum::Router,cookie:&str,view:&str) -> (u16,serde_json::Value) {

    use axum::body::{Body,to_bytes};
    use tower::ServiceExt;
    let query = serde_urlencoded::to_string([("view",view)]).expect("view query");
    let request = axum::http::Request::builder().method("GET").uri(format!("/api/ui/state?{query}"))
        .header("cookie",cookie).body(Body::empty()).expect("UI request");
    let response = router.clone().oneshot(request).await.expect("combined UI route");
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(),65536).await.expect("UI response");
    let value = serde_json::from_slice(&body).expect("UI JSON");

    (status,value)
}

#[tokio::test]
async fn combined_browser_fleet_reports_current_signed_connection_and_never_crosses_owner_scope() {

    use app::auth::{memory_session_store::MemorySessionStore,session_security::{self,SessionSigner}};
    use app::oauth_consent_controller::FixtureConsentEndpoint;
    use serde_json::json;

    let (worker,endpoint,fixture,server) = websocket_fixture().await;
    let _mcp_router = mcp_fixture_router(&worker).await;
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    sqlx::raw_sql("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at)
        VALUES ('other-fixture','Other fleet','synthetic-other-key','[]','owner-b','personal','2026-12-04','2026-12-04'),
        ('admin-fixture','Admin fleet','synthetic-admin-key','[]',NULL,'legacy','2026-12-04','2026-12-04')")
        .execute(&mut *connection).await.expect("seed unrelated fleets");
    sqlx::query("INSERT INTO worker_profiles (id,name,worker_id,tmux_session,created_at,updated_at)
        VALUES ('personal-profile','Personal fixture',?,'fixture','2026-12-04','2026-12-04')")
        .bind(&fixture.id).execute(&mut *connection).await.expect("seed own profile");
    let user = app::repositories::user_repository::find_by_id(&mut connection,"owner-a")
        .await.expect("read owner").expect("owner exists").user;
    drop(connection);

    let mut sessions = MemorySessionStore::new(None);
    let now_ms = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).timestamp_millis();
    let id = session_security::establish_user_session(&mut sessions,None,&user,now_ms).expect("synthetic session");
    let signer = SessionSigner::new("synthetic-combined-session-key").expect("fixture signer");
    let signed = signer.sign(&id).expect("signed session");
    let cookie = format!("mcp_worker.sid={}",percent_encoding::utf8_percent_encode(&signed,percent_encoding::NON_ALPHANUMERIC));
    let context = Arc::new(FixtureConsentEndpoint::with_worker(&worker,sessions,signer,"https://example.invalid".to_owned(),300));
    let router = app::browser_auth_controller::fixture_router_with_worker(context,None,worker.clone()).expect("combined router");

    let (status,offline) = combined_ui_state(&router,&cookie,"/account/workers").await;
    assert_eq!(status,200);
    assert_eq!(offline["runtime"]["toolCount"],16);
    let fleet = offline["data"]["workers"].as_array().expect("owner fleet");
    assert_eq!(fleet.len(),1);
    assert_eq!(fleet[0]["id"],fixture.id);
    assert_eq!(fleet[0]["connected"],false);
    assert_eq!(offline["data"]["release"]["productionDistributionApproved"],false);
    assert!(offline["data"].get("devWorker").is_none());
    assert!(!offline.to_string().contains("PUBLIC KEY"));

    let (mut socket,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-ui-presence")).await.expect("signed fixture socket");
    assert_eq!(receive_json(&mut socket).await["type"],"connected");
    socket.send(Message::Text(json!({"type":"heartbeat","version":"2.0.0",
        "commit":"702d72bf369e47dfff446fc90a141e0ef2c763da","platform":"linux/amd64",
        "uptime_seconds":7,"update_check_protocol":1,"process_id":1234,
        "executable_sha256":"a".repeat(64),"connection_id":"untrusted","capabilities":["workspace.exec"]}).to_string().into()))
        .await.expect("report runtime");
    assert_eq!(receive_json(&mut socket).await["type"],"heartbeat_ack");
    let (status,online) = combined_ui_state(&router,&cookie,"/account/workers").await;
    assert_eq!(status,200);
    assert_eq!(online["data"]["workers"][0]["connected"],true);
    assert_eq!(online["data"]["workers"][0]["runtime_report"]["version"],"2.0.0");
    assert_eq!(online["data"]["workers"][0]["runtime_report"]["uptime_seconds"],7);
    let first_report = &online["data"]["workers"][0]["runtime_report"];
    assert_eq!(first_report["process_id"],1234);
    assert_eq!(first_report["executable_sha256"],"a".repeat(64));
    let first_generation = first_report["connection_id"].as_str().expect("server generation");
    assert!(uuid::Uuid::parse_str(first_generation).is_ok());
    assert_ne!(first_generation,"untrusted");
    assert!(!online.to_string().contains("other-fixture"));

    let (mut replacement,_) = connect_async(signed_upgrade(&endpoint,&fixture,"synthetic-ui-reconnect")).await.expect("signed reconnect");
    assert_eq!(receive_json(&mut replacement).await["type"],"connected");
    expect_close(&mut socket,4001,"replaced").await;
    let (_, awaiting_heartbeat) = combined_ui_state(&router,&cookie,"/account/workers").await;
    assert_eq!(awaiting_heartbeat["data"]["workers"][0]["runtime_report"],serde_json::Value::Null);
    replacement.send(Message::Text(json!({"type":"heartbeat","version":"2.0.1",
        "process_id":1235,"executable_sha256":"b".repeat(64),"capabilities":["workspace.exec"]}).to_string().into()))
        .await.expect("replacement report");
    assert_eq!(receive_json(&mut replacement).await["type"],"heartbeat_ack");
    let (_, reconnected) = combined_ui_state(&router,&cookie,"/account/workers").await;
    let report = &reconnected["data"]["workers"][0]["runtime_report"];
    assert_eq!(report["version"],"2.0.1");
    assert_eq!(report["process_id"],1235);
    assert_eq!(report["executable_sha256"],"b".repeat(64));
    assert_ne!(report["connection_id"],first_generation);
    replacement.send(Message::Text(json!({"type":"heartbeat","version":"2.0.1",
        "process_id":1235,"executable_sha256":"bad","capabilities":["workspace.exec"]}).to_string().into()))
        .await.expect("invalid optional report");
    assert_eq!(receive_json(&mut replacement).await["type"],"heartbeat_ack");
    let (_, malformed) = combined_ui_state(&router,&cookie,"/account/workers").await;
    let report = &malformed["data"]["workers"][0]["runtime_report"];
    assert_eq!(report["version"],"2.0.1");
    assert!(report.get("connection_id").is_none());
    assert!(report.get("process_id").is_none());
    assert!(report.get("executable_sha256").is_none());
    let mut socket = replacement;
    let (status,tools) = combined_ui_state(&router,&cookie,"/account/tools").await;
    assert_eq!(status,200);
    assert_eq!(tools["data"]["hasWorker"],true);
    assert_eq!(tools["data"]["tools"].as_array().expect("catalog").len(),16);
    let (status,denied) = combined_ui_state(&router,&cookie,"/admin/workers").await;
    assert_eq!(status,401);
    assert_eq!(denied["code"],"LOGIN_REQUIRED");

    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE workers SET enabled=0 WHERE id=?").bind(&fixture.id).execute(&mut *connection).await.expect("disable fixture");
    drop(connection);
    let (_,disabled) = combined_ui_state(&router,&cookie,"/account/workers").await;
    assert_eq!(disabled["data"]["workers"][0]["connected"],false);
    assert_eq!(disabled["data"]["workers"][0]["runtime_report"],serde_json::Value::Null);

    // A live socket alone must not be reported connected while its owner is
    // disabled: the view must read the real persisted owner status instead of
    // assuming the owner is active.
    let mut connection = worker.database().connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE workers SET enabled=1 WHERE id=?").bind(&fixture.id).execute(&mut *connection).await.expect("re-enable fixture");
    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'").execute(&mut *connection).await.expect("disable fixture owner");
    drop(connection);
    let (owner_disabled_status,owner_disabled) = combined_ui_state(&router,&cookie,"/account/workers").await;
    // A disabled owner also invalidates the browser session, so the view must
    // fail closed (no fleet exposed) rather than show a live socket as connected.
    assert_eq!(owner_disabled_status,401);
    assert!(owner_disabled["data"]["workers"].is_null());

    assert_eq!(worker.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn combined_browser_refuses_a_different_database() {

    use app::auth::{memory_session_store::MemorySessionStore,session_security::SessionSigner};
    use app::oauth_consent_controller::FixtureConsentEndpoint;
    let (first,_,_,first_server) = websocket_fixture().await;
    let (second,_,_,second_server) = websocket_fixture().await;
    let shared = Arc::new(FixtureConsentEndpoint::with_worker(&first,MemorySessionStore::new(None),
        SessionSigner::new("synthetic-cross-fixture-key").expect("signer"),"https://example.invalid".to_owned(),300));
    assert!(app::browser_auth_controller::fixture_router_with_worker(shared,None,second).is_none());
    first_server.abort();
    second_server.abort();
    let _ = first_server.await;
    let _ = second_server.await;
}

fn mutation_artifact(path:&str,text:&str) -> serde_json::Value {

    let digest = app::auth::oauth_resource_service::hash_token(text);
    let artifact = serde_json::json!({"path":path,"real_path":path,"size":text.len(),
        "mime_type":"text/plain","sha256":digest,"is_text":true,"text":text});

    artifact
}

async fn reply_mutation_stage(socket:&mut FixtureSocket,frame:&serde_json::Value,result:serde_json::Value) {

    let reply = serde_json::json!({"type":"result","job_id":frame["job_id"],"ok":true,"result":result});
    socket.send(Message::Text(reply.to_string().into())).await.expect("synthetic mutation stage");
}

#[tokio::test]
async fn file_patch_validates_hash_counts_and_expansion_before_dispatch() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let path = "/fixture.txt";
    let source = "aa aa";
    let artifact = mutation_artifact(path,source);
    let hash = artifact["sha256"].as_str().expect("source hash");
    let cases = [
        (json!({"worker":fixture.id,"path":path,"content":"replacement","expected_sha256":"0".repeat(64)}),"file_write","FILE_CHANGED",artifact.clone()),
        (json!({"worker":fixture.id,"path":path,"old_text":"aa","new_text":"b","expected_sha256":"0".repeat(64),"expected_count":2}),"file_patch","FILE_CHANGED",artifact.clone()),
        (json!({"worker":fixture.id,"path":path,"old_text":"aa","new_text":"b","expected_sha256":hash}),"file_patch","PATCH_CONTEXT_MISMATCH",artifact.clone()),
        (json!({"worker":fixture.id,"path":path,"old_text":"aa","new_text":"12345","expected_count":2,"max_bytes":5}),"file_patch","FILE_TOO_LARGE",artifact.clone()),
        (json!({"worker":fixture.id,"path":path,"old_text":"a","new_text":"<".repeat(1000),"expected_count":1000}),"file_patch","FILE_TOO_LARGE",mutation_artifact(path,&"a".repeat(1000))),
        (json!({"worker":fixture.id,"path":path,"old_text":"aa","new_text":"b","expected_count":2}),"file_patch","BINARY_FILE_UNSUPPORTED",
            json!({"path":path,"real_path":path,"size":5,"mime_type":"application/octet-stream","sha256":hash,"is_text":false,"text":null})),
        (json!({"worker":fixture.id,"path":path,"old_text":"aa","new_text":"b","expected_count":2}),"file_patch","WORKER_INVALID_RESULT",
            json!({"path":path,"real_path":path,"size":5,"mime_type":"text/plain","sha256":hash,"is_text":true,"text":"aa bb"})),
    ];
    for (arguments,name,code,result) in cases {
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),name,arguments));
        let read = receive_json(&mut socket).await;
        assert_eq!(read["operation"],"artifact.collect");
        reply_mutation_stage(&mut socket,&read,result).await;
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("denial before write").expect("handler");
        assert_tool_error(&response,code);
        assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no write dispatch");
    }
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE event_type IN ('MCP_FILE_WRITE','MCP_FILE_PATCH') AND outcome='FAILED'")
        .fetch_one(&mut *connection).await.expect("logical audit");
    assert_eq!(count,7);
    drop(connection);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn file_patch_advisory_interleaving_is_not_atomic_cas() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let path = "/fixture.txt";
    let original = mutation_artifact(path,"original");
    let hash = original["sha256"].as_str().expect("hash");
    let first = tokio::spawn(synthetic_tool_call(router.clone(),"file_patch",json!({
        "worker":fixture.id,"path":path,"old_text":"original","new_text":"first","expected_sha256":hash
    })));
    let first_read = receive_json(&mut socket).await;
    let second = tokio::spawn(synthetic_tool_call(router,"file_patch",json!({
        "worker":fixture.id,"path":path,"old_text":"original","new_text":"second","expected_sha256":hash
    })));
    let second_read = receive_json(&mut socket).await;
    assert_eq!(first_read["operation"],"artifact.collect");
    assert_eq!(second_read["operation"],"artifact.collect");
    // Both observations were taken before any write. The unchanged wire
    // operation cannot compare the hash at commit time.
    reply_mutation_stage(&mut socket,&first_read,original.clone()).await;
    let first_write = receive_json(&mut socket).await;
    assert_eq!(first_write["operation"],"file.write");
    assert_eq!(first_write["payload"]["content"],"first");
    assert!(first_write["payload"].get("expected_sha256").is_none());
    reply_mutation_stage(&mut socket,&first_write,json!({"path":path})).await;
    let first_back = receive_json(&mut socket).await;
    assert_eq!(first_back["operation"],"artifact.collect");
    reply_mutation_stage(&mut socket,&first_back,mutation_artifact(path,"first")).await;
    let response = tokio::time::timeout(Duration::from_secs(3),first).await.expect("first readback").expect("handler");
    assert_eq!(response["result"]["structuredContent"]["success"],true);

    reply_mutation_stage(&mut socket,&second_read,original).await;
    let second_write = receive_json(&mut socket).await;
    assert_eq!(second_write["operation"],"file.write");
    assert_eq!(second_write["payload"]["content"],"second");
    reply_mutation_stage(&mut socket,&second_write,json!({"path":path})).await;
    let second_back = receive_json(&mut socket).await;
    assert_eq!(second_back["operation"],"artifact.collect");
    reply_mutation_stage(&mut socket,&second_back,mutation_artifact(path,"second")).await;
    let response = tokio::time::timeout(Duration::from_secs(3),second).await.expect("second readback").expect("handler");
    assert_eq!(response["result"]["structuredContent"]["success"],true);
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn file_mutation_requires_readback_capability_and_handles_reported_failure() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let path = "/fixture.txt";
    let args = json!({"worker":fixture.id,"path":path,"content":"new"});
    socket.send(Message::Text(json!({"type":"heartbeat","capabilities":["file.write"]}).to_string().into()))
        .await.expect("narrow read capability");
    assert_eq!(receive_json(&mut socket).await["type"],"heartbeat_ack");
    let response = tokio::time::timeout(Duration::from_secs(3),synthetic_tool_call(router.clone(),"file_write",args.clone()))
        .await.expect("deny unavailable readback");
    assert_tool_error(&response,"WORKER_CAPABILITY_DENIED");
    assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no write without readback");

    socket.send(Message::Text(json!({"type":"heartbeat","capabilities":["file.write","artifact.collect"]}).to_string().into()))
        .await.expect("restore capabilities");
    assert_eq!(receive_json(&mut socket).await["type"],"heartbeat_ack");
    for code in ["IO_ERROR","WORKER_JOB_TIMEOUT","INVALID_PAYLOAD"] {
        let pending = tokio::spawn(synthetic_tool_call(router.clone(),"file_write",args.clone()));
        let write = receive_json(&mut socket).await;
        assert_eq!(write["operation"],"file.write");
        // Even a recognized failure code does not prove that rename did not occur.
        socket.send(Message::Text(json!({"type":"result","job_id":write["job_id"],"ok":false,
            "error":{"code":code,"message":"synthetic error after commit"}
        }).to_string().into())).await.expect("ambiguous failure");
        let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("unknown outcome").expect("handler");
        assert_tool_error(&response,"FILE_MUTATION_OUTCOME_UNKNOWN");
        let message = response["result"]["content"][0]["text"].as_str().expect("mutation diagnostic");
        assert!(!message.contains("synthetic error after commit"));
        assert!(!message.contains(code));
        assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no retry");
    }
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn file_mutation_readback_mismatch_and_revocation_do_not_retry_write() {

    use serde_json::json;
    let (context,router,mut socket,fixture,server) = direct_tools_fixture().await;
    let path = "/fixture.txt";
    let pending = tokio::spawn(synthetic_tool_call(router.clone(),"file_write",json!({"worker":fixture.id,"path":path,"content":"new"})));
    let write = receive_json(&mut socket).await;
    assert_eq!(write["operation"],"file.write");
    reply_mutation_stage(&mut socket,&write,json!({"path":path})).await;
    let read = receive_json(&mut socket).await;
    assert_eq!(read["operation"],"artifact.collect");
    reply_mutation_stage(&mut socket,&read,mutation_artifact(path,"other")).await;
    let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("mismatch").expect("handler");
    assert_tool_error(&response,"FILE_MUTATION_READBACK_MISMATCH");
    assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no retry");

    let pending = tokio::spawn(synthetic_tool_call(router,"file_write",json!({"worker":fixture.id,"path":path,"content":"new"})));
    let write = receive_json(&mut socket).await;
    assert_eq!(write["operation"],"file.write");
    let mut connection = context.database().connection().expect("fixture DB").lock().await;
    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04' WHERE id='fixture-access'")
        .execute(&mut *connection).await.expect("revoke grant");
    drop(connection);
    reply_mutation_stage(&mut socket,&write,json!({"path":path})).await;
    let response = tokio::time::timeout(Duration::from_secs(3),pending).await.expect("unknown commit result").expect("handler");
    assert_tool_error(&response,"FILE_MUTATION_OUTCOME_UNKNOWN");
    assert!(tokio::time::timeout(Duration::from_millis(50),socket.next()).await.is_err(),"no readback or retry after revocation");
    assert_eq!(context.shutdown().await,Ok(()));
    expect_close(&mut socket,1001,"server-shutdown").await;
    server.abort();
    let _ = server.await;
}
