//! Browser WebAuthn routes. The service owns credential verification and
//! storage; this boundary owns cookie, origin, CSRF and ceremony admission.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration,Instant,SystemTime};

use axum::{Json,Router,body::to_bytes,extract::{ConnectInfo,Path,Request,State},
    http::{HeaderMap,HeaderValue,StatusCode,header},response::{IntoResponse,Response},routing::{get,post,patch}};
use chrono::{DateTime,Utc};
use laravel::db::sqlx::SqliteConnection;
use serde_json::{Value,json};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::auth::{admin_identity_service::AdminIdentity,memory_session_store::{self,MemorySessionStore,SessionPayload},
    passkey_bindings::PasskeyBindings,rate_limiter::RateLimiter,session_security};
use crate::oauth_consent_controller::{FixtureConsentEndpoint,signed_session_cookie};
use crate::repositories::passkey_challenge_repository::Operation;
use crate::services::{admin_settings_service,passkey_service::{self,PasskeyConfig,PasskeyError,CeremonyOptions}};

const LIMIT:u32=10;
const MAX_BODY:usize=192*1024;
const REGISTER_STATE:&str="passkeyRegisterState";
const LOGIN_STATE:&str="passkeyLoginState";

pub(crate) struct PasskeyEndpoint {
    shared:Arc<FixtureConsentEndpoint>,
    admin:AdminIdentity,
    bindings:PasskeyBindings,
    enabled:bool,
    options:Mutex<RateLimiter>,
    verify:Mutex<RateLimiter>,
    management:Mutex<RateLimiter>,
}

impl PasskeyEndpoint {

    pub(crate) fn new(shared:Arc<FixtureConsentEndpoint>,admin:AdminIdentity,bindings:PasskeyBindings,enabled:bool)->Option<Self> {

        Some(Self {shared,admin,bindings,enabled,options:Mutex::new(RateLimiter::oauth(LIMIT).ok()?),
            verify:Mutex::new(RateLimiter::oauth(LIMIT).ok()?),management:Mutex::new(RateLimiter::oauth(LIMIT).ok()?)})
    }

    async fn config(&self,connection:&mut SqliteConnection)->PasskeyConfig {

        if self.enabled
            && let Ok(base)=admin_settings_service::runtime_public_base(connection,&self.shared.issuer).await
            && let Some(config)=PasskeyConfig::for_base(&base)
        {
            return config;
        }
        PasskeyConfig::disabled()
    }
}

pub(crate) fn router(endpoint:Arc<PasskeyEndpoint>)->Router {

    Router::new()
        .route("/api/passkeys/config",get(config))
        .route("/api/passkeys",get(list))
        .route("/api/passkeys/",get(list))
        .route("/api/passkeys/login/options",post(login_options))
        .route("/api/passkeys/login/verify",post(login_verify))
        .route("/api/passkeys/register/options",post(register_options))
        .route("/api/passkeys/register/verify",post(register_verify))
        .route("/api/passkeys/{id}",patch(rename).delete(remove))
        .with_state(endpoint)
}

/// revalidate_session
///
/// @description Check passkey sessions before dispatch to any existing route.
/// Revocation through this application also removes session records under
/// the same lock, so mutation guards cannot retain a revoked credential.
pub(crate) async fn revalidate_session(endpoint:&PasskeyEndpoint,headers:&HeaderMap)->Result<(),Response> {

    let Some(cookie)=signed_session_cookie(headers) else {return Ok(());};
    let Ok(id)=endpoint.shared.signer.verify(&cookie) else {return Ok(());};
    let mut sessions=endpoint.shared.sessions.lock().await;
    let Some(payload)=sessions.get(id,now_ms()) else {return Ok(());};
    if !payload.contains_key("passkeyId") && !payload.contains_key("verifiedPasskey") {return Ok(());}
    let database=endpoint.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection=database.lock().await;
    let config=endpoint.config(&mut connection).await;
    let current=memory_session_store::passkey_binding(&payload).is_some_and(|(_,rp)|config.enabled && rp==config.rp_id)
        && passkey_service::credential_session_current(&mut connection,&payload,Some(&endpoint.admin)).await.map_err(|_|unavailable())?;
    if !current {sessions.destroy(id);}

    Ok(())
}

async fn config(State(endpoint):State<Arc<PasskeyEndpoint>>)->Response {

    let config=match endpoint.shared.database.connection() {
        Some(database)=>endpoint.config(&mut *database.lock().await).await,
        None=>PasskeyConfig::disabled(),
    };
    response(StatusCode::OK,json!(config))
}

async fn list(State(endpoint):State<Arc<PasskeyEndpoint>>,request:Request)->Response {

    match list_keys(&endpoint,request.headers()).await {
        Ok(value)=>response(StatusCode::OK,value),
        Err(error)=>error,
    }
}

async fn list_keys(endpoint:&PasskeyEndpoint,headers:&HeaderMap)->Result<Value,Response> {

    let mut sessions=endpoint.shared.sessions.lock().await;
    let database=endpoint.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection=database.lock().await;
    let config=endpoint.config(&mut connection).await;
    if !config.enabled {return Err(unavailable());}
    let cookie=signed_session_cookie(headers).ok_or_else(sign_in)?;
    let id=endpoint.shared.signer.verify(&cookie).map_err(|_|sign_in())?;
    let payload=sessions.get(id,now_ms()).ok_or_else(sign_in)?;
    let owner=passkey_service::current_owner(&mut connection,&endpoint.admin,&payload).await.map_err(service_error)?.ok_or_else(sign_in)?;
    let value=passkey_service::list(&mut connection,&owner,&config).await.map_err(service_error)?;
    if sessions.get(id,now_ms()).is_none() {return Err(sign_in());}

    Ok(value)
}

enum Action {LoginOptions,LoginVerify,RegisterOptions,RegisterVerify,Rename(String),Delete(String)}

async fn login_options(State(endpoint):State<Arc<PasskeyEndpoint>>,request:Request)->Response {

    run(&endpoint,request,Action::LoginOptions).await
}
async fn login_verify(State(endpoint):State<Arc<PasskeyEndpoint>>,request:Request)->Response {

    run(&endpoint,request,Action::LoginVerify).await
}
async fn register_options(State(endpoint):State<Arc<PasskeyEndpoint>>,request:Request)->Response {

    run(&endpoint,request,Action::RegisterOptions).await
}
async fn register_verify(State(endpoint):State<Arc<PasskeyEndpoint>>,request:Request)->Response {

    run(&endpoint,request,Action::RegisterVerify).await
}
async fn rename(State(endpoint):State<Arc<PasskeyEndpoint>>,Path(id):Path<String>,request:Request)->Response {

    run(&endpoint,request,Action::Rename(id)).await
}
async fn remove(State(endpoint):State<Arc<PasskeyEndpoint>>,Path(id):Path<String>,request:Request)->Response {

    run(&endpoint,request,Action::Delete(id)).await
}

async fn run(endpoint:&PasskeyEndpoint,request:Request,action:Action)->Response {

    match mutate(endpoint,request,action).await {
        Ok(response)=>response,
        Err(error)=>error,
    }
}

async fn mutate(endpoint:&PasskeyEndpoint,request:Request,action:Action)->Result<Response,Response> {

    let database=endpoint.shared.database.connection().ok_or_else(unavailable)?;
    let config=endpoint.config(&mut *database.lock().await).await;
    if !config.enabled {return Err(unavailable());}
    if !same_origin(request.headers(),&config) {return Err(origin_error());}
    let (parts,body)=request.into_parts();
    let cookie=signed_session_cookie(&parts.headers).ok_or_else(sign_in)?;
    let id=endpoint.shared.signer.verify(&cookie).map_err(|_|sign_in())?;
    let bytes=tokio::time::timeout(Duration::from_secs(10),to_bytes(body,MAX_BODY)).await
        .map_err(|_|invalid())?.map_err(|_|invalid())?;
    let input:Value=serde_json::from_slice(&bytes).map_err(|_|invalid())?;
    if !input.is_object() {return Err(invalid());}

    let mut sessions=endpoint.shared.sessions.lock().await;
    let mut connection=database.lock().await;
    if endpoint.config(&mut connection).await!=config {return Err(origin_error());}
    let payload=sessions.get(id,now_ms()).ok_or_else(sign_in)?;
    let csrf_header=parts.headers.get("x-csrf-token").and_then(|value|value.to_str().ok());
    if !session_security::verify_csrf(payload.get("csrfToken").and_then(Value::as_str),input["_csrf"].as_str(),csrf_header) {
        return Err(error(StatusCode::FORBIDDEN,"Invalid CSRF token."));
    }
    let peer=parts.extensions.get::<ConnectInfo<SocketAddr>>().ok_or_else(unavailable)?.0;
    let limiter=match action {
        Action::LoginOptions=>&endpoint.options,
        Action::LoginVerify|Action::RegisterVerify=>&endpoint.verify,
        _=>&endpoint.management,
    };
    let decision=limiter.lock().await.check(peer.ip(),Instant::now());
    if !decision.allowed {
        let mut denied=error(StatusCode::TOO_MANY_REQUESTS,"Too many Passkey requests. Try again shortly.");
        denied.headers_mut().insert(header::RETRY_AFTER,HeaderValue::from(decision.reset_seconds));
        rate_headers(&mut denied,&decision);
        return Ok(denied);
    }

    let result:Result<Response,Response>=async {
    let owner=passkey_service::current_owner(&mut connection,&endpoint.admin,&payload).await.map_err(service_error)?;
    let result=match action {
        Action::LoginOptions=>{
            if owner.is_some() {return Err(error(StatusCode::CONFLICT,"Sign out before signing in again."));}
            let challenge=admin_settings_service::browser_challenge(&mut connection).await.map_err(|_|unavailable())?;
            if let Some(challenge)=challenge {
                let key=endpoint.shared.application_key.as_deref().ok_or_else(unavailable)?;
                let verifier=challenge.verifier(key,&config.origin).map_err(|_|unavailable())?;
                let token=Zeroizing::new(input["cf-turnstile-response"].as_str().unwrap_or_default().to_owned());
                drop(connection);
                drop(sessions);
                let verified=verifier.verify(&token,crate::auth::turnstile_service::Purpose::Login).await.is_ok();
                sessions=endpoint.shared.sessions.lock().await;
                connection=database.lock().await;
                if sessions.get(id,now_ms()).as_ref()!=Some(&payload)
                    || endpoint.config(&mut connection).await!=config
                    || admin_settings_service::browser_challenge(&mut connection).await.map_err(|_|unavailable())?.as_ref()!=Some(&challenge)
                {return Err(invalid());}
                admin_settings_service::record_turnstile_attempt(&mut connection,verified,None,DateTime::<Utc>::from(SystemTime::now()))
                    .await.map_err(|_|unavailable())?;
                if !verified {return Err(error(StatusCode::FORBIDDEN,"Cloudflare Turnstile verification failed. Please retry."));}
            }
            require_live(&mut sessions,id)?;
            let options=passkey_service::login_options(&mut connection,&endpoint.bindings,id,&config,now_ms()).await.map_err(service_error)?;
            store_options(&mut sessions,id,LOGIN_STATE,options)?
        }
        Action::LoginVerify=>{
            if owner.is_some() {return Err(invalid());}
            let (request_id,credential)=verification_input(&input,false)?;
            let state=take_state(&mut sessions,id,&payload,LOGIN_STATE,request_id)?;
            let challenge=passkey_service::consume_challenge(&mut connection,&endpoint.bindings,id,Operation::Login,request_id,&config,now_ms()).await.map_err(service_error)?;
            let (verified,credential_id)=passkey_service::verify_login(&mut connection,&endpoint.admin,&config,challenge,state,credential, &timestamp()).await.map_err(verification_error)?;
            let destination=crate::browser_auth_controller::role_destination(input["returnTo"].as_str().or_else(||payload.get("returnTo").and_then(Value::as_str)),passkey_service::is_admin(&verified));
            let new_id=passkey_service::establish_session(&mut sessions,id,&verified,&endpoint.admin,&credential_id,&config.rp_id,now_ms()).map_err(service_error)?;
            let signed=endpoint.shared.signer.sign(&new_id).map_err(|_|unavailable())?;
            let encoded=percent_encoding::utf8_percent_encode(&signed,percent_encoding::NON_ALPHANUMERIC);
            let cookie=HeaderValue::from_str(&format!("mcp_worker.sid={encoded}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax")).map_err(|_|unavailable())?;
            let mut response=response(StatusCode::OK,json!({"redirectTo":destination}));
            response.headers_mut().insert(header::SET_COOKIE,cookie);
            audit("login",&verified);
            response
        }
        Action::RegisterOptions=>{
            let owner=owner.ok_or_else(sign_in)?;
            passkey_service::confirm_password(&mut connection,&endpoint.admin,&owner,input["password"].as_str()).await.map_err(service_error)?;
            require_live(&mut sessions,id)?;
            let options=passkey_service::register_options(&mut connection,&endpoint.bindings,id,&owner,&config,now_ms()).await.map_err(service_error)?;
            store_options(&mut sessions,id,REGISTER_STATE,options)?
        }
        Action::RegisterVerify=>{
            let owner=owner.ok_or_else(sign_in)?;
            let name=name(&input).ok_or_else(||error(StatusCode::BAD_REQUEST,"Invalid registration response."))?;
            let (request_id,credential)=verification_input(&input,true)?;
            let state=take_state(&mut sessions,id,&payload,REGISTER_STATE,request_id)?;
            let challenge=passkey_service::consume_challenge(&mut connection,&endpoint.bindings,id,Operation::Register,request_id,&config,now_ms()).await.map_err(service_error)?;
            require_live(&mut sessions,id)?;
            let credential_id=passkey_service::register_verify(&mut connection,&endpoint.bindings,&owner,&config,passkey_service::RegistrationSubmission {challenge,state,credential,name},&timestamp()).await.map_err(verification_error)?;
            audit("registered",&owner);
            response(StatusCode::CREATED,json!({"id":credential_id}))
        }
        Action::Rename(credential_id)=>{
            let owner=owner.ok_or_else(sign_in)?;
            let name=name(&input).ok_or_else(||error(StatusCode::BAD_REQUEST,"Invalid Passkey name."))?;
            require_live(&mut sessions,id)?;
            passkey_service::rename(&mut connection,&owner,&credential_id,name).await.map_err(service_error)?;
            audit("renamed",&owner);
            response(StatusCode::OK,json!({"ok":true}))
        }
        Action::Delete(credential_id)=>{
            let owner=owner.ok_or_else(sign_in)?;
            passkey_service::confirm_password(&mut connection,&endpoint.admin,&owner,input["password"].as_str()).await.map_err(service_error)?;
            require_live(&mut sessions,id)?;
            passkey_service::delete(&mut connection,&owner,&credential_id).await.map_err(service_error)?;
            sessions.revoke_passkey(&credential_id);
            audit("revoked",&owner);
            response(StatusCode::OK,json!({"ok":true}))
        }
    };
    Ok(result)
    }.await;
    let mut result=match result {Ok(response)|Err(response)=>response};
    rate_headers(&mut result,&decision);
    Ok(result)
}

fn rate_headers(response:&mut Response,decision:&crate::auth::rate_limiter::RateLimitDecision) {

    response.headers_mut().insert("ratelimit-policy",HeaderValue::from_static("10;w=60"));
    response.headers_mut().insert("ratelimit-limit",HeaderValue::from(LIMIT));
    response.headers_mut().insert("ratelimit-remaining",HeaderValue::from(decision.remaining));
    response.headers_mut().insert("ratelimit-reset",HeaderValue::from(decision.reset_seconds));
}

fn require_live(sessions:&mut MemorySessionStore,id:&str)->Result<(),Response> {

    if sessions.get(id,now_ms()).is_none() {return Err(sign_in());}
    Ok(())
}

fn store_options(sessions:&mut MemorySessionStore,id:&str,key:&str,options:CeremonyOptions)->Result<Response,Response> {

    let now=now_ms();
    let mut payload=sessions.get(id,now).ok_or_else(sign_in)?;
    payload.insert(key.to_owned(),json!({"requestId":options.request_id,"state":options.state}));
    sessions.set(id,&payload,now,None).map_err(|_|unavailable())?;
    Ok(response(StatusCode::OK,json!({"requestId":options.request_id,"options":options.options})))
}

fn take_state(sessions:&mut MemorySessionStore,id:&str,payload:&SessionPayload,key:&str,request_id:&str)->Result<Value,Response> {

    let saved=payload.get(key).filter(|value|value["requestId"].as_str()==Some(request_id)).ok_or_else(invalid)?;
    let state=saved.get("state").cloned().ok_or_else(invalid)?;
    let now=now_ms();
    let mut live=sessions.get(id,now).ok_or_else(sign_in)?;
    live.remove(key);
    sessions.set(id,&live,now,None).map_err(|_|unavailable())?;
    Ok(state)
}

fn verification_input(input:&Value,registration:bool)->Result<(&str,Value),Response> {

    let bad=||if registration {error(StatusCode::BAD_REQUEST,"Invalid registration response.")} else {invalid()};
    let id=input["requestId"].as_str().filter(|id|id.len()==48 && id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))).ok_or_else(bad)?;
    let credential=input.get("credential").filter(|v|v.is_object()).ok_or_else(bad)?;
    if !passkey_service::credential_shape(credential,registration) {return Err(bad());}
    Ok((id,credential.clone()))
}

fn name(input:&Value)->Option<&str> {

    let value=input["name"].as_str()?.trim();
    (1..=100).contains(&value.encode_utf16().count()).then_some(value)
}

fn same_origin(headers:&HeaderMap,config:&PasskeyConfig)->bool {

    headers.get_all(header::ORIGIN).iter().count()==1 && headers.get(header::ORIGIN).and_then(|value|value.to_str().ok())==Some(config.origin.as_str())
}

fn now_ms()->i64 {DateTime::<Utc>::from(SystemTime::now()).timestamp_millis()}
fn timestamp()->String {DateTime::<Utc>::from(SystemTime::now()).to_rfc3339()}
fn audit(event:&str,owner:&passkey_service::Owner) {

    eprintln!("[PASSKEY_SECURITY] {event} {}",if passkey_service::is_admin(owner) {"admin"} else {"user"});
}

fn response(status:StatusCode,body:Value)->Response {

    let mut response=(status,Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store, private"));
    response.headers_mut().insert(header::VARY,HeaderValue::from_static("Cookie, Origin"));
    response
}
fn error(status:StatusCode,message:&str)->Response {response(status,json!({"error":message}))}
fn invalid()->Response {error(StatusCode::UNAUTHORIZED,"Passkey verification failed. Try again or use your password.")}
fn sign_in()->Response {error(StatusCode::UNAUTHORIZED,"Sign in required.")}
fn origin_error()->Response {error(StatusCode::FORBIDDEN,"A trusted same-origin connection is required.")}
fn unavailable()->Response {error(StatusCode::SERVICE_UNAVAILABLE,"Passkeys are unavailable.")}
/// verification_error
///
/// @description Preserve the baseline failed-ceremony audit without logging
/// credentials, signatures, user handles, or provider details.
fn verification_error(cause:PasskeyError)->Response {

    eprintln!("[PASSKEY_SECURITY] failed unknown");
    service_error(cause)
}

fn service_error(cause:PasskeyError)->Response {

    match cause {
        PasskeyError::Invalid=>invalid(),
        PasskeyError::Database=>unavailable(),
        PasskeyError::Capacity=>error(StatusCode::BAD_REQUEST,"Passkey limit reached. Remove an old Passkey first."),
        PasskeyError::Password=>error(StatusCode::FORBIDDEN,"Current password is incorrect."),
        PasskeyError::NotFound=>error(StatusCode::NOT_FOUND,"Passkey not found."),
    }
}
