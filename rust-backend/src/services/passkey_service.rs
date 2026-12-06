//! Legacy passkey ceremony and owner binding. Cryptographic verification is
//! delegated to the pinned, reviewed Passki library; no custom signature code.
use std::collections::HashSet;
use std::io::Cursor;

use base64::{Engine,engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value as Cbor;
use laravel::db::sqlx::{self,SqliteConnection};
use passki::{Passki,RegistrationOptions,RegistrationState,AuthenticationOptions,AuthenticationState,
    UserVerificationRequirement,ResidentKeyRequirement,StoredPasskey};
use ring::rand::{SecureRandom,SystemRandom};
use serde::Serialize;
use serde_json::{Value,json};

use crate::auth::{admin_identity_service::{AdminIdentity,ADMIN_ID},memory_session_store::{self,SessionPayload,MemorySessionStore},
    passkey_bindings::PasskeyBindings,password_service,session_security};
use crate::repositories::{passkey_repository::{self,PasskeyRecord,NewPasskey,UserOwner,VerifiedCounterUpdate},
    passkey_challenge_repository::{self,Challenge,ChallengeInput,Operation,ChallengeError},user_repository::{self,PublicUser}};

const ALGORITHMS:[i32;3]=[-8,-7,-257];
const MAX_CREDENTIALS:usize=20;

#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct PasskeyConfig {
    pub enabled:bool,
    pub origin:String,
    pub rp_id:String,
}

impl PasskeyConfig {

    /// for_base
    ///
    /// @description Match the baseline HTTPS DNS-origin configuration gate.
    /// The dev executable is TLS-only; loopback IPs never enable WebAuthn.
    pub(crate) fn for_base(base:&str) -> Option<Self> {

        let url=url::Url::parse(base).ok()?;
        let host=url.host_str()?;
        if url.scheme()!="https" || !url.username().is_empty() || url.password().is_some()
            || url.path()!="/" || url.query().is_some() || url.fragment().is_some()
            || !host.contains('.') || host.bytes().all(|byte| byte.is_ascii_digit() || byte==b'.')
            || !host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte,b'.'|b'-'))
        {return None;}
        let config=Self {enabled:true,origin:url.origin().ascii_serialization(),rp_id:host.to_owned()};

        Some(config)
    }

    pub(crate) fn disabled() -> Self {

        Self {enabled:false,origin:String::new(),rp_id:String::new()}
    }

    fn verifier(&self)->Passki {

        Passki::new(&self.rp_id,&[&self.origin],"MCP Worker")
    }
}

#[derive(Debug)]
pub(crate) enum PasskeyError {
    Invalid,
    Database,
    Capacity,
    Password,
    NotFound,
}

pub(crate) struct Owner {
    pub id:String,
    username:String,
    pub binding:String,
    user:Option<PublicUser>,
}

impl Owner {

    fn is_admin(&self)->bool {

        self.user.is_none()
    }

    fn user_owner(&self)->Option<UserOwner<'_>> {

        self.user.as_ref().map(|user|UserOwner {user_id:&user.id,session_version:user.session_version})
    }
}

/// credential_session_current
///
/// @description Require a private store-issued proof and a current credential
/// row. Password sessions retain their existing identity checks.
pub(crate) async fn credential_session_current(connection:&mut SqliteConnection,payload:&SessionPayload,
    admin:Option<&AdminIdentity>) -> Result<bool,sqlx::Error> {

    if memory_session_store::unverified_passkey(payload) {return Ok(false);}
    let Some((id,rp_id))=memory_session_store::passkey_binding(payload) else {return Ok(true);};
    let owner_id=payload.get("userId").and_then(Value::as_str);
    if owner_id==Some(ADMIN_ID) {
        let Some(admin)=admin.filter(|admin|admin.session_is_current(payload)) else {return Ok(false);};
        return passkey_repository::admin_credential_is_current(connection,id,admin.generation(),rp_id).await;
    }
    let (Some(owner_id),Some(version))=(owner_id,payload.get("sessionVersion").and_then(Value::as_i64)) else {return Ok(false);};
    if payload.get("role").and_then(Value::as_str)!=Some("user")
        || payload.get("authSource").and_then(Value::as_str)!=Some("database")
    {return Ok(false);}
    let owner=UserOwner {user_id:owner_id,session_version:version};
    passkey_repository::user_credential_is_current(connection,&owner,id,rp_id).await
}

pub(crate) async fn current_owner(connection:&mut SqliteConnection,admin:&AdminIdentity,payload:&SessionPayload)
    -> Result<Option<Owner>,PasskeyError> {

    if !credential_session_current(connection,payload,Some(admin)).await.map_err(|_|PasskeyError::Database)? {return Ok(None);}
    if admin.session_is_current(payload) {return Ok(Some(admin_owner(admin)));}
    if payload.get("role").and_then(Value::as_str)!=Some("user")
        || payload.get("authSource").and_then(Value::as_str)!=Some("database")
    {return Ok(None);}
    let (Some(id),Some(version))=(payload.get("userId").and_then(Value::as_str),payload.get("sessionVersion").and_then(Value::as_i64)) else {return Ok(None);};
    let owner=owner_by_id(connection,admin,id).await?;
    let owner=owner.filter(|owner|owner.user.as_ref().is_some_and(|user|user.session_version==version));

    Ok(owner)
}

pub(crate) async fn confirm_password(connection:&mut SqliteConnection,admin:&AdminIdentity,owner:&Owner,password:Option<&str>)
    -> Result<(),PasskeyError> {

    let password=password.filter(|password|(1..=256).contains(&password.encode_utf16().count())).ok_or(PasskeyError::Password)?;
    if owner.is_admin() {
        if admin.authenticate(&owner.username,password).is_none() {return Err(PasskeyError::Password);}
    } else {
        let record=user_repository::find_by_id(connection,&owner.id).await.map_err(|_|PasskeyError::Database)?
            .ok_or(PasskeyError::Password)?;
        if record.user.status!="active" || record.user.role!="user"
            || format!("user-version:{}",record.user.session_version)!=owner.binding
            || !password_service::verify_legacy_password(password,&record.password_hash).await.map_err(|_|PasskeyError::Password)?
        {return Err(PasskeyError::Password);}
    }

    Ok(())
}

pub(crate) async fn list(connection:&mut SqliteConnection,owner:&Owner,config:&PasskeyConfig)->Result<Value,PasskeyError> {

    let keys=passkey_repository::list_for_owner(connection,&owner.id).await.map_err(|_|PasskeyError::Database)?;
    let data:Vec<Value>=keys.iter().map(|key|json!({"id":key.id,"name":key.name,"created_at":key.created_at,
        "last_used_at":key.last_used_at,"active":key.owner_binding==owner.binding && key.rp_id==config.rp_id})).collect();

    Ok(json!({"data":data}))
}

pub(crate) struct CeremonyOptions {
    pub request_id:String,
    pub options:Value,
    pub state:Value,
}

pub(crate) async fn register_options(connection:&mut SqliteConnection,bindings:&PasskeyBindings,session_id:&str,
    owner:&Owner,config:&PasskeyConfig,now_ms:i64)->Result<CeremonyOptions,PasskeyError> {

    let keys=passkey_repository::list_for_owner(connection,&owner.id).await.map_err(|_|PasskeyError::Database)?;
    if keys.len()>=MAX_CREDENTIALS {return Err(PasskeyError::Capacity);}
    let handle=bindings.user_handle(&owner.id).map_err(|_|PasskeyError::Invalid)?;
    let user_id=decode(&handle,128)?;
    let mut options=RegistrationOptions::default();
    options.resident_key=ResidentKeyRequirement::Required;
    options.user_verification=UserVerificationRequirement::Required;
    let (options,state)=config.verifier().start_passkey_registration(&user_id,&owner.username,&owner.username,options)
        .map_err(|_|PasskeyError::Invalid)?;
    let mut options=serde_json::to_value(options).map_err(|_|PasskeyError::Invalid)?;
    options["pubKeyCredParams"]=json!(ALGORITHMS.iter().map(|alg|json!({"type":"public-key","alg":alg})).collect::<Vec<_>>());
    options["authenticatorSelection"]["requireResidentKey"]=json!(true);
    options["excludeCredentials"]=json!(keys.iter().filter(|key|key.rp_id==config.rp_id)
        .map(|key|json!({"id":key.credential_id,"type":"public-key"})).collect::<Vec<_>>());
    let challenge=URL_SAFE_NO_PAD.encode(&state.challenge);
    let request_id=create_challenge(connection,bindings,config,ChallengeScope {session_id,operation:Operation::Register,owner:Some((owner,&handle))},&challenge,now_ms).await?;
    let state=serde_json::to_value(state).map_err(|_|PasskeyError::Invalid)?;

    Ok(CeremonyOptions {request_id,options,state})
}

pub(crate) async fn login_options(connection:&mut SqliteConnection,bindings:&PasskeyBindings,session_id:&str,
    config:&PasskeyConfig,now_ms:i64)->Result<CeremonyOptions,PasskeyError> {

    let mut options=AuthenticationOptions::default();
    options.user_verification=UserVerificationRequirement::Required;
    let (options,state)=config.verifier().start_passkey_authentication(&[],options).map_err(|_|PasskeyError::Invalid)?;
    let challenge=URL_SAFE_NO_PAD.encode(&state.challenge);
    let request_id=create_challenge(connection,bindings,config,ChallengeScope {session_id,operation:Operation::Login,owner:None},&challenge,now_ms).await?;
    let options=serde_json::to_value(options).map_err(|_|PasskeyError::Invalid)?;
    let state=serde_json::to_value(state).map_err(|_|PasskeyError::Invalid)?;

    Ok(CeremonyOptions {request_id,options,state})
}

pub(crate) async fn consume_challenge(connection:&mut SqliteConnection,bindings:&PasskeyBindings,session_id:&str,
    operation:Operation,request_id:&str,config:&PasskeyConfig,now_ms:i64)->Result<Challenge,PasskeyError> {

    let binding=bindings.session_binding(session_id).map_err(|_|PasskeyError::Invalid)?;
    let challenge=passkey_challenge_repository::consume_challenge(connection,request_id,&binding,operation,now_ms)
        .await.map_err(|_|PasskeyError::Database)?.ok_or(PasskeyError::Invalid)?;
    if challenge.origin!=config.origin || challenge.rp_id!=config.rp_id {return Err(PasskeyError::Invalid);}

    Ok(challenge)
}

pub(crate) struct RegistrationSubmission<'a> {
    pub challenge:Challenge,
    pub state:Value,
    pub credential:Value,
    pub name:&'a str,
}

pub(crate) async fn register_verify(connection:&mut SqliteConnection,bindings:&PasskeyBindings,owner:&Owner,
    config:&PasskeyConfig,submission:RegistrationSubmission<'_>,now:&str)->Result<String,PasskeyError> {

    let RegistrationSubmission {challenge,state,credential,name}=submission;

    let handle=bindings.user_handle(&owner.id).map_err(|_|PasskeyError::Invalid)?;
    if challenge.owner_id.as_deref()!=Some(&owner.id) || challenge.owner_binding.as_deref()!=Some(&owner.binding)
        || challenge.user_handle.as_deref()!=Some(&handle)
    {return Err(PasskeyError::Invalid);}
    let state:RegistrationState=serde_json::from_value(state).map_err(|_|PasskeyError::Invalid)?;
    if URL_SAFE_NO_PAD.encode(&state.challenge)!=challenge.challenge || state.user.id!=handle
        || state.user_verification!=UserVerificationRequirement::Required
    {return Err(PasskeyError::Invalid);}
    validate_credential(&credential,config,true)?;
    let transports=credential["response"].get("transports").cloned().unwrap_or_else(||json!([]));
    let credential:passki::RegistrationCredential=serde_json::from_value(credential).map_err(|_|PasskeyError::Invalid)?;
    let verified=config.verifier().finish_passkey_registration(&credential,&state).map_err(|_|PasskeyError::Invalid)?;
    if verified.credential_id.is_empty() || cose_algorithm(&verified.public_key)?!=verified.algorithm
        || !ALGORITHMS.contains(&verified.algorithm)
    {return Err(PasskeyError::Invalid);}
    let credential_id=URL_SAFE_NO_PAD.encode(&verified.credential_id);
    if passkey_repository::find_by_credential_id(connection,&credential_id).await.map_err(|_|PasskeyError::Database)?.is_some() {
        return Err(PasskeyError::Invalid);
    }
    let id=uuid::Uuid::new_v4().to_string();
    let transports=transports.to_string();
    let new_key=NewPasskey {id:&id,user_handle:&handle,rp_id:&config.rp_id,credential_id:&credential_id,
        public_key:&verified.public_key,counter:i64::from(verified.counter),transports:&transports,name,created_at:now};
    let inserted=match owner.user_owner() {
        Some(user)=>passkey_repository::insert_user_credential(connection,&user,&new_key).await,
        None=>passkey_repository::insert_admin_credential(connection,&owner.binding,&new_key).await,
    }.map_err(|_|PasskeyError::Database)?;
    if inserted!=1 {return Err(PasskeyError::Capacity);}

    Ok(id)
}

/// verify_login
///
/// @description Authenticate a discoverable credential from the existing raw
/// COSE record, then atomically compare and persist its counter. The owner is
/// selected only from the credential row and the exact opaque user handle.
pub(crate) async fn verify_login(connection:&mut SqliteConnection,admin:&AdminIdentity,config:&PasskeyConfig,
    challenge:Challenge,state:Value,credential:Value,now:&str)->Result<(Owner,String),PasskeyError> {

    let state:AuthenticationState=serde_json::from_value(state).map_err(|_|PasskeyError::Invalid)?;
    if URL_SAFE_NO_PAD.encode(&state.challenge)!=challenge.challenge || !state.allowed_credentials.is_empty()
        || state.user_verification!=UserVerificationRequirement::Required
    {return Err(PasskeyError::Invalid);}
    validate_credential(&credential,config,false)?;
    let credential:passki::AuthenticationCredential=serde_json::from_value(credential).map_err(|_|PasskeyError::Invalid)?;
    let row=passkey_repository::find_by_credential_id(connection,&credential.raw_id).await.map_err(|_|PasskeyError::Database)?
        .ok_or(PasskeyError::Invalid)?;
    if row.rp_id!=config.rp_id || credential.response.user_handle.as_deref()!=Some(&row.user_handle) {
        return Err(PasskeyError::Invalid);
    }
    let owner=owner_by_id(connection,admin,&row.owner_id).await?.ok_or(PasskeyError::Invalid)?;
    if owner.binding!=row.owner_binding || row.owner_user_id.as_deref()!=owner.user.as_ref().map(|user|user.id.as_str()) {
        return Err(PasskeyError::Invalid);
    }
    let stored=stored_key(&row)?;
    let verified=config.verifier().finish_passkey_authentication(&credential,&state,&stored).map_err(|_|PasskeyError::Invalid)?;
    if verified.credential_id!=stored.credential_id || verified.user_handle.as_deref()!=Some(decode(&row.user_handle,128)?.as_slice()) {
        return Err(PasskeyError::Invalid);
    }
    let update=VerifiedCounterUpdate {passkey_id:&row.id,rp_id:&config.rp_id,expected_public_key:&row.public_key,
        expected_counter:row.counter,new_counter:i64::from(verified.counter),used_at:now};
    let updated=match owner.user_owner() {
        Some(user)=>passkey_repository::record_verified_user_counter(connection,&user,&update).await.map_err(|_|PasskeyError::Database)?,
        None=>passkey_repository::record_verified_admin_counter(connection,&owner.binding,&update).await.map_err(|_|PasskeyError::Database)?,
    };
    if !updated {return Err(PasskeyError::Invalid);}

    Ok((owner,row.id))
}

pub(crate) fn establish_session(sessions:&mut MemorySessionStore,previous_id:&str,owner:&Owner,admin:&AdminIdentity,
    credential_id:&str,rp_id:&str,now_ms:i64)->Result<String,PasskeyError> {

    if sessions.get(previous_id,now_ms).is_none() {return Err(PasskeyError::Invalid);}
    let id=match &owner.user {
        Some(user)=>{
            let id=session_security::establish_user_session(sessions,Some(previous_id),user,now_ms).map_err(|_|PasskeyError::Invalid)?;
            if !sessions.mark_verified_passkey(&id,credential_id,rp_id) {
                sessions.destroy(&id);
                return Err(PasskeyError::Invalid);
            }
            id
        }
        None=>session_security::establish_verified_admin_passkey_session(sessions,previous_id,admin,credential_id,rp_id,now_ms)
            .map_err(|_|PasskeyError::Invalid)?,
    };

    Ok(id)
}

pub(crate) async fn rename(connection:&mut SqliteConnection,owner:&Owner,id:&str,name:&str)->Result<(),PasskeyError> {

    let count=passkey_repository::rename_for_owner(connection,&owner.id,id,name).await.map_err(|_|PasskeyError::Database)?;
    if count!=1 {return Err(PasskeyError::NotFound);}

    Ok(())
}

pub(crate) async fn delete(connection:&mut SqliteConnection,owner:&Owner,id:&str)->Result<(),PasskeyError> {

    let count=match owner.user_owner() {
        Some(user)=>passkey_repository::remove_user_credential(connection,&user,id).await,
        None=>passkey_repository::remove_admin_credential(connection,id).await,
    }.map_err(|_|PasskeyError::Database)?;
    if count!=1 {return Err(PasskeyError::NotFound);}

    Ok(())
}

pub(crate) fn is_admin(owner:&Owner)->bool {

    owner.is_admin()
}

async fn owner_by_id(connection:&mut SqliteConnection,admin:&AdminIdentity,id:&str)->Result<Option<Owner>,PasskeyError> {

    if id==ADMIN_ID {return Ok(Some(admin_owner(admin)));}
    let record=user_repository::find_by_id(connection,id).await.map_err(|_|PasskeyError::Database)?;
    let owner=record.filter(|record|record.user.role=="user" && record.user.status=="active")
        .map(|record|Owner {id:record.user.id.clone(),username:record.user.username.clone(),
            binding:format!("user-version:{}",record.user.session_version),user:Some(record.user)});

    Ok(owner)
}

fn admin_owner(admin:&AdminIdentity)->Owner {

    Owner {id:ADMIN_ID.to_owned(),username:admin.username().to_owned(),binding:admin.generation().to_owned(),user:None}
}

struct ChallengeScope<'a> {
    session_id:&'a str,
    operation:Operation,
    owner:Option<(&'a Owner,&'a str)>,
}

async fn create_challenge(connection:&mut SqliteConnection,bindings:&PasskeyBindings,
    config:&PasskeyConfig,scope:ChallengeScope<'_>,challenge:&str,now_ms:i64)->Result<String,PasskeyError> {

    let ChallengeScope {session_id,operation,owner}=scope;

    let mut bytes=[0u8;24];
    SystemRandom::new().fill(&mut bytes).map_err(|_|PasskeyError::Invalid)?;
    let request_id=hex::encode(bytes);
    let binding=bindings.session_binding(session_id).map_err(|_|PasskeyError::Invalid)?;
    let input=ChallengeInput {request_id:&request_id,session_binding:&binding,operation,
        owner_id:owner.map(|(owner,_)|owner.id.as_str()),owner_binding:owner.map(|(owner,_)|owner.binding.as_str()),
        user_handle:owner.map(|(_,handle)|handle),challenge,origin:&config.origin,rp_id:&config.rp_id};
    passkey_challenge_repository::create_challenge(connection,&input,now_ms).await.map_err(|error|match error {
        ChallengeError::CapacityReached=>PasskeyError::Capacity,
        _=>PasskeyError::Database,
    })?;

    Ok(request_id)
}

fn decode(value:&str,max:usize)->Result<Vec<u8>,PasskeyError> {

    if value.is_empty() || value.len()>max || !value.bytes().all(|byte|byte.is_ascii_alphanumeric() || matches!(byte,b'-'|b'_')) {
        return Err(PasskeyError::Invalid);
    }
    URL_SAFE_NO_PAD.decode(value).map_err(|_|PasskeyError::Invalid)
}

/// credential_shape
///
/// @description Validate the baseline JSON envelope before consuming a
/// challenge. Cryptographic and origin checks follow atomic consumption.
pub(crate) fn credential_shape(credential:&Value,registration:bool)->bool {

    fn binary(value:&Value,max:usize)->bool {

        value.as_str().is_some_and(|v|!v.is_empty() && v.len()<=max
            && v.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_')))
    }
    if !binary(&credential["id"],2048) || !binary(&credential["rawId"],2048)
        || credential["type"]!="public-key" || !credential["clientExtensionResults"].is_object()
        || !credential["response"].is_object()
    {return false;}
    let response=&credential["response"];
    if !binary(&response["clientDataJSON"],16384) {return false;}
    if registration {
        binary(&response["attestationObject"],131072)
            && response.get("transports").is_none_or(|value|value.as_array().is_some_and(|list|
                list.len()<=8 && list.iter().all(|item|matches!(item.as_str(),Some("usb"|"nfc"|"ble"|"internal"|"hybrid"|"smart-card"|"cable")))))
    } else {
        binary(&response["authenticatorData"],16384) && binary(&response["signature"],8192)
            && binary(&response["userHandle"],128)
    }
}

fn validate_credential(credential:&Value,config:&PasskeyConfig,registration:bool)->Result<(),PasskeyError> {

    let id=credential["id"].as_str().ok_or(PasskeyError::Invalid)?;
    decode(id,2048)?;
    if credential["rawId"].as_str()!=Some(id) || credential["type"]!="public-key" || !credential["clientExtensionResults"].is_object() {
        return Err(PasskeyError::Invalid);
    }
    let response=credential["response"].as_object().ok_or(PasskeyError::Invalid)?;
    let data=decode(response.get("clientDataJSON").and_then(Value::as_str).ok_or(PasskeyError::Invalid)?,16384)?;
    let client:Value=serde_json::from_slice(&data).map_err(|_|PasskeyError::Invalid)?;
    if client["origin"].as_str()!=Some(&config.origin)
        || client.get("crossOrigin").is_some_and(|value|value!=false)
        || client.get("topOrigin").is_some_and(|value|value.as_str()!=Some(&config.origin))
    {return Err(PasskeyError::Invalid);}
    if registration {
        let bytes=decode(response.get("attestationObject").and_then(Value::as_str).ok_or(PasskeyError::Invalid)?,131072)?;
        let attestation=read_cbor(&bytes)?;
        let map=attestation.as_map().ok_or(PasskeyError::Invalid)?;
        let mut keys=HashSet::new();
        for (key,_) in map {
            if !keys.insert(key.as_text().ok_or(PasskeyError::Invalid)?) {return Err(PasskeyError::Invalid);}
        }
        let statement=map.iter().find(|(key,_)|key.as_text()==Some("attStmt")).and_then(|(_,value)|value.as_map()).ok_or(PasskeyError::Invalid)?;
        let format=map.iter().find(|(key,_)|key.as_text()==Some("fmt")).and_then(|(_,value)|value.as_text()).ok_or(PasskeyError::Invalid)?;
        if format=="none" && !statement.is_empty() {return Err(PasskeyError::Invalid);}
        if let Some(transports)=response.get("transports") {
            let list=transports.as_array().ok_or(PasskeyError::Invalid)?;
            if list.len()>8 || list.iter().any(|value|!matches!(value.as_str(),Some("usb"|"nfc"|"ble"|"internal"|"hybrid"|"smart-card"|"cable"))) {
                return Err(PasskeyError::Invalid);
            }
        }
    } else {
        let auth=decode(response.get("authenticatorData").and_then(Value::as_str).ok_or(PasskeyError::Invalid)?,16384)?;
        let flags=*auth.get(32).ok_or(PasskeyError::Invalid)?;
        if auth.len()<37 || flags&0x40!=0 {return Err(PasskeyError::Invalid);}
        if flags&0x80==0 {
            if auth.len()!=37 {return Err(PasskeyError::Invalid);}
        } else if !matches!(read_cbor(&auth[37..])?,Cbor::Map(_)) {return Err(PasskeyError::Invalid);}
        decode(response.get("signature").and_then(Value::as_str).ok_or(PasskeyError::Invalid)?,8192)?;
        if decode(response.get("userHandle").and_then(Value::as_str).ok_or(PasskeyError::Invalid)?,128)?.len()!=32 {
            return Err(PasskeyError::Invalid);
        }
    }

    Ok(())
}

/// cose_algorithm
///
/// @description Decode existing CBOR with the reviewed parser, require a
/// single unambiguous COSE map, and derive the library's algorithm from it.
/// Cryptographic key validation and signature verification belong to Passki.
fn cose_algorithm(bytes:&[u8])->Result<i32,PasskeyError> {

    let value=read_cbor(bytes)?;
    let map=value.as_map().ok_or(PasskeyError::Invalid)?;
    let mut labels=HashSet::new();
    let mut algorithm=None;
    for (key,value) in map {
        let label:i64=key.as_integer().ok_or(PasskeyError::Invalid)?.try_into().map_err(|_|PasskeyError::Invalid)?;
        if !labels.insert(label) {return Err(PasskeyError::Invalid);}
        if label==3 {
            algorithm=Some(i32::try_from(value.as_integer().ok_or(PasskeyError::Invalid)?).map_err(|_|PasskeyError::Invalid)?);
        }
    }
    let algorithm=algorithm.filter(|alg|ALGORITHMS.contains(alg)).ok_or(PasskeyError::Invalid)?;
    let field=|label:i64|map.iter().find(|(key,_)|key.as_integer().and_then(|value|i64::try_from(value).ok())==Some(label)).map(|(_,value)|value);
    let integer=|label|field(label).and_then(Cbor::as_integer).and_then(|value|i64::try_from(value).ok());
    let byte_len=|label|field(label).and_then(Cbor::as_bytes).map(Vec::len);
    let valid=match algorithm {
        -7=>integer(1)==Some(2) && integer(-1)==Some(1) && byte_len(-2)==Some(32) && byte_len(-3)==Some(32),
        -8=>integer(1)==Some(1) && integer(-1)==Some(6) && byte_len(-2)==Some(32),
        -257=>integer(1)==Some(3) && byte_len(-1).is_some_and(|len|(256..=1024).contains(&len))
            && byte_len(-2).is_some_and(|len|(1..=8).contains(&len)),
        _=>false,
    };
    if !valid {return Err(PasskeyError::Invalid);}

    Ok(algorithm)
}

fn read_cbor(bytes:&[u8])->Result<Cbor,PasskeyError> {

    let mut reader=Cursor::new(bytes);
    let value=ciborium::from_reader(&mut reader).map_err(|_|PasskeyError::Invalid)?;
    if reader.position()!=bytes.len() as u64 {return Err(PasskeyError::Invalid);}

    Ok(value)
}

fn stored_key(row:&PasskeyRecord)->Result<StoredPasskey,PasskeyError> {

    let mut key=StoredPasskey::default();
    key.credential_id=decode(&row.credential_id,2048)?;
    key.public_key=row.public_key.clone();
    key.counter=u32::try_from(row.counter).map_err(|_|PasskeyError::Invalid)?;
    key.algorithm=cose_algorithm(&row.public_key)?;

    Ok(key)
}
