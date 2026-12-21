use std::time::Instant;

use serde::Serialize;
use serde_json::{Value,json};
use laravel::db::sqlx::SqliteConnection;

use crate::auth::admin_identity_service::{AdminIdentity,ADMIN_ID,ADMIN_ROLE};
use crate::auth::{memory_session_store::SessionPayload,user_login_service,oauth_consent_service};
use crate::auth::oauth_consent_service::{ConsentPolicy,ConsentQuery,ConsentError,UserSession,ConsentActor};
use url::Url;
use crate::repositories::{mcp_oauth_repository,user_repository,settings_repository,worker_repository,mcp_audit_repository};
use crate::repositories::mcp_audit_repository::AuditFilters;
use crate::repositories::worker_repository::{WorkerProfile,WorkerScope};
use crate::services::worker_connection_broker::WorkerConnectionBroker;
use crate::repositories::mcp_oauth_repository::ClientListScope;
use crate::services::admin_settings_service;

#[derive(Serialize)]
pub(crate) struct BrowserIdentity {
    pub id: String,
    username: String,
    pub role: String,
    display_name: Option<String>,
    email: Option<String>,
    principal_id: Option<String>,
    profile_id: Option<String>,
    status: String,
}

#[derive(Debug)]
pub(crate) enum UiError {
    Database,
    LoginRequired,
    ConsentLoginRequired,
    UnsupportedView,
    NotFound,
    ChallengeUnavailable,
    Consent(ConsentError),
    InvalidConsentQuery,
}

pub(crate) struct BrowserPage {
    pub identity:Option<BrowserIdentity>,
    pub data:Result<Value,UiError>,
    pub turnstile:Value,
}

// Baseline runtime policy keys. Defaults mirror runtimeSettingsService.
const REGISTRATION_SETTING:&str = "registration.enabled";
const PERSONAL_ENROLLMENT_SETTING:&str = "workers.personal_enrollment.enabled";
const TELEGRAM_SETTINGS_SECTION:&str = "/admin/settings/telegram";

/// read_page
///
/// @description Resolve the current session and read its page under one
/// database lock. Return identity separately so callers can discard stale
/// sessions even when the page itself requires login.
pub(crate) async fn read_page(
    connection:&mut SqliteConnection,broker:Option<&WorkerConnectionBroker>,
    session:&SessionPayload,admin:Option<&AdminIdentity>,view:&Url,policy:&ConsentPolicy<'_>,
    application_key:Option<&str>,
) -> Result<BrowserPage,UiError> {

    let path = view.path();
    let identity = current_identity(connection,session,admin).await?;
    let mut turnstile = json!({"enabled":false,"siteKey":""});
    let data = match authorize_view(path,identity.as_ref()) {
        Err(error) => Err(error),
        Ok(()) => match public_challenge(connection,application_key,policy.issuer).await {
            Err(error) => Err(error),
            Ok(challenge) => {
                turnstile = challenge;
                if path=="/oauth/authorize" {
                    consent_data(connection,session,identity.as_ref(),admin.filter(|_| broker.is_some()),view,policy).await
                } else {
                    page_data(connection,broker,view,identity.as_ref()).await
                }
            },
        },
    };
    let page = BrowserPage {identity,data,turnstile};

    Ok(page)
}

pub(crate) async fn current_identity(connection:&mut SqliteConnection,session:&SessionPayload,admin:Option<&AdminIdentity>) -> Result<Option<BrowserIdentity>,UiError> {

    if !crate::services::passkey_service::credential_session_current(connection,session,admin).await.map_err(|_| UiError::Database)? {
        return Ok(None);
    }

    if admin.is_some_and(|admin| admin.session_is_current(session)) {
        let username = session.get("username").and_then(Value::as_str).filter(|username| !username.is_empty());
        let Some(username) = username else {
            return Ok(None);
        };
        let identity = BrowserIdentity {
            id:ADMIN_ID.to_owned(),username:username.to_owned(),role:ADMIN_ROLE.to_owned(),
            display_name:Some(username.to_owned()),email:None,principal_id:None,profile_id:None,status:"active".to_owned(),
        };

        return Ok(Some(identity));
    }

    if session.get("authSource").and_then(Value::as_str)!=Some("database") || crate::auth::memory_session_store::unverified_passkey(session) {
        return Ok(None);
    }

    let (Some(id),Some(role),Some(version)) = (session.get("userId").and_then(Value::as_str),
        session.get("role").and_then(Value::as_str),session.get("sessionVersion").and_then(Value::as_i64)) else {
        return Ok(None);
    };

    let user = user_login_service::current_user(connection,id,role,version).await.map_err(|_| UiError::Database)?;
    let identity = user.map(|user| BrowserIdentity {
        id:user.id,username:user.username,role:user.role,display_name:user.display_name,
        email:user.email,principal_id:user.principal_id,profile_id:user.profile_id,status:user.status,
    });

    Ok(identity)
}

fn authorize_view(path:&str,identity:Option<&BrowserIdentity>) -> Result<(),UiError> {

    let role = identity.map(|identity| identity.role.as_str());
    if (path=="/admin" || path.starts_with("/admin/")) && role!=Some("admin") {
        return Err(UiError::LoginRequired);
    }
    if (path=="/account" || path.starts_with("/account/")) && role!=Some("user") {
        return Err(UiError::LoginRequired);
    }
    if path=="/oauth/authorize" && identity.is_none() {
        return Err(UiError::ConsentLoginRequired);
    }

    Ok(())
}

async fn consent_data(connection:&mut SqliteConnection,session:&SessionPayload,identity:Option<&BrowserIdentity>,admin:Option<&AdminIdentity>,view:&Url,policy:&ConsentPolicy<'_>) -> Result<Value,UiError> {

    let identity = identity.ok_or(UiError::ConsentLoginRequired)?;
    let actor = if identity.role=="admin" {
        let proof = admin.and_then(|admin| admin.verify_session(session))
            .ok_or(UiError::Consent(ConsentError::Forbidden))?;
        ConsentActor::Admin(proof)
    } else {
        let session_version = session.get("sessionVersion").and_then(Value::as_i64)
            .ok_or(UiError::Consent(ConsentError::InvalidSession))?;
        ConsentActor::User(UserSession {user_id:&identity.id,role:&identity.role,session_version})
    };
    let query:ConsentQuery = serde_urlencoded::from_str(view.query().unwrap_or(""))
        .map_err(|_| UiError::InvalidConsentQuery)?;
    let preview = oauth_consent_service::preview(connection,&actor,&query,policy)
        .await.map_err(UiError::Consent)?;
    let data = json!({"consent":preview});

    Ok(data)
}

/// page_data
///
/// @description Read only implemented view contracts. Never return an
/// invented release, live Worker presence or unimplemented action state.
async fn page_data(connection:&mut SqliteConnection,broker:Option<&WorkerConnectionBroker>,view:&Url,identity:Option<&BrowserIdentity>) -> Result<Value,UiError> {

    let path = view.path();
    authorize_view(path,identity)?;
    let data = match path {
        "/"|"/login" => json!({}),
        // The baseline leaves the public registration pages unguarded and
        // returns the normal envelope with empty page data; React renders the
        // form from the envelope itself. An absent policy must not turn them
        // into an unsupported-view 503.
        "/register"|"/registration-pending" => json!({}),
        "/account"|"/account/connect" => {
            let owner = identity.ok_or(UiError::LoginRequired)?;
            let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Owner(&owner.id)).await.map_err(|_| UiError::Database)?;
            json!({"clientCount":clients.len()})
        }
        "/account/clients" => {
            let owner = identity.ok_or(UiError::LoginRequired)?;
            let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Owner(&owner.id)).await.map_err(|_| UiError::Database)?;
            json!({"clients":clients})
        }
        "/admin/clients" => {
            let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Admin).await.map_err(|_| UiError::Database)?;
            json!({"clients":clients})
        }
        "/admin/workers"|"/account/workers" => {
            let broker = broker.ok_or(UiError::UnsupportedView)?;
            let identity = identity.ok_or(UiError::LoginRequired)?;
            fleet_data(connection,broker,identity).await?
        }
        "/account/tools" => {
            broker.ok_or(UiError::UnsupportedView)?;
            let identity = identity.ok_or(UiError::LoginRequired)?;
            let profiles = worker_repository::list_profiles(connection,&WorkerScope::Owner(&identity.id))
                .await.map_err(|_| UiError::Database)?;
            let has_worker = profiles.iter().any(|profile| profile.enabled && profile.execution_mode=="personal");
            let catalog = crate::mcp_tools::implemented_catalog().ok_or(UiError::UnsupportedView)?;
            let tools:Vec<Value> = catalog.iter().map(|tool| json!({"name":tool.name,"description":tool.description})).collect();
            json!({"hasWorker":has_worker,"tools":tools})
        }
        "/account/activity" => {
            let owner = identity.ok_or(UiError::LoginRequired)?;
            let logs = mcp_audit_repository::list_for_owner(connection,&owner.id).await.map_err(|_| UiError::Database)?;
            json!({"logs":logs})
        }
        "/admin/audit" => {
            admin_audit_data(connection,view).await?
        }
        "/admin/users" => {
            let users = user_repository::list(connection).await.map_err(|_| UiError::Database)?;
            // Report the persisted policy flags. An absent value keeps the
            // baseline default; a configured value is never invented here.
            let registration_enabled = setting_flag(connection,REGISTRATION_SETTING,true).await?;
            let personal_enrollment_enabled = setting_flag(connection,PERSONAL_ENROLLMENT_SETTING,true).await?;
            json!({"users":users,"registrationEnabled":registration_enabled,
                "personalEnrollmentEnabled":personal_enrollment_enabled})
        }
        "/admin/settings"|"/admin/settings/database"|"/admin/settings/mcp"|"/admin/settings/telegram"|"/admin/settings/turnstile"|"/admin/settings/runtime" => {
            admin_settings_data(connection,path).await?
        }
        "/admin/telegram" => admin_settings_data(connection,TELEGRAM_SETTINGS_SECTION).await?,
        "/admin" => {
            let broker = broker.ok_or(UiError::UnsupportedView)?;
            admin_overview_data(connection,broker).await?
        }
        "/admin/onboarding" => {
            let broker = broker.ok_or(UiError::UnsupportedView)?;
            admin_onboarding_data(connection,broker).await?
        }
        // The baseline has no dedicated data branch for these role-guarded
        // routes: it returns the normal 200 envelope with an empty object.
        // React reads only the envelope, so an empty object is the honest
        // contract; no page data is invented here.
        "/account/profile"|"/account/security"|"/admin/security" => json!({}),
        "/account/telegram" => {
            let owner = identity.ok_or(UiError::LoginRequired)?;
            let view = crate::services::audit_telegram_service::read_user_telegram(connection,&owner.id)
                .await.map_err(|_| UiError::Database)?;
            // The baseline assigns this object to `data.telegram`, so the
            // view stays nested. Only presence leaves the service; the stored
            // token is never serialized into the browser response.
            json!({"telegram":{"enabled":view.enabled,"chatId":view.chat_id,"hasToken":view.has_token}})
        }
        path if path.starts_with("/admin/settings/") => return Err(UiError::NotFound),
        _ => return Err(UiError::UnsupportedView),
    };

    Ok(data)
}

/// setting_flag
///
/// @description Read one boolean policy setting using the baseline default
/// when the key is absent. Only the baseline spellings count as enabled.
async fn setting_flag(
    connection:&mut SqliteConnection,
    key:&str,
    default_value:bool,
) -> Result<bool,UiError> {

    let stored = settings_repository::get(connection,key).await.map_err(|_| UiError::Database)?;
    let enabled = match stored {
        None => default_value,
        Some(value) => matches!(value.trim(),"1"|"true"),
    };

    Ok(enabled)
}

pub(crate) async fn public_challenge(connection:&mut SqliteConnection,application_key:Option<&str>,origin:&str) -> Result<Value,UiError> {

    let Some(key) = application_key else {
        ensure_challenge_available(connection).await?;
        return Ok(json!({"enabled":false,"siteKey":""}));
    };
    let challenge = admin_settings_service::browser_challenge(connection).await.map_err(|_| UiError::ChallengeUnavailable)?;
    let Some(challenge) = challenge else {
        return Ok(json!({"enabled":false,"siteKey":""}));
    };
    let _ = challenge.verifier(key,origin).map_err(|_| UiError::ChallengeUnavailable)?;
    let metadata = json!({"enabled":true,"siteKey":challenge.site_key});

    Ok(metadata)
}

pub(crate) async fn ensure_challenge_available(connection:&mut SqliteConnection) -> Result<(),UiError> {

    let configured = settings_repository::get(connection,"turnstile.enabled").await.map_err(|_| UiError::Database)?;
    // This browser fixture has no Turnstile verification wiring. Refuse UI
    // state for a configured challenge instead of claiming it is disabled.
    if configured.as_deref().is_some_and(|value| !matches!(value.trim(),"0"|"false"|"")) {
        return Err(UiError::ChallengeUnavailable);
    }

    Ok(())
}

/// profile_views
///
/// @description Project persisted profiles into the baseline `PageProfile`
/// shape. The repository already combines the profile and Worker enabled
/// flags, so React's readiness check sees the security-relevant value. Owner
/// identity, keys and paths are never exposed.
fn profile_views(profiles:&[WorkerProfile]) -> Vec<Value> {

    let mut views = Vec::new();
    for profile in profiles {
        views.push(json!({
            "id":profile.id,"name":profile.name,"worker_id":profile.worker_id,
            "enabled":profile.enabled,"description":profile.description,
            "worker_name":profile.worker_name,"worker_status":profile.worker_status,
        }));
    }

    views
}

/// profile_views_for_scope
///
/// @description Read and project profiles under an already authorized scope.
/// Admin views use the unowned scope; account views use the owner scope. A
/// repository failure maps to the shared database error.
async fn profile_views_for_scope(connection:&mut SqliteConnection,scope:&WorkerScope<'_>) -> Result<Vec<Value>,UiError> {

    let profiles = worker_repository::list_profiles(connection,scope).await.map_err(|_| UiError::Database)?;
    let views = profile_views(&profiles);

    Ok(views)
}

/// fleet_data
///
/// @description Project only the caller's authorized fleet and check each
/// current generation against the same persisted identity under broker+DB
/// locks. Never expose a public key or infer live presence from SQLite.
async fn fleet_data(connection:&mut SqliteConnection,broker:&WorkerConnectionBroker,identity:&BrowserIdentity) -> Result<Value,UiError> {

    let scope = if identity.role=="admin" {WorkerScope::Admin} else {WorkerScope::Owner(&identity.id)};
    let workers = worker_repository::list_workers_with_owner(connection,&scope).await.map_err(|_| UiError::Database)?;
    let now = Instant::now();
    // Active-active cluster: a Worker whose socket is registered on a sibling
    // gateway is still connected to the deployment, even though this process
    // holds no local generation. The ownership row is advisory presence only;
    // capability and authority decisions still use the local broker.
    let remote_owned = crate::repositories::gateway_ownership_repository::live_owners(connection)
        .await.map_err(|_| UiError::Database)?;
    let mut views = Vec::new();
    for entry in workers {
        let worker = entry.worker;
        // Pass the real persisted owner status so the broker rejects a
        // Worker whose owner was disabled; never assume the owner is active.
        let handle = broker.current_handle(&worker.id);
        let local = handle.is_some_and(|handle|
            broker.verify_current_identity(handle,&worker,entry.owner_status.as_deref(),now).is_ok());
        let connected = worker.enabled && (local || remote_owned.contains(&worker.id));
        let runtime = if connected {handle.and_then(|handle| broker.runtime_report(handle,now))} else {None};
        views.push(json!({"id":worker.id,"name":worker.name,"owner_user_id":worker.owner_user_id,
            "owner_username":entry.owner_username,"enabled":worker.enabled,"status":worker.status,
            "last_seen_at":worker.last_seen_at,"capabilities":worker.capabilities,
            "hosted_isolated":worker.hosted_isolated,"execution_mode":worker.execution_mode,
            "connected":connected,"runtime_report":runtime}));
    }
    let mut data = json!({
        "workers":views,
        "release":{"code":"WORKER_SIGNED_RELEASE_PENDING","decision":"NO_GO","signingKeyApproved":false,
            "signedArtifactsApproved":false,"productionDistributionApproved":false,"installerHttpStatus":503},
    });
    if identity.role=="user" {
        // Report the persisted policy, not a fabricated false. The baseline
        // reads the same key for the account view as for the admin view.
        let enrollment_enabled = setting_flag(connection,PERSONAL_ENROLLMENT_SETTING,true).await?;
        data["personalEnrollmentEnabled"] = json!(enrollment_enabled);
    }

    Ok(data)
}

/// admin_overview_data
///
/// @description Read-only admin overview: admin-scope Workers, every client
/// projection, Telegram presence (never the token), storage state and runtime
/// identity. A live connection is verified against current persisted identity.
async fn admin_overview_data(connection:&mut SqliteConnection,broker:&WorkerConnectionBroker) -> Result<Value,UiError> {

    let workers = worker_repository::list_workers_with_owner(connection,&WorkerScope::Admin).await.map_err(|_| UiError::Database)?;
    let now = Instant::now();
    let remote_owned = crate::repositories::gateway_ownership_repository::live_owners(connection)
        .await.map_err(|_| UiError::Database)?;
    let mut worker_views = Vec::new();
    for entry in workers {
        let worker = entry.worker;
        let handle = broker.current_handle(&worker.id);
        let local = handle.is_some_and(|handle|
            broker.verify_current_identity(handle,&worker,entry.owner_status.as_deref(),now).is_ok());
        let connected = worker.enabled && (local || remote_owned.contains(&worker.id));
        worker_views.push(json!({"id":worker.id,"name":worker.name,"enabled":worker.enabled,
            "status":worker.status,"last_seen_at":worker.last_seen_at,"connected":connected}));
    }
    let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Admin).await.map_err(|_| UiError::Database)?;
    let profiles = profile_views_for_scope(connection,&WorkerScope::Admin).await?;
    // Historical first-call evidence is independent of the client's
    // currently configured scopes, as in the Node UI API.
    let first_call = mcp_audit_repository::has_admin_runtime_call(connection).await.map_err(|_| UiError::Database)?;
    let telegram = telegram_presence(connection).await?;
    let data = json!({
        "workers":worker_views,"clients":clients,"profiles":profiles,"firstCall":first_call,
        "telegram":telegram,
        "runtime":{"version":env!("CARGO_PKG_VERSION"),"toolCount":crate::mcp_tools::IMPLEMENTED_TOOLS.len()},
    });

    Ok(data)
}

/// admin_onboarding_data
///
/// @description Baseline read-only progress: a Worker profile is ready only
/// when an enabled profile belongs to a currently connected Worker, a client is
/// ready only when an unowned active client holds the read scope, and a first
/// call requires real recorded runtime_info success.
async fn admin_onboarding_data(connection:&mut SqliteConnection,broker:&WorkerConnectionBroker) -> Result<Value,UiError> {

    let workers = worker_repository::list_workers_with_owner(connection,&WorkerScope::Admin).await.map_err(|_| UiError::Database)?;
    let now = Instant::now();
    let remote_owned = crate::repositories::gateway_ownership_repository::live_owners(connection)
        .await.map_err(|_| UiError::Database)?;
    let mut connected_ids = std::collections::HashSet::new();
    for entry in &workers {
        let worker = &entry.worker;
        let handle = broker.current_handle(&worker.id);
        let local = handle.is_some_and(|handle|
            broker.verify_current_identity(handle,worker,entry.owner_status.as_deref(),now).is_ok());
        if worker.enabled && (local || remote_owned.contains(&worker.id))
        {
            connected_ids.insert(worker.id.clone());
        }
    }
    let profiles = worker_repository::list_profiles(connection,&WorkerScope::Admin).await.map_err(|_| UiError::Database)?;
    let worker_ready = profiles.iter().any(|profile| profile.enabled && connected_ids.contains(&profile.worker_id));
    // The same persisted profiles React reads directly; reuse the rows already
    // loaded for readiness instead of querying them twice.
    let profile_items = profile_views(&profiles);
    let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Admin).await.map_err(|_| UiError::Database)?;
    let client_ready = clients.iter().any(|client| client.owner_user_id.is_none()
        && client.status=="active" && client.allowed_scopes.iter().any(|scope| scope=="mcp_worker.read"));
    let first_call = mcp_audit_repository::has_admin_runtime_call(connection).await.map_err(|_| UiError::Database)?;
    let data = json!({"ready":true,"workerReady":worker_ready,"clientReady":client_ready,"firstCall":first_call,
        "enabled":true,"baseUrl":"","profiles":profile_items});

    Ok(data)
}

/// admin_settings_data
///
/// @description Read-only settings snapshot projected into the baseline
/// `data.mcp` / `data.turnstile` camelCase contracts that the unchanged React
/// admin pages consume. Secrets are never returned: the Turnstile section
/// reports only secret presence, and the Telegram section reports only token
/// presence. The `section`, `telegram` and `runtime` shapes stay unchanged.
async fn admin_settings_data(connection:&mut SqliteConnection,path:&str) -> Result<Value,UiError> {

    // Self-defending: an unknown section is a not-found, not a silent
    // fall-through to the runtime snapshot.
    let section = match path {
        "/admin/settings" => "database",
        "/admin/settings/database" => "database",
        "/admin/settings/mcp" => "mcp",
        TELEGRAM_SETTINGS_SECTION => "telegram",
        "/admin/settings/turnstile" => "turnstile",
        "/admin/settings/runtime" => "runtime",
        _ => return Err(UiError::NotFound),
    };
    // The service owns the persisted settings contract, including the
    // documented defaults and numeric clamping. Reusing it keeps the browser
    // projection and the settings HTTP API on one source of truth.
    let snapshot = admin_settings_service::read_settings_snapshot(connection,section).await.map_err(|error| {
        match error {
            admin_settings_service::AdminSettingsError::UnknownSection => UiError::NotFound,
            _ => UiError::Database,
        }
    })?;
    let telegram = telegram_presence(connection).await?;
    let mcp = snapshot.mcp;
    let turnstile = snapshot.turnstile;
    let data = json!({
        "section":section,
        "mcp":{
            "enabled":mcp.enabled,
            "publicBaseUrl":mcp.public_base_url,
            "accessTokenTtlSeconds":mcp.access_token_ttl_seconds,
            "refreshTokenTtlSeconds":mcp.refresh_token_ttl_seconds,
            "authCodeTtlSeconds":mcp.auth_code_ttl_seconds,
            "rateLimitPerMinute":mcp.rate_limit_per_minute,
        },
        "telegram":telegram,
        "turnstile":{
            "enabled":turnstile.enabled,
            "active":turnstile.active,
            "siteKey":turnstile.site_key,
            "hasSecret":turnstile.has_secret,
            "passed":turnstile.passed,
            "failed":turnstile.failed,
            "lastCheckedAt":turnstile.last_checked_at,
            "lastResult":turnstile.last_result,
            "lastError":turnstile.last_error,
        },
        "runtime":{"version":env!("CARGO_PKG_VERSION"),"toolCount":crate::mcp_tools::IMPLEMENTED_TOOLS.len()},
    });

    Ok(data)
}

/// telegram_presence
///
/// @description Report Telegram configuration presence only. The stored token
/// is an encrypted envelope and is never decrypted or returned to the browser.
async fn telegram_presence(connection:&mut SqliteConnection) -> Result<Value,UiError> {

    let enabled = setting_flag(connection,"telegram.enabled",false).await?;
    let chat_id = settings_repository::get(connection,"telegram.chat_id").await.map_err(|_| UiError::Database)?;
    let token = settings_repository::get(connection,"telegram.bot_token").await.map_err(|_| UiError::Database)?;
    let data = json!({"enabled":enabled,"hasToken":token.is_some_and(|value| !value.is_empty()),
        "chatId":chat_id.unwrap_or_default()});

    Ok(data)
}

/// admin_audit_data
///
/// @description Match baseline filter names and pagination, never expose
/// request/response payloads through list views.
async fn admin_audit_data(connection:&mut SqliteConnection,view:&Url) -> Result<Value,UiError> {

    let mut filters = AuditFilters {query:String::new(),client_id:String::new(),tool_name:String::new(),result:String::new()};
    let mut page = 1_i64;
    // URLSearchParams.get uses the first occurrence in the baseline.
    let mut seen = std::collections::HashSet::new();
    for (key,value) in view.query_pairs() {
        if !seen.insert(key.to_string()) {
            continue;
        }
        match key.as_ref() {
            "q" => filters.query = bounded_filter(&value,160),
            "client_id" => filters.client_id = bounded_filter(&value,200),
            "tool_name" => filters.tool_name = bounded_filter(&value,160),
            "result" => {
                let upper = value.to_ascii_uppercase();
                if matches!(upper.as_str(),"SUCCESS"|"DENIED"|"ERROR") {
                    filters.result = upper;
                }
            }
            "page" => page = value.parse::<i64>().unwrap_or(1).clamp(1,100000),
            _ => {}
        }
    }
    let audit = mcp_audit_repository::list_admin_page(connection,&filters,page).await.map_err(|_| UiError::Database)?;
    let clients = mcp_oauth_repository::list_public_clients(connection,ClientListScope::Admin).await.map_err(|_| UiError::Database)?;
    let data = json!({"logs":audit.logs,"total":audit.total,"page":page,"perPage":20,
        "filters":filters,"clients":clients,"toolNames":audit.tool_names});

    Ok(data)
}

fn bounded_filter(value:&str,max_units:usize) -> String {

    let mut remaining = max_units;
    let mut output = String::new();
    for character in value.chars() {
        let units = character.len_utf16();
        if units>remaining {
            break;
        }
        remaining -= units;
        output.push(character);
    }

    output
}
