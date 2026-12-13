use std::sync::Arc;
use std::time::SystemTime;

use axum::{Json, Router, middleware};
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, SecondsFormat, Utc};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use tokio::sync::{Mutex, Semaphore};
use url::Url;
use zeroize::Zeroizing;

use crate::auth::{rate_limiter, session_security, user_login_service};
use crate::auth::memory_session_store::SessionPayload;
use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::oauth_consent_service::ConsentPolicy;
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::mcp_oauth_repository;
use crate::services::ui_state_service::{self,UiError};
use crate::services::admin_settings_service;

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const MAX_LOGIN_PASSWORD_BYTES: usize = 4096;
const MAX_LOGIN_USERNAME_BYTES: usize = 1024;
const SESSION_AGE_SECONDS: u64 = 24 * 60 * 60;
const MAX_AUTHORIZE_QUERY_BYTES: usize = 8192;
const AUTHORIZE_QUERY_PATH: &str = "/oauth/authorize";
const LOGIN_PATH: &str = "/login";
const CROSS_IDENTITY_MESSAGE: &str = "This OAuth client belongs to a different mcp_worker identity.";
// The client create/rotate routes leave the raw secret here for exactly one
// list render, matching the baseline `oauthOneTimeSecret` session key.
const ONE_TIME_SECRET_KEY: &str = "oauthOneTimeSecret";
// The Worker enrollment actions leave the one-time token here for exactly one
// workers page render, matching the baseline `workerEnrollment` session key.
const WORKER_ENROLLMENT_KEY: &str = "workerEnrollment";

/// OneTimeSecret
///
/// @description Minimal session projection of the pending client secret. Only
/// these two string fields are accepted; any other stored shape is discarded.
#[derive(Deserialize)]
struct OneTimeSecret {
    #[serde(rename = "clientId")]
    client_id: String,
    #[serde(rename = "clientSecret")]
    client_secret: String,
}

/// PendingEnrollment
///
/// @description Minimal session projection of the one-time Worker enrollment
/// handoff. Only a stored `{token, expires_at}` object is shown; any other
/// shape is consumed and reported as null.
#[derive(Deserialize)]
struct PendingEnrollment {
    token: String,
    expires_at: String,
}

struct BrowserContext {
    shared: Arc<FixtureConsentEndpoint>,
    login_slots: Semaphore,
    admin: Option<AdminIdentity>,
    worker: Option<Arc<crate::worker_controller::WorkerEndpoint>>,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(rename = "returnTo")]
    return_to: Option<String>,
    #[serde(rename="cf-turnstile-response")]
    response_token:Option<String>,
}

#[derive(Deserialize)]
struct LogoutForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// fixture_router
///
/// @description Register the database-user password flow only in the
/// explicit disposable in-memory test router. Turnstile/passkey and
/// production configuration must be integrated before default registration.
pub fn fixture_router(shared: Arc<FixtureConsentEndpoint>) -> Option<Router> {

    fixture_router_with_admin(shared, None)
}

/// fixture_router_with_admin
///
/// @description Enable an explicitly configured admin in a disposable router.
/// Never load environment credentials or register this router by default.
pub fn fixture_router_with_admin(
    shared: Arc<FixtureConsentEndpoint>,
    admin: Option<AdminIdentity>,
) -> Option<Router> {

    browser_router(shared,admin,None,None)
}

/// fixture_router_with_worker
///
/// @description Combine only explicitly isolated browser, MCP and Worker
/// routes over the exact same database. No default application wiring.
pub fn fixture_router_with_worker(
    shared:Arc<FixtureConsentEndpoint>,
    admin:Option<AdminIdentity>,
    worker:Arc<crate::worker_controller::WorkerEndpoint>,
) -> Option<Router> {

    gateway_router_with_worker(shared,admin,worker,None)
}

pub(crate) fn gateway_router_with_worker(
    shared:Arc<FixtureConsentEndpoint>,admin:Option<AdminIdentity>,
    worker:Arc<crate::worker_controller::WorkerEndpoint>,
    login_policy:Option<(u32,std::time::Duration)>,
) -> Option<Router> {

    if !Arc::ptr_eq(&shared.database,&worker.shared_database())
        || shared.resource!=format!("{}/mcp",shared.issuer)
    {
        return None;
    }

    let mcp = Arc::new(crate::mcp_controller::McpEndpoint::with_worker(worker.clone(),shared.issuer.clone()));
    let mcp_router = crate::mcp_controller::fixture_router(mcp)?;
    let oauth = combined_oauth_router(shared.clone())?;
    let browser = browser_router(shared,admin,Some(worker.clone()),login_policy)?;
    let router = browser.merge(mcp_router).merge(worker.router()).merge(oauth);

    Some(router)
}

const FIXTURE_ACCESS_TTL_SECONDS:i64 = 900;
const FIXTURE_REFRESH_TTL_SECONDS:i64 = 2592000;
const FIXTURE_OAUTH_RATE_PER_MINUTE:u32 = 120;

/// combined_oauth_router
///
/// @description Mount all implemented OAuth actions against the same
/// disposable database and session store. Explicit baseline defaults are
/// fixture policy only, not production runtime configuration.
fn combined_oauth_router(shared:Arc<FixtureConsentEndpoint>) -> Option<Router> {

    if !shared.database.accepts_gateway()
        || !(60..=3600).contains(&shared.code_ttl_seconds)
    {
        return None;
    }
    let registration_limit = Arc::new(Mutex::new(rate_limiter::RateLimiter::registration()));
    let token_limit = Arc::new(Mutex::new(rate_limiter::RateLimiter::oauth(FIXTURE_OAUTH_RATE_PER_MINUTE).ok()?));
    let revoke_limit = Arc::new(Mutex::new(rate_limiter::RateLimiter::oauth(FIXTURE_OAUTH_RATE_PER_MINUTE).ok()?));
    let token_context = Arc::new(crate::oauth_token_controller::FixtureTokenEndpoint {
        database:shared.database.clone(),resource:shared.resource.clone(),
        access_ttl_seconds:FIXTURE_ACCESS_TTL_SECONDS,refresh_ttl_seconds:FIXTURE_REFRESH_TTL_SECONDS,
    });
    let consent = Router::new()
        .route("/oauth/register",post(oauth_consent_controller::register).layer(middleware::from_fn_with_state(registration_limit,rate_limiter::enforce)))
        .with_state(shared.clone());
    let token = Router::new()
        .route("/oauth/token",post(crate::oauth_token_controller::token).layer(middleware::from_fn_with_state((token_limit,shared.database.clone()),rate_limiter::enforce_oauth)))
        .route("/oauth/revoke",post(crate::oauth_token_controller::revoke).layer(middleware::from_fn_with_state((revoke_limit,shared.database.clone()),rate_limiter::enforce_oauth)))
        .with_state(token_context);
    let router = consent.merge(token);

    Some(router)
}

fn browser_router(
    shared:Arc<FixtureConsentEndpoint>,
    admin:Option<AdminIdentity>,
    worker:Option<Arc<crate::worker_controller::WorkerEndpoint>>,
    login_policy:Option<(u32,std::time::Duration)>,
) -> Option<Router> {

    if !shared.database.accepts_gateway() {
        return None;
    }

    let combined = worker.is_some();
    let context = Arc::new(BrowserContext {
        shared,
        login_slots: Semaphore::new(1),
        admin,
        worker,
    });
    let login_limiter = match login_policy {
        Some((limit,window)) => rate_limiter::RateLimiter::configured_login(limit,window),
        None => rate_limiter::RateLimiter::login(),
    };
    let limiter = Arc::new(Mutex::new(login_limiter));

    let login_route = get(login_page).merge(
        post(login).layer(middleware::from_fn_with_state(limiter, rate_limiter::enforce)),
    );

    let mut router = Router::new()
        .route("/", get(root_redirect))
        .route("/login", login_route)
        .route("/logout", post(logout))
        .route("/api/ui/state",get(ui_state));
    if combined {
        let authorize_limit = Arc::new(Mutex::new(rate_limiter::RateLimiter::oauth(FIXTURE_OAUTH_RATE_PER_MINUTE).ok()?));
        let authorize_route = get(browser_authorize_query).merge(post(browser_authorize))
            .layer(middleware::from_fn_with_state((authorize_limit,context.shared.database.clone()),rate_limiter::enforce_oauth));
        router = router.route(AUTHORIZE_QUERY_PATH,authorize_route);
    }
    let router = router.with_state(context);

    Some(router)
}

/// root_redirect
///
/// @description Baseline `GET /` (app.ts 43) is an unconditional 302 to
/// `/admin`. The login route then forwards an anonymous browser onward, so the
/// redirect target stays identical to the baseline without leaking identity.
async fn root_redirect() -> Response {

    match redirect("/admin") {
        Ok(response) => response,
        Err(response) => response,
    }
}

async fn browser_authorize(State(context):State<Arc<BrowserContext>>,request:Request) -> Response {

    let legacy=crate::legacy_auth_html::requested(&context.shared.database,request.headers());
    let response = oauth_consent_controller::authorize_response(&context.shared,context.admin.as_ref(),request).await;
    if legacy {legacy_error_response(response).await} else {response}
}

/// browser_authorize_query
///
/// @description Baseline `GET /oauth/authorize` (mcpOAuthRoutes.ts 243-302).
/// Validate the query with the existing consent preview, then either redirect
/// an anonymous caller to `/login`, refuse a client owned by another identity
/// with a 403 JSON error, or return the consent projection. A safe redirect URI
/// receives the OAuth error as query parameters; an unsafe one gets a plain
/// error status. The executable renders legacy HTML for non-JSON callers;
/// the isolated fixture retains its JSON projection.
async fn browser_authorize_query(State(context):State<Arc<BrowserContext>>,request:Request) -> Response {

    let legacy=crate::legacy_auth_html::requested(&context.shared.database,request.headers());
    let mut response = match run_authorize_query(&context,request).await {
        Ok(response) => response,
        Err(response) if legacy => legacy_error_response(response).await,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::REFERRER_POLICY,HeaderValue::from_static("no-referrer"));

    response
}

async fn run_authorize_query(context:&BrowserContext,request:Request) -> Result<Response,Response> {

    let legacy=crate::legacy_auth_html::requested(&context.shared.database,request.headers());
    let query = request.uri().query().unwrap_or("");
    if query.len() > MAX_AUTHORIZE_QUERY_BYTES {
        return Err(failure(StatusCode::BAD_REQUEST,"Invalid authorization request"));
    }
    let fields = authorize_query_fields(query);
    let raw_client_id = fields.get("client_id").cloned().unwrap_or_default();
    let raw_redirect_uri = fields.get("redirect_uri").cloned().unwrap_or_default();
    let raw_state = fields.get("state").cloned().unwrap_or_default();
    let view = authorize_view(query)?;

    let issuer = current_public_base(context).await?;
    let resource = format!("{issuer}/mcp");
    let policy = ConsentPolicy {resource:&resource,issuer:&issuer,code_ttl_seconds:context.shared.code_ttl_seconds};

    // Resolve the signed session once; every later step works from this exact
    // snapshot so a concurrent logout cannot swap identity mid-request.
    let cookie = oauth_consent_controller::signed_session_cookie(request.headers());
    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let signed_session_id = cookie.as_deref().and_then(|value| context.shared.signer.verify(value).ok());
    // A valid signature proves only that this id was issued; it does not prove
    // the server-side entry still exists. Read the live entry and never treat
    // an absent or expired id as a session: `MemorySessionStore::set` would
    // recreate a destroyed entry, exactly the resurrection class already fixed
    // in the flash paths. `live_session_id` stays None for a destroyed,
    // expired or unsigned cookie, so no write below can bring one back.
    let live_payload = signed_session_id
        .and_then(|id| sessions.get(id, now_ms));
    let live_session_id = match (&signed_session_id, &live_payload) {
        (Some(_), Some(_)) => signed_session_id,
        _ => None,
    };
    let mut new_cookie=None;
    let payload = if legacy && live_payload.is_none() {
        let anonymous=session_security::establish_anonymous_session(&mut sessions,now_ms).map_err(|_|unavailable())?;
        let mut payload=sessions.get(&anonymous.id,now_ms).ok_or_else(unavailable)?;
        payload.insert("returnTo".into(),serde_json::json!(format!("{AUTHORIZE_QUERY_PATH}?{query}")));
        sessions.set(&anonymous.id,&payload,now_ms,None).map_err(|_|unavailable())?;
        new_cookie=Some(session_cookie(context,&anonymous.id)?);
        payload
    } else {
        live_payload.unwrap_or_default()
    };
    // Preserve the baseline `session.returnTo` hint only for a session that
    // actually exists and is still anonymous. A destroyed session is left
    // destroyed: no write is attempted, so the absent entry is not recreated.
    if live_session_id.is_some() && !payload.contains_key("userId") {
        let mut return_to_payload = payload.clone();
        return_to_payload.insert(
            "returnTo".into(),
            serde_json::Value::String(format!("{AUTHORIZE_QUERY_PATH}?{query}")),
        );
        if let Some(id) = live_session_id {
            let _ = sessions.set(id, &return_to_payload, now_ms, None);
        }
    }
    drop(sessions);
    let csrf_token = payload.get("csrfToken").and_then(|value| value.as_str())
        .unwrap_or("").to_owned();

    let page = match &context.worker {
        Some(worker) => worker.read_browser_page(&payload,context.admin.as_ref(),&view,&policy,context.shared.application_key.as_deref().map(String::as_str)).await,
        None => {
            let connection = context.shared.database.connection().ok_or_else(unavailable)?;
            let mut connection = connection.lock().await;
            crate::services::ui_state_service::read_page(&mut connection,None,&payload,context.admin.as_ref(),&view,&policy,context.shared.application_key.as_deref().map(String::as_str)).await
        }
    };
    let page = match page {
        Ok(page) => page,
        Err(error) => {
            let response = authorize_ui_error(context,error,&raw_client_id,&raw_redirect_uri,&raw_state).await;
            return Err(response);
        }
    };

    // `read_page` reports an anonymous caller through the identity slot and a
    // `ConsentLoginRequired` data error. The baseline redirects to `/login`
    // before any authorization work, so do the same here instead of returning
    // the preview gate error.
    if page.identity.is_none() {
        let mut response = redirect(LOGIN_PATH)?;
        if let Some(cookie)=new_cookie {response.headers_mut().insert(header::SET_COOKIE,cookie);}
        return Ok(response);
    }

    let data = match page.data {
        Ok(data) => data,
        Err(error) => {
            let response = authorize_ui_error(context,error,&raw_client_id,&raw_redirect_uri,&raw_state).await;
            return Err(response);
        }
    };
    let consent = data.get("consent").cloned().unwrap_or(serde_json::Value::Null);
    let body = serde_json::json!({
        "client":{
            "client_id":consent.get("client_id").cloned().unwrap_or(serde_json::Value::Null),
            "display_name":consent.get("clientName").cloned().unwrap_or(serde_json::Value::Null),
        },
        "redirectUri":consent.get("redirectUri").cloned().unwrap_or(serde_json::Value::Null),
        "resource":consent.get("resource").cloned().unwrap_or(serde_json::Value::Null),
        "scopes":consent.get("scopes").cloned().unwrap_or(serde_json::Value::Null),
        "state":consent.get("state").cloned().unwrap_or(serde_json::Value::Null),
        "codeChallenge":consent.get("code_challenge").cloned().unwrap_or(serde_json::Value::Null),
        "codeChallengeMethod":consent.get("code_challenge_method").cloned().unwrap_or(serde_json::Value::Null),
        "csrfToken":csrf_token,
    });
    let response=if legacy {
        axum::response::Html(crate::legacy_auth_html::consent(&body)).into_response()
    } else {
        Json(body).into_response()
    };

    Ok(response)
}

/// authorize_ui_error
///
/// @description Map a UI consent error onto the baseline GET behaviour: an
/// anonymous browser is redirected to `/login`, a cross-identity/forbidden
/// client is a 403 JSON error, and every other validation failure is sent back
/// to the redirect URI as OAuth query parameters when that URI is allowlisted.
/// A URI that is not allowlisted never receives the error, so it cannot be
/// turned into an open redirect. HTML bodies become JSON projections here.
async fn authorize_ui_error(
    context:&BrowserContext,
    error:UiError,
    raw_client_id:&str,
    raw_redirect_uri:&str,
    raw_state:&str,
) -> Response {

    match error {
        UiError::ConsentLoginRequired | UiError::LoginRequired => {
            match redirect(LOGIN_PATH) {
                Ok(response) => response,
                Err(response) => response,
            }
        }
        UiError::Consent(consent_error) => {
            let (status,code) = oauth_consent_controller::consent_error_status(consent_error);
            if status == StatusCode::FORBIDDEN {
                // Baseline renders the "different identity" 403 HTML page; the
                // port returns the same status with a JSON body.
                let response = failure(StatusCode::FORBIDDEN,CROSS_IDENTITY_MESSAGE);
                return response;
            }
            authorize_error_redirect(
                context,raw_client_id,raw_redirect_uri,raw_state,status,code,
            ).await
        }
        UiError::InvalidConsentQuery => {
            authorize_error_redirect(
                context,raw_client_id,raw_redirect_uri,raw_state,StatusCode::BAD_REQUEST,"invalid_request",
            ).await
        }
        UiError::ChallengeUnavailable => {
            failure(StatusCode::SERVICE_UNAVAILABLE,"TURNSTILE_UNAVAILABLE")
        }
        UiError::Database => {
            failure(StatusCode::SERVICE_UNAVAILABLE,"DATABASE_UNAVAILABLE")
        }
        UiError::UnsupportedView => {
            failure(StatusCode::SERVICE_UNAVAILABLE,"UI_VIEW_UNAVAILABLE")
        }
        UiError::NotFound => {
            failure(StatusCode::NOT_FOUND,"NOT_FOUND")
        }
    }
}

/// authorize_error_redirect
///
/// @description Reproduce the baseline safe error redirect: only an active
/// client that registered this exact redirect URI receives `error`,
/// `error_description`, `state` and `iss`. Otherwise the original error status
/// is returned. Registration already enforces redirect safety, so membership in
/// the stored allowlist is the safe-redirect test here.
async fn authorize_error_redirect(
    context:&BrowserContext,
    raw_client_id:&str,
    raw_redirect_uri:&str,
    raw_state:&str,
    status:StatusCode,
    code:&'static str,
) -> Response {

    let Ok(issuer) = current_public_base(context).await else { return unavailable(); };
    if !raw_client_id.is_empty() && error_redirect_allowed(context,raw_client_id,raw_redirect_uri).await
        && let Ok(mut target) = Url::parse(raw_redirect_uri) {
            let existing: Vec<(String,String)> = target.query_pairs().into_owned()
                .filter(|(key,_)| !matches!(key.as_str(),"error"|"error_description"|"state"|"iss"))
                .collect();
            target.set_query(None);
            {
                let mut pairs = target.query_pairs_mut();
                pairs.extend_pairs(existing);
                pairs.append_pair("error",code);
                pairs.append_pair("error_description",authorize_error_description(code));
                if !raw_state.is_empty() {
                    pairs.append_pair("state",raw_state);
                }
                pairs.append_pair("iss",&issuer);
            }
            let location = HeaderValue::from_str(target.as_str());
            if let Ok(location) = location {
                let mut response = StatusCode::FOUND.into_response();
                response.headers_mut().insert(header::LOCATION,location);
                return response;
            }
        }
    failure(status,code)
}

async fn error_redirect_allowed(context:&BrowserContext,client_id:&str,redirect_uri:&str) -> bool {

    if redirect_uri.is_empty() {
        return false;
    }
    let Some(connection) = context.shared.database.connection() else {
        return false;
    };
    let mut connection = connection.lock().await;
    let client = match mcp_oauth_repository::find_client_by_client_id(&mut connection,client_id).await {
        Ok(client) => client,
        Err(_) => return false,
    };
    match client {
        Some(client) => client.status == "active"
            && client.redirect_uris.iter().any(|registered| registered == redirect_uri),
        None => false,
    }
}

fn authorize_error_description(code:&'static str) -> &'static str {

    (match code {
        "invalid_client" => "Unknown OAuth client.",
        "unauthorized_client" => "Client is disabled or revoked.",
        "invalid_redirect_uri" => "redirect_uri is unsafe or not allowlisted.",
        "invalid_scope" => "None of the requested scopes are permitted for this client.",
        "unsupported_response_type" => "response_type must be 'code'.",
        "invalid_target" => "The requested resource does not match the canonical resource.",
        "access_denied" => "The client is not authorized for this identity.",
        _ => "Invalid authorization request.",
    }) as _
}

fn authorize_query_fields(query:&str) -> std::collections::HashMap<String,String> {

    let mut fields = std::collections::HashMap::new();
    for (key,value) in url::form_urlencoded::parse(query.as_bytes()) {
        // Express `req.query` and the existing UI projection keep the first
        // occurrence of a repeated parameter.
        fields.entry(key.into_owned()).or_insert_with(|| value.into_owned());
    }

    fields
}

fn authorize_view(query:&str) -> Result<Url,Response> {

    let base = Url::parse("https://example.invalid").map_err(|_| unavailable())?;
    let mut view = base.join(AUTHORIZE_QUERY_PATH)
        .map_err(|_| failure(StatusCode::BAD_REQUEST,"Invalid authorization request"))?;
    view.set_query(Some(query));

    Ok(view)
}

async fn ui_state(State(context):State<Arc<BrowserContext>>,request:Request) -> Response {

    let mut response = match read_ui_state(&context,request.headers(),request.uri().query(),request.extensions().get::<crate::personal_worker_distribution::InstallerStatus>()).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store, private"));
    response.headers_mut().insert(header::VARY,HeaderValue::from_static("Cookie"));

    response
}

/// legacy_page
///
/// @description Reuse the same identity-checked projection and one-time
/// handoff as React for an explicitly selected legacy document.
pub(crate) async fn legacy_page(shared:Arc<FixtureConsentEndpoint>,admin:AdminIdentity,worker:Arc<crate::worker_controller::WorkerEndpoint>,
    headers:&HeaderMap,path_and_query:&str)->Response {

    let context=BrowserContext {shared,admin:Some(admin),worker:Some(worker),login_slots:Semaphore::new(1)};
    let query=url::form_urlencoded::Serializer::new(String::new()).append_pair("view",path_and_query).finish();
    let response=match read_ui_state(&context,headers,Some(&query),None).await {
        Ok(response)=>response,
        Err(response)=>return legacy_error_response(response).await,
    };
    let (mut parts,body)=response.into_parts();
    let Ok(bytes)=to_bytes(body,8*1024*1024).await else {return unavailable();};
    let Ok(page)=serde_json::from_slice::<serde_json::Value>(&bytes) else {return unavailable();};
    let path=path_and_query.split('?').next().unwrap_or(path_and_query);
    let html=crate::legacy_auth_html::account_page(path,&page);
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(header::CONTENT_TYPE,HeaderValue::from_static("text/html; charset=utf-8"));
    parts.headers.insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    parts.headers.insert(header::VARY,HeaderValue::from_static("Cookie"));
    Response::from_parts(parts,axum::body::Body::from(html))
}

async fn current_public_base(context:&BrowserContext) -> Result<String,Response> {

    if !matches!(context.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
        return Ok(context.shared.issuer.clone());
    }
    let database = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = database.lock().await;
    let base = admin_settings_service::runtime_public_base(&mut connection,&context.shared.issuer).await
        .map_err(|_| unavailable())?;

    Ok(base)
}

async fn read_ui_state(context:&BrowserContext,headers:&HeaderMap,query:Option<&str>,personal_installer:Option<&crate::personal_worker_distribution::InstallerStatus>) -> Result<Response,Response> {

    let view = ui_view_path(query)?;
    let path = view.path();
    let issuer = current_public_base(context).await?;
    let resource = format!("{issuer}/mcp");
    let policy = ConsentPolicy {resource:&resource,issuer:&issuer,code_ttl_seconds:context.shared.code_ttl_seconds};
    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let cookie = oauth_consent_controller::signed_session_cookie(headers);
    let session_id = cookie.as_deref().and_then(|value| context.shared.signer.verify(value).ok());
    let live_payload = session_id.and_then(|id| sessions.get(id,now_ms));
    let had_live_session = live_payload.is_some();
    let mut payload = live_payload.unwrap_or_default();
    // Read envelope policy before the authoritative page and identity snapshot.
    let registration_enabled = read_registration_policy(context).await;
    let page = match &context.worker {
        Some(worker) => worker.read_browser_page(&payload,context.admin.as_ref(),&view,&policy,context.shared.application_key.as_deref().map(String::as_str)).await.map_err(ui_error)?,
        None => {
            let connection = context.shared.database.connection().ok_or_else(unavailable)?;
            let mut connection = connection.lock().await;
            ui_state_service::read_page(&mut connection,None,&payload,context.admin.as_ref(),&view,&policy,context.shared.application_key.as_deref().map(String::as_str)).await.map_err(ui_error)?
        }
    };
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    if had_live_session && session_id.is_some_and(|id| sessions.get(id, now_ms).is_none()) {
        return Err(forbidden());
    }
    let identity = page.identity;
    let stale_identity = identity.is_none() && (payload.contains_key("userId") || payload.contains_key("authSource"));
    if stale_identity {
        if let Some(id) = session_id {
            sessions.destroy(id);
        }
        payload.clear();
    }
    let mut data = page.data.map_err(ui_error)?;
    if matches!(path,"/admin/workers"|"/account/workers") && identity.is_some()
        && let Some(status)=personal_installer {
            let database=context.shared.database.connection().ok_or_else(unavailable)?;
            let mut connection=database.lock().await;
            if matches!(crate::services::worker_enrollment_http_service::personal_enrollment_enabled(&mut connection).await,Ok(true)) {
                if let Some(personal)=&status.personal { data["personalDistribution"]=personal.clone(); }
                if let Some(rust)=&status.rust { data["rustDistribution"]=rust.clone(); }
            }
        }
    let turnstile = page.turnstile;

    let csrf = payload.get("csrfToken").and_then(|value| value.as_str())
        .filter(|value| value.len()==48 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let mut new_cookie = None;
    let csrf_token = match csrf {
        Some(token) => token.to_owned(),
        None if identity.is_some() => return Err(forbidden()),
        None => {
            let anonymous = session_security::establish_anonymous_session(&mut sessions,now_ms).map_err(|_| unavailable())?;
            if let Some(previous_id) = session_id {
                sessions.destroy(previous_id);
            }
            new_cookie = Some(session_cookie(context,&anonymous.id)?);
            anonymous.csrf_token
        }
    };

    let role = identity.as_ref().map(|identity| identity.role.as_str());
    let mut body = serde_json::json!({
        "role":role,"csrfToken":csrf_token,"identity":identity,
        "registrationEnabled":registration_enabled,"turnstile":turnstile,
        "endpoint":resource,"storage":{"state":context.shared.database.status_state(),"operational":true},
        "runtime":crate::services::runtime_info_service::browser_runtime(if context.worker.is_some() {crate::mcp_tools::IMPLEMENTED_TOOLS.len()} else {0},context.shared.database.is_production()),
        "data":data,"fixtureOnly":!context.shared.database.is_production(),
    });
    // The client create/rotate routes store the raw secret in this session for
    // exactly one list render. Read it from the payload snapshot already held
    // under the session lock, so no new await and no extra lock is introduced,
    // and only for the identity-authorized client-list view. Every other view
    // leaves the key untouched so another view cannot consume it.
    let client_list_view = matches!(path,"/admin/clients"|"/account/clients");
    let authenticated = identity.is_some();
    let mut secret_consumed = false;
    if client_list_view {
        body["secret"] = serde_json::Value::Null;
    }
    if client_list_view && authenticated && session_id.is_some() {
        // Consume the pending secret from the payload already held under the
        // session lock; no new lock or await. The removal is unconditional so a
        // malformed value is dropped, and only a well-formed object is shown.
        let stored = payload.remove(ONE_TIME_SECRET_KEY);
        let mut pending_secret = serde_json::Value::Null;
        if let Some(stored) = stored && let Ok(secret) = serde_json::from_value::<OneTimeSecret>(stored) {
            pending_secret = serde_json::json!({
                "clientId":secret.client_id,
                "clientSecret":secret.client_secret,
            });
        }
        body["secret"] = pending_secret;
        secret_consumed = true;
    }
    // The workers page shows a one-time enrollment token left by a prior form
    // submit. Consume it once from the payload already held under the session
    // lock for the identity-authorized workers view, and drop it otherwise.
    let worker_view = matches!(path,"/admin/workers"|"/account/workers");
    let mut enrollment_consumed = false;
    if worker_view {
        body["enrollment"] = serde_json::Value::Null;
    }
    if worker_view && authenticated && session_id.is_some() {
        // The removal is unconditional so a malformed value is dropped; only a
        // well-formed object with both fields is projected to the browser.
        let stored = payload.remove(WORKER_ENROLLMENT_KEY);
        let mut pending_enrollment = serde_json::Value::Null;
        if let Some(stored) = stored {
            enrollment_consumed = true;
            if let Ok(enrollment) = serde_json::from_value::<PendingEnrollment>(stored) {
                pending_enrollment = serde_json::json!({
                    "token":enrollment.token,
                    "expires_at":enrollment.expires_at,
                });
            }
        }
        body["enrollment"] = pending_enrollment;
    }
    if authenticated && (path.starts_with("/admin/") || path=="/account" || path.starts_with("/account/")) {
        let success = payload.remove("flashSuccess");
        let error = payload.remove("flashError");
        body["flash"] = serde_json::json!({
            "success":success.as_ref().and_then(|value| value.as_str()).unwrap_or(""),
            "error":error.as_ref().and_then(|value| value.as_str()).unwrap_or(""),
        });
        // Persist the consumed flash, secret and enrollment together, but only
        // into a session that is still live. A session destroyed between the
        // read and this write is never resurrected and a no-op write is skipped.
        let flash_changed = success.is_some() || error.is_some();
        let session_still_live = session_id.is_some_and(|id| sessions.get(id,now_ms).is_some());
        if (flash_changed || secret_consumed || enrollment_consumed) && session_still_live && let Some(id) = session_id {
            sessions.set(id,&payload,now_ms,None).map_err(|_| unavailable())?;
        }
    }
    let mut response = Json(body).into_response();
    if let Some(cookie) = new_cookie {
        response.headers_mut().insert(header::SET_COOKIE,cookie);
    }

    Ok(response)
}

/// read_registration_policy
///
/// @description Report the persisted `registration.enabled` policy used by
/// the public registration page, matching the baseline envelope. A missing
/// setting defaults to open inside the service. An unavailable database or a
/// failed read is reported as closed so the browser never offers a form the
/// write path would refuse.
async fn read_registration_policy(context:&BrowserContext) -> bool {

    let Some(connection) = context.shared.database.connection() else {
        return false;
    };
    let mut connection = connection.lock().await;
    // A database error must continue to close public registration.
    crate::services::registration_service::registration_open(&mut connection).await.unwrap_or_default()
}

fn ui_view_path(query:Option<&str>) -> Result<Url,Response> {
    let query = query.unwrap_or("");
    if query.len()>8192 {
        return Err(failure(StatusCode::BAD_REQUEST,"Invalid UI view"));
    }
    let mut view = None;
    for (key,value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key=="view" {
            if view.is_some() {
                return Err(failure(StatusCode::BAD_REQUEST,"Invalid UI view"));
            }
            view = Some(value.into_owned());
        }
    }
    let view = view.as_deref().unwrap_or("/");
    if !view.starts_with('/') || view.starts_with("//") || view.contains('\\') || view.chars().any(char::is_control) {
        return Err(failure(StatusCode::BAD_REQUEST,"Invalid UI view"));
    }
    let base = Url::parse("https://example.invalid").map_err(|_| unavailable())?;
    let target = base.join(view).map_err(|_| failure(StatusCode::BAD_REQUEST,"Invalid UI view"))?;
    if target.origin()!=base.origin() {
        return Err(failure(StatusCode::BAD_REQUEST,"Invalid UI view"));
    }
    Ok(target)
}

fn ui_error(error:UiError) -> Response {

    let (status,code,message) = match error {
        UiError::LoginRequired => (StatusCode::UNAUTHORIZED,"LOGIN_REQUIRED","Sign in with the required account to continue."),
        UiError::ConsentLoginRequired => (StatusCode::UNAUTHORIZED,"LOGIN_REQUIRED","Sign in to authorize this OAuth client."),
        UiError::UnsupportedView => (StatusCode::SERVICE_UNAVAILABLE,"UI_VIEW_UNAVAILABLE","This fixture view is not implemented."),
        UiError::NotFound => (StatusCode::NOT_FOUND,"NOT_FOUND","Unknown settings section."),
        UiError::ChallengeUnavailable => (StatusCode::SERVICE_UNAVAILABLE,"TURNSTILE_UNAVAILABLE","Browser challenge integration unavailable."),
        UiError::InvalidConsentQuery => (StatusCode::BAD_REQUEST,"invalid_request","Invalid authorization request."),
        UiError::Consent(error) => {
            let (status,code) = oauth_consent_controller::consent_error_status(error);
            (status,code,"Invalid or unauthorized consent request.")
        }
        UiError::Database => (StatusCode::SERVICE_UNAVAILABLE,"DATABASE_UNAVAILABLE","Database unavailable"),
    };
    (status,Json(serde_json::json!({"error":message,"code":code}))).into_response()
}

async fn login_page(
    State(context): State<Arc<BrowserContext>>,
    request: Request,
) -> Response {

    let mut response = match prepare_login(&context, request.headers(), request.uri().query()).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn login(
    State(context): State<Arc<BrowserContext>>,
    request: Request,
) -> Response {

    let legacy=crate::legacy_auth_html::requested(&context.shared.database,request.headers());
    let mut response = match authenticate(&context, request).await {
        Ok(response) => response,
        Err(response) if legacy => legacy_error_response(response).await,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn logout(
    State(context): State<Arc<BrowserContext>>,
    request: Request,
) -> Response {

    let mut response = match destroy_session(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn prepare_login(
    context: &BrowserContext,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Response, Response> {

    let legacy=crate::legacy_auth_html::requested(&context.shared.database,headers);
    let mut sessions = context.shared.sessions.lock().await;
    let challenge={
        let connection = context.shared.database.connection().ok_or_else(unavailable)?;
        let mut connection = connection.lock().await;
        let issuer = if matches!(context.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
            admin_settings_service::runtime_public_base(&mut connection,&context.shared.issuer).await.map_err(|_| unavailable())?
        } else { context.shared.issuer.clone() };
        ui_state_service::public_challenge(&mut connection,context.shared.application_key.as_deref().map(String::as_str),&issuer).await.map_err(ui_error)?
    };
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let cookie = oauth_consent_controller::signed_session_cookie(headers);

    let session_id = cookie.as_deref().and_then(|value| context.shared.signer.verify(value).ok());

    let mut saved_return_to=None;
    if let Some(session_id) = session_id
        && let Some(payload) = sessions.get(session_id, now_ms)
    {
        if context.admin.as_ref().is_some_and(|admin| admin.session_is_current(&payload)) {
            let destination=if legacy {role_destination(payload.get("returnTo").and_then(serde_json::Value::as_str),true)} else {"/admin".to_owned()};
            let response = redirect(&destination)?;
            return Ok(response);
        }

        let database_session = payload.get("authSource").and_then(|value| value.as_str()) == Some("database")
            && !crate::auth::memory_session_store::unverified_passkey(&payload);

        if database_session
            && let (Some(user_id), Some(role), Some(version)) = (
                payload.get("userId").and_then(|value| value.as_str()),
                payload.get("role").and_then(|value| value.as_str()),
                payload.get("sessionVersion").and_then(|value| value.as_i64()),
            )
        {
            let connection = context.shared.database.connection().ok_or_else(unavailable)?;
            let mut connection = connection.lock().await;
            let identity = user_login_service::current_user(&mut connection, user_id, role, version)
                .await.map_err(|_| unavailable())?;

            if identity.is_some() {
                let destination = payload.get("returnTo").and_then(|value| value.as_str());
                let response = redirect(&user_destination(destination))?;
                return Ok(response);
            }
        }

        if legacy && !payload.contains_key("userId") {
            saved_return_to=payload.get("returnTo").and_then(serde_json::Value::as_str).map(str::to_owned);
        }
        // Do not retain stale identities or private payload in a new login session.
        sessions.destroy(session_id);
    }

    let anonymous = session_security::establish_anonymous_session(&mut sessions, now_ms)
        .map_err(|_| unavailable())?;
    let return_to = query.and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "returnTo")
            .map(|(_, value)| value.into_owned())
    }).or(saved_return_to);
    let destination = user_destination(return_to.as_deref());

    let mut payload = sessions.get(&anonymous.id, now_ms).ok_or_else(unavailable)?;
    let saved_destination = return_to.unwrap_or_else(|| "/".to_owned());
    payload.insert("returnTo".into(), serde_json::Value::String(saved_destination.clone()));
    sessions.set(&anonymous.id, &payload, now_ms, None).map_err(|_| unavailable())?;

    // JSON representation for the test harness; the existing login HTML and
    // Turnstile challenge rendering are not replaced by this endpoint.
    let mut response=if legacy {
        axum::response::Html(crate::legacy_auth_html::login(&anonymous.csrf_token,&saved_destination,&challenge,"")).into_response()
    } else {
        Json(serde_json::json!({"csrfToken":anonymous.csrf_token,"returnTo":destination})).into_response()
    };
    response.headers_mut().insert(header::SET_COOKIE, session_cookie(context, &anonymous.id)?);

    Ok(response)
}

async fn authenticate(context: &BrowserContext, request: Request) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let cookie = oauth_consent_controller::signed_session_cookie(&parts.headers)
        .ok_or_else(forbidden)?;
    let session_id = context.shared.signer.verify(&cookie).map_err(|_| forbidden())?;

    if media_type(&parts.headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::BAD_REQUEST, "Invalid login request"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid login request"))?;
    let form: LoginForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid login request"))?;
    let password = Zeroizing::new(form.password);

    if form.username.is_empty() || password.is_empty()
        || form.username.len() > MAX_LOGIN_USERNAME_BYTES || password.len() > MAX_LOGIN_PASSWORD_BYTES
    {
        return Err(failure(StatusCode::UNAUTHORIZED, "Invalid username or password"));
    }

    // Refuse excess concurrent password work rather than queue unlimited
    // bcrypt jobs. Preserve sessions-then-database lock order with consent.
    let _slot = context.login_slots.try_acquire().map_err(|_| {
        failure(StatusCode::TOO_MANY_REQUESTS, "Too many login requests")
    })?;
    let mut sessions = context.shared.sessions.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let payload = sessions.get(session_id, now.timestamp_millis()).ok_or_else(forbidden)?;

    check_csrf(&payload, form.csrf.as_deref(), &parts.headers)?;

    let saved_destination = payload.get("returnTo").and_then(|value| value.as_str());
    let requested_destination = form.return_to.as_deref().filter(|value|!value.is_empty()).or(saved_destination);

    // Baseline checks the configured admin before database users. The
    // fixture admin is opt-in; neither branch trusts a submitted role.
    let database = context.shared.database.connection().ok_or_else(unavailable)?;
    let mut connection = database.lock().await;
    if let Some(key) = context.shared.application_key.as_deref() {
        let challenge = admin_settings_service::browser_challenge(&mut connection).await
            .map_err(|_| ui_error(UiError::ChallengeUnavailable))?;
        if let Some(challenge) = challenge {
            let issuer = admin_settings_service::runtime_public_base(&mut connection,&context.shared.issuer).await
                .map_err(|_| ui_error(UiError::ChallengeUnavailable))?;
            let verifier = challenge.verifier(key,&issuer).map_err(|_| ui_error(UiError::ChallengeUnavailable))?;
            let token = Zeroizing::new(form.response_token.unwrap_or_default());
            drop(connection);
            drop(sessions);
            let success = verifier.verify(&token,crate::auth::turnstile_service::Purpose::Login).await.is_ok();
            sessions = context.shared.sessions.lock().await;
            let now = DateTime::<Utc>::from(SystemTime::now());
            if sessions.get(session_id,now.timestamp_millis()).as_ref()!=Some(&payload) {
                return Err(forbidden());
            }
            connection = database.lock().await;
            let current = admin_settings_service::browser_challenge(&mut connection).await
                .map_err(|_| ui_error(UiError::ChallengeUnavailable))?;
            let current_issuer = admin_settings_service::runtime_public_base(&mut connection,&context.shared.issuer).await
                .map_err(|_| ui_error(UiError::ChallengeUnavailable))?;
            if current.as_ref()!=Some(&challenge) || current_issuer!=issuer {
                return Err(forbidden());
            }
            admin_settings_service::record_turnstile_attempt(&mut connection,success,None,now).await
                .map_err(|_| unavailable())?;
            if !success {
                return Err(failure(StatusCode::FORBIDDEN,"Cloudflare Turnstile verification failed. Please retry."));
            }
        }
    } else {
        ui_state_service::ensure_challenge_available(&mut connection).await.map_err(ui_error)?;
    }
    let now = DateTime::<Utc>::from(SystemTime::now());
    if sessions.get(session_id, now.timestamp_millis()).is_none() {
        return Err(forbidden());
    }
    let verified_admin = context.admin.as_ref()
        .and_then(|admin| admin.authenticate(&form.username, &password));

    let (fresh_id, destination) = if let Some(admin) = verified_admin {
        let completed_at = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        if sessions.get(session_id, completed_at).is_none() {
            return Err(forbidden());
        }
        let fresh_id = session_security::establish_admin_session(
            &mut sessions, Some(session_id), &admin, completed_at,
        ).map_err(|_| unavailable())?;
        let destination = role_destination(requested_destination, true);

        (fresh_id, destination)
    } else {
        let timestamp = now.to_rfc3339_opts(SecondsFormat::Millis, true);

        let user = user_login_service::authenticate_user(
            &mut connection, &form.username, &password, &timestamp,
        ).await.map_err(|_| unavailable())?
            .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "Invalid username or password"))?;

        let completed_at = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        if sessions.get(session_id, completed_at).is_none() {
            return Err(forbidden());
        }

        let fresh_id = session_security::establish_user_session(
            &mut sessions, Some(session_id), &user, completed_at,
        ).map_err(|_| unavailable())?;
        let destination = role_destination(requested_destination, false);

        (fresh_id, destination)
    };

    let wants_json = parts.headers.get(header::ACCEPT).and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"));
    let mut response = if wants_json {
        Json(serde_json::json!({"redirectTo": destination})).into_response()
    } else {
        redirect(&destination)?
    };

    response.headers_mut().insert(header::SET_COOKIE, session_cookie(context, &fresh_id)?);

    Ok(response)
}

async fn destroy_session(context: &BrowserContext, request: Request) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();
    let cookie = oauth_consent_controller::signed_session_cookie(&parts.headers)
        .ok_or_else(forbidden)?;
    let session_id = context.shared.signer.verify(&cookie).map_err(|_| forbidden())?;

    if media_type(&parts.headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::BAD_REQUEST, "Invalid logout request"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid logout request"))?;
    let form: LogoutForm = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "Invalid logout request"))?;
    let mut sessions = context.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let payload = sessions.get(session_id, now_ms).ok_or_else(forbidden)?;

    check_csrf(&payload, form.csrf.as_deref(), &parts.headers)?;
    sessions.destroy(session_id);

    let mut response = redirect("/login")?;
    response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static(
        "mcp_worker.sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
    ));

    Ok(response)
}

fn check_csrf(
    payload: &SessionPayload,
    body_token: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), Response> {

    let stored = payload.get("csrfToken").and_then(|value| value.as_str());
    let header_token = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());

    if !session_security::verify_csrf(stored, body_token, header_token) {
        return Err(forbidden());
    }

    Ok(())
}

fn session_cookie(context: &BrowserContext, session_id: &str) -> Result<HeaderValue, Response> {

    let signed = context.shared.signer.sign(session_id).map_err(|_| unavailable())?;
    let encoded = utf8_percent_encode(&signed, NON_ALPHANUMERIC);
    let value = format!("mcp_worker.sid={encoded}; Path=/; Max-Age={SESSION_AGE_SECONDS}; HttpOnly; Secure; SameSite=Lax");
    let header = HeaderValue::from_str(&value).map_err(|_| unavailable())?;

    Ok(header)
}

fn user_destination(requested: Option<&str>) -> String {

    role_destination(requested, false)
}

pub(crate) fn role_destination(requested: Option<&str>, is_admin: bool) -> String {

    let requested = requested.unwrap_or("/");
    let allowed_root = if is_admin { "/admin" } else { "/account" };
    let default = allowed_root.to_owned();

    if !requested.starts_with('/') || requested.starts_with("//") || requested.contains('\\')
        || requested.chars().any(|character| character.is_control())
    {
        return default;
    }

    let Ok(base) = Url::parse("https://example.invalid") else {
        return default;
    };
    let Ok(target) = base.join(requested) else {
        return default;
    };

    if target.origin() != base.origin() {
        return default;
    }

    let path = target.path();

    let nested_root = format!("{allowed_root}/");
    if path != "/oauth/authorize" && path != allowed_root && !path.starts_with(&nested_root) {
        return default;
    }

    let mut destination = path.to_owned();
    if let Some(query) = target.query() {
        destination.push('?');
        destination.push_str(query);
    }

    destination
}

fn media_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}

fn redirect(destination: &str) -> Result<Response, Response> {

    let location = HeaderValue::from_str(destination).map_err(|_| unavailable())?;
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(header::LOCATION, location);

    Ok(response)
}

/// legacy_error_response
///
/// @description Preserve status and headers; only render existing sanitized
/// error messages, never provider details or submitted secrets.
async fn legacy_error_response(response:Response)->Response {

    if !response.status().is_client_error() && !response.status().is_server_error() {return response;}
    let (mut parts,body)=response.into_parts();
    let bytes=to_bytes(body,FORM_LIMIT_BYTES).await.unwrap_or_default();
    let parsed:serde_json::Value=serde_json::from_slice(&bytes).unwrap_or_default();
    let message=parsed["error"].as_str().unwrap_or("Request failed.");
    let html=crate::legacy_auth_html::error(parts.status.as_u16(),message);
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(header::CONTENT_TYPE,HeaderValue::from_static("text/html; charset=utf-8"));
    Response::from_parts(parts,axum::body::Body::from(html))
}

fn forbidden() -> Response {

    failure(StatusCode::FORBIDDEN, "Invalid session or CSRF token")
}

fn unavailable() -> Response {

    failure(StatusCode::SERVICE_UNAVAILABLE, "Authentication unavailable")
}

fn failure(status: StatusCode, message: &'static str) -> Response {

    (status, Json(serde_json::json!({"error": message}))).into_response()
}
