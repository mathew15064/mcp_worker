//! Isolated fixture HTTP actions for admin audit detail and account Telegram
//! (owner: audit-telegram).
//!
//! Two separate routers mirror the baseline surfaces:
//!
//! * `GET /admin/audit/{id}` needs a current admin session and returns the
//!   exact 16-key audit detail body, or the baseline `AUDIT_NOT_FOUND` error.
//! * `GET/POST /account/telegram` and `POST /account/telegram/test` need a
//!   current database-user session, never an admin session. The bot token is
//!   write-only: it is encrypted at rest and never appears in a response.
//!
//! Neither router is registered by the default binary. The account router
//! rejects admin sessions and the admin router rejects user sessions so a
//! mixed session can never reach the wrong data scope.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Utc};
use laravel::db::sqlx::SqliteConnection;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::SessionPayload;
use crate::auth::{session_security, user_login_service};
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::mcp_audit_repository::{self, AdminAuditSummary, AuditFilters};
use crate::repositories::mcp_oauth_repository::{self, ClientListScope, PublicClient};
use crate::services::audit_telegram_service::{self, AuditError, TelegramError, TelegramInput};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};
use crate::services::telegram_secret_service::TelegramKeys;

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";
const MAX_AUDIT_ID_CHARS: usize = 128;
const AUDIT_LIST_PATH: &str = "/admin/audit";
const MAX_QUERY_FILTER_UNITS: usize = 160;
const MAX_CLIENT_FILTER_UNITS: usize = 200;
const ACCOUNT_TELEGRAM_PATH: &str = "/account/telegram";
const USER_ROLE: &str = "user";

const AUDIT_NOT_FOUND_MESSAGE: &str = "Audit event not found.";
const AUDIT_NOT_FOUND_CODE: &str = "AUDIT_NOT_FOUND";
const LOGIN_REQUIRED_MESSAGE: &str = "Authentication required";
const ADMIN_REQUIRED_MESSAGE: &str = "Admin session required";
const INVALID_SESSION_MESSAGE: &str = "Invalid session";
const CSRF_FAILURE_MESSAGE: &str = "Invalid or missing CSRF token. Reload the page and try again.";
const INVALID_CONTENT_TYPE_MESSAGE: &str = "Invalid form content type";
const INVALID_FORM_MESSAGE: &str = "Invalid Telegram settings request";
const INVALID_CHAT_ID_MESSAGE: &str = "Telegram Chat ID is invalid.";
const INVALID_CHAT_ID_CODE: &str = "INVALID_CHAT_ID";
const SECRET_UNAVAILABLE_MESSAGE: &str = "Application encryption key is not configured.";
const SECRET_UNAVAILABLE_CODE: &str = "SECRET_UNAVAILABLE";
const TELEGRAM_NOT_CONFIGURED_MESSAGE: &str =
    "Telegram Bot Token and Chat ID must be configured first.";
const TELEGRAM_NOT_CONFIGURED_CODE: &str = "TELEGRAM_NOT_CONFIGURED";
const DELIVERY_UNAVAILABLE_MESSAGE: &str = "Telegram test delivery is unavailable in this fixture.";
const DELIVERY_UNAVAILABLE_CODE: &str = "TELEGRAM_DELIVERY_UNAVAILABLE";
const DATABASE_UNAVAILABLE_MESSAGE: &str = "Database is not operational.";
const DATABASE_UNAVAILABLE_CODE: &str = "DATABASE_UNAVAILABLE";
const AUDIT_UNAVAILABLE_CODE: &str = "AUDIT_UNAVAILABLE";

#[derive(Deserialize)]
struct TelegramSettingsForm {
    enabled: Option<String>,
    chat_id: Option<String>,
    bot_token: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct TelegramTestForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

struct AuditAdminContext {
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

/// AccountTelegramEndpoint
///
/// @description Explicit isolated account context. Key material is supplied by
/// the caller of `account_telegram_router_with_keys`; the plain helper keeps
/// no keys so a token submission fails closed with a typed error rather than
/// storing an unencrypted value.
struct AccountTelegramEndpoint {
    shared: Arc<FixtureConsentEndpoint>,
    application_key: Option<String>,
    terminal_key: Option<String>,
    legacy_telegram_key: Option<String>,
    session_secret: Option<String>,
}

impl AccountTelegramEndpoint {

    fn secret_keys(&self) -> TelegramKeys<'_> {

        TelegramKeys {
            application_key: self.application_key.as_deref(),
            terminal_key: self.terminal_key.as_deref(),
            legacy_telegram_key: self.legacy_telegram_key.as_deref(),
            session_secret: self.session_secret.as_deref(),
        }
    }
}

/// audit_router
///
/// @description Register the isolated admin audit list and detail routes. Every
/// request needs a signed session that resolves to a current admin generation;
/// a database-user session is rejected with 403. The list view answers with the
/// JSON projection the baseline HTML page is fed from, never fabricated rows.
pub fn audit_router(shared: Arc<FixtureConsentEndpoint>, admin: AdminIdentity) -> Router {

    let context = Arc::new(AuditAdminContext { shared, admin });

    Router::new()
        .route(AUDIT_LIST_PATH, get(audit_list))
        .route("/admin/audit/{id}", get(audit_detail))
        .with_state(context)
}

/// account_telegram_router
///
/// @description Register the isolated account Telegram routes without
/// configured key material. Saving a new token then fails closed with the
/// typed `SECRET_UNAVAILABLE` outcome; reads and enabled/chat-id updates still
/// work because existing rows are never decrypted here.
pub fn account_telegram_router(shared: Arc<FixtureConsentEndpoint>) -> Router {

    let endpoint = Arc::new(AccountTelegramEndpoint {
        shared,
        application_key: None,
        terminal_key: None,
        legacy_telegram_key: None,
        session_secret: None,
    });

    account_telegram_endpoint_router(endpoint)
}

/// account_telegram_router_with_keys
///
/// @description Fixture variant that supplies explicit application key
/// material so a submitted bot token can be encrypted and stored. The keys are
/// caller configuration, never read from the environment here.
pub fn account_telegram_router_with_keys(
    shared: Arc<FixtureConsentEndpoint>,
    application_key: Option<String>,
    terminal_key: Option<String>,
    legacy_telegram_key: Option<String>,
    session_secret: Option<String>,
) -> Router {

    let endpoint = Arc::new(AccountTelegramEndpoint {
        shared,
        application_key,
        terminal_key,
        legacy_telegram_key,
        session_secret,
    });

    account_telegram_endpoint_router(endpoint)
}

fn account_telegram_endpoint_router(endpoint: Arc<AccountTelegramEndpoint>) -> Router {

    Router::new()
        .route(
            ACCOUNT_TELEGRAM_PATH,
            get(read_account_telegram).post(save_account_telegram),
        )
        .route("/account/telegram/test", post(test_account_telegram))
        .with_state(endpoint)
}

/// audit_detail
///
/// @description Return the exact baseline audit detail projection. The id is
/// whitespace-trimmed and bounded to 128 characters; a missing row is the
/// baseline 404 `AUDIT_NOT_FOUND` envelope.
async fn audit_detail(
    State(context): State<Arc<AuditAdminContext>>,
    Path(audit_id): Path<String>,
    request: Request,
) -> Response {

    let mut response = match run_audit_detail(&context, &audit_id, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    apply_no_store(&mut response);

    response
}

async fn run_audit_detail(
    context: &AuditAdminContext,
    audit_id: &str,
    request: Request,
) -> Result<Response, Response> {

    let headers = request.headers();
    let payload = load_session(&context.shared, headers).await?;
    if !context.admin.session_is_current(&payload) {
        return Err(failure(StatusCode::FORBIDDEN, ADMIN_REQUIRED_MESSAGE, None));
    }

    let bounded_id = bounded_audit_id(audit_id);
    if bounded_id.is_empty() {
        return Err(audit_not_found());
    }

    let connection = context.shared.database.connection()
        .ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;
    let view = match audit_telegram_service::audit_detail(&mut connection, &bounded_id).await {
        Ok(view) => view,
        Err(AuditError::NotFound) => return Err(audit_not_found()),
        Err(AuditError::Database(_)) => {
            return Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                AUDIT_UNAVAILABLE_CODE,
                None,
            ));
        }
    };
    drop(connection);

    let response = json_response(StatusCode::OK, view);

    Ok(response)
}

/// audit_list
///
/// @description Return the admin audit list for a current admin session. The
/// baseline renders an HTML table from this data; this port returns the typed
/// JSON projection of the same values as the documented divergence. Filters,
/// page-size whitelist and page clamping match `adminRoutes.ts` 728-780.
async fn audit_list(
    State(context): State<Arc<AuditAdminContext>>,
    request: Request,
) -> Response {

    let mut response = match run_audit_list(&context, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    apply_no_store(&mut response);

    response
}

async fn run_audit_list(
    context: &AuditAdminContext,
    request: Request,
) -> Result<Response, Response> {

    let payload = load_session(&context.shared, request.headers()).await?;
    if !context.admin.session_is_current(&payload) {
        return Err(failure(StatusCode::FORBIDDEN, ADMIN_REQUIRED_MESSAGE, None));
    }
    let csrf_token = payload.get("csrfToken").and_then(|value| value.as_str())
        .unwrap_or("").to_owned();

    let query = request.uri().query().unwrap_or("");
    let filters = audit_list_filters(query);
    let per_page = audit_list_page_size(query);
    let requested_page = audit_list_requested_page(query);

    let connection = context.shared.database.connection()
        .ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;

    // The first page already carries the filtered total, so the requested page
    // can be clamped to the real last page exactly as the baseline does before
    // the offset query runs.
    let first_page = match mcp_audit_repository::list_admin_page_sized(
        &mut connection, &filters, 1, per_page,
    ).await {
        Ok(page) => page,
        Err(_) => return Err(failure(StatusCode::SERVICE_UNAVAILABLE, AUDIT_UNAVAILABLE_CODE, None)),
    };
    let total = first_page.total;
    let total_pages = ((total + per_page - 1) / per_page).max(1);
    let page = requested_page.clamp(1, total_pages);
    let tool_names = first_page.tool_names;
    let logs = if page == 1 {
        first_page.logs
    } else {
        let paged = match mcp_audit_repository::list_admin_page_sized(
            &mut connection, &filters, page, per_page,
        ).await {
            Ok(paged) => paged,
            Err(_) => return Err(failure(StatusCode::SERVICE_UNAVAILABLE, AUDIT_UNAVAILABLE_CODE, None)),
        };
        paged.logs
    };
    let clients = match mcp_oauth_repository::list_public_clients(
        &mut connection, ClientListScope::Admin,
    ).await {
        Ok(clients) => clients,
        Err(_) => return Err(failure(StatusCode::SERVICE_UNAVAILABLE, AUDIT_UNAVAILABLE_CODE, None)),
    };
    drop(connection);

    let view = AuditListView {
        logs,
        clients,
        tool_names,
        filters,
        page,
        per_page,
        total,
        total_pages,
        csrf_token,
    };
    let response = json_response(StatusCode::OK, view);

    Ok(response)
}

/// AuditListView
///
/// @description JSON projection of the baseline `auditPage` template data. Field
/// names keep the baseline form-filter spelling through `AuditFilters`; the
/// pagination names are camelCase so a browser can consume them unchanged.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditListView {
    logs: Vec<AdminAuditSummary>,
    clients: Vec<PublicClient>,
    tool_names: Vec<String>,
    filters: AuditFilters,
    page: i64,
    per_page: i64,
    total: i64,
    total_pages: i64,
    csrf_token: String,
}

/// audit_list_filters
///
/// @description Bound the delivered filter values like the baseline
/// `stringifyUnknown(...).trim().slice(...)`. Repeated keys keep the first
/// occurrence, matching Express `req.query` and the existing UI projection.
fn audit_list_filters(query: &str) -> AuditFilters {

    let mut filters = AuditFilters {
        query: String::new(),
        client_id: String::new(),
        tool_name: String::new(),
        result: String::new(),
    };
    let mut seen = std::collections::HashSet::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if !seen.insert(key.to_string()) {
            continue;
        }
        match key.as_ref() {
            "q" => filters.query = bounded_filter(&value, MAX_QUERY_FILTER_UNITS),
            "client_id" => filters.client_id = bounded_filter(&value, MAX_CLIENT_FILTER_UNITS),
            "tool_name" => filters.tool_name = bounded_filter(&value, MAX_QUERY_FILTER_UNITS),
            "result" => {
                let upper = value.trim().to_ascii_uppercase();
                if matches!(upper.as_str(), "SUCCESS" | "DENIED" | "ERROR") {
                    filters.result = upper;
                }
            }
            _ => {}
        }
    }

    filters
}

/// audit_list_page_size
///
/// @description Only the baseline whitelist 20/50/100 is accepted; any other
/// value falls back to 20 rather than trusting a caller-supplied page size.
fn audit_list_page_size(query: &str) -> i64 {

    first_query_value(query, "per_page")
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| matches!(value, 20 | 50 | 100))
        .unwrap_or(20)
}

/// audit_list_requested_page
///
/// @description Parse the requested page like `Number.parseInt(...) || 1`;
/// the caller clamps it to the real last page afterwards.
fn audit_list_requested_page(query: &str) -> i64 {

    first_query_value(query, "page")
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| *value != 0)
        .unwrap_or(1)
}

fn first_query_value(query: &str, wanted_key: &str) -> Option<String> {

    let mut found = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == wanted_key {
            found = Some(value.into_owned());
            break;
        }
    }

    found
}

fn bounded_filter(value: &str, max_units: usize) -> String {

    let trimmed = value.trim();
    let mut remaining = max_units;
    let mut output = String::new();
    for character in trimmed.chars() {
        let units = character.len_utf16();
        if units > remaining {
            break;
        }
        remaining -= units;
        output.push(character);
    }

    output
}

/// read_account_telegram
///
/// @description Return the signed-in user's own Telegram configuration. The
/// response reports only `enabled`, `chatId` and `hasToken`; the token is never
/// selected into the response.
async fn read_account_telegram(
    State(endpoint): State<Arc<AccountTelegramEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match run_read_account_telegram(&endpoint, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    apply_no_store(&mut response);

    response
}

async fn run_read_account_telegram(
    endpoint: &AccountTelegramEndpoint,
    request: Request,
) -> Result<Response, Response> {

    // Read-only: resolve the session and database-user identity, then release
    // the sessions lock before the database read. A GET writes nothing, so no
    // write-boundary guard is needed.
    let admission = authorize_user_admission(&endpoint.shared, request.headers()).await?;
    let user_id = session_user_id(admission.payload())?;

    let connection = endpoint.shared.database.connection()
        .ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;
    let view = match audit_telegram_service::read_user_telegram(&mut connection, &user_id).await {
        Ok(view) => view,
        Err(error) => {
            let response = telegram_error_response(error);
            return Err(response);
        }
    };
    drop(connection);

    let response = json_response(StatusCode::OK, view);

    Ok(response)
}

/// save_account_telegram
///
/// @description Save the user's enabled flag and chat id, and optionally a new
/// bot token. Requires a form content type, a bounded body and a valid CSRF
/// token. An empty token preserves the stored token; a supplied token is
/// encrypted before the atomic write and never echoed back.
async fn save_account_telegram(
    State(endpoint): State<Arc<AccountTelegramEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match run_save_account_telegram(&endpoint, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    apply_no_store(&mut response);

    response
}

async fn run_save_account_telegram(
    endpoint: &AccountTelegramEndpoint,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();

    // Admission: resolve the signed cookie and database-user identity (401/403)
    // and freeze the exact accepted session snapshot, then release the sessions
    // lock. The bounded form is read only after that, so a slow or never-ending
    // request body can never hold the single global session store mutex.
    let admission = authorize_user_admission(&endpoint.shared, &parts.headers).await?;

    let form: TelegramSettingsForm = read_form(&parts.headers, body).await?;
    verify_csrf(admission.payload(), &parts.headers, form.csrf.as_deref())?;

    let enabled = form.enabled.as_deref() == Some("true");
    let chat_id = form.chat_id.unwrap_or_default();
    let token = Zeroizing::new(form.bot_token.unwrap_or_default());
    let input = TelegramInput {
        enabled,
        chat_id: &chat_id,
        bot_token: &token,
    };
    let keys = endpoint.secret_keys();
    let now = current_time();

    // Write boundary: re-read the live session under a held sessions lock and
    // require the exact admitted snapshot, then take the database lock and
    // write while both are held (sessions-then-database order). A logout,
    // replacement or session-version change after admission fails closed.
    let mut guard = begin_user_write(&endpoint.shared.sessions, &admission).await?;
    let user_id = session_user_id(guard.payload())?;

    let connection = endpoint.shared.database.connection()
        .ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;
    revalidate_telegram_user(&mut connection,&user_id,guard.payload()).await?;
    guard.ensure_live().map_err(boundary_failure)?;
    let save_result = audit_telegram_service::save_user_telegram(
        &mut connection,
        &user_id,
        &input,
        &keys,
        now,
    )
    .await;
    drop(connection);
    drop(guard);

    match save_result {
        Ok(_view) => {
            let response = redirect(StatusCode::SEE_OTHER, ACCOUNT_TELEGRAM_PATH)?;
            Ok(response)
        }
        Err(error) => {
            let response = telegram_error_response(error);
            Err(response)
        }
    }
}

/// test_account_telegram
///
/// @description Require a valid CSRF token and report the honest test outcome.
/// There is no live Telegram transport in the fixture: configured credentials
/// return a typed 503 `TELEGRAM_DELIVERY_UNAVAILABLE`, never a fake success.
async fn test_account_telegram(
    State(endpoint): State<Arc<AccountTelegramEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match run_test_account_telegram(&endpoint, request).await {
        Ok(response) => response,
        Err(response) => response,
    };
    apply_no_store(&mut response);

    response
}

async fn run_test_account_telegram(
    endpoint: &AccountTelegramEndpoint,
    request: Request,
) -> Result<Response, Response> {

    let (parts, body) = request.into_parts();

    // Admission first (401/403), then parse the bounded form with no session
    // lock held, then re-validate at the write boundary.
    let admission = authorize_user_admission(&endpoint.shared, &parts.headers).await?;

    let form: TelegramTestForm = read_form(&parts.headers, body).await?;
    verify_csrf(admission.payload(), &parts.headers, form.csrf.as_deref())?;

    // This route triggers an outbound delivery attempt, so it is a mutation
    // boundary even though it writes no settings.
    let mut guard = begin_user_write(&endpoint.shared.sessions, &admission).await?;
    let user_id = session_user_id(guard.payload())?;

    let connection = endpoint.shared.database.connection()
        .ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;
    revalidate_telegram_user(&mut connection,&user_id,guard.payload()).await?;
    guard.ensure_live().map_err(boundary_failure)?;
    if matches!(endpoint.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
        let keys = endpoint.secret_keys();
        let delivery = audit_telegram_service::prepare_telegram_test(&mut connection,&user_id,&keys).await;
        drop(connection);
        drop(guard);
        let (success,message) = match delivery {
            Ok(delivery) => match delivery.send_test().await {
                Ok(()) => (true,"Telegram test message delivered successfully."),
                Err(_) => (false,"Telegram test failed: delivery unavailable or rejected."),
            },
            Err(TelegramError::NotConfigured) => (false,"Telegram test failed: Telegram Bot Token and Chat ID must be configured first."),
            Err(_) => (false,"Telegram test failed: configuration unavailable."),
        };
        if let Ok(mut guard) = begin_user_write(&endpoint.shared.sessions,&admission).await
            && let Some(database) = endpoint.shared.database.connection() {
                let mut connection = database.lock().await;
                if revalidate_telegram_user(&mut connection,&user_id,guard.payload()).await.is_ok()
                    && guard.ensure_live().is_ok()
                {
                    if success {
                        let _ = guard.record_flash(Some(message),None);
                    } else {
                        let _ = guard.record_flash(None,Some(message));
                    }
                }
            }
        return redirect(StatusCode::FOUND,ACCOUNT_TELEGRAM_PATH);
    }
    let outcome = audit_telegram_service::telegram_test_outcome(&mut connection, &user_id).await;
    drop(connection);
    drop(guard);

    match outcome {
        Ok(()) => {
            // Unreachable with the current service contract, but do not invent
            // a success if a future transport reports one without proof.
            Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                DELIVERY_UNAVAILABLE_CODE,
                Some(DELIVERY_UNAVAILABLE_MESSAGE),
            ))
        }
        Err(error) => Err(telegram_error_response(error)),
    }
}

/// authorize_user_admission
///
/// @description Resolve the signed session to a current database-user proof
/// and freeze the exact accepted session snapshot for a later write boundary.
/// The sessions lock is released before the database check and before the
/// caller reads the request body, so a slow body never holds the global
/// session store. Missing or unsigned cookies are 401; a non-database or
/// stale identity is 403, exactly as `authorize_user` reports them.
async fn authorize_user_admission(
    shared: &FixtureConsentEndpoint,
    headers: &HeaderMap,
) -> Result<SessionMutationAdmission, Response> {

    let (session_id, payload) = load_session_entry(shared, headers).await?;
    let user_id = session_user_id(&payload)?;

    let connection = shared.database.connection().ok_or_else(database_unavailable)?;
    let mut connection = connection.lock().await;
    let session_version = payload.get("sessionVersion").and_then(|value| value.as_i64()).unwrap_or(0);
    let user = user_login_service::current_user(&mut connection, &user_id, USER_ROLE, session_version)
        .await
        .map_err(|_| database_unavailable())?;
    if user.is_none() {
        return Err(failure(StatusCode::FORBIDDEN, INVALID_SESSION_MESSAGE, None));
    }
    drop(connection);

    let admission = SessionMutationAdmission::capture(&session_id, &payload);

    Ok(admission)
}

/// revalidate_telegram_user
///
/// @description The database authority can change during body ingestion even
/// when the signed session snapshot is unchanged. Recheck under the DB lock.
async fn revalidate_telegram_user(
    connection: &mut SqliteConnection,
    user_id: &str,
    payload: &SessionPayload,
) -> Result<(), Response> {

    let session_version = payload.get("sessionVersion").and_then(|value| value.as_i64()).unwrap_or(0);
    let current = user_login_service::current_user(connection,user_id,USER_ROLE,session_version)
        .await.map_err(|_| database_unavailable())?;
    if current.is_none() {
        return Err(failure(StatusCode::FORBIDDEN,INVALID_SESSION_MESSAGE,None));
    }

    Ok(())
}

/// load_session_entry
///
/// @description Resolve the signed cookie to the current server-side session
/// id and snapshot without keeping the sessions lock. Missing, unsigned or
/// expired sessions are a uniform 401.
async fn load_session_entry(
    shared: &FixtureConsentEndpoint,
    headers: &HeaderMap,
) -> Result<(String, SessionPayload), Response> {

    let cookie = oauth_consent_controller::signed_session_cookie(headers)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None))?;
    let session_id = shared.signer.verify(&cookie)
        .map_err(|_| failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None))?
        .to_owned();

    let mut sessions = shared.sessions.lock().await;
    let now_ms = current_time().timestamp_millis();
    let payload = sessions.get(&session_id, now_ms)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None))?;

    Ok((session_id, payload))
}

/// begin_user_write
///
/// @description Re-read the live session at the write boundary and require the
/// exact admitted snapshot before the caller takes the database lock. A
/// destroyed or expired session is 401; a replaced entry (identity, role,
/// session version, CSRF, auth source or passkey presence changed) is 403.
async fn begin_user_write<'a>(
    sessions: &'a tokio::sync::Mutex<crate::auth::memory_session_store::MemorySessionStore>,
    admission: &SessionMutationAdmission,
) -> Result<mutation_boundary_service::SessionMutationGuard<'a>, Response> {

    let guard = match mutation_boundary_service::begin_session_mutation(sessions, admission).await {
        Ok(guard) => guard,
        Err(error) => {
            let response = boundary_failure(error);
            return Err(response);
        }
    };

    Ok(guard)
}

fn boundary_failure(error: MutationBoundaryError) -> Response {

    match error {
        MutationBoundaryError::SessionGone => {
            failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None)
        }
        MutationBoundaryError::SessionChanged => {
            failure(StatusCode::FORBIDDEN, INVALID_SESSION_MESSAGE, None)
        }
        MutationBoundaryError::StoreFailed => database_unavailable(),
    }
}

fn session_user_id(payload: &SessionPayload) -> Result<String, Response> {

    let is_database_session = payload.get("authSource").and_then(|value| value.as_str())
        == Some("database");
    if !is_database_session || crate::auth::memory_session_store::unverified_passkey(payload) {
        return Err(failure(StatusCode::FORBIDDEN, INVALID_SESSION_MESSAGE, None));
    }

    let user_id = payload.get("userId").and_then(|value| value.as_str()).unwrap_or("");
    let role = payload.get("role").and_then(|value| value.as_str()).unwrap_or("");
    let has_version = payload.get("sessionVersion").and_then(|value| value.as_i64()).is_some();
    if user_id.is_empty() || role != USER_ROLE || !has_version {
        return Err(failure(StatusCode::FORBIDDEN, INVALID_SESSION_MESSAGE, None));
    }

    Ok(user_id.to_owned())
}

/// load_session
///
/// @description Resolve the signed cookie to the current server-side session
/// snapshot. Missing, unsigned or expired sessions are a uniform 401.
async fn load_session(
    shared: &FixtureConsentEndpoint,
    headers: &HeaderMap,
) -> Result<SessionPayload, Response> {

    let mut sessions = shared.sessions.lock().await;
    let payload = read_session(&mut sessions, &shared.signer, headers)?;

    Ok(payload)
}

fn read_session(
    sessions: &mut crate::auth::memory_session_store::MemorySessionStore,
    signer: &crate::auth::session_security::SessionSigner,
    headers: &HeaderMap,
) -> Result<SessionPayload, Response> {

    let Some(cookie) = oauth_consent_controller::signed_session_cookie(headers) else {
        return Err(failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None));
    };
    let Ok(session_id) = signer.verify(&cookie) else {
        return Err(failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None));
    };
    let now_ms = current_time().timestamp_millis();
    let payload = match sessions.get(session_id, now_ms) {
        Some(payload) => payload,
        None => return Err(failure(StatusCode::UNAUTHORIZED, LOGIN_REQUIRED_MESSAGE, None)),
    };

    Ok(payload)
}

fn verify_csrf(
    payload: &SessionPayload,
    headers: &HeaderMap,
    body_csrf: Option<&str>,
) -> Result<(), Response> {

    let stored_csrf = payload.get("csrfToken").and_then(|value| value.as_str());
    let header_csrf = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());
    if !session_security::verify_csrf(stored_csrf, body_csrf, header_csrf) {
        return Err(failure(StatusCode::FORBIDDEN, CSRF_FAILURE_MESSAGE, None));
    }

    Ok(())
}

async fn read_form<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<T, Response> {

    if media_type(headers) != Some(FORM_MEDIA_TYPE) {
        return Err(failure(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            INVALID_CONTENT_TYPE_MESSAGE,
            None,
        ));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, INVALID_FORM_MESSAGE, None))?;
    let form = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, INVALID_FORM_MESSAGE, None))?;

    Ok(form)
}

fn bounded_audit_id(audit_id: &str) -> String {

    let trimmed = audit_id.trim();
    trimmed.chars().take(MAX_AUDIT_ID_CHARS).collect()
}

fn telegram_error_response(error: TelegramError) -> Response {

    match error {
        TelegramError::InvalidChatId => failure(
            StatusCode::BAD_REQUEST,
            INVALID_CHAT_ID_CODE,
            Some(INVALID_CHAT_ID_MESSAGE),
        ),
        TelegramError::SecretUnavailable => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            SECRET_UNAVAILABLE_CODE,
            Some(SECRET_UNAVAILABLE_MESSAGE),
        ),
        TelegramError::NotConfigured => failure(
            StatusCode::BAD_REQUEST,
            TELEGRAM_NOT_CONFIGURED_CODE,
            Some(TELEGRAM_NOT_CONFIGURED_MESSAGE),
        ),
        TelegramError::DeliveryUnavailable => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            DELIVERY_UNAVAILABLE_CODE,
            Some(DELIVERY_UNAVAILABLE_MESSAGE),
        ),
        TelegramError::Database(_) => database_unavailable(),
        TelegramError::Rollback { original, rollback } => {
            let _ = (original, rollback);
            database_unavailable()
        }
    }
}

fn audit_not_found() -> Response {

    let body = serde_json::json!({
        "error": AUDIT_NOT_FOUND_MESSAGE,
        "code": AUDIT_NOT_FOUND_CODE,
    });
    let mut response = (StatusCode::NOT_FOUND, Json(body)).into_response();
    apply_no_store(&mut response);

    response
}

fn database_unavailable() -> Response {

    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        DATABASE_UNAVAILABLE_CODE,
        Some(DATABASE_UNAVAILABLE_MESSAGE),
    )
}

fn json_response<T: serde::Serialize>(status: StatusCode, body: T) -> Response {

    let mut response = (status, Json(body)).into_response();
    apply_no_store(&mut response);

    response
}

fn redirect(status: StatusCode, destination: &str) -> Result<Response, Response> {

    let location = HeaderValue::from_str(destination).map_err(|_| database_unavailable())?;
    let mut response = status.into_response();
    response.headers_mut().insert(header::LOCATION, location);

    Ok(response)
}

fn apply_no_store(response: &mut Response) {

    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn media_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn failure(status: StatusCode, code: &'static str, message: Option<&'static str>) -> Response {

    let body = match message {
        Some(message) => serde_json::json!({"error": message, "code": code}),
        None => serde_json::json!({"error": code}),
    };
    let mut response = (status, Json(body)).into_response();
    apply_no_store(&mut response);

    response
}
