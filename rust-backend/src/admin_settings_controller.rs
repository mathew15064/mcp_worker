//! Isolated fixture HTTP actions for admin runtime settings (owner: admin-settings).
//!
//! These routes mirror the Node admin settings contract: GET pages are
//! session-protected read-only JSON, POST forms require a current admin
//! session and a valid CSRF token, and redirects preserve the baseline status
//! codes. The router is only mounted by an explicit disposable fixture and is
//! never registered by the default application.
//!
//! Flash messages are stored in the server-side session, exactly as the
//! baseline does, and consumed by the next settings page read. The JSON page
//! exposes only `storage`, `mcp`, `telegram`, `turnstile` (never the secret),
//! `runtime` and `flash`.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::SessionPayload;
use crate::auth::session_security;
use crate::oauth_consent_controller::{FixtureConsentEndpoint, signed_session_cookie};
use crate::services::admin_settings_service::{self, AdminSettingsError};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};
use crate::services::telegram_secret_service::TelegramKeys;

const FORM_LIMIT_BYTES: usize = 64 * 1024;

const ADMIN_SETTINGS_PATH: &str = "/admin/settings";
const ADMIN_SETTINGS_DATABASE_PATH: &str = "/admin/settings/database";
const ADMIN_SETTINGS_MCP_PATH: &str = "/admin/settings/mcp";
const ADMIN_SETTINGS_TELEGRAM_PATH: &str = "/admin/settings/telegram";
const ADMIN_SETTINGS_TELEGRAM_TEST_PATH: &str = "/admin/settings/telegram/test";
const ADMIN_SETTINGS_TURNSTILE_PATH: &str = "/admin/settings/turnstile";
const ADMIN_SETTINGS_TURNSTILE_TEST_PATH: &str = "/admin/settings/turnstile/test";

const MESSAGE_MCP_SAVED: &str = "MCP settings saved to database.";
const MESSAGE_TURNSTILE_SAVED: &str = "Cloudflare Turnstile settings saved.";
const MESSAGE_TELEGRAM_SAVED: &str = "Telegram settings saved to database.";
const MESSAGE_TURNSTILE_VERIFIED: &str = "Turnstile validation succeeded.";
const MESSAGE_TELEGRAM_DELIVERED: &str = "Telegram test message delivered successfully.";
const MESSAGE_INVALID_BASE_URL: &str = "MCP Public Base URL must use HTTP or HTTPS.";
const MESSAGE_INVALID_CHAT_ID: &str = "Telegram Chat ID is invalid.";
const MESSAGE_INVALID_TURNSTILE_KEYS: &str = "Invalid Turnstile keys.";
const MESSAGE_TURNSTILE_INCOMPLETE: &str =
    "Site Key and Secret Key are required to enable Turnstile.";
const MESSAGE_TURNSTILE_NOT_VERIFIED: &str =
    "Test configuration successfully with Cloudflare before enabling Turnstile.";
const MESSAGE_TURNSTILE_UNAVAILABLE: &str =
    "Turnstile verification is unavailable in this fixture.";
const MESSAGE_TELEGRAM_NOT_CONFIGURED: &str =
    "Telegram Bot Token and Chat ID must be configured first.";
const MESSAGE_TELEGRAM_UNAVAILABLE: &str =
    "Telegram test delivery is unavailable in this fixture.";
const MESSAGE_SECRET_UNAVAILABLE: &str = "Application encryption key is not configured.";
const MESSAGE_UNKNOWN_SECTION: &str = "Unknown settings section.";
const MESSAGE_UNAUTHORIZED: &str = "Admin session required.";
const MESSAGE_FORBIDDEN: &str = "Invalid or missing CSRF token.";
const MESSAGE_DATABASE_UNAVAILABLE: &str = "Database is not operational.";

const FLASH_SUCCESS_KEY: &str = "flashSuccess";
const FLASH_ERROR_KEY: &str = "flashError";
const CSRF_SESSION_KEY: &str = "csrfToken";

/// Explicitly isolated admin settings context. Holds the shared fixture
/// database/session store, the configured admin identity, and explicitly
/// supplied application key material used only for encrypted secrets.
pub struct AdminSettingsEndpoint {
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
    application_key: Option<String>,
    terminal_key: Option<String>,
}

impl AdminSettingsEndpoint {

    /// new
    ///
    /// @description Construct the fixture context. Key material is explicit
    /// configuration, never read from the environment here.
    pub fn new(
        shared: Arc<FixtureConsentEndpoint>,
        admin: AdminIdentity,
        application_key: Option<String>,
        terminal_key: Option<String>,
    ) -> Self {

        Self { shared, admin, application_key, terminal_key }
    }

    fn secret_keys(&self) -> TelegramKeys<'_> {

        TelegramKeys {
            application_key: self.application_key.as_deref(),
            terminal_key: self.terminal_key.as_deref(),
            legacy_telegram_key: None,
            session_secret: None,
        }
    }
}

/// router
///
/// @description Register the admin settings fixture routes with no secret
/// key material. Reads work; secret writes report `SecretUnavailable`.
pub fn router(shared: Arc<FixtureConsentEndpoint>, admin: AdminIdentity) -> Router {

    let endpoint = Arc::new(AdminSettingsEndpoint::new(shared, admin, None, None));

    settings_router(endpoint)
}

/// router_with_keys
///
/// @description Fixture variant that supplies explicit application key
/// material for encrypted secret persistence.
pub fn router_with_keys(
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
    application_key: Option<String>,
    terminal_key: Option<String>,
) -> Router {

    let endpoint = Arc::new(AdminSettingsEndpoint::new(
        shared,
        admin,
        application_key,
        terminal_key,
    ));

    settings_router(endpoint)
}

fn settings_router(endpoint: Arc<AdminSettingsEndpoint>) -> axum::Router {

    axum::Router::new()
        .route(ADMIN_SETTINGS_PATH, get(settings_index_redirect))
        .route("/admin/settings/{section}", get(read_section))
        .route(ADMIN_SETTINGS_MCP_PATH, get(read_section).post(save_mcp))
        .route(ADMIN_SETTINGS_TURNSTILE_PATH, get(read_section).post(save_turnstile))
        .route(ADMIN_SETTINGS_TURNSTILE_TEST_PATH, post(test_turnstile))
        .route(ADMIN_SETTINGS_TELEGRAM_PATH, get(read_section).post(save_telegram))
        .route(ADMIN_SETTINGS_TELEGRAM_TEST_PATH, post(test_telegram))
        .route("/admin/telegram", get(legacy_telegram_redirect).post(legacy_telegram_permanent_redirect))
        .route("/admin/telegram/test", post(legacy_telegram_test_redirect))
        .with_state(endpoint)
}

#[derive(Deserialize)]
struct McpSettingsForm {
    enabled: Option<String>,
    public_base_url: Option<String>,
    access_token_ttl_seconds: Option<String>,
    refresh_token_ttl_seconds: Option<String>,
    auth_code_ttl_seconds: Option<String>,
    rate_limit_per_minute: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct TurnstileSettingsForm {
    site_key: Option<String>,
    secret_key: Option<String>,
    enabled: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct TurnstileTestForm {
    site_key: Option<String>,
    secret_key: Option<String>,
    #[serde(rename = "cf-turnstile-response")]
    response_token: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Deserialize)]
struct TelegramSettingsForm {
    enabled: Option<String>,
    chat_id: Option<String>,
    bot_token: Option<String>,
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

struct SessionProof {
    session_id: String,
    session: SessionPayload,
}

struct PendingPost {
    proof: SessionProof,
    header_csrf: Option<String>,
    body: Body,
}

async fn settings_index_redirect(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    match authenticate(&endpoint, request.headers()).await {
        Ok(_proof) => no_store(redirect(StatusCode::FOUND, ADMIN_SETTINGS_DATABASE_PATH)),
        Err(response) => response,
    }
}

async fn legacy_telegram_redirect(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    match authenticate(&endpoint, request.headers()).await {
        Ok(_proof) => no_store(redirect(StatusCode::FOUND, ADMIN_SETTINGS_TELEGRAM_PATH)),
        Err(response) => response,
    }
}

async fn legacy_telegram_permanent_redirect(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    match authenticate(&endpoint, request.headers()).await {
        Ok(_proof) => no_store(redirect(
            StatusCode::TEMPORARY_REDIRECT,
            ADMIN_SETTINGS_TELEGRAM_PATH,
        )),
        Err(response) => response,
    }
}

async fn legacy_telegram_test_redirect(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    match authenticate(&endpoint, request.headers()).await {
        Ok(_proof) => no_store(redirect(
            StatusCode::TEMPORARY_REDIRECT,
            ADMIN_SETTINGS_TELEGRAM_TEST_PATH,
        )),
        Err(response) => response,
    }
}

async fn read_section(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let section = request.uri().path()
        .strip_prefix("/admin/settings/")
        .unwrap_or_default()
        .to_owned();
    let proof = match authenticate(&endpoint, request.headers()).await {
        Ok(proof) => proof,
        Err(response) => return response,
    };

    let connection = match endpoint.shared.database.connection() {
        Some(connection) => connection,
        None => return no_store(failure(StatusCode::SERVICE_UNAVAILABLE, MESSAGE_DATABASE_UNAVAILABLE)),
    };
    let mut connection = connection.lock().await;
    let snapshot = match admin_settings_service::read_settings_snapshot(&mut connection, &section).await {
        Ok(snapshot) => snapshot,
        Err(error) => return no_store(section_error_response(error)),
    };
    drop(connection);

    let flash = take_flash(&endpoint, &proof).await;
    let body = serde_json::json!({
        "section": snapshot.section,
        "storage": {
            "state": endpoint.shared.database.label(),
            "operational": true,
        },
        "mcp": snapshot.mcp,
        "telegram": snapshot.telegram,
        "turnstile": snapshot.turnstile,
        "runtime": snapshot.runtime,
        "flash": flash,
    });

    no_store(Json(body).into_response())
}

async fn save_mcp(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let mut pending = match authenticate_post(&endpoint, request).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };
    let form: McpSettingsForm = match read_form(&mut pending).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if let Err(response) = require_csrf(&pending, form.csrf.as_deref()) {
        return response;
    }
    let admission = SessionMutationAdmission::capture(
        &pending.proof.session_id, &pending.proof.session,
    );

    let input = admin_settings_service::McpSettingsInput {
        enabled: form.enabled.as_deref() == Some("true"),
        public_base_url: form.public_base_url.as_deref().unwrap_or(""),
        access_token_ttl_seconds: form.access_token_ttl_seconds.as_deref().unwrap_or(""),
        refresh_token_ttl_seconds: form.refresh_token_ttl_seconds.as_deref().unwrap_or(""),
        auth_code_ttl_seconds: form.auth_code_ttl_seconds.as_deref().unwrap_or(""),
        rate_limit_per_minute: form.rate_limit_per_minute.as_deref().unwrap_or(""),
    };
    let now = DateTime::<Utc>::from(SystemTime::now());

    // Re-read the live session under a held sessions lock so a logout or
    // replacement between admission and this write is refused before the
    // database lock is taken. The guard releases after the flash update.
    let mut guard = match begin_admin_write(&endpoint.shared.sessions, &endpoint.admin, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let outcome = match endpoint.shared.database.connection() {
        Some(connection) => {
            let mut connection = connection.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            let saved = if endpoint.shared.database.is_production()
                && crate::production_config::validate_origin(input.public_base_url).ok().map(|(origin,_)|origin).as_deref()!=Some(&endpoint.shared.issuer) {
                Err(AdminSettingsError::InvalidBaseUrl)
            } else {
                admin_settings_service::save_mcp_settings(&mut connection, &input, now).await
            };
            if saved.is_ok() {
                let rp_id = admin_settings_service::runtime_public_base(&mut connection,&endpoint.shared.issuer).await.ok()
                    .and_then(|base| crate::services::passkey_service::PasskeyConfig::for_base(&base))
                    .map(|config| config.rp_id);
                guard.revoke_passkeys_except_rp(rp_id.as_deref());
            }
            saved
        }
        None => Err(AdminSettingsError::Database(unavailable_database_error())),
    };

    let (success, message) = match outcome {
        Ok(()) => (true, MESSAGE_MCP_SAVED),
        Err(error) => (false, save_error_message(&error)),
    };
    let response = flash_redirect(
        &mut guard, ADMIN_SETTINGS_MCP_PATH, success, message,
    );
    drop(guard);

    response
}

async fn save_turnstile(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let mut pending = match authenticate_post(&endpoint, request).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };
    let form: TurnstileSettingsForm = match read_form(&mut pending).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if let Err(response) = require_csrf(&pending, form.csrf.as_deref()) {
        return response;
    }
    let admission = SessionMutationAdmission::capture(
        &pending.proof.session_id, &pending.proof.session,
    );

    let input = admin_settings_service::TurnstileSettingsInput {
        site_key: form.site_key.as_deref().unwrap_or(""),
        secret_key: form.secret_key.as_deref().unwrap_or(""),
        enabled: form.enabled.as_deref() == Some("true"),
    };
    let keys = endpoint.secret_keys();
    let now = DateTime::<Utc>::from(SystemTime::now());

    let mut guard = match begin_admin_write(&endpoint.shared.sessions, &endpoint.admin, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let outcome = match endpoint.shared.database.connection() {
        Some(connection) => {
            let mut connection = connection.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            admin_settings_service::save_turnstile_settings(&mut connection, &input, &keys, now).await
        }
        None => Err(AdminSettingsError::Database(unavailable_database_error())),
    };

    let (success, message) = match outcome {
        Ok(()) => (true, MESSAGE_TURNSTILE_SAVED),
        Err(error) => (false, save_error_message(&error)),
    };
    let response = flash_redirect(
        &mut guard, ADMIN_SETTINGS_TURNSTILE_PATH, success, message,
    );
    drop(guard);

    response
}

async fn test_turnstile(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let mut pending = match authenticate_post(&endpoint, request).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };
    let form: TurnstileTestForm = match read_form(&mut pending).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if let Err(response) = require_csrf(&pending, form.csrf.as_deref()) {
        return response;
    }
    let admission = SessionMutationAdmission::capture(
        &pending.proof.session_id, &pending.proof.session,
    );

    let input = admin_settings_service::TurnstileTestInput {
        site_key: form.site_key.as_deref().unwrap_or(""),
        secret_key: form.secret_key.as_deref().unwrap_or(""),
        response_token: form.response_token.as_deref().unwrap_or(""),
    };
    let keys = endpoint.secret_keys();

    let mut guard = match begin_admin_write(&endpoint.shared.sessions, &endpoint.admin, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    if matches!(endpoint.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
        let prepared = match endpoint.shared.database.connection() {
            Some(database) => {
                let mut connection = database.lock().await;
                if let Err(error) = guard.ensure_live() {
                    return boundary_failure(error);
                }
                match admin_settings_service::runtime_public_base(&mut connection,&endpoint.shared.issuer).await {
                    Ok(issuer) => admin_settings_service::prepare_turnstile_test(&mut connection,&input,&keys,&issuer).await
                        .map(|(verifier,fingerprint)| (verifier,fingerprint,issuer)),
                    Err(error) => Err(error),
                }
            }
            None => Err(AdminSettingsError::Database(unavailable_database_error())),
        };
        drop(guard);
        let (success,fingerprint,issuer,message) = match prepared {
            Ok((verifier,fingerprint,issuer)) => {
                let success = verifier.verify(input.response_token,crate::auth::turnstile_service::Purpose::ConfigTest).await.is_ok();
                let message = if success {MESSAGE_TURNSTILE_VERIFIED} else {"Turnstile challenge validation failed."};
                (success,Some(fingerprint),Some(issuer),message)
            }
            Err(error) => (false,None,None,test_error_message(&error)),
        };
        let mut guard = match begin_admin_write(&endpoint.shared.sessions,&endpoint.admin,&admission).await {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        let recorded = if let Some(database) = endpoint.shared.database.connection() {
            let mut connection = database.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            if let Some(issuer) = issuer.as_ref()
                && admin_settings_service::runtime_public_base(&mut connection,&endpoint.shared.issuer).await.ok().as_ref()!=Some(issuer) {
                    return flash_redirect(&mut guard,ADMIN_SETTINGS_TURNSTILE_PATH,false,"Public URL changed. Please retry the challenge.");
                }
            admin_settings_service::record_turnstile_attempt(&mut connection,success,fingerprint.as_deref(),DateTime::<Utc>::from(SystemTime::now())).await.is_ok()
        } else { false };
        if !recorded {
            return flash_redirect(&mut guard,ADMIN_SETTINGS_TURNSTILE_PATH,false,MESSAGE_DATABASE_UNAVAILABLE);
        }
        return flash_redirect(&mut guard,ADMIN_SETTINGS_TURNSTILE_PATH,success,message);
    }
    let outcome = match endpoint.shared.database.connection() {
        Some(connection) => {
            let mut connection = connection.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            admin_settings_service::verify_turnstile(&mut connection, &input, &keys).await
        }
        None => Err(AdminSettingsError::Database(unavailable_database_error())),
    };

    // Honest outcome only: the fixture never reports a pass it did not verify.
    let (success, message) = match outcome {
        Ok(()) => (true, MESSAGE_TURNSTILE_VERIFIED),
        Err(error) => (false, test_error_message(&error)),
    };
    let response = flash_redirect(
        &mut guard, ADMIN_SETTINGS_TURNSTILE_PATH, success, message,
    );
    drop(guard);

    response
}

async fn save_telegram(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let mut pending = match authenticate_post(&endpoint, request).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };
    let form: TelegramSettingsForm = match read_form(&mut pending).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    if let Err(response) = require_csrf(&pending, form.csrf.as_deref()) {
        return response;
    }
    let admission = SessionMutationAdmission::capture(
        &pending.proof.session_id, &pending.proof.session,
    );

    let input = admin_settings_service::TelegramSettingsInput {
        enabled: form.enabled.as_deref() == Some("true"),
        chat_id: form.chat_id.as_deref().unwrap_or(""),
        bot_token: form.bot_token.as_deref().unwrap_or(""),
    };
    let keys = endpoint.secret_keys();
    let now = DateTime::<Utc>::from(SystemTime::now());

    let mut guard = match begin_admin_write(&endpoint.shared.sessions, &endpoint.admin, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let outcome = match endpoint.shared.database.connection() {
        Some(connection) => {
            let mut connection = connection.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            admin_settings_service::save_telegram_settings(&mut connection, &input, &keys, now).await
        }
        None => Err(AdminSettingsError::Database(unavailable_database_error())),
    };

    let (success, message) = match outcome {
        Ok(()) => (true, MESSAGE_TELEGRAM_SAVED),
        Err(error) => (false, save_error_message(&error)),
    };
    let response = flash_redirect(
        &mut guard, ADMIN_SETTINGS_TELEGRAM_PATH, success, message,
    );
    drop(guard);

    response
}

async fn test_telegram(
    State(endpoint): State<Arc<AdminSettingsEndpoint>>,
    request: Request,
) -> Response {

    let mut pending = match authenticate_post(&endpoint, request).await {
        Ok(pending) => pending,
        Err(response) => return response,
    };
    let form: TelegramSettingsForm = match read_form(&mut pending).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    // The test triggers an outbound delivery attempt, so a cross-site form
    // post must not reach it even though it writes no settings.
    if let Err(response) = require_csrf(&pending, form.csrf.as_deref()) {
        return response;
    }
    let admission = SessionMutationAdmission::capture(
        &pending.proof.session_id, &pending.proof.session,
    );

    let mut guard = match begin_admin_write(&endpoint.shared.sessions, &endpoint.admin, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    if matches!(endpoint.shared.database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
        let keys = endpoint.secret_keys();
        let delivery = match endpoint.shared.database.connection() {
            Some(connection) => {
                let mut connection = connection.lock().await;
                if let Err(error) = guard.ensure_live() {
                    return boundary_failure(error);
                }
                admin_settings_service::prepare_telegram_test(&mut connection,&keys).await
            }
            None => Err(AdminSettingsError::Database(unavailable_database_error())),
        };
        drop(guard);
        let (success,message) = match delivery {
            Ok(delivery) => match delivery.send_test().await {
                Ok(()) => (true,MESSAGE_TELEGRAM_DELIVERED.to_owned()),
                Err(_) => (false,"Telegram test failed: delivery unavailable or rejected.".to_owned()),
            },
            Err(error) => (false,format!("Telegram test failed: {}",test_error_message(&error))),
        };
        if let Ok(mut guard) = begin_admin_write(&endpoint.shared.sessions,&endpoint.admin,&admission).await {
            if success {
                let _ = guard.record_flash(Some(&message),None);
            } else {
                let _ = guard.record_flash(None,Some(&message));
            }
        }
        return no_store(redirect(StatusCode::FOUND,ADMIN_SETTINGS_TELEGRAM_PATH));
    }
    let outcome = match endpoint.shared.database.connection() {
        Some(connection) => {
            let mut connection = connection.lock().await;
            if let Err(error) = guard.ensure_live() {
                return boundary_failure(error);
            }
            admin_settings_service::send_telegram_test(&mut connection).await
        }
        None => Err(AdminSettingsError::Database(unavailable_database_error())),
    };

    // Honest outcome only: no live Telegram transport exists in the fixture.
    let (success, message) = match outcome {
        Ok(()) => (true, MESSAGE_TELEGRAM_DELIVERED),
        Err(error) => (false, test_error_message(&error)),
    };
    let response = flash_redirect(
        &mut guard, ADMIN_SETTINGS_TELEGRAM_PATH, success, message,
    );
    drop(guard);

    response
}

/// authenticate
///
/// @description Require a signed cookie naming a live, current admin session.
/// A missing cookie or session yields 401; a stale or non-admin session
/// yields 403. The session payload is returned without mutation.
async fn authenticate(
    endpoint: &AdminSettingsEndpoint,
    headers: &HeaderMap,
) -> Result<SessionProof, Response> {

    let cookie = signed_session_cookie(headers)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;
    let session_id = endpoint.shared.signer.verify(&cookie)
        .map_err(|_| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;

    let mut sessions = endpoint.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let session = sessions.get(session_id, now_ms)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;

    if !endpoint.admin.session_is_current(&session) {
        return Err(failure(StatusCode::FORBIDDEN, MESSAGE_UNAUTHORIZED));
    }

    let proof = SessionProof { session_id: session_id.to_owned(), session };

    Ok(proof)
}

async fn authenticate_post(
    endpoint: &AdminSettingsEndpoint,
    request: Request,
) -> Result<PendingPost, Response> {

    let (parts, body) = request.into_parts();

    if content_type(&parts.headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, MESSAGE_FORBIDDEN));
    }

    let cookie = signed_session_cookie(&parts.headers)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;
    let session_id = endpoint.shared.signer.verify(&cookie)
        .map_err(|_| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;

    let mut sessions = endpoint.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let session = sessions.get(session_id, now_ms)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED))?;

    if !endpoint.admin.session_is_current(&session) {
        return Err(failure(StatusCode::FORBIDDEN, MESSAGE_UNAUTHORIZED));
    }

    let header_csrf = parts.headers.get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    let pending = PendingPost {
        proof: SessionProof { session_id: session_id.to_owned(), session },
        header_csrf,
        body,
    };

    Ok(pending)
}

/// read_form
///
/// @description Enforce the bounded form body and the CSRF token before any
/// business action. A body that is missing, oversized or malformed is a 400;
/// an absent or mismatched token is a 403 with no database mutation.
async fn read_form<T: serde::de::DeserializeOwned>(
    pending: &mut PendingPost,
) -> Result<T, Response> {

    let body = std::mem::replace(&mut pending.body, Body::empty());
    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, MESSAGE_FORBIDDEN))?;
    let form = serde_urlencoded::from_bytes::<T>(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, MESSAGE_FORBIDDEN))?;

    Ok(form)
}

async fn take_flash(
    endpoint: &AdminSettingsEndpoint,
    proof: &SessionProof,
) -> serde_json::Value {

    let success = proof.session.get(FLASH_SUCCESS_KEY)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();
    let error = proof.session.get(FLASH_ERROR_KEY)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_owned();

    if success.is_empty() && error.is_empty() {
        let flash = serde_json::json!({ "success": "", "error": "" });
        return flash;
    }

    let mut sessions = endpoint.shared.sessions.lock().await;
    let now_ms = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    if let Some(mut payload) = sessions.get(&proof.session_id, now_ms) {
        payload.remove(FLASH_SUCCESS_KEY);
        payload.remove(FLASH_ERROR_KEY);
        let _ = sessions.set(&proof.session_id, &payload, now_ms, None);
    }

    let flash = serde_json::json!({ "success": success, "error": error });

    flash
}

/// flash_redirect
///
/// @description Persist the one-shot flash on the still-current session behind
/// the write-boundary guard, then redirect. The guard holds the sessions lock,
/// so the flash update is part of the same atomic boundary as the mutation and
/// a session destroyed after admission is never recreated.
fn flash_redirect(
    guard: &mut mutation_boundary_service::SessionMutationGuard<'_>,
    location: &str,
    success: bool,
    message: &str,
) -> Response {

    // The guard holds the sessions lock and only writes the validated entry, so
    // a session destroyed after admission is never recreated. A lost flash is
    // acceptable; the mutation it describes already committed.
    if success {
        let _ = guard.record_flash(Some(message), None);
    } else {
        let _ = guard.record_flash(None, Some(message));
    }

    no_store(redirect(StatusCode::SEE_OTHER, location))
}

/// begin_admin_write
///
/// @description Turn a write-boundary failure into the status contract these
/// admin POSTs already use. A destroyed or expired session is 401; a replaced
/// entry or a stale admin generation is 403. No flash is written on failure.
async fn begin_admin_write<'a>(
    sessions: &'a tokio::sync::Mutex<crate::auth::memory_session_store::MemorySessionStore>,
    admin: &AdminIdentity,
    admission: &SessionMutationAdmission,
) -> Result<mutation_boundary_service::SessionMutationGuard<'a>, Response> {

    let guard = match mutation_boundary_service::begin_admin_mutation(
        sessions, admin, admission,
    ).await {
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
        MutationBoundaryError::SessionGone => failure(StatusCode::UNAUTHORIZED, MESSAGE_UNAUTHORIZED),
        MutationBoundaryError::SessionChanged => failure(StatusCode::FORBIDDEN, MESSAGE_UNAUTHORIZED),
        MutationBoundaryError::StoreFailed => failure(
            StatusCode::SERVICE_UNAVAILABLE, MESSAGE_DATABASE_UNAVAILABLE,
        ),
    }
}

fn save_error_message(error: &AdminSettingsError) -> &'static str {

    (match error {
        AdminSettingsError::InvalidBaseUrl | AdminSettingsError::InvalidNumber => {
            MESSAGE_INVALID_BASE_URL
        }
        AdminSettingsError::InvalidChatId => MESSAGE_INVALID_CHAT_ID,
        AdminSettingsError::InvalidTurnstileKeys => MESSAGE_INVALID_TURNSTILE_KEYS,
        AdminSettingsError::TurnstileIncomplete => MESSAGE_TURNSTILE_INCOMPLETE,
        AdminSettingsError::TurnstileNotVerified => MESSAGE_TURNSTILE_NOT_VERIFIED,
        AdminSettingsError::TelegramNotConfigured => MESSAGE_TELEGRAM_NOT_CONFIGURED,
        AdminSettingsError::SecretUnavailable => MESSAGE_SECRET_UNAVAILABLE,
        AdminSettingsError::VerificationUnavailable => MESSAGE_TURNSTILE_UNAVAILABLE,
        AdminSettingsError::DeliveryUnavailable => MESSAGE_TELEGRAM_UNAVAILABLE,
        AdminSettingsError::UnknownSection => MESSAGE_UNKNOWN_SECTION,
        AdminSettingsError::Database(_) | AdminSettingsError::Rollback { .. } => {
            MESSAGE_DATABASE_UNAVAILABLE
        }
    }) as _
}

fn test_error_message(error: &AdminSettingsError) -> &'static str {

    (match error {
        AdminSettingsError::VerificationUnavailable => MESSAGE_TURNSTILE_UNAVAILABLE,
        AdminSettingsError::DeliveryUnavailable => MESSAGE_TELEGRAM_UNAVAILABLE,
        AdminSettingsError::InvalidTurnstileKeys => MESSAGE_INVALID_TURNSTILE_KEYS,
        AdminSettingsError::TelegramNotConfigured => MESSAGE_TELEGRAM_NOT_CONFIGURED,
        other => save_error_message(other),
    }) as _
}

fn section_error_response(error: AdminSettingsError) -> Response {

    match error {
        AdminSettingsError::UnknownSection => failure(StatusCode::NOT_FOUND, MESSAGE_UNKNOWN_SECTION),
        AdminSettingsError::Database(_) | AdminSettingsError::Rollback { .. } => {
            failure(StatusCode::SERVICE_UNAVAILABLE, MESSAGE_DATABASE_UNAVAILABLE)
        }
        _ => failure(StatusCode::BAD_REQUEST, MESSAGE_UNKNOWN_SECTION),
    }
}

/// Represent a missing connection without inventing a second error model.
/// The controller maps only the typed variant's category, never the SQL text.
fn unavailable_database_error() -> laravel::db::sqlx::Error {

    laravel::db::sqlx::Error::PoolClosed
}

fn content_type(headers: &HeaderMap) -> Option<&str> {

    headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
}

fn redirect(status: StatusCode, location: &str) -> Response {

    let mut response = status.into_response();
    let header_value = HeaderValue::from_str(location)
        .unwrap_or_else(|_| HeaderValue::from_static(ADMIN_SETTINGS_DATABASE_PATH));
    response.headers_mut().insert(header::LOCATION, header_value);

    response
}

fn no_store(mut response: Response) -> Response {

    let cache = HeaderValue::from_static("no-store");
    response.headers_mut().insert(header::CACHE_CONTROL, cache);

    response
}

fn failure(status: StatusCode, message: &'static str) -> Response {

    let mut response = (status, Json(serde_json::json!({ "error": message }))).into_response();
    let cache = HeaderValue::from_static("no-store");
    response.headers_mut().insert(header::CACHE_CONTROL, cache);
    response.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));

    response
}

/// require_csrf
///
/// @description Check the submitted CSRF token against the stored session
/// token after the bounded form body is parsed and before any database work.
/// A missing or mismatched token is a 403 with no mutation.
fn require_csrf(pending: &PendingPost, submitted: Option<&str>) -> Result<(), Response> {

    let stored = pending.proof.session.get(CSRF_SESSION_KEY).and_then(|value| value.as_str());
    if session_security::verify_csrf(stored, submitted, pending.header_csrf.as_deref()) {
        return Ok(());
    }

    Err(failure(StatusCode::FORBIDDEN, MESSAGE_FORBIDDEN))
}
