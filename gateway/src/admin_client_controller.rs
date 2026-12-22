//! Isolated fixture HTTP actions for admin OAuth client management (owner: admin-clients).
//!
//! Routes mirror the Node baseline admin client surface: list, create and
//! per-client lifecycle actions. Every request needs a current admin session;
//! POSTs also need a form body and a valid CSRF token. Responses are JSON so
//! the one-time secret can be returned once and then never again.

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::SessionPayload;
use crate::auth::session_security;
use crate::oauth_consent_controller::{self, FixtureConsentEndpoint};
use crate::repositories::mcp_oauth_repository::{self, ClientListScope, PublicClient};
use crate::services::admin_client_service::{
    self, AdminClientError, ClientAction, ClientActionOutcome, NewConfidentialClient,
};
use crate::services::mutation_boundary_service::{
    self, MutationBoundaryError, SessionMutationAdmission,
};

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const CLIENTS_PATH: &str = "/admin/clients";

// The create form carries single-valued fields plus a repeated `scopes` field.
// serde_urlencoded rejects a repeated key for a struct field, so the pairs are
// parsed manually to match the baseline formString/formList semantics.
struct ClientCreateForm {
    display_name: String,
    redirect_uris: String,
    scopes: Vec<String>,
    csrf: Option<String>,
    /// `confidential` (default) or `public`. Empty is confidential so older
    /// forms keep working unchanged.
    client_type: String,
}

impl ClientCreateForm {

    fn from_pairs(pairs: Vec<(String, String)>) -> Self {

        let mut display_name = String::new();
        let mut redirect_uris = String::new();
        let mut scopes = Vec::new();
        let mut csrf = None;
        let mut client_type = String::new();

        for (key, value) in pairs {
            match key.as_str() {
                "display_name" => display_name = value,
                "redirect_uris" => redirect_uris = value,
                "_csrf" => csrf = Some(value),
                "client_type" => client_type = value,
                "scopes" => {
                    // A repeated field and a whitespace/comma separated value
                    // are both accepted, matching the baseline formList helper.
                    for scope in value.split([' ', ',', '\n']) {
                        if !scope.is_empty() {
                            scopes.push(scope.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }

        Self { display_name, redirect_uris, scopes, csrf, client_type }
    }
}

/// ClientType
///
/// @description Typed create-form client type. Public clients authenticate
/// with `token_endpoint_auth_method: none` and PKCE S256.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientType {
    Confidential,
    Public,
}

impl ClientType {

    fn parse(value: &str) -> Option<Self> {

        match value.trim().to_ascii_lowercase().as_str() {
            "" | "confidential" => Some(Self::Confidential),
            "public" => Some(Self::Public),
            _ => None,
        }
    }

    fn is_public(self) -> bool {

        matches!(self, Self::Public)
    }
}

#[derive(Deserialize)]
struct ClientActionForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

#[derive(Serialize)]
struct ClientListResponse {
    clients: Vec<PublicClient>,
}

#[derive(Serialize)]
struct CreatedClientResponse {
    client: PublicClient,
    // Shown once immediately after creation; never persisted or returned again.
    // Absent for public clients, which have no secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

#[derive(Serialize)]
struct RotatedClientResponse {
    client: PublicClient,
    // Shown once immediately after rotation; never persisted or returned again.
    client_secret: String,
    action: &'static str,
}

#[derive(Serialize)]
struct ClientStatusResponse {
    client: PublicClient,
    action: &'static str,
}

#[derive(Serialize)]
struct ClientRevokedResponse {
    client: PublicClient,
    action: &'static str,
    access_revoked: u64,
    refresh_revoked: u64,
}

#[derive(Serialize)]
struct ClientDeletedResponse {
    client_id: String,
    action: &'static str,
    access_revoked: u64,
    refresh_revoked: u64,
}

/// ClientAdminContext
///
/// @description Explicit isolated handler state. The admin identity is fixed at
/// router construction; no request field can supply or widen it.
struct ClientAdminContext {
    shared: Arc<FixtureConsentEndpoint>,
    admin: AdminIdentity,
}

/// router
///
/// @description Register the isolated admin client management routes over a
/// disposable database and an explicit admin identity. Not registered by the
/// default binary.
pub fn router(shared: Arc<FixtureConsentEndpoint>, admin: AdminIdentity) -> Router {

    let context = Arc::new(ClientAdminContext { shared, admin });

    Router::new()
        .route(CLIENTS_PATH, get(list_clients).post(create_client))
        .route("/admin/clients/{id}/{action}", post(apply_action))
        .with_state(context)
}

/// list_clients
///
/// @description Return every client in the admin scope using the browser
/// projection. Requires a current admin session; never exposes secrets or
/// secret hashes.
async fn list_clients(State(context): State<Arc<ClientAdminContext>>, request: Request) -> Response {

    run_list_clients(&context, request).await
}

/// create_client
///
/// @description Create a confidential client from a bounded form. Requires a
/// current admin session and a valid CSRF token. The raw secret is returned
/// exactly once in the 201 body.
async fn create_client(State(context): State<Arc<ClientAdminContext>>, request: Request) -> Response {

    run_create_client(&context, request).await
}

/// apply_action
///
/// @description Apply rotate/enable/disable/revoke/delete to one client.
/// Requires a current admin session and CSRF. Unknown clients and actions are
/// 404. Rotation returns the new secret once; delete is transactional.
async fn apply_action(
    State(context): State<Arc<ClientAdminContext>>,
    Path((record_id, action_segment)): Path<(String, String)>,
    request: Request,
) -> Response {

    run_apply_action(&context, &record_id, &action_segment, request).await
}

/// run_list_clients
///
/// @description Authorize, then return the admin-scope public client list.
/// Listing performs no write and never selects secret hashes.
async fn run_list_clients(context: &ClientAdminContext, request: Request) -> Response {

    let (parts, _body) = request.into_parts();
    if let Err(response) = authorize_admin(context, &parts.headers).await {
        return response;
    }

    let connection = match context.shared.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    let clients = match mcp_oauth_repository::list_public_clients(
        &mut connection, ClientListScope::Admin,
    ).await {
        Ok(clients) => clients,
        Err(_) => return unavailable(),
    };
    drop(connection);

    let body = ClientListResponse { clients };
    json_response(StatusCode::OK, body)
}

/// run_create_client
///
/// @description Authorize, parse and CSRF-check the create form, then delegate
/// to the service. The service returns the raw secret once; only its hash is
/// stored, so the response body is the only place it appears.
async fn run_create_client(context: &ClientAdminContext, request: Request) -> Response {

    let (parts, body) = request.into_parts();
    let browser_handoff=crate::legacy_auth_html::requested(&context.shared.database,&parts.headers);

    // Parse the bounded form before any lock; authorization and CSRF then run
    // against a single session snapshot captured for the write boundary.
    let form = match read_create_form(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    let admission = match admit_admin(context, &parts.headers, form.csrf.as_deref()).await {
        Ok(admission) => admission,
        Err(response) => return response,
    };

    let Some(client_type) = ClientType::parse(&form.client_type) else {
        return failure(StatusCode::BAD_REQUEST, "INVALID_CLIENT_TYPE");
    };
    let display_name = form.display_name;
    let redirect_uris = split_redirect_lines(&form.redirect_uris);
    let allowed_scopes = form.scopes;
    let input = NewConfidentialClient {
        display_name: &display_name,
        principal_id: None,
        redirect_uris,
        allowed_scopes,
        is_public: client_type.is_public(),
    };

    let now = current_time();
    // Re-read the live session under a held sessions lock before the write so a
    // logout or replacement after admission is refused.
    let mut guard = match begin_admin_write(context, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let connection = match context.shared.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    if let Err(error) = guard.ensure_live() {
        return boundary_failure(error);
    }
    let created = match admin_client_service::create_confidential_client(&mut connection, &input, now).await {
        Ok(created) => created,
        Err(error) => {
            let response = admin_error_response(error);
            return response;
        }
    };
    drop(connection);

    if browser_handoff {
        let payload=guard.payload_mut();
        if let Some(raw_secret) = &created.raw_secret {
            payload.insert("oauthOneTimeSecret".into(),serde_json::json!({
                "clientId":created.public.client_id,"clientSecret":raw_secret
            }));
        }
        payload.insert("flashSuccess".into(),serde_json::json!(if created.public.is_public {
            "OAuth public client created. No client secret is issued."
        } else {
            "OAuth client created."
        }));
        return browser_handoff_response(&mut guard);
    }
    let body = CreatedClientResponse {
        client: created.public,
        client_secret: created.raw_secret,
    };
    json_response(StatusCode::CREATED, body)
}

/// run_apply_action
///
/// @description Authorize, parse and CSRF-check the action form, then delegate
/// the typed action. Unknown actions are rejected before any database work.
async fn run_apply_action(
    context: &ClientAdminContext,
    record_id: &str,
    action_segment: &str,
    request: Request,
) -> Response {

    let (parts, body) = request.into_parts();
    let browser_handoff=crate::legacy_auth_html::requested(&context.shared.database,&parts.headers);

    // Parse the bounded form before any lock, then admit against one snapshot.
    let form = match read_action_form(&parts.headers, body).await {
        Ok(form) => form,
        Err(response) => return response,
    };
    let admission = match admit_admin(context, &parts.headers, form.csrf.as_deref()).await {
        Ok(admission) => admission,
        Err(response) => return response,
    };

    let Some(action) = ClientAction::parse(action_segment) else {
        return failure(StatusCode::NOT_FOUND, "UNKNOWN_ACTION");
    };

    let now = current_time();
    let mut guard = match begin_admin_write(context, &admission).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let connection = match context.shared.database.connection() {
        Some(connection) => connection,
        None => return unavailable(),
    };
    let mut connection = connection.lock().await;
    if let Err(error) = guard.ensure_live() {
        return boundary_failure(error);
    }
    let outcome = match admin_client_service::apply_client_action(
        &mut connection, record_id, action, now,
    ).await {
        Ok(outcome) => outcome,
        Err(error) => {
            let response = admin_error_response(error);
            return response;
        }
    };
    drop(connection);

    if browser_handoff {
        let payload=guard.payload_mut();
        let message=match outcome {
            ClientActionOutcome::Rotated {public,raw_secret} => {
                payload.insert("oauthOneTimeSecret".into(),serde_json::json!({
                    "clientId":public.client_id,"clientSecret":raw_secret
                }));
                "Client secret rotated.".to_owned()
            }
            _=>format!("OAuth client {action_segment} completed."),
        };
        payload.insert("flashSuccess".into(),serde_json::json!(message));
        return browser_handoff_response(&mut guard);
    }
    action_outcome_response(outcome)
}

/// browser_handoff_response
///
/// @description Keep the raw secret only in the current session, consumed by
/// the next authorized list read. Explicit JSON callers retain their reply.
fn browser_handoff_response(guard:&mut mutation_boundary_service::SessionMutationGuard<'_>)->Response {

    match guard.commit_payload() {
        Ok(())|Err(MutationBoundaryError::SessionGone)=>{},
        Err(_)=>return unavailable(),
    }
    let mut response=StatusCode::FOUND.into_response();
    response.headers_mut().insert(header::LOCATION,HeaderValue::from_static(CLIENTS_PATH));
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));

    response
}

fn action_outcome_response(outcome: ClientActionOutcome) -> Response {

    match outcome {
        ClientActionOutcome::Rotated { public, raw_secret } => {
            let body = RotatedClientResponse {
                client: public,
                client_secret: raw_secret,
                action: "rotate",
            };
            json_response(StatusCode::OK, body)
        }
        ClientActionOutcome::Enabled { public } => {
            let body = ClientStatusResponse { client: public, action: "enable" };
            json_response(StatusCode::OK, body)
        }
        ClientActionOutcome::Disabled { public } => {
            let body = ClientStatusResponse { client: public, action: "disable" };
            json_response(StatusCode::OK, body)
        }
        ClientActionOutcome::Revoked { public, access_revoked, refresh_revoked } => {
            let body = ClientRevokedResponse {
                client: public,
                action: "revoke",
                access_revoked,
                refresh_revoked,
            };
            json_response(StatusCode::OK, body)
        }
        ClientActionOutcome::Deleted { client_id, access_revoked, refresh_revoked } => {
            let body = ClientDeletedResponse {
                client_id,
                action: "delete",
                access_revoked,
                refresh_revoked,
            };
            json_response(StatusCode::OK, body)
        }
    }
}

/// authorize_admin
///
/// @description Require a signed session cookie that resolves to a current
/// admin generation. A missing or tampered cookie is 401; an existing session
/// that is not current (plain user, stale generation) is 403.
async fn authorize_admin(context: &ClientAdminContext, headers: &HeaderMap) -> Result<SessionPayload, Response> {

    let payload = match load_session(context, headers).await {
        Ok(payload) => payload,
        Err(response) => return Err(response),
    };
    if !context.admin.session_is_current(&payload) {
        return Err(failure(StatusCode::FORBIDDEN, "ADMIN_REQUIRED"));
    }

    Ok(payload)
}

/// admit_admin
///
/// @description Resolve the session once, require a current admin generation
/// and check the submitted CSRF token against that same snapshot, then return
/// the frozen admission. The write boundary re-reads the store and requires
/// this exact snapshot before the mutation commits.
async fn admit_admin(
    context: &ClientAdminContext,
    headers: &HeaderMap,
    body_csrf: Option<&str>,
) -> Result<SessionMutationAdmission, Response> {

    let payload = authorize_admin(context, headers).await?;
    let stored_csrf = payload.get("csrfToken").and_then(|value| value.as_str());
    let header_csrf = headers.get("x-csrf-token").and_then(|value| value.to_str().ok());
    if !session_security::verify_csrf(stored_csrf, body_csrf, header_csrf) {
        return Err(failure(StatusCode::FORBIDDEN, "INVALID_CSRF"));
    }

    let cookie = oauth_consent_controller::signed_session_cookie(headers)
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED"))?;
    let session_id = context.shared.signer.verify(&cookie)
        .map_err(|_| failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED"))?;
    let admission = SessionMutationAdmission::capture(session_id, &payload);

    Ok(admission)
}

/// begin_admin_write
///
/// @description Re-read the live session immediately before a mutating write
/// and hold the sessions lock until the caller finishes. A missing session maps
/// to the existing 401 contract; a replaced entry or stale generation maps to
/// the existing 403 one.
async fn begin_admin_write<'a>(
    context: &'a ClientAdminContext,
    admission: &SessionMutationAdmission,
) -> Result<mutation_boundary_service::SessionMutationGuard<'a>, Response> {

    let guard = match mutation_boundary_service::begin_admin_mutation(
        &context.shared.sessions, &context.admin, admission,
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
        MutationBoundaryError::SessionGone => failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED"),
        MutationBoundaryError::SessionChanged => failure(StatusCode::FORBIDDEN, "ADMIN_REQUIRED"),
        MutationBoundaryError::StoreFailed => unavailable(),
    }
}

/// load_session
///
/// @description Resolve the signed cookie to the current server-side session
/// snapshot. Missing, unsigned or expired sessions are a uniform 401.
async fn load_session(
    context: &ClientAdminContext,
    headers: &HeaderMap,
) -> Result<SessionPayload, Response> {

    let Some(cookie) = oauth_consent_controller::signed_session_cookie(headers) else {
        return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED"));
    };
    let Ok(session_id) = context.shared.signer.verify(&cookie) else {
        return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED"));
    };
    let now_ms = current_time().timestamp_millis();
    let mut sessions = context.shared.sessions.lock().await;
    let payload = match sessions.get(session_id, now_ms) {
        Some(payload) => payload,
        None => return Err(failure(StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED")),
    };

    Ok(payload)
}

/// read_create_form
///
/// @description Read the bounded create form as ordered key/value pairs so a
/// repeated `scopes` field is preserved instead of rejected as a duplicate
/// struct field.
async fn read_create_form(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<ClientCreateForm, Response> {

    let bytes = read_form_bytes(headers, body).await?;
    let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "INVALID_FORM"))?;
    let form = ClientCreateForm::from_pairs(pairs);

    Ok(form)
}

async fn read_action_form(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<ClientActionForm, Response> {

    let bytes = read_form_bytes(headers, body).await?;
    let form = serde_urlencoded::from_bytes(&bytes)
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "INVALID_FORM"))?;

    Ok(form)
}

async fn read_form_bytes(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<axum::body::Bytes, Response> {

    if crate::media_type(headers) != Some("application/x-www-form-urlencoded") {
        return Err(failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "INVALID_CONTENT_TYPE"));
    }

    let bytes = to_bytes(body, FORM_LIMIT_BYTES).await
        .map_err(|_| failure(StatusCode::BAD_REQUEST, "INVALID_FORM"))?;

    Ok(bytes)
}

fn admin_error_response(error: AdminClientError) -> Response {

    match error {
        AdminClientError::InvalidDisplayName => failure(StatusCode::BAD_REQUEST, "INVALID_DISPLAY_NAME"),
        AdminClientError::InvalidRedirect => failure(StatusCode::BAD_REQUEST, "INVALID_REDIRECT_URI"),
        AdminClientError::ReservedPrincipal | AdminClientError::InvalidPrincipal => {
            failure(StatusCode::BAD_REQUEST, "UNAUTHORIZED_CLIENT_IDENTITY")
        }
        AdminClientError::ClientNotFound => failure(StatusCode::NOT_FOUND, "CLIENT_NOT_FOUND"),
        AdminClientError::UnsupportedClientAction => failure(StatusCode::BAD_REQUEST, "UNSUPPORTED_CLIENT_ACTION"),
        AdminClientError::Conflict => failure(StatusCode::CONFLICT, "CLIENT_CONFLICT"),
        AdminClientError::Rollback { original, rollback } => {
            let _ = (original, rollback);
            unavailable()
        }
        AdminClientError::Token(token_error) => {
            let _ = token_error;
            unavailable()
        }
        AdminClientError::Database(internal_error) => {
            let _ = internal_error;
            unavailable()
        }
        AdminClientError::Randomness => unavailable(),
        AdminClientError::Serialization(serialization_error) => {
            let _ = serialization_error;
            unavailable()
        }
    }
}

fn split_redirect_lines(value: &str) -> Vec<String> {

    value.split('\n').map(|line| line.trim().to_owned()).collect()
}

fn json_response<T: Serialize>(status: StatusCode, body: T) -> Response {

    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));

    response
}

fn current_time() -> DateTime<Utc> {

    DateTime::<Utc>::from(SystemTime::now())
}

fn failure(status: StatusCode, code: &'static str) -> Response {

    let mut response = (status, Json(serde_json::json!({"error": code}))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

fn unavailable() -> Response {

    failure(StatusCode::SERVICE_UNAVAILABLE, "CLIENT_ADMIN_UNAVAILABLE")
}
