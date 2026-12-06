use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::auth::oauth_resource_service::AuthenticationError;
use crate::auth::oauth_token_service::{self, CodeRequest, RefreshRequest, RevokeRequest, TokenError, TokenPolicy};
use crate::database::runtime::DatabaseRuntime;

const FORM_LIMIT_BYTES: usize = 64 * 1024;
const JSON_LIMIT_BYTES: usize = 1024 * 1024;
const BASIC_CHALLENGE: &str = "Basic realm=\"mcp_worker Gateway\"";

/// FixtureTokenEndpoint
///
/// @description Explicit isolated handler context. Not registered in the
/// default application; rate limiting and full route parity remain required.
pub struct FixtureTokenEndpoint {
    pub database: Arc<DatabaseRuntime>,
    pub resource: String,
    pub access_ttl_seconds: i64,
    pub refresh_ttl_seconds: i64,
}

#[derive(Deserialize)]
struct TokenForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    resource: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    token: Option<String>,
    token_type_hint: Option<String>,
}

struct ClientCredentials {
    client_id: String,
    client_secret: Option<Zeroizing<String>>,
}

#[derive(Serialize)]
struct OAuthFailure {
    error: &'static str,
    error_description: &'static str,
}

struct Failure {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
}

/// token
///
/// @description Parse bounded OAuth form/JSON input, authenticate and exchange
/// via the service, and emit non-cacheable JSON. The route is test-only until
/// rate limiting and the remaining HTTP contracts have been verified.
pub async fn token(
    State(context): State<Arc<FixtureTokenEndpoint>>,
    request: Request,
) -> Response {

    let mut response = match handle_token(&context, request).await {
        Ok(response) => Json(response).into_response(),
        Err(failure) => failure_response(failure),
    };

    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));

    response
}

/** Isolated RFC7009 revocation handler; not registered in default startup. */
pub async fn revoke(
    State(context): State<Arc<FixtureTokenEndpoint>>,
    request: Request,
) -> Response {

    match handle_revoke(&context, request).await {
        Ok(()) => Json(serde_json::json!({})).into_response(),
        Err(failure) => failure_response(failure),
    }
}


async fn handle_token(
    context: &FixtureTokenEndpoint,
    request: Request,
) -> Result<oauth_token_service::TokenResponse, Failure> {

    let connection = context.database.connection().ok_or(Failure {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "temporarily_unavailable",
        description: "Database is not configured or unavailable.",
    })?;

    let (headers, form) = parse_form(request).await?;
    let credentials = extract_credentials(&headers, &form)?;
    let client_secret = credentials.client_secret.as_ref().map(|secret| secret.as_str());

    let mut connection = connection.lock().await;
    let (resource,access_ttl_seconds,refresh_ttl_seconds) = if matches!(context.database.as_ref(),DatabaseRuntime::DevGateway(_)) {
        let (access,refresh) = crate::services::admin_settings_service::runtime_token_lifetimes(&mut connection).await
            .map_err(|_| runtime_policy_unavailable())?;
        let base = context.resource.strip_suffix("/mcp").ok_or_else(runtime_policy_unavailable)?;
        let base = crate::services::admin_settings_service::runtime_public_base(&mut connection,base).await
            .map_err(|_| runtime_policy_unavailable())?;
        (format!("{base}/mcp"),access,refresh)
    } else {
        (context.resource.clone(),context.access_ttl_seconds,context.refresh_ttl_seconds)
    };
    let policy = TokenPolicy {resource:&resource,access_ttl_seconds,refresh_ttl_seconds};
    let now = DateTime::<Utc>::from(SystemTime::now());

    let response = match form.grant_type.as_deref() {
        Some("authorization_code") => {
            let request = CodeRequest {
                client_id: &credentials.client_id,
                client_secret,
                code: form.code.as_deref().unwrap_or(""),
                redirect_uri: form.redirect_uri.as_deref().unwrap_or(""),
                resource: form.resource.as_deref(),
                verifier: form.code_verifier.as_deref().unwrap_or(""),
            };

            oauth_token_service::exchange_code(&mut connection, &request, &policy, now).await
        }
        Some("refresh_token") => {
            let request = RefreshRequest {
                client_id: &credentials.client_id,
                client_secret,
                refresh_token: form.refresh_token.as_deref().unwrap_or(""),
                resource: form.resource.as_deref(),
                scope: form.scope.as_deref(),
            };

            oauth_token_service::exchange_refresh(&mut connection, &request, &policy, now).await
        }
        _ => return Err(Failure {
            status: StatusCode::BAD_REQUEST,
            code: "unsupported_grant_type",
            description: "Supported grant types: authorization_code, refresh_token.",
        }),
    };

    response.map_err(map_token_error)
}

async fn handle_revoke(context: &FixtureTokenEndpoint, request: Request) -> Result<(), Failure> {

    let connection = context.database.connection().ok_or(Failure {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "temporarily_unavailable",
        description: "Database is not configured or unavailable.",
    })?;

    let (headers, form) = parse_form(request).await?;
    let credentials = extract_credentials(&headers, &form)?;
    let client_secret = credentials.client_secret.as_ref().map(|secret| secret.as_str());
    let revoke_request = RevokeRequest {
        client_id: &credentials.client_id,
        client_secret,
        token: form.token.as_deref().unwrap_or(""),
        token_type_hint: form.token_type_hint.as_deref(),
    };

    let mut connection = connection.lock().await;
    let now = DateTime::<Utc>::from(SystemTime::now());

    oauth_token_service::revoke(&mut connection, &revoke_request, now)
        .await.map_err(map_token_error)?;

    Ok(())
}

fn runtime_policy_unavailable() -> Failure {

    Failure {status:StatusCode::SERVICE_UNAVAILABLE,code:"temporarily_unavailable",description:"MCP configuration is unavailable."}
}

async fn parse_form(request: Request) -> Result<(HeaderMap, TokenForm), Failure> {

    let (parts, body) = request.into_parts();
    let content_type = parts.headers.get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or("");

    let limit = match content_type {
        "application/x-www-form-urlencoded" => FORM_LIMIT_BYTES,
        "application/json" => JSON_LIMIT_BYTES,
        _ => return Err(invalid_request("Unsupported content type.")),
    };

    let bytes = to_bytes(body, limit).await
        .map_err(|_| invalid_request("Request body exceeds limit or is invalid."))?;

    let form: TokenForm = if content_type == "application/json" {
        serde_json::from_slice(&bytes).map_err(|_| invalid_request("Invalid JSON parameters."))?
    } else {
        serde_urlencoded::from_bytes(&bytes).map_err(|_| invalid_request("Invalid form parameters."))?
    };

    let parsed = (parts.headers, form);

    Ok(parsed)
}

fn extract_credentials(headers: &HeaderMap, form: &TokenForm) -> Result<ClientCredentials, Failure> {

    let mut authorization_values = headers.get_all(header::AUTHORIZATION).iter();

    if let Some(value) = authorization_values.next() {
        if authorization_values.next().is_some() {
            return Err(invalid_client());
        }

        if form.client_id.is_some() || form.client_secret.is_some() {
            return Err(invalid_request("Multiple client authentication methods."));
        }

        let value = value.to_str().map_err(|_| invalid_client())?;
        let (scheme, encoded) = value.split_once(' ').ok_or_else(invalid_client)?;

        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(invalid_client());
        }

        let decoded = Zeroizing::new(STANDARD.decode(encoded.trim()).map_err(|_| invalid_client())?);
        let decoded_text = std::str::from_utf8(&decoded).map_err(|_| invalid_client())?;
        let (client_id, client_secret) = decoded_text.split_once(':').ok_or_else(invalid_client)?;
        let client_id = percent_decode_str(client_id).decode_utf8().map_err(|_| invalid_client())?;
        let client_secret = percent_decode_str(client_secret).decode_utf8().map_err(|_| invalid_client())?;

        if client_id.is_empty() {
            return Err(invalid_client());
        }

        let credentials = ClientCredentials {
            client_id: client_id.into_owned(),
            client_secret: Some(Zeroizing::new(client_secret.into_owned())),
        };

        return Ok(credentials);
    }

    let client_id = form.client_id.as_deref().map(str::trim)
        .filter(|value| !value.is_empty()).ok_or_else(invalid_client)?;

    let credentials = ClientCredentials {
        client_id: client_id.to_owned(),
        client_secret: form.client_secret.as_deref().map(|secret| Zeroizing::new(secret.trim().to_owned())),
    };

    Ok(credentials)
}

fn map_token_error(error: TokenError) -> Failure {

    match error {
        TokenError::Authentication(AuthenticationError::Database(_))
        | TokenError::Database(_) | TokenError::Exchange(_) | TokenError::Rollback { .. }
        | TokenError::Randomness | TokenError::Serialization(_) | TokenError::InvalidPolicy => Failure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "server_error",
            description: "OAuth request could not be completed.",
        },
        TokenError::Authentication(_) => invalid_client(),
        TokenError::MissingCode => invalid_request("Missing required parameter: code"),
        TokenError::MissingToken => invalid_request("Missing required parameter: token"),
        TokenError::MissingRefreshToken => invalid_request("Missing required parameter: refresh_token"),
        TokenError::MissingVerifier => invalid_grant("Missing required PKCE parameter: code_verifier"),
        TokenError::InvalidGrant => invalid_grant("Invalid authorization grant."),
        TokenError::ExpiredGrant => invalid_grant("Authorization grant has expired."),
        TokenError::InvalidOwner => invalid_grant("The authorizing user is no longer active."),
        TokenError::Pkce(_) => invalid_grant("PKCE code_verifier verification failed."),
        TokenError::RefreshReplay => invalid_grant("Refresh token has already been used. Compromised token family revoked."),
        TokenError::InvalidTarget => Failure {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_target",
            description: "Resource does not match original token grant.",
        },
        TokenError::InvalidScope => Failure {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_scope",
            description: "Requested scope is not permitted.",
        },
    }
}

fn invalid_request(description: &'static str) -> Failure {

    Failure { status: StatusCode::BAD_REQUEST, code: "invalid_request", description }
}

fn invalid_grant(description: &'static str) -> Failure {

    Failure { status: StatusCode::BAD_REQUEST, code: "invalid_grant", description }
}

fn invalid_client() -> Failure {

    Failure {
        status: StatusCode::UNAUTHORIZED,
        code: "invalid_client",
        description: "Client authentication failed.",
    }
}

fn failure_response(failure: Failure) -> Response {

    let body = OAuthFailure { error: failure.code, error_description: failure.description };
    let mut response = (failure.status, Json(body)).into_response();

    if failure.code == "invalid_client" {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(BASIC_CHALLENGE));
    }

    response
}
