pub mod auth;
pub mod worker_controller;
pub mod mcp_controller;
pub mod browser_auth_controller;
pub mod worker_action_controller;
pub mod account_profile_controller;
pub mod account_clients_controller;
pub mod admin_user_controller;
pub mod admin_settings_controller;
pub mod admin_client_controller;
pub mod worker_enrollment_controller;
pub mod worker_enrollment_protocol_controller;
pub mod admin_audit_controller;
pub mod registration_controller;
pub mod worker_update_check_controller;
pub mod gateway_router;
pub mod gateway;
mod production_config;
pub mod worker_distribution_gate;
mod personal_worker_distribution;
pub mod oauth_token_controller;
pub mod oauth_consent_controller;
pub mod database;
pub mod repositories;
pub mod services;

mod passkey_controller;
mod legacy_auth_html;
mod mcp_tools;

// Preserve the original untrimmed media type; callers that accepted
// surrounding whitespace continue to trim it explicitly.
fn media_type(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers.get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
}
