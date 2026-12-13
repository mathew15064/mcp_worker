use std::sync::OnceLock;
use std::time::SystemTime;

use chrono::{DateTime,SecondsFormat,Utc};
use laravel::db::sqlx::SqliteConnection;
use rmcp::model::Tool;
use serde::Serialize;
use serde_json::Value;

use crate::auth::oauth_resource_service::{self,READ_SCOPE};
use crate::services::mcp_tool_service::{McpToolAuth,ToolFailure};

struct RuntimeIdentity {
    initialized_at: String,
    runtime_id: String,
}

static RUNTIME: OnceLock<RuntimeIdentity> = OnceLock::new();

#[derive(Serialize)]
struct RuntimeInfo<'a> {
    app_name: &'static str,
    app_version: &'static str,
    git_sha: Option<&'static str>,
    build_time: Option<&'static str>,
    source_fingerprint: &'static str,
    tool_schema_hash: String,
    tool_count: usize,
    started_at: &'a str,
    runtime_id: &'a str,
    pid: u32,
    node_version: Option<&'static str>,
    node_env: Option<&'static str>,
    backend: &'static str,
    identity_scope: &'static str,
}

/// initialize
///
/// @description Capture process-local fixture identity at router construction,
/// rather than invent a deployed commit or Node runtime.
pub(crate) fn initialize() {

    RUNTIME.get_or_init(|| RuntimeIdentity {
        initialized_at:DateTime::<Utc>::from(SystemTime::now()).to_rfc3339_opts(SecondsFormat::Millis,true),
        runtime_id:uuid::Uuid::new_v4().to_string(),
    });
}

/// browser_runtime
///
/// @description Preserve the existing React field names while identifying the
/// actual Rust development runtime, not fabricating a Node build identity.
pub(crate) fn browser_runtime(tool_count:usize,production:bool) -> Value {

    let metadata=serde_json::json!({
        "version":env!("CARGO_PKG_VERSION"),
        "gitSha":validated_git_sha(option_env!("MCP_WORKER_GIT_SHA")),
        "buildTime":validated_build_time(option_env!("MCP_WORKER_BUILD_TIME")),
        "startedAt":RUNTIME.get().map(|identity|identity.initialized_at.as_str()),
        "nodeEnv":if production {"production"} else {"development"},
        "toolCount":tool_count
    });

    metadata
}

/// runtime_info
///
/// @description Return the compiled Rust fixture fingerprint and actual
/// exposed catalog after current bearer and read scope verification.
pub(crate) async fn runtime_info(connection: &mut SqliteConnection,auth: &McpToolAuth,catalog: &[Tool]) -> Result<Value,ToolFailure> {

    let principal = oauth_resource_service::verify_access_token(connection,&auth.token,&auth.resource,DateTime::<Utc>::from(SystemTime::now()))
        .await.map_err(|_| ToolFailure("UNAUTHORIZED"))?;
    principal.require_scope(READ_SCOPE).map_err(|_| ToolFailure("INSUFFICIENT_SCOPE"))?;

    let identity = RUNTIME.get().ok_or(ToolFailure("RUNTIME_IDENTITY_UNAVAILABLE"))?;
    let schema = serde_json::to_vec(catalog).map_err(|_| ToolFailure("SERIALIZATION_FAILED"))?;
    let schema_hash = ring::digest::digest(&ring::digest::SHA256,&schema);
    let response = RuntimeInfo {
        app_name:"mcp_worker",app_version:env!("CARGO_PKG_VERSION"),
        git_sha:validated_git_sha(option_env!("MCP_WORKER_GIT_SHA")),
        build_time:validated_build_time(option_env!("MCP_WORKER_BUILD_TIME")),
        source_fingerprint:env!("MCP_V4_SOURCE_FINGERPRINT"),
        tool_schema_hash:hex::encode(schema_hash.as_ref()),tool_count:catalog.len(),
        started_at:&identity.initialized_at,runtime_id:&identity.runtime_id,
        pid:std::process::id(),node_version:None,node_env:None,
        backend:"rust",identity_scope:"fixture-router-initialization",
    };
    let result = serde_json::to_value(response).map_err(|_| ToolFailure("SERIALIZATION_FAILED"))?;

    Ok(result)
}

/// validated_git_sha
///
/// @description Only expose a full build-supplied Git object identifier.
fn validated_git_sha(value: Option<&str>) -> Option<&str> {

    value.filter(|sha| matches!(sha.len(),40|64) && sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// validated_build_time
///
/// @description Only expose an explicitly provided RFC3339 build timestamp.
fn validated_build_time(value: Option<&str>) -> Option<&str> {

    value.filter(|timestamp| timestamp.len()<=40 && DateTime::parse_from_rfc3339(timestamp).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_build_metadata_is_optional_and_validated() {

        let sha = "a".repeat(40);
        assert_eq!(validated_git_sha(Some(&sha)),Some(sha.as_str()));
        assert_eq!(validated_git_sha(None),None);
        assert_eq!(validated_git_sha(Some("unknown")),None);
        assert_eq!(validated_git_sha(Some(&"g".repeat(40))),None);
        assert_eq!(validated_build_time(Some("2026-12-05T16:00:00Z")),Some("2026-12-05T16:00:00Z"));
        assert_eq!(validated_build_time(Some("unknown")),None);
        assert_eq!(validated_build_time(Some("private fixture metadata")),None);
        assert_eq!(validated_build_time(None),None);
    }
}
