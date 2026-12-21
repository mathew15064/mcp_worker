//! Explicit production configuration. No dotenv loading or implicit secrets.
use std::net::{IpAddr,SocketAddr};
use std::path::PathBuf;
use url::Url;

pub(crate) struct ProductionConfig {
    pub address:SocketAddr,
    pub directory:PathBuf,
    pub origin:String,
    pub admin_username:String,
    pub admin_password:String,
    pub session_secret:String,
    pub application_key:String,
    pub passkeys_enabled:bool,
    pub local_http_cookie:bool,
    pub max_sessions:Option<usize>,
    pub login_limit:u32,
    pub login_window_ms:u64,
    pub trusted_proxy:Option<IpAddr>,
    pub personal_bundle:Option<crate::services::personal_worker_bundle::PersonalWorkerBundle>,
    pub mcp_defaults:crate::services::admin_settings_service::McpSettingsView,
    pub cluster:Option<std::sync::Arc<crate::services::cluster_service::ClusterConfig>>,
}

/// read
///
/// @description Map the existing ENV contract without deriving security policy from request headers.
pub(crate) fn read() -> Result<ProductionConfig,&'static str> {

    if std::env::var("NODE_ENV").as_deref()!=Ok("production") {
        return Err("NODE_ENV=production required");
    }
    let port = std::env::var("PORT").unwrap_or_else(|_| "80".to_owned()).parse::<u16>()
        .map_err(|_| "invalid PORT")?;
    if port==0 { return Err("invalid PORT"); }
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_owned()).parse::<IpAddr>()
        .map_err(|_| "invalid HOST")?;
    let address = SocketAddr::new(host,port);
    let database_path = PathBuf::from(std::env::var("DATABASE_PATH")
        .unwrap_or_else(|_| "/app/data/mcp_worker.sqlite".to_owned()));
    if !database_path.is_absolute() || database_path.file_name().and_then(|name| name.to_str())!=Some("mcp_worker.sqlite") {
        return Err("DATABASE_PATH must identify existing canonical mcp_worker.sqlite");
    }
    let directory = database_path.parent().ok_or("invalid DATABASE_PATH")?.to_owned();
    let (origin,local_http) = validate_origin(&required("MCP_PUBLIC_BASE_URL")?)?;
    let cookie_setting = std::env::var("COOKIE_SECURE").unwrap_or_else(|_| "true".to_owned());
    if !matches!(cookie_setting.as_str(),"true"|"false") { return Err("invalid COOKIE_SECURE"); }
    if !local_http && cookie_setting=="false" { return Err("HTTPS requires secure session cookies"); }
    if local_http && cookie_setting!="false" { return Err("local HTTP requires explicit COOKIE_SECURE=false"); }
    let proxy = std::env::var("TRUST_PROXY").unwrap_or_else(|_| "false".to_owned());
    if !matches!(proxy.as_str(),"false"|"true"|"0"|"1") { return Err("unsupported TRUST_PROXY"); }
    // Only the explicitly trusted immediate peer may provide a single client IP.
    let trusted_proxy = if matches!(proxy.as_str(),"true"|"1") {
        Some(required("MCP_WORKER_TRUSTED_PROXY_IP")?.parse::<IpAddr>().map_err(|_| "invalid trusted proxy IP")?)
    } else { None };
    let login_limit = bounded_integer("LOGIN_RATE_LIMIT_MAX",5,1,10000)? as u32;
    let login_window_ms = bounded_integer("LOGIN_RATE_LIMIT_WINDOW_MS",900_000,1000,86_400_000)? as u64;
    let enabled = match std::env::var("MCP_ENABLED").as_deref() {
        Ok("false") => false,
        Ok("true")|Err(std::env::VarError::NotPresent) => true,
        _ => return Err("invalid MCP_ENABLED"),
    };
    crate::repositories::mcp_audit_repository::configured_retention_limit()?;
    let mcp_defaults = crate::services::admin_settings_service::McpSettingsView {
        enabled,public_base_url:origin.clone(),
        access_token_ttl_seconds:bounded_integer("MCP_ACCESS_TOKEN_TTL_SECONDS",900,60,86400)?,
        refresh_token_ttl_seconds:bounded_integer("MCP_REFRESH_TOKEN_TTL_SECONDS",2592000,3600,31536000)?,
        auth_code_ttl_seconds:bounded_integer("MCP_AUTH_CODE_TTL_SECONDS",300,60,3600)?,
        rate_limit_per_minute:bounded_integer("MCP_RATE_LIMIT_PER_MINUTE",120,1,10000)?,
    };
    let passkeys_enabled = match std::env::var("MCP_WORKER_PASSKEYS_ENABLED").as_deref() {
        Ok("1") => true,
        Ok("0")|Err(std::env::VarError::NotPresent) => false,
        _ => return Err("invalid MCP_WORKER_PASSKEYS_ENABLED"),
    };
    if passkeys_enabled && local_http { return Err("passkeys require HTTPS"); }
    let max_sessions = match std::env::var("ADMIN_SESSION_MAX") {
        Ok(value) => {
            let count = value.parse::<usize>().map_err(|_| "invalid ADMIN_SESSION_MAX")?;
            if !(10..=10_000).contains(&count) { return Err("invalid ADMIN_SESSION_MAX"); }
            Some(count)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid ADMIN_SESSION_MAX"),
    };
    let admin_username = std::env::var("ADMIN_USERNAME").unwrap_or_else(|_| "admin".to_owned());
    if admin_username.trim().is_empty() { return Err("invalid ADMIN_USERNAME"); }
    let admin_password = required("ADMIN_PASSWORD")?;
    if admin_password.trim().encode_utf16().count()<8 { return Err("invalid ADMIN_PASSWORD"); }
    let session_secret = required("SESSION_SECRET")?;
    if session_secret.trim().len()<32 || matches!(session_secret.trim(),"mcp_worker-default-secret"|"change-this-to-a-secure-random-64-character-hex-string") {
        return Err("invalid SESSION_SECRET");
    }
    let application_key = match std::env::var("APP_ENCRYPTION_KEY") {
        Ok(value) if !value.is_empty() => value,
        Ok(_) | Err(std::env::VarError::NotPresent) => required("TERMINAL_CREDENTIAL_KEY")?,
        Err(_) => return Err("invalid APP_ENCRYPTION_KEY"),
    };
    crate::services::application_key_service::read_key(Some(&application_key),None)
        .map_err(|_| "invalid APP_ENCRYPTION_KEY")?;
    let personal_bundle = match (std::env::var("MCP_WORKER_PERSONAL_BUNDLE_COMMIT"),std::env::var("MCP_WORKER_PERSONAL_MANIFEST_SHA256")) {
        (Err(std::env::VarError::NotPresent),Err(std::env::VarError::NotPresent)) => None,
        (Ok(commit),Ok(manifest)) if commit.is_empty() && manifest.is_empty() => None,
        (Ok(commit),Ok(manifest)) if !local_http => {
            Some(crate::services::personal_worker_bundle::PersonalWorkerBundle::pinned_personal(
                PathBuf::from("/app/worker-personal"),commit,manifest).ok_or("invalid pinned personal Worker bundle")?)
        }
        _ => return Err("personal Worker distribution requires HTTPS and both bundle pins"),
    };
    let cluster = match (std::env::var("MCP_WORKER_CLUSTER_ID"),std::env::var("MCP_WORKER_CLUSTER_PEERS")) {
        (Err(std::env::VarError::NotPresent),Err(std::env::VarError::NotPresent)) => None,
        (Ok(id),Ok(peers)) => Some(std::sync::Arc::new(
            crate::services::cluster_service::ClusterConfig::parse(&id,&peers)
                .map_err(|_| "invalid cluster configuration")?,
        )),
        _ => return Err("cluster mode requires both MCP_WORKER_CLUSTER_ID and MCP_WORKER_CLUSTER_PEERS"),
    };
    let config = ProductionConfig {
        address,directory,origin,admin_username,admin_password,session_secret,application_key,
        passkeys_enabled,local_http_cookie:local_http,max_sessions,login_limit,login_window_ms,trusted_proxy,mcp_defaults,personal_bundle,cluster,
    };

    Ok(config)
}

fn required(name:&'static str) -> Result<String,&'static str> {

    let value = std::env::var(name).map_err(|_| name)?;
    if value.trim().is_empty() { return Err(name); }
    Ok(value)
}

fn bounded_integer(name:&'static str,default:i64,minimum:i64,maximum:i64) -> Result<i64,&'static str> {

    match std::env::var(name) {
        Ok(value) => value.parse::<i64>().ok().filter(|number| (minimum..=maximum).contains(number)).ok_or(name),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(name),
    }
}

pub(crate) fn validate_origin(raw:&str) -> Result<(String,bool),&'static str> {

    let parsed = Url::parse(raw).map_err(|_| "invalid MCP_PUBLIC_BASE_URL")?;
    if parsed.host().is_none() || !parsed.username().is_empty() || parsed.password().is_some()
        || parsed.path()!="/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("MCP_PUBLIC_BASE_URL must be an origin");
    }
    let local_http = parsed.scheme()=="http" && match parsed.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    if parsed.scheme()!="https" && !local_http { return Err("HTTPS public origin required"); }
    let origin = parsed.origin().ascii_serialization();
    Ok((origin,local_http))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_only_and_local_http() {
        assert_eq!(validate_origin("https://example.invalid/").unwrap(),("https://example.invalid".to_owned(),false));
        assert_eq!(validate_origin("http://127.0.0.1:3333").unwrap(),("http://127.0.0.1:3333".to_owned(),true));
        for invalid in ["http://example.invalid","https://user@example.invalid","https://example.invalid/path","https://example.invalid/?a=b","https://example.invalid/#fragment","file:///tmp"] {
            assert!(validate_origin(invalid).is_err());
        }
    }
}
