use laravel::db::sqlx::{self,SqliteConnection,Row};

pub(crate) enum AuditResult {
    Success,
    Denied,
    Error,
}

impl AuditResult {

    fn as_str(&self) -> &'static str {

        (match self {
            Self::Success => "SUCCESS",
            Self::Denied => "DENIED",
            Self::Error => "ERROR",
        }) as _
    }
}

pub(crate) struct AuditPayload {
    pub json: Option<String>,
    pub truncated: bool,
}

pub(crate) struct McpAudit<'a> {
    pub id: &'a str,
    pub request_id: &'a str,
    pub client_id: &'a str,
    pub principal_id: &'a str,
    pub actor_id: &'a str,
    pub method: &'a str,
    pub tool_name: Option<&'a str>,
    pub result: AuditResult,
    pub http_status: u16,
    pub duration_ms: i64,
    pub request: AuditPayload,
    pub response: AuditPayload,
    pub created_at: &'a str,
}

/// record
///
/// @description Persist a single authenticated request audit using the
/// baseline table. Payloads must already be sanitized and bounded.
pub(crate) async fn record(connection: &mut SqliteConnection,audit: &McpAudit<'_>) -> Result<(),sqlx::Error> {

    sqlx::query("INSERT INTO mcp_request_audit
        (id,request_id,client_id,principal_id,actor_id,mcp_method,tool_name,result,http_status,duration_ms,
        request_payload,response_payload,request_truncated,response_truncated,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(audit.id).bind(audit.request_id).bind(audit.client_id).bind(audit.principal_id)
        .bind(audit.actor_id).bind(audit.method).bind(audit.tool_name).bind(audit.result.as_str())
        .bind(i64::from(audit.http_status)).bind(audit.duration_ms)
        .bind(&audit.request.json).bind(&audit.response.json)
        .bind(audit.request.truncated).bind(audit.response.truncated).bind(audit.created_at)
        .execute(connection).await?;

    Ok(())
}

#[derive(serde::Serialize)]
pub(crate) struct OwnerAuditSummary {
    created_at:String,
    mcp_method:String,
    tool_name:Option<String>,
    result:String,
    http_status:i64,
}

#[derive(serde::Serialize)]
pub(crate) struct AdminAuditSummary {
    id:String,
    request_id:String,
    client_id:Option<String>,
    principal_id:Option<String>,
    actor_id:Option<String>,
    mcp_method:String,
    tool_name:Option<String>,
    result:String,
    http_status:i64,
    duration_ms:i64,
    request_truncated:i64,
    response_truncated:i64,
    created_at:String,
    client_display_name:Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all="camelCase")]
pub(crate) struct AuditFilters {
    pub query:String,
    pub client_id:String,
    pub tool_name:String,
    pub result:String,
}

pub(crate) struct AuditPage {
    pub logs:Vec<AdminAuditSummary>,
    pub total:i64,
    pub tool_names:Vec<String>,
}

/// list_for_owner
///
/// @description Match the baseline immutable historical principal, including
/// public OAuth client activity. No raw audit payload or other owner identity.
pub(crate) async fn list_for_owner(connection:&mut SqliteConnection,owner_id:&str) -> Result<Vec<OwnerAuditSummary>,sqlx::Error> {

    if owner_id.is_empty() {
        return Ok(Vec::new());
    }
    let principal = format!("principal:user:{owner_id}");
    let rows = sqlx::query("SELECT created_at,mcp_method,tool_name,result,http_status
        FROM mcp_request_audit WHERE principal_id=? ORDER BY created_at DESC,id DESC LIMIT 100")
        .bind(principal).fetch_all(connection).await?;
    let mut logs = Vec::new();
    for row in rows {
        logs.push(OwnerAuditSummary {
            created_at:row.try_get("created_at")?,mcp_method:row.try_get("mcp_method")?,
            tool_name:row.try_get("tool_name")?,result:row.try_get("result")?,http_status:row.try_get("http_status")?,
        });
    }

    Ok(logs)
}

/// has_admin_runtime_call
///
/// @description Match the baseline onboarding "first call" probe: a SUCCESS
/// runtime_info tools/call already recorded for an unowned, active client.
/// This is read-only evidence, never a synthetic readiness claim.
pub(crate) async fn has_admin_runtime_call(connection:&mut SqliteConnection) -> Result<bool,sqlx::Error> {

    let found = sqlx::query_scalar::<_,String>(
        "SELECT a.id FROM mcp_request_audit a
         JOIN mcp_oauth_clients c ON c.client_id = a.client_id
         WHERE c.owner_user_id IS NULL AND c.status = 'active'
           AND a.mcp_method = 'tools/call' AND a.tool_name = 'runtime_info' AND a.result = 'SUCCESS'
         LIMIT 1",
    )
    .fetch_optional(connection)
    .await?;
    let found = found.is_some();

    Ok(found)
}

/// list_admin_page
///
/// @description Admin-only summary projection with bound filter and page
/// parameters and the baseline default page size. Caller owns the database
/// lock throughout the read.
pub(crate) async fn list_admin_page(connection:&mut SqliteConnection,filters:&AuditFilters,page:i64) -> Result<AuditPage,sqlx::Error> {

    let audit_page = list_admin_page_sized(connection,filters,page,20).await?;

    Ok(audit_page)
}

/// list_admin_page_sized
///
/// @description Same bound filter and ordering semantics as `list_admin_page`
/// with a caller-supplied page size. The controller validates the size against
/// the baseline whitelist; this layer only keeps the offset arithmetic in one
/// place so the default 20-row view cannot drift from the paged view.
pub(crate) async fn list_admin_page_sized(connection:&mut SqliteConnection,filters:&AuditFilters,page:i64,per_page:i64) -> Result<AuditPage,sqlx::Error> {

    let pattern = format!("%{}%",filters.query);
    let limit = per_page;
    let offset = (page.clamp(1,100000)-1)*limit;
    let rows = sqlx::query("SELECT a.id,a.request_id,a.client_id,a.principal_id,a.actor_id,a.mcp_method,a.tool_name,
        a.result,a.http_status,a.duration_ms,a.request_truncated,a.response_truncated,a.created_at,
        c.display_name AS client_display_name FROM mcp_request_audit a LEFT JOIN mcp_oauth_clients c ON c.client_id=a.client_id
    WHERE (?1='' OR a.client_id=?1)
      AND (?2='' OR a.tool_name=?2)
      AND (?3='' OR a.result=?3)
      AND (?4='' OR a.request_id LIKE ?5 OR a.mcp_method LIKE ?5
        OR COALESCE(a.tool_name,'') LIKE ?5 OR COALESCE(a.client_id,'') LIKE ?5
        OR COALESCE(a.principal_id,'') LIKE ?5 OR COALESCE(c.display_name,'') LIKE ?5) ORDER BY a.created_at DESC,a.id DESC LIMIT ?6 OFFSET ?7")
        .bind(&filters.client_id).bind(&filters.tool_name).bind(&filters.result)
        .bind(&filters.query).bind(&pattern).bind(limit).bind(offset).fetch_all(&mut *connection).await?;
    let mut logs = Vec::new();
    for row in rows {
        logs.push(AdminAuditSummary {
            id:row.try_get("id")?,request_id:row.try_get("request_id")?,client_id:row.try_get("client_id")?,
            principal_id:row.try_get("principal_id")?,actor_id:row.try_get("actor_id")?,mcp_method:row.try_get("mcp_method")?,
            tool_name:row.try_get("tool_name")?,result:row.try_get("result")?,http_status:row.try_get("http_status")?,
            duration_ms:row.try_get("duration_ms")?,request_truncated:row.try_get("request_truncated")?,
            response_truncated:row.try_get("response_truncated")?,created_at:row.try_get("created_at")?,
            client_display_name:row.try_get("client_display_name")?,
        });
    }
    let total = sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM mcp_request_audit a LEFT JOIN mcp_oauth_clients c ON c.client_id=a.client_id
    WHERE (?1='' OR a.client_id=?1)
      AND (?2='' OR a.tool_name=?2)
      AND (?3='' OR a.result=?3)
      AND (?4='' OR a.request_id LIKE ?5 OR a.mcp_method LIKE ?5
        OR COALESCE(a.tool_name,'') LIKE ?5 OR COALESCE(a.client_id,'') LIKE ?5
        OR COALESCE(a.principal_id,'') LIKE ?5 OR COALESCE(c.display_name,'') LIKE ?5)")
        .bind(&filters.client_id).bind(&filters.tool_name).bind(&filters.result)
        .bind(&filters.query).bind(&pattern).fetch_one(&mut *connection).await?;
    let tool_names = sqlx::query_scalar::<_,String>("SELECT DISTINCT tool_name FROM mcp_request_audit
        WHERE tool_name IS NOT NULL AND tool_name<>'' ORDER BY tool_name ASC")
        .fetch_all(connection).await?;
    let page = AuditPage {logs,total,tool_names};

    Ok(page)
}
