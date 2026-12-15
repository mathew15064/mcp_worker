use laravel::db::sqlx::{self,Connection,SqliteConnection,Row};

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

    let limit = match configured_retention_limit() {
        Ok(limit) => limit,
        Err(error) => {
            // Invalid configuration must not silently delete rows or stop logging.
            eprintln!("MCP audit retention disabled: {error}");
            None
        }
    };
    record_with_limit(connection, audit, limit).await
}

pub(crate) fn configured_retention_limit() -> Result<Option<i64>, &'static str> {

    match std::env::var("MCP_AUDIT_MAX_RECORDS") {
        Ok(value) => parse_retention_limit(Some(&value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("invalid MCP_AUDIT_MAX_RECORDS"),
    }
}

fn parse_retention_limit(value: Option<&str>) -> Result<Option<i64>, &'static str> {

    value.map(|value| value.parse::<i64>().ok().filter(|limit| (1..=100_000).contains(limit))
        .ok_or("invalid MCP_AUDIT_MAX_RECORDS")).transpose()
}

async fn record_with_limit(connection: &mut SqliteConnection, audit: &McpAudit<'_>, limit: Option<i64>) -> Result<(), sqlx::Error> {

    if let Some(limit) = limit {
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        insert_audit(&mut transaction, audit).await?;
        // Preserve only a compact witness of an actual successful runtime call
        // for each existing client before its audit row leaves the window.
        sqlx::query("INSERT INTO system_settings (key,value,updated_at)
            SELECT 'mcp.audit.runtime_evidence.' || c.id, a.id, a.created_at
            FROM mcp_request_audit a JOIN mcp_oauth_clients c ON c.client_id=a.client_id
            WHERE a.mcp_method='tools/call' AND a.tool_name='runtime_info' AND a.result='SUCCESS'
              AND a.id IN (SELECT id FROM mcp_request_audit ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET ?)
            ORDER BY a.created_at DESC,a.id DESC ON CONFLICT(key) DO NOTHING")
            .bind(limit).execute(&mut *transaction).await?;
        sqlx::query("DELETE FROM mcp_request_audit WHERE id IN
            (SELECT id FROM mcp_request_audit ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET ?)")
            .bind(limit).execute(&mut *transaction).await?;
        transaction.commit().await?;
    } else {
        insert_audit(connection, audit).await?;
    }
    Ok(())
}

pub(crate) async fn insert_audit(connection: &mut SqliteConnection, audit: &McpAudit<'_>) -> Result<(), sqlx::Error> {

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
         UNION ALL
         SELECT s.value FROM system_settings s
         JOIN mcp_oauth_clients c ON s.key = 'mcp.audit.runtime_evidence.' || c.id
         WHERE c.owner_user_id IS NULL AND c.status = 'active' AND s.value <> ''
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

#[cfg(test)]
mod retention_tests {
    use super::*;

    async fn database() -> SqliteConnection {

        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        crate::database::migrations::migrate_schema(&mut connection).await.unwrap();
        connection
    }

    fn audit(id: &str) -> McpAudit<'_> {

        McpAudit { id, request_id:id, client_id:"fixture-client", principal_id:"principal:fixture",
            actor_id:"fixture-actor", method:"tools/list", tool_name:None, result:AuditResult::Success,
            http_status:200, duration_ms:1, request:AuditPayload {json:None,truncated:false},
            response:AuditPayload {json:None,truncated:false}, created_at:"2026-12-08T00:00:00Z" }
    }

    #[test]
    fn retention_configuration_is_opt_in_and_bounded() {

        assert_eq!(parse_retention_limit(None), Ok(None));
        assert_eq!(parse_retention_limit(Some("200")), Ok(Some(200)));
        for invalid in ["", "0", "-1", "100001", "abc", "2.5"] {
            assert!(parse_retention_limit(Some(invalid)).is_err());
        }
    }

    #[tokio::test]
    async fn retention_keeps_exact_window_and_real_onboarding_witness() {

        let mut connection = database().await;
        sqlx::raw_sql("INSERT INTO mcp_oauth_clients
            (id,client_id,client_secret_hash,display_name,principal_id,profile_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
            VALUES ('fixture-row','fixture-client','synthetic','Fixture','principal:fixture','profile','[]','[]','2026-12-08','2026-12-08');
            INSERT INTO terminal_connection_audit (id,profile_name_snapshot,event_type,outcome,created_at)
            VALUES ('terminal-fixture','Fixture','connect','SUCCESS','2026-12-08');
            INSERT INTO mcp_request_audit (id,request_id,client_id,mcp_method,tool_name,result,http_status,duration_ms,created_at)
            VALUES ('old-runtime','old-request','fixture-client','tools/call','runtime_info','SUCCESS',200,1,'2026-12-07');
            WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<205)
            INSERT INTO mcp_request_audit (id,request_id,client_id,mcp_method,result,http_status,duration_ms,created_at)
            SELECT printf('fixture-%04d',x),printf('req-%04d',x),'fixture-client','tools/list',
            CASE WHEN x%2=0 THEN 'DENIED' ELSE 'SUCCESS' END,200,1,'2026-12-08T00:00:00Z' FROM n;")
            .execute(&mut connection).await.unwrap();
        assert!(has_admin_runtime_call(&mut connection).await.unwrap());
        record_with_limit(&mut connection,&audit("fixture-0206"),None).await.unwrap();
        let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit").fetch_one(&mut connection).await.unwrap();
        assert_eq!(count,207);
        record_with_limit(&mut connection,&audit("fixture-0207"),Some(200)).await.unwrap();
        let ids:Vec<String> = sqlx::query_scalar("SELECT id FROM mcp_request_audit ORDER BY created_at DESC,id DESC").fetch_all(&mut connection).await.unwrap();
        assert_eq!(ids.len(),200);
        assert_eq!(ids.first().unwrap(),"fixture-0207");
        assert_eq!(ids.last().unwrap(),"fixture-0008");
        let witness:String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key='mcp.audit.runtime_evidence.fixture-row'").fetch_one(&mut connection).await.unwrap();
        assert_eq!(witness,"old-runtime");
        assert!(has_admin_runtime_call(&mut connection).await.unwrap());
        sqlx::query("UPDATE mcp_oauth_clients SET status='revoked' WHERE id='fixture-row'").execute(&mut connection).await.unwrap();
        assert!(!has_admin_runtime_call(&mut connection).await.unwrap());
        let terminal:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_connection_audit WHERE id='terminal-fixture'").fetch_one(&mut connection).await.unwrap();
        assert_eq!(terminal,1);
        record_with_limit(&mut connection,&audit("fixture-0208"),Some(200)).await.unwrap();
        let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit").fetch_one(&mut connection).await.unwrap();
        assert_eq!(count,200);
    }

    #[tokio::test]
    async fn retention_failure_rolls_back_insert_and_preserves_existing_audit() {

        let mut connection = database().await;
        record_with_limit(&mut connection,&audit("fixture-0001"),None).await.unwrap();
        sqlx::raw_sql("CREATE TRIGGER fixture_reject_prune BEFORE DELETE ON mcp_request_audit
            BEGIN SELECT RAISE(ABORT,'synthetic retention failure'); END;")
            .execute(&mut connection).await.unwrap();
        assert!(record_with_limit(&mut connection,&audit("fixture-0002"),Some(1)).await.is_err());
        let ids:Vec<String> = sqlx::query_scalar("SELECT id FROM mcp_request_audit").fetch_all(&mut connection).await.unwrap();
        assert_eq!(ids,vec!["fixture-0001"]);
        record_with_limit(&mut connection,&audit("fixture-0003"),None).await.unwrap();
        let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_request_audit").fetch_one(&mut connection).await.unwrap();
        assert_eq!(count,2);
    }
}
