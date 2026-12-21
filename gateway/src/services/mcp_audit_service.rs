use std::sync::OnceLock;
use std::time::{Instant,SystemTime};

use chrono::{DateTime,SecondsFormat,Utc};
use laravel::db::sqlx::SqliteConnection;
use regex::Regex;
use serde_json::{Map,Value,json};

use crate::auth::oauth_resource_service::AuthenticatedPrincipal;
use crate::repositories::mcp_audit_repository::{self,AuditPayload,AuditResult,McpAudit};

pub(crate) const REQUEST_AUDIT_LIMIT: usize = 32*1024;
pub(crate) const RESPONSE_AUDIT_LIMIT: usize = 64*1024;
const MAX_DEPTH: usize = 14;
const REDACTED: &str = "[REDACTED]";

pub(crate) struct RequestAudit {
    method: String,
    tool_name: Option<String>,
    payload: AuditPayload,
    started: Instant,
}

impl RequestAudit {

    pub(crate) fn capture(method: &str,body: Option<&Value>,body_bytes: usize,token: &str,started: Instant) -> Self {

        let method = body.and_then(|body| body.get("method")).and_then(Value::as_str)
            .and_then(|value| safe_label(value,token)).unwrap_or_else(|| method.to_owned());
        let tool_name = body.and_then(|body| body.pointer("/params/name")).and_then(Value::as_str)
            .and_then(|value| safe_label(value,token));
        // Bound audit work before sanitizing large inputs, even if most of
        // their fields would be redacted. Dispatch keeps its separate limit.
        let payload = if body_bytes>REQUEST_AUDIT_LIMIT {
            omitted_payload(true)
        } else {
            match body {
                Some(body) => capture_payload(body,REQUEST_AUDIT_LIMIT,token),
                None => omitted_payload(body_bytes>0),
            }
        };
        Self {method,tool_name,payload,started}
    }

    pub(crate) fn mark_request_truncated(&mut self) {

        self.payload = omitted_payload(true);
    }

    /// finish
    ///
    /// @description Record the final HTTP status once. A response stream
    /// failure or an MCP tool-level error (`result.isError: true` in an HTTP
    /// 200 response) is audited as ERROR instead of SUCCESS. Audit failure
    /// must not repeat the operation or change the response.
    pub(crate) async fn finish(self,connection: &mut SqliteConnection,principal: &AuthenticatedPrincipal,http_status:u16,response:AuditPayload,stream_failed:bool) {

        let tool_error = response_indicates_tool_error(&response);
        let result = match http_status {
            401|403 => AuditResult::Denied,
            400..=599 => AuditResult::Error,
            _ if stream_failed || tool_error => AuditResult::Error,
            _ => AuditResult::Success,
        };
        let id = format!("aud_{}",uuid::Uuid::new_v4());
        let request_id = format!("req_{}",uuid::Uuid::new_v4());
        let created_at = DateTime::<Utc>::from(SystemTime::now()).to_rfc3339_opts(SecondsFormat::Millis,true);
        let duration_ms = self.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let audit = McpAudit {
            id:&id,request_id:&request_id,client_id:&principal.client_id,principal_id:&principal.principal_id,
            actor_id:&principal.actor_id,method:&self.method,tool_name:self.tool_name.as_deref(),
            result,http_status,duration_ms,request:self.payload,response,created_at:&created_at,
        };
        let _ = mcp_audit_repository::record(connection,&audit).await;
    }
}

/// True when the sanitized response payload contains an MCP tool-level error
/// flag (`result.isError: true`), including an SSE batch of JSON-RPC events.
/// Only the boolean flag is inspected; never logs or forwards payload text.
fn response_indicates_tool_error(response: &AuditPayload) -> bool {

    let Some(text) = response.json.as_deref() else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    match &value {
        Value::Array(events) => events.iter().any(event_is_tool_error),
        other => event_is_tool_error(other),
    }
}

fn event_is_tool_error(event: &Value) -> bool {

    event.get("result").and_then(|result| result.get("isError")).and_then(Value::as_bool) == Some(true)
}

/// Record metadata only, including admission before a subcall can have effects.
/// An admission without a completion is explicitly an unknown outcome.
pub(crate) async fn code_mode_subcall(
    connection:&mut SqliteConnection,principal:&AuthenticatedPrincipal,tool:&str,
    invocation:&str,phase:&str,error:Option<&str>,
)->Result<(),laravel::db::sqlx::Error> {
    operation_audit(connection,principal,OperationAudit {tool,invocation,phase,error,outcome:None,atomic:false}).await
}

pub(crate) async fn durable_cross_update_audit(connection:&mut SqliteConnection,principal:&AuthenticatedPrincipal,invocation:&str,phase:&str,outcome:Option<&crate::services::worker_protocol::PairMaintenance>)->Result<(),laravel::db::sqlx::Error> {
    // Caller holds the same SQLite transaction as the maintenance checkpoint.
    let error=(phase=="outcome_unknown").then_some("CROSS_UPDATE_OUTCOME_UNKNOWN");
    operation_audit(connection,principal,OperationAudit {tool:"cross_update",invocation,phase,error,outcome,atomic:true}).await
}

struct OperationAudit<'a> {
    tool: &'a str,
    invocation: &'a str,
    phase: &'a str,
    error: Option<&'a str>,
    outcome: Option<&'a crate::services::worker_protocol::PairMaintenance>,
    atomic: bool,
}

async fn operation_audit(
    connection:&mut SqliteConnection,principal:&AuthenticatedPrincipal,operation:OperationAudit<'_>,
)->Result<(),laravel::db::sqlx::Error> {
    let OperationAudit {tool,invocation,phase,error,outcome,atomic}=operation;
    let id=format!("aud_{}",uuid::Uuid::new_v4());
    let request_id=format!("req_{}",uuid::Uuid::new_v4());
    let created_at=DateTime::<Utc>::from(SystemTime::now()).to_rfc3339_opts(SecondsFormat::Millis,true);
    let request=AuditPayload {json:Some(json!({"invocation":invocation,"phase":phase}).to_string()),truncated:false};
    let mut response=json!({"phase":phase,"error_code":error});
    if let Some(outcome)=outcome {response["outcome"]=json!(outcome);}
    let response=AuditPayload {json:Some(response.to_string()),truncated:false};
    let audit=McpAudit {id:&id,request_id:&request_id,client_id:&principal.client_id,
        principal_id:&principal.principal_id,actor_id:&principal.actor_id,method:"code_mode/subcall",
        tool_name:Some(tool),result:if error.is_some(){AuditResult::Error}else{AuditResult::Success},
        http_status:200,duration_ms:0,request,response,created_at:&created_at};
    if atomic {mcp_audit_repository::insert_audit(connection,&audit).await} else {mcp_audit_repository::record(connection,&audit).await}
}

pub(crate) fn capture_payload(value: &Value,limit:usize,token:&str) -> AuditPayload {

    let sanitized = sanitize(value,token,0);
    let Ok(serialized) = serde_json::to_string(&sanitized) else {
        return omitted_payload(true);
    };
    if serialized.len()>limit {
        // Never retain a partial raw JSON/string prefix. Escaping and unknown
        // secret formats make partial payloads unsafe and ambiguous.
        return omitted_payload(true);
    }
    AuditPayload {json:Some(serialized),truncated:false}
}

/// capture_sse_payload
///
/// @description Normalize complete bounded SSE data lines like the baseline.
/// Never store malformed or partial raw stream text.
pub(crate) fn capture_sse_payload(bytes: &[u8], truncated: bool, token: &str) -> AuditPayload {

    if truncated || bytes.len()>RESPONSE_AUDIT_LIMIT {
        return omitted_payload(true);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return omitted_payload(true);
    };
    let mut events = Vec::new();
    let mut data = String::new();
    for line in text.split_terminator('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !data.is_empty() {
                let Ok(event) = serde_json::from_str::<Value>(&data) else {
                    return omitted_payload(true);
                };
                events.push(event);
                data.clear();
            }
        } else if let Some(value) = line.strip_prefix("data:") {
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
            data.push('\n');
        }
    }
    if !data.is_empty() {
        return omitted_payload(true);
    }
    match events.as_slice() {
        [] => omitted_payload(false),
        [event] => capture_payload(event,RESPONSE_AUDIT_LIMIT,token),
        _ => capture_payload(&Value::Array(events),RESPONSE_AUDIT_LIMIT,token),
    }
}

pub(crate) fn omitted_payload(truncated:bool) -> AuditPayload {

    let json = if truncated {Some("{\"_audit_truncated\":true}".to_owned())} else {None};
    AuditPayload {json,truncated}
}

fn safe_label(value:&str,token:&str) -> Option<String> {

    if value.is_empty() || value.len()>128 || (!token.is_empty() && value.contains(token))
        || !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"/_.-".contains(&byte))
    {
        return None;
    }

    Some(value.to_owned())
}

fn sensitive_key(key:&str) -> bool {

    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| Regex::new(r"(?i)(^|[_-])(authorization|cookie|set[_-]?cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret)([_-]|$)").expect("constant audit key pattern"));
    // Free-form tool content may contain credentials without recognizable
    // labels. Omit it conservatively instead of persisting arbitrary files,
    // shell commands, output, diffs or duplicated MCP text blocks.
    let lower = key.to_ascii_lowercase();
    pattern.is_match(key) || matches!(lower.as_str(),
        "command"|"content"|"text"|"stdout"|"stderr"|"stdout_tail"|"stderr_tail"|"output_tail"|
        "diff"|"failures"|"query"|"old_text"|"new_text"|"message"|"arguments"|"structuredcontent")
}

fn sanitize(value:&Value,token:&str,depth:usize) -> Value {

    if depth>MAX_DEPTH {
        return json!("[MAX_DEPTH]");
    }

    match value {
        Value::Object(fields) => {
            let mut output = Map::new();
            for (key,item) in fields {
                let sanitized_key = redact_string(key,token);
                let sanitized_value = if sensitive_key(key) {json!(REDACTED)} else {sanitize(item,token,depth+1)};
                output.insert(sanitized_key,sanitized_value);
            }
            Value::Object(output)
        }
        Value::Array(items) => Value::Array(items.iter().map(|item| sanitize(item,token,depth+1)).collect()),
        Value::String(text) => Value::String(redact_string(text,token)),
        _ => value.clone(),
    }
}

fn redact_string(value:&str,token:&str) -> String {

    static BEARER: OnceLock<Regex> = OnceLock::new();
    static INLINE: OnceLock<Regex> = OnceLock::new();
    let bearer = BEARER.get_or_init(|| Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+").expect("constant bearer pattern"));
    let inline = INLINE.get_or_init(|| Regex::new(r"(?i)\b(password|passwd|token|secret|api[_-]?key|client[_-]?secret)\s*([:=])\s*([^\s,;&]+)").expect("constant inline pattern"));
    let value = if token.is_empty() {value.to_owned()} else {value.replace(token,REDACTED)};
    let value = bearer.replace_all(&value,"Bearer [REDACTED]");
    inline.replace_all(&value,"${1}${2}[REDACTED]").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_audit_normalizes_complete_events_and_omits_malformed_or_truncated_text() {

        let bytes = b": keepalive\r\ndata: {\"result\":{\"content\":\"private fixture\",\"isError\":false}}\r\n\r\ndata: {\"method\":\"notifications/progress\"}\n\n";
        let capture = capture_sse_payload(bytes,false,"private fixture");
        let value:Value = serde_json::from_str(&capture.json.expect("audit JSON")).expect("events");
        assert_eq!(value[0]["result"]["content"],REDACTED);
        assert_eq!(value[1]["method"],"notifications/progress");
        assert!(!capture.truncated);
        let single = capture_sse_payload(b"data: {\"id\":1}\n\n",false,"");
        assert_eq!(serde_json::from_str::<Value>(&single.json.expect("single")).expect("JSON"),json!({"id":1}));
        let multiline = capture_sse_payload(b"data: {\"id\":\ndata: 1}\n\n",false,"");
        assert_eq!(serde_json::from_str::<Value>(&multiline.json.expect("multiline")).expect("JSON"),json!({"id":1}));
        let incomplete = capture_sse_payload(b"data: {\"id\":1}\n",false,"");
        assert!(incomplete.truncated,"unterminated event is not complete");
        let empty = capture_sse_payload(b": keepalive\n\n",false,"");
        assert!(empty.json.is_none());
        for capture in [
            capture_sse_payload(b"data: private fixture\n\n",false,""),
            capture_sse_payload(bytes,true,""),
            capture_sse_payload(&vec![b'x';RESPONSE_AUDIT_LIMIT+1],false,""),
        ] {
            assert!(capture.truncated);
            assert_eq!(capture.json.as_deref(),Some("{\"_audit_truncated\":true}"));
        }
    }

    #[test]
    fn tool_error_response_payload_is_audited_as_error_but_success_payload_is_not() {

        assert!(response_indicates_tool_error(&AuditPayload {
            json: Some(r#"{"jsonrpc":"2.0","id":3,"result":{"isError":true,"content":[{"type":"text","text":"[REDACTED]"}]}}"#.to_owned()),
            truncated: false,
        }));
        assert!(response_indicates_tool_error(&AuditPayload {
            json: Some(r#"[{"result":{"isError":false}},{"result":{"isError":true}}]"#.to_owned()),
            truncated: false,
        }));
        assert!(!response_indicates_tool_error(&AuditPayload {
            json: Some(r#"{"jsonrpc":"2.0","id":3,"result":{"isError":false}}"#.to_owned()),
            truncated: false,
        }));
        assert!(!response_indicates_tool_error(&AuditPayload {
            json: Some(r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32602}}"#.to_owned()),
            truncated: false,
        }));
        assert!(!response_indicates_tool_error(&AuditPayload { json: None, truncated: false }));
        assert!(!response_indicates_tool_error(&AuditPayload {
            json: Some("{\"_audit_truncated\":true}".to_owned()),
            truncated: true,
        }));
    }

    #[test]
    fn sensitive_keys_and_inline_secrets_are_removed_and_bounds_are_hard() {

        let value = json!({"client_secret":"private-fixture","safe":"visible","nested":{"api_key":"key-fixture"},
            "note":"Bearer abc.def.ghi password=fixture-password synthetic-bearer",
            "content":"arbitrary fixture file contents"});
        let capture = capture_payload(&value,REQUEST_AUDIT_LIMIT,"synthetic-bearer");
        let encoded = capture.json.expect("audit JSON");
        for secret in ["private-fixture","key-fixture","abc.def.ghi","fixture-password","synthetic-bearer","arbitrary fixture file contents"] {
            assert!(!encoded.contains(secret));
        }
        let parsed:Value = serde_json::from_str(&encoded).expect("JSON");
        assert_eq!(parsed["safe"],"visible");
        assert_eq!(parsed["nested"]["api_key"],REDACTED);
        assert!(!capture.truncated);

        let large = json!({"safe":"é\\".repeat(REQUEST_AUDIT_LIMIT)});
        let capture = capture_payload(&large,REQUEST_AUDIT_LIMIT,"");
        assert!(capture.truncated);
        let encoded = capture.json.expect("truncated marker");
        assert!(encoded.len()<=REQUEST_AUDIT_LIMIT);
        assert_eq!(serde_json::from_str::<Value>(&encoded).expect("JSON"),json!({"_audit_truncated":true}));
    }
}
