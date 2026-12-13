//! Baseline admin Telegram notifications for authenticated Worker RAM alerts.
use laravel::db::sqlx::SqliteConnection;
use serde_json::Value;

use crate::repositories::settings_repository;
use crate::services::{telegram_delivery_service::TelegramDelivery,telegram_secret_service::{self,TelegramKeys},worker_protocol::InboundMessage};

const EMERGENCY:&str="WORKER_MEMORY_EMERGENCY";
const RECOVERED:&str="WORKER_MEMORY_RECOVERED";

/// message
///
/// @description Use the authenticated persisted Worker name, never a
/// self-reported identity. Unknown event codes do not trigger delivery.
pub(crate) fn message(event:&InboundMessage,worker_name:&str)->Option<String> {

    let InboundMessage::ResourceAlert {code,phase,memory_used_percent,memory_total_bytes,
        memory_available_bytes,threshold_percent,stopped,..}=event else {return None;};
    let name:String=worker_name.chars().take(120).collect();
    let used=memory_used_percent.unwrap_or(0.0);
    let available=memory_available_bytes.unwrap_or(0) as f64/(1024.0*1024.0);
    let total=memory_total_bytes.unwrap_or(0) as f64/(1024.0*1024.0);
    let limit=threshold_percent.filter(|value|*value!=0.0).unwrap_or(90.0);
    let text=match code.as_deref() {
        Some(RECOVERED)=>format!("✅ mcp_worker Worker memory recovered\nWorker: {name}\nRAM used: {used:.1}%\nAvailable: {:.0} MiB / {:.0} MiB\nLegacy Worker recovery event received.",available.round(),total.round()),
        Some(EMERGENCY) if phase.as_deref()==Some("task_start")=>format!("🚨 mcp_worker Worker task rejected by RAM guard\nWorker: {name}\nRAM used: {used:.1}% (hard limit {limit:.0}%)\nAvailable: {:.0} MiB / {:.0} MiB\nThe requested Worker task was not started. Idle host memory is otherwise left untouched.",available.round(),total.round()),
        Some(EMERGENCY)=>{
            let stopped_count=|key:&str|stopped.as_ref().and_then(|counts|counts.get(key)).and_then(Value::as_u64).unwrap_or(0);
            format!("🚨 mcp_worker Worker task stopped by RAM guard\nWorker: {name}\nRAM used: {used:.1}% (hard limit {limit:.0}%)\nAvailable: {:.0} MiB / {:.0} MiB\nStopped active Worker workloads: workspace={}, process={}\nThe guard is task-scoped; idle host memory is not managed.",available.round(),total.round(),stopped_count("workspace_commands"),stopped_count("managed_processes"))
        }
        _=>return None,
    };

    Some(text)
}

/// prepare_delivery
///
/// @description Preserve Node's canonical and legacy admin setting priority.
/// Disabled or incomplete configuration does not send any notification.
pub(crate) async fn prepare_delivery(connection:&mut SqliteConnection,keys:&TelegramKeys<'_>)->Result<Option<TelegramDelivery>,()> {

    let enabled=setting(connection,&["telegram.enabled","telegram_mcp_enabled","telegram_enabled"]).await?;
    if enabled.as_deref()!=Some("true") {return Ok(None);}
    let stored=setting(connection,&["telegram.bot_token","telegram_mcp_bot_token","telegram_bot_token"]).await?;
    let chat=setting(connection,&["telegram.chat_id","telegram_mcp_chat_id","telegram_chat_id"]).await?;
    let (Some(stored),Some(chat))=(stored,chat) else {return Ok(None);};
    if stored.is_empty() || chat.is_empty() {return Ok(None);}
    let token=telegram_secret_service::decrypt(Some(&stored),keys).map_err(|_|())?;
    let delivery=TelegramDelivery::new(token,chat);

    Ok(Some(delivery))
}

async fn setting(connection:&mut SqliteConnection,names:&[&str])->Result<Option<String>,()> {

    for name in names {
        let stored=settings_repository::get(connection,name).await.map_err(|_|())?;
        if stored.is_some() {return Ok(stored);}
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_ram_alert_uses_persisted_identity_and_known_events() {

        let mut event=serde_json::json!({"type":"resource_alert","code":EMERGENCY,
            "worker_name":"untrusted-name","phase":"task_start","memory_used_percent":91.24,
            "memory_available_bytes":1048576,"memory_total_bytes":10485760,"threshold_percent":90});
        let decoded=serde_json::from_value(event.clone()).expect("alert fixture");
        let text=message(&decoded,"fixture-worker").expect("task start");
        assert_eq!(text,"🚨 mcp_worker Worker task rejected by RAM guard\nWorker: fixture-worker\nRAM used: 91.2% (hard limit 90%)\nAvailable: 1 MiB / 10 MiB\nThe requested Worker task was not started. Idle host memory is otherwise left untouched.");
        event["phase"]=serde_json::json!("task_running");
        event["stopped"]=serde_json::json!({"workspace_commands":2,"managed_processes":1});
        let decoded=serde_json::from_value(event.clone()).expect("running alert");
        assert!(message(&decoded,"fixture-worker").expect("running alert").contains("workspace=2, process=1"));
        event["code"]=serde_json::json!(RECOVERED);
        let decoded=serde_json::from_value(event.clone()).expect("recovery alert");
        assert!(message(&decoded,"fixture-worker").expect("recovery").contains("Legacy Worker recovery event received."));
        event["code"]=serde_json::json!("UNKNOWN");
        let decoded=serde_json::from_value(event).expect("unknown alert");
        assert!(message(&decoded,"fixture-worker").is_none());
    }

    #[tokio::test]
    async fn legacy_alert_settings_precedence_and_disabled_gate() {

        use laravel::db::sqlx::{self,Connection};
        let mut connection=SqliteConnection::connect("sqlite::memory:").await.expect("fixture DB");
        crate::database::migrations::migrate_schema(&mut connection).await.expect("fixture schema");
        let keys=TelegramKeys {application_key:None,terminal_key:None,legacy_telegram_key:None,session_secret:None};
        assert!(prepare_delivery(&mut connection,&keys).await.expect("unconfigured").is_none());
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('telegram_enabled','true','fixture'),('telegram_bot_token','invalid synthetic token','fixture'),('telegram_chat_id','123','fixture')")
            .execute(&mut connection).await.expect("legacy settings");
        let delivery=prepare_delivery(&mut connection,&keys).await.expect("legacy settings").expect("configured legacy delivery");
        assert_eq!(delivery.send_message("synthetic test").await,Err(crate::services::telegram_delivery_service::TelegramDeliveryError));
        sqlx::query("INSERT INTO system_settings (key,value,updated_at) VALUES ('telegram.enabled','false','fixture')")
            .execute(&mut connection).await.expect("canonical override");
        assert!(prepare_delivery(&mut connection,&keys).await.expect("disabled").is_none());
    }
}
