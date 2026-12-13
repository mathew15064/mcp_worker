//! Baseline Telegram test delivery. Provider errors may include the bot token
//! in a URL or response; never return or log those errors.
use std::time::Duration;

use chrono::{SecondsFormat,Utc};
use zeroize::Zeroizing;

const TIMEOUT:Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES:usize = 16*1024;

// Opaque by design: provider error details can contain credentials.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct TelegramDeliveryError;

pub struct TelegramDelivery {
    token:Zeroizing<String>,
    chat_id:String,
}

impl TelegramDelivery {

    pub fn new(token:Zeroizing<String>,chat_id:String) -> Self {

        Self {token,chat_id}
    }

    /// send_test
    ///
    /// @description Only the fixed Telegram HTTPS endpoint is allowed. The
    /// caller owns authorization and must release its DB/session locks.
    pub async fn send_test(&self) -> Result<(),TelegramDeliveryError> {

        let text = format!("mcp_worker configuration test\n{}",chrono::DateTime::<Utc>::from(std::time::SystemTime::now()).to_rfc3339_opts(SecondsFormat::Millis,true));
        self.send_message(&text).await
    }

    /// send_message
    ///
    /// @description Reuse the fixed provider endpoint for authorized test
    /// delivery and baseline Worker resource notifications.
    pub(crate) async fn send_message(&self,text:&str) -> Result<(),TelegramDeliveryError> {

        let token = self.token.trim();
        let chat = self.chat_id.trim();
        if token.is_empty() || token.len()>256
            || !token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":_-".contains(&byte))
            || chat.is_empty() || chat.len()>128
            || !chat.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-@".contains(&byte))
        {
            return Err(TelegramDeliveryError);
        }
        laravel_core::tls::install_crypto_provider();
        let client = reqwest::Client::builder().timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
            .no_proxy().build().map_err(|_| TelegramDeliveryError)?;
        let endpoint = Zeroizing::new(format!("https://api.telegram.org/bot{token}/sendMessage"));
        let body = serde_json::json!({"chat_id":chat,"text":text}).to_string();
        let mut response = client.post(endpoint.as_str()).header("content-type","application/json")
            .body(body).send().await.map_err(|_| TelegramDeliveryError)?;
        if !response.status().is_success() || response.content_length().is_some_and(|length| length>MAX_RESPONSE_BYTES as u64) {
            return Err(TelegramDeliveryError);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| TelegramDeliveryError)? {
            if chunk.len()>MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
                return Err(TelegramDeliveryError);
            }
            bytes.extend_from_slice(&chunk);
        }
        let payload:serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| TelegramDeliveryError)?;
        if payload.get("ok").and_then(serde_json::Value::as_bool)!=Some(true) {
            return Err(TelegramDeliveryError);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_credentials_never_reach_provider() {

        let delivery = TelegramDelivery::new(Zeroizing::new("invalid token".to_owned()),"123".to_owned());
        assert_eq!(delivery.send_test().await,Err(TelegramDeliveryError));
        let delivery = TelegramDelivery::new(Zeroizing::new("123:synthetic".to_owned()),"invalid/path".to_owned());
        assert_eq!(delivery.send_test().await,Err(TelegramDeliveryError));
    }
}
