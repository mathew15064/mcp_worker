use std::collections::VecDeque;

use serde_json::{Map, Value};

const MIN_SESSIONS: usize = 10;
const DEFAULT_MAX_SESSIONS: usize = 500;
const DEFAULT_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1000;

// Session storage preserves the Express JSON object at the boundary. It
// neither interprets credentials nor establishes an authenticated identity.
pub type SessionPayload = Map<String, Value>;

struct SessionRecord {
    session_id: String,
    payload: SessionPayload,
    expired_at_ms: i64,
    verified_passkey: Option<(String,String)>,
}

pub struct MemorySessionStore {
    max_sessions: usize,
    sessions: VecDeque<SessionRecord>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionStoreError {
    ExpiryOverflow,
}

impl MemorySessionStore {

    /// new
    ///
    /// @description Match the baseline bounded store capacity and minimum.
    pub fn new(max_sessions: Option<usize>) -> Self {

        let capacity = match max_sessions {
            None | Some(0) => DEFAULT_MAX_SESSIONS,
            Some(configured) => configured.max(MIN_SESSIONS),
        };

        Self {
            max_sessions: capacity,
            sessions: VecDeque::new(),
        }
    }

    /// get
    ///
    /// @description Return a snapshot of an unexpired session and make it most
    /// recently used. A read alone does not extend its expiry.
    pub fn get(&mut self, session_id: &str, now_ms: i64) -> Option<SessionPayload> {

        let position = self.find_position(session_id)?;
        let record = self.sessions.remove(position)?;

        if record.expired_at_ms <= now_ms {
            return None;
        }

        let mut payload = record.payload.clone();
        if let Some((id,rp_id)) = &record.verified_passkey {
            payload.insert("verifiedPasskey".into(),serde_json::json!({"id":id,"rpId":rp_id}));
        }
        self.sessions.push_back(record);

        Some(payload)
    }

    /// set
    ///
    /// @description Save a session snapshot, evicting the oldest live session
    /// only when adding a new ID at capacity.
    pub fn set(
        &mut self,
        session_id: &str,
        payload: &SessionPayload,
        now_ms: i64,
        max_age_ms: Option<i64>,
    ) -> Result<(), SessionStoreError> {

        let expired_at_ms = session_expiry(now_ms, max_age_ms)?;

        if let Some(position) = self.find_position(session_id) {
            // Updating a Map entry in the baseline does not change its order.
            if let Some(record) = self.sessions.get_mut(position) {
                update_payload(record,payload);
                record.expired_at_ms = expired_at_ms;
            }

            return Ok(());
        }

        self.clear_expired(now_ms);

        while self.sessions.len() >= self.max_sessions {
            self.sessions.pop_front();
        }

        let record = SessionRecord {
            session_id: session_id.to_owned(),
            payload: sanitized_payload(payload),
            expired_at_ms,
            verified_passkey:None,
        };

        self.sessions.push_back(record);

        Ok(())
    }

    /// touch
    ///
    /// @description Refresh an existing session's snapshot and TTL, but never
    /// recreate an evicted or destroyed session. The middleware must first
    /// obtain a valid session through get.
    pub fn touch(
        &mut self,
        session_id: &str,
        payload: &SessionPayload,
        now_ms: i64,
        max_age_ms: Option<i64>,
    ) -> Result<(), SessionStoreError> {

        let Some(position) = self.find_position(session_id) else {
            return Ok(());
        };

        let expired_at_ms = session_expiry(now_ms, max_age_ms)?;

        if let Some(mut record) = self.sessions.remove(position) {
            update_payload(&mut record,payload);
            record.expired_at_ms = expired_at_ms;
            self.sessions.push_back(record);
        }

        Ok(())
    }

    /// destroy
    ///
    /// @description Delete one session, including its stored private payload.
    pub fn destroy(&mut self, session_id: &str) {

        if let Some(position) = self.find_position(session_id) {
            self.sessions.remove(position);
        }
    }

    /// mark_verified_passkey
    ///
    /// @description Attach server-only proof to a freshly regenerated login
    /// session after credential verification and counter commit. Ordinary
    /// set/touch cannot introduce this proof, even with a forged payload.
    pub(crate) fn mark_verified_passkey(&mut self,session_id:&str,id:&str,rp_id:&str) -> bool {

        let Some(position) = self.find_position(session_id) else {return false;};
        let Some(record) = self.sessions.get_mut(position) else {return false;};
        record.payload.insert("passkeyId".into(),Value::String(id.to_owned()));
        record.verified_passkey = Some((id.to_owned(),rp_id.to_owned()));
        true
    }

    pub(crate) fn revoke_passkey(&mut self,id:&str) {

        self.sessions.retain(|record| record.verified_passkey.as_ref().is_none_or(|(key,_)| key!=id));
    }

    pub(crate) fn revoke_passkeys_except_rp(&mut self,rp_id:Option<&str>) {

        self.sessions.retain(|record| record.verified_passkey.as_ref().is_none_or(|(_,rp)| Some(rp.as_str())==rp_id));
    }

    /// clear_expired
    ///
    /// @description Remove expired sessions; caller owns the cleanup schedule.
    pub fn clear_expired(&mut self, now_ms: i64) {

        self.sessions.retain(|record| record.expired_at_ms > now_ms);
    }

    /// clear
    ///
    /// @description Invalidate all in-memory sessions, as on process shutdown.
    pub fn clear(&mut self) {

        self.sessions.clear();
    }

    fn find_position(&self, session_id: &str) -> Option<usize> {

        self.sessions.iter()
            .position(|record| record.session_id == session_id)
    }
}

/// passkey_binding
///
/// @description Internal proof emitted by the session store, never accepted
/// from a browser request or an ordinary stored payload.
pub(crate) fn passkey_binding(payload:&SessionPayload) -> Option<(&str,&str)> {

    let id = payload.get("passkeyId")?.as_str()?;
    let proof = payload.get("verifiedPasskey")?;
    if proof.get("id")?.as_str()?!=id {return None;}
    let rp_id = proof.get("rpId")?.as_str()?;
    if id.is_empty() || rp_id.is_empty() {return None;}

    Some((id,rp_id))
}

pub(crate) fn unverified_passkey(payload:&SessionPayload) -> bool {

    (payload.contains_key("passkeyId") || payload.contains_key("verifiedPasskey")) && passkey_binding(payload).is_none()
}

fn sanitized_payload(payload:&SessionPayload) -> SessionPayload {

    let mut stored = payload.clone();
    stored.remove("verifiedPasskey");
    stored
}

fn update_payload(record:&mut SessionRecord,payload:&SessionPayload) {

    // Flash/challenge updates may preserve proof; identity changes never do.
    let unchanged = ["userId","role","sessionVersion","authSource","adminGeneration","passkeyId"]
        .iter().all(|key| record.payload.get(*key)==payload.get(*key));
    if !unchanged {record.verified_passkey=None;}
    record.payload=sanitized_payload(payload);
}

fn session_expiry(now_ms: i64, max_age_ms: Option<i64>) -> Result<i64, SessionStoreError> {

    let age_ms = max_age_ms.unwrap_or(DEFAULT_MAX_AGE_MS);
    let expired_at_ms = now_ms.checked_add(age_ms)
        .ok_or(SessionStoreError::ExpiryOverflow)?;

    Ok(expired_at_ms)
}

#[cfg(test)]
mod passkey_proof_tests {

    use super::*;
    use serde_json::json;

    #[test]
    fn ordinary_session_payload_cannot_forge_passkey_proof() {

        let mut sessions=MemorySessionStore::new(None);
        let mut payload:SessionPayload=serde_json::from_value(json!({"userId":"user","role":"user",
            "authSource":"database","sessionVersion":1,"passkeyId":"credential",
            "verifiedPasskey":{"id":"credential","rpId":"example.invalid"}})).expect("fixture");
        sessions.set("forged",&payload,1,None).expect("store");
        assert!(unverified_passkey(&sessions.get("forged",2).expect("session")));
        payload.remove("verifiedPasskey");
        sessions.set("verified",&payload,1,None).expect("store");
        assert!(sessions.mark_verified_passkey("verified","credential","example.invalid"));
        let mut current=sessions.get("verified",2).expect("verified");
        assert_eq!(passkey_binding(&current),Some(("credential","example.invalid")));
        current.insert("flash".into(),json!("updated"));
        sessions.touch("verified",&current,3,None).expect("flash");
        assert!(passkey_binding(&sessions.get("verified",4).expect("live")).is_some());
        sessions.revoke_passkey("credential");
        assert!(sessions.get("verified",5).is_none());
        assert!(unverified_passkey(&sessions.get("forged",5).expect("forged remains untrusted")));
    }
}
