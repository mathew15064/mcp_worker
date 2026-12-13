//! Mutation-boundary session authority for isolated fixture mutations.
//!
//! A mutating request is admitted once, with the existing authentication and
//! CSRF checks, and captures the exact server-side session snapshot that was
//! validated. Immediately before the database write the controller calls a
//! boundary helper that re-reads the session store under a held sessions lock,
//! requires the live entry to be the identical snapshot and (for admin
//! surfaces) still current for the configured admin identity, and then hands
//! back a guard. The caller takes the database lock and performs the write
//! while the guard is alive, so no concurrent logout, session replacement,
//! CSRF rotation or admin generation change can interleave between validation
//! and commit.
//!
//! Lock order is sessions then database, matching every existing fixture
//! writer. No lock is ever held across a request-body or network await: callers
//! parse the bounded form first and only then admit the mutation. Flash writes
//! go through the guard and update only the validated entry; they never recreate
//! a destroyed session.

use std::time::SystemTime;

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, MutexGuard};

use crate::auth::admin_identity_service::AdminIdentity;
use crate::auth::memory_session_store::{MemorySessionStore, SessionPayload};

// Baseline flash keys consumed by the admin and account pages.
const FLASH_SUCCESS_KEY: &str = "flashSuccess";
const FLASH_ERROR_KEY: &str = "flashError";

/// SessionMutationAdmission
///
/// @description The exact authenticated session snapshot captured at
/// admission, after the existing cookie, session and (where applicable) CSRF
/// checks succeeded. The payload is a clone, so later store mutation is
/// observable by comparing the live entry against this snapshot at the write
/// boundary.
pub struct SessionMutationAdmission {
    session_id: String,
    payload: SessionPayload,
}

impl SessionMutationAdmission {

    /// capture
    ///
    /// @description Freeze the session id and payload that admission already
    /// validated. No authority is created here; the caller must have verified
    /// the signed cookie and the live session first.
    pub fn capture(session_id: &str, payload: &SessionPayload) -> Self {

        Self {
            session_id: session_id.to_owned(),
            payload: payload.clone(),
        }
    }

    /// session_id
    ///
    /// @description Return the admitted server-side session id.
    pub fn session_id(&self) -> &str {

        (self.session_id.as_str()) as _
    }

    /// payload
    ///
    /// @description Return the admitted snapshot for the existing CSRF check.
    pub fn payload(&self) -> &SessionPayload {

        (&self.payload) as _
    }

    /// csrf_token
    ///
    /// @description Return the admitted session CSRF token, if present.
    pub fn csrf_token(&self) -> Option<&str> {

        self.payload.get("csrfToken").and_then(|value| value.as_str())
    }
}

/// MutationBoundaryError
///
/// @description Named write-boundary failures. The HTTP caller maps them to the
/// status contract it already uses: a missing or expired session is
/// unauthenticated; a replaced or no-longer-current entry is forbidden.
#[derive(Debug, PartialEq, Eq)]
pub enum MutationBoundaryError {
    SessionGone,
    SessionChanged,
    StoreFailed,
}

/// SessionMutationGuard
///
/// @description Holds the sessions lock from the write-boundary recheck until
/// the caller finishes the database write and any flash or one-time-secret
/// update. Because the lock is held, a concurrent logout or session replacement
/// cannot interleave between the recheck and the commit.
pub struct SessionMutationGuard<'a> {
    sessions: MutexGuard<'a, MemorySessionStore>,
    session_id: String,
    payload: SessionPayload,
}

impl SessionMutationGuard<'_> {

    /// payload
    ///
    /// @description Return the re-validated live payload under the lock.
    pub fn payload(&self) -> &SessionPayload {

        (&self.payload) as _
    }

    /// payload_mut
    ///
    /// @description Mutate the validated payload before `commit_payload`. Only
    /// callers that already hold this guard should use it.
    pub fn payload_mut(&mut self) -> &mut SessionPayload {

        (&mut self.payload) as _
    }

    /// session_id
    ///
    /// @description Return the session id whose entry this guard validated.
    pub fn session_id(&self) -> &str {

        (self.session_id.as_str()) as _
    }

    /// ensure_live
    ///
    /// @description Check expiry after waiting for the database lock and
    /// before starting a mutation. The held sessions lock preserves authority.
    pub fn ensure_live(&mut self) -> Result<(), MutationBoundaryError> {

        let now_ms = current_time_millis();
        if self.sessions.get(&self.session_id, now_ms).is_none() {
            return Err(MutationBoundaryError::SessionGone);
        }

        Ok(())
    }

    /// commit_payload
    ///
    /// @description Persist the mutated payload. The entry was validated under
    /// the held lock. Recheck expiry before persisting so a long operation
    /// cannot recreate or extend a session that has since expired.
    pub fn commit_payload(&mut self) -> Result<(), MutationBoundaryError> {

        let now_ms = current_time_millis();
        let still_exists = self.sessions.get(&self.session_id, now_ms).is_some();
        if !still_exists {
            return Err(MutationBoundaryError::SessionGone);
        }
        self.sessions.set(&self.session_id, &self.payload, now_ms, None)
            .map_err(|_| MutationBoundaryError::StoreFailed)?;

        Ok(())
    }

    /// destroy
    ///
    /// @description Remove the validated session under the held lock. Used
    /// after a password change, which invalidates every existing session.
    pub fn destroy(&mut self) {

        self.sessions.destroy(&self.session_id);
    }

    pub(crate) fn revoke_passkeys_except_rp(&mut self,rp_id:Option<&str>) {

        self.sessions.revoke_passkeys_except_rp(rp_id);
    }

    /// record_flash
    ///
    /// @description Store a one-shot flash message on the still-current
    /// validated session and commit it. Only an existing entry that still
    /// equals the validated snapshot is updated; a destroyed or replaced
    /// session is left alone and is never recreated.
    pub fn record_flash(
        &mut self,
        success: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), MutationBoundaryError> {

        let now_ms = current_time_millis();
        let Some(mut stored) = self.sessions.get(&self.session_id, now_ms) else {
            return Err(MutationBoundaryError::SessionGone);
        };
        if !same_snapshot(&stored, &self.payload) {
            return Err(MutationBoundaryError::SessionChanged);
        }

        stored.remove(FLASH_SUCCESS_KEY);
        stored.remove(FLASH_ERROR_KEY);
        if let Some(message) = success {
            stored.insert(FLASH_SUCCESS_KEY.to_owned(), serde_json::Value::String(message.to_owned()));
        }
        if let Some(message) = error {
            stored.insert(FLASH_ERROR_KEY.to_owned(), serde_json::Value::String(message.to_owned()));
        }

        self.sessions.set(&self.session_id, &stored, now_ms, None)
            .map_err(|_| MutationBoundaryError::StoreFailed)?;
        self.payload = stored;

        Ok(())
    }
}

/// begin_session_mutation
///
/// @description Re-read the live session entry and require it to be the
/// identical admitted snapshot, then keep the sessions lock in the returned
/// guard. A missing entry is `SessionGone`; any authority- or CSRF-bearing
/// difference is `SessionChanged`.
pub async fn begin_session_mutation<'a>(
    sessions: &'a Mutex<MemorySessionStore>,
    admission: &SessionMutationAdmission,
) -> Result<SessionMutationGuard<'a>, MutationBoundaryError> {

    let mut sessions = sessions.lock().await;
    let now_ms = current_time_millis();
    let current = sessions.get(&admission.session_id, now_ms)
        .ok_or(MutationBoundaryError::SessionGone)?;

    if !same_snapshot(&current, &admission.payload) {
        return Err(MutationBoundaryError::SessionChanged);
    }

    let guard = SessionMutationGuard {
        sessions,
        session_id: admission.session_id.clone(),
        payload: current,
    };

    Ok(guard)
}

/// begin_admin_mutation
///
/// @description Same boundary as `begin_session_mutation`, plus a check that
/// the live session is still current for the configured admin identity. A
/// credential, generation or role change after admission is `SessionChanged`.
pub async fn begin_admin_mutation<'a>(
    sessions: &'a Mutex<MemorySessionStore>,
    admin: &AdminIdentity,
    admission: &SessionMutationAdmission,
) -> Result<SessionMutationGuard<'a>, MutationBoundaryError> {

    let guard = begin_session_mutation(sessions, admission).await?;

    if !admin.session_is_current(guard.payload()) {
        return Err(MutationBoundaryError::SessionChanged);
    }

    Ok(guard)
}

/// current_time_millis
///
/// @description Read the current wall clock at the authority boundary,
/// not before an asynchronous lock wait.
fn current_time_millis() -> i64 {

    let now = DateTime::<Utc>::from(SystemTime::now());
    now.timestamp_millis()
}

/// same_snapshot
///
/// @description Compare the identity- and CSRF-bearing fields that admission
/// validated. Every field that can change authority or CSRF behavior must be
/// unchanged; an unrelated session key is not part of the authority contract.
fn same_snapshot(current: &SessionPayload, admitted: &SessionPayload) -> bool {

    current.get("userId") == admitted.get("userId")
        && current.get("role") == admitted.get("role")
        && current.get("sessionVersion") == admitted.get("sessionVersion")
        && current.get("csrfToken") == admitted.get("csrfToken")
        && current.get("adminGeneration") == admitted.get("adminGeneration")
        && current.get("authSource") == admitted.get("authSource")
        && current.get("passkeyId") == admitted.get("passkeyId")
        && current.get("verifiedPasskey") == admitted.get("verifiedPasskey")
}

#[cfg(test)]
mod passkey_revocation_tests {

    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn queued_passkey_mutation_cannot_outlive_credential_revocation() {

        let now = current_time_millis();
        let mut store = MemorySessionStore::new(None);
        let payload:SessionPayload = serde_json::from_value(json!({
            "userId":"fixture-user","role":"user","authSource":"database",
            "sessionVersion":1,"csrfToken":"synthetic-csrf"
        })).expect("fixture payload");
        store.set("passkey-session",&payload,now,None).expect("fixture session");
        assert!(store.mark_verified_passkey("passkey-session","credential-a","example.invalid"));
        store.set("password-session",&payload,now,None).expect("password session");
        let admitted = store.get("passkey-session",now).expect("admitted session");
        let admission = SessionMutationAdmission::capture("passkey-session",&admitted);
        let sessions = Mutex::new(store);

        // The same admission is valid while the credential remains current.
        let valid_guard = begin_session_mutation(&sessions,&admission).await.expect("live mutation");
        drop(valid_guard);

        // The request is queued at the authoritative sessions mutex while
        // deletion holds it. Revocation commits before the request resumes.
        let mut deleting = sessions.lock().await;
        let queued = begin_session_mutation(&sessions,&admission);
        tokio::pin!(queued);
        assert!(futures_util::poll!(&mut queued).is_pending());
        deleting.revoke_passkey("credential-a");
        drop(deleting);
        assert!(matches!(queued.await,Err(MutationBoundaryError::SessionGone)));
        assert!(sessions.lock().await.get("password-session",current_time_millis()).is_some());
    }
}
