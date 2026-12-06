use app::auth::memory_session_store::{MemorySessionStore, SessionPayload};
use app::auth::session_security::{self, SessionSigner, SessionSecurityError};
use app::repositories::user_repository::PublicUser;

const SESSION_ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECRET: &str = "synthetic-session-signing-key";
const NODE_COOKIE: &str = "s:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.93I6NwqjJ1T9bqPyWtR+ic3qHfA9ArxA5ibhp9HMsnY";

fn fixture_user() -> PublicUser {

    PublicUser {
        id: "fixture-user".into(),
        username: "fixture".into(),
        email: None,
        display_name: None,
        role: "user".into(),
        status: "active".into(),
        principal_id: Some("principal:fixture".into()),
        profile_id: None,
        session_version: 2,
        last_login_at: None,
        created_at: "2026-12-04".into(),
        updated_at: "2026-12-04".into(),
    }
}

#[test]
fn node_hmac_cookie_format_matches_both_directions() {

    let signer = SessionSigner::new(SECRET).expect("fixture key");
    let signed = signer.sign(SESSION_ID).expect("sign fixture");
    assert_eq!(signed, NODE_COOKIE);
    assert_eq!(signer.verify(NODE_COOKIE).expect("verify Node cookie"), SESSION_ID);
}

#[test]
fn unsigned_tampered_and_wrong_key_cookies_fail() {

    let signer = SessionSigner::new(SECRET).expect("fixture key");

    for invalid in [SESSION_ID, "s:invalid", "s:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.invalid",
        "s:BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.93I6NwqjJ1T9bqPyWtR+ic3qHfA9ArxA5ibhp9HMsnY"] {
        assert!(signer.verify(invalid).is_err());
    }

    let other_signer = SessionSigner::new("other-synthetic-key").expect("other key");
    assert!(other_signer.verify(NODE_COOKIE).is_err());
    assert!(matches!(SessionSigner::new(""), Err(SessionSecurityError::InvalidSigningKey)));
}

#[test]
fn login_regenerates_session_and_csrf_without_copying_old_payload() {

    let mut store = MemorySessionStore::new(None);
    let mut previous = SessionPayload::new();
    previous.insert("csrfToken".into(), serde_json::Value::String("old-token".into()));
    previous.insert("oauthOneTimeSecret".into(), serde_json::Value::String("synthetic".into()));

    store.set(SESSION_ID, &previous, 0, None).expect("save prior session");

    let user = fixture_user();
    let fresh_id = session_security::establish_user_session(
        &mut store, Some(SESSION_ID), &user, 1000,
    ).expect("establish fixture session");

    assert_ne!(fresh_id, SESSION_ID);
    assert!(store.get(SESSION_ID, 1000).is_none());

    let payload = store.get(&fresh_id, 1000).expect("read fresh session");
    assert_eq!(payload.get("userId").and_then(|value| value.as_str()), Some("fixture-user"));
    assert_eq!(payload.get("sessionVersion").and_then(|value| value.as_i64()), Some(2));
    assert!(payload.get("oauthOneTimeSecret").is_none());

    let csrf_token = payload.get("csrfToken").and_then(|value| value.as_str())
        .expect("fresh CSRF token");
    assert_eq!(csrf_token.len(), 48);
    assert_ne!(csrf_token, "old-token");
    assert!(session_security::verify_csrf(Some(csrf_token), None, Some(csrf_token)));
}

#[test]
fn inactive_or_wrong_role_user_cannot_establish_session() {

    let mut store = MemorySessionStore::new(None);
    let mut user = fixture_user();
    user.status = "disabled".into();

    let disabled = session_security::establish_user_session(&mut store, None, &user, 0);
    assert!(matches!(disabled, Err(SessionSecurityError::InvalidUser)));

    user.status = "active".into();
    user.role = "admin".into();
    let wrong_role = session_security::establish_user_session(&mut store, None, &user, 0);
    assert!(matches!(wrong_role, Err(SessionSecurityError::InvalidUser)));
}

#[test]
fn csrf_exclusions_preserve_path_boundaries() {

    for method in ["GET", "HEAD", "OPTIONS"] {
        assert!(!session_security::csrf_required(method, "/admin/users"));
    }

    for path in ["/mcp", "/mcp/stream", "/oauth/register", "/oauth/token", "/oauth/revoke",
        "/.well-known/oauth-authorization-server", "/worker/v1/connect"] {
        assert!(!session_security::csrf_required("POST", path));
    }

    for path in ["/admin/users", "/oauth/authorize", "/login", "/mcp-other", "/oauth/token-extra",
        "/worker/v1-other/connect"] {
        assert!(session_security::csrf_required("POST", path));
    }
}

#[test]
fn missing_and_incorrect_csrf_tokens_fail_and_body_takes_precedence() {

    let token = "a".repeat(48);
    let wrong = "b".repeat(48);

    assert!(session_security::verify_csrf(Some(&token), Some(&token), None));
    assert!(session_security::verify_csrf(Some(&token), None, Some(&token)));
    assert!(!session_security::verify_csrf(None, Some(&token), None));
    assert!(!session_security::verify_csrf(Some(&token), None, None));
    assert!(!session_security::verify_csrf(Some(&token), Some(&wrong), Some(&token)));
    assert!(!session_security::verify_csrf(Some(&token), Some(""), Some(&token)));
}
