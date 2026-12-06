use app::auth::admin_identity_service::{AdminIdentity, AdminConfigError};
use app::auth::passkey_bindings::PasskeyBindings;
use app::auth::{memory_session_store::MemorySessionStore, session_security};

const USERNAME: &str = "fixture-admin";
const PASSWORD: &str = "synthetic-admin-password";

#[test]
fn invalid_admin_config_and_wrong_credentials_are_rejected() {

    let bindings = PasskeyBindings::new("fixture-signing-key").expect("fixture binding");
    assert!(matches!(AdminIdentity::new("", PASSWORD, &bindings), Err(AdminConfigError::InvalidUsername)));
    assert!(matches!(AdminIdentity::new(USERNAME, "short", &bindings), Err(AdminConfigError::InvalidPassword)));

    let admin = AdminIdentity::new(USERNAME, PASSWORD, &bindings).expect("fixture admin");
    assert!(admin.authenticate(USERNAME, PASSWORD).is_some());
    assert!(admin.authenticate("Fixture-admin", PASSWORD).is_none());
    assert!(admin.authenticate(USERNAME, "incorrect-password").is_none());
}

#[test]
fn admin_session_requires_verified_identity_and_current_generation() {

    let bindings = PasskeyBindings::new("fixture-signing-key").expect("fixture binding");
    let admin = AdminIdentity::new(USERNAME, PASSWORD, &bindings).expect("fixture admin");
    let verified = admin.authenticate(USERNAME, PASSWORD).expect("verify fixture");

    let mut sessions = MemorySessionStore::new(None);
    let anonymous = session_security::establish_anonymous_session(&mut sessions, 0)
        .expect("create anonymous session");
    let id = session_security::establish_admin_session(
        &mut sessions, Some(&anonymous.id), &verified, 1,
    ).expect("create verified session");
    assert_ne!(id, anonymous.id);
    assert!(sessions.get(&anonymous.id, 1).is_none());

    let mut payload = sessions.get(&id, 1).expect("read session");
    assert!(admin.session_is_current(&payload));
    assert_ne!(payload["csrfToken"].as_str(), Some(anonymous.csrf_token.as_str()));

    let changed = AdminIdentity::new(USERNAME, "changed-fixture-password", &bindings)
        .expect("changed config");
    assert!(!changed.session_is_current(&payload));

    payload.insert("passkeyId".into(), serde_json::Value::String("fixture-key".into()));
    assert!(!admin.session_is_current(&payload));
    payload.remove("passkeyId");
    payload.remove("adminGeneration");
    assert!(!admin.session_is_current(&payload));
}
