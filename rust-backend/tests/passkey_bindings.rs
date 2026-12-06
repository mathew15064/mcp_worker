use app::auth::passkey_bindings::{BindingError, PasskeyBindings};

const SECRET: &str = "synthetic-passkey-binding-key";

#[test]
fn bindings_match_independently_generated_node_vectors() {

    let bindings = PasskeyBindings::new(SECRET).expect("fixture key");

    assert_eq!(bindings.user_handle("owner-fixture").expect("user handle"),
        "KQKPgmRES5254bjIdIcZeNs4cuWujmc6hWORi4NRV38");
    assert_eq!(bindings.session_binding("fixture-session").expect("session binding"),
        "8okJKM0VcONq2b4vcwLWJ1XZfA9HjCpVQUUlM6SOuVs");
    assert_eq!(bindings.admin_generation("fixture-admin", "synthetic-password").expect("generation"),
        "YRrCEfvst9W14m3ZJZcht6Wzi6d02D0cA8vzPxRQjrw");
}

#[test]
fn domains_and_key_changes_produce_distinct_bindings() {

    let bindings = PasskeyBindings::new(SECRET).expect("fixture key");
    let different = PasskeyBindings::new("another-synthetic-key").expect("different key");

    let handle = bindings.user_handle("fixture").expect("handle");
    assert_ne!(handle, bindings.session_binding("fixture").expect("session binding"));
    assert_ne!(handle, different.user_handle("fixture").expect("other key"));

    let generation = bindings.admin_generation("fixture-admin", "synthetic-password").expect("generation");
    assert_ne!(generation, bindings.admin_generation("fixture-admin", "changed-password").expect("changed password"));
    assert_ne!(generation, bindings.admin_generation("changed-admin", "synthetic-password").expect("changed username"));
    assert!(matches!(PasskeyBindings::new(""), Err(BindingError::EmptySigningKey)));
}
