use serde_json::{Map, Value};

use app::auth::memory_session_store::{MemorySessionStore, SessionPayload, SessionStoreError};

fn payload(marker: &str) -> SessionPayload {

    let mut session = Map::new();
    session.insert("fixture".to_owned(), Value::String(marker.to_owned()));

    session
}

#[test]
fn expiry_boundary_matches_memory_baseline() {

    let mut store = MemorySessionStore::new(None);
    store.set("fixture-session", &payload("first"), 1_000, Some(100))
        .expect("save fixture session");
    assert_eq!(store.get("fixture-session", 1_099), Some(payload("first")));
    assert_eq!(store.get("fixture-session", 1_100), None);
}

#[test]
fn default_expiry_is_twenty_four_hours() {

    let mut store = MemorySessionStore::new(None);
    store.set("fixture-session", &payload("first"), 0, None)
        .expect("save fixture session");

    assert!(store.get("fixture-session", 86_399_999).is_some());
    assert!(store.get("fixture-session", 86_400_000).is_none());
}

#[test]
fn snapshots_are_independent_of_caller_mutation() {

    let mut store = MemorySessionStore::new(None);
    let mut session = payload("first");
    store.set("fixture-session", &session, 0, None).expect("save session");
    session.insert("fixture".to_owned(), Value::String("changed".into()));

    let mut read = store.get("fixture-session", 1).expect("get session");
    assert_eq!(read, payload("first"));
    read.clear();

    assert_eq!(store.get("fixture-session", 2), Some(payload("first")));
}

#[test]
fn capacity_evicts_least_recently_used_session_and_keeps_minimum_ten() {

    let mut store = MemorySessionStore::new(Some(2));

    for index in 0..10 {
        let session_id = format!("fixture-{index}");
        store.set(&session_id, &payload("fixture"), 0, None)
            .expect("save fixture");
    }

    assert!(store.get("fixture-0", 1).is_some());
    store.set("fixture-10", &payload("new"), 2, None).expect("evict one");

    assert!(store.get("fixture-0", 3).is_some());
    assert!(store.get("fixture-1", 3).is_none());
    assert!(store.get("fixture-10", 3).is_some());
}

#[test]
fn touch_refreshes_snapshot_and_ttl_without_recreating_destroyed_session() {

    let mut store = MemorySessionStore::new(None);
    store.set("fixture-session", &payload("before"), 0, Some(100))
        .expect("save fixture");
    store.touch("fixture-session", &payload("after"), 90, Some(100))
        .expect("touch fixture");

    assert_eq!(store.get("fixture-session", 150), Some(payload("after")));
    store.destroy("fixture-session");
    store.touch("fixture-session", &payload("missing"), 160, None)
        .expect("ignore missing fixture");

    assert!(store.get("fixture-session", 160).is_none());
}

#[test]
fn cleanup_and_clear_remove_only_expected_sessions() {

    let mut store = MemorySessionStore::new(None);
    store.set("expired", &payload("old"), 0, Some(10)).expect("save expired");
    store.set("live", &payload("new"), 0, Some(20)).expect("save live");
    store.clear_expired(10);

    assert!(store.get("expired", 0).is_none());
    assert!(store.get("live", 10).is_some());
    store.clear();
    assert!(store.get("live", 10).is_none());
}

#[test]
fn invalid_expiry_does_not_replace_existing_session() {

    let mut store = MemorySessionStore::new(None);
    store.set("fixture-session", &payload("original"), 0, None)
        .expect("save fixture");

    let invalid = store.set("fixture-session", &payload("invalid"), i64::MAX, Some(1));

    assert_eq!(invalid, Err(SessionStoreError::ExpiryOverflow));
    assert_eq!(store.get("fixture-session", 1), Some(payload("original")));
}

#[test]
fn existing_set_preserves_eviction_order_like_node_map() {

    let mut store = MemorySessionStore::new(Some(10));

    for index in 0..10 {
        let session_id = format!("fixture-{index}");
        store.set(&session_id, &payload("fixture"), 0, None)
            .expect("save fixture");
    }

    store.set("fixture-0", &payload("updated"), 1, None)
        .expect("replace fixture");
    store.set("fixture-10", &payload("new"), 2, None)
        .expect("evict oldest");

    assert!(store.get("fixture-0", 3).is_none());
    assert!(store.get("fixture-1", 3).is_some());
}
