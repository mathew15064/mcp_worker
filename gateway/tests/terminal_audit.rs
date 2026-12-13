use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::terminal_audit_repository::{self, TerminalAudit};

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");
    sqlx::raw_sql(
        "INSERT INTO terminal_profiles
         (id,name,host,port,username,credential_envelope,tmux_session,created_at,updated_at)
         VALUES ('legacy-profile','Fixture','example.invalid',22,'fixture','synthetic','',
                 '2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed synthetic profile");

    connection
}

fn audit_fixture<'a>(id: &'a str, profile_id: &'a str, created_at: &'a str) -> TerminalAudit<'a> {

    TerminalAudit {
        id,
        profile_id: Some(profile_id),
        profile_name: "Fixture snapshot",
        actor_id: Some("fixture-actor"),
        event_type: "connect",
        outcome: "success",
        detail_code: None,
        created_at,
    }
}

#[tokio::test]
async fn missing_legacy_profile_preserves_audit_without_invalid_foreign_key() {

    let mut connection = fixture_connection().await;
    let audit = audit_fixture("audit-1", "worker-only-profile", "2026-12-04");
    terminal_audit_repository::log(&mut connection, &audit)
        .await.expect("write audit without legacy profile");

    let stored: (Option<String>, String) = sqlx::query_as(
        "SELECT terminal_profile_id,profile_name_snapshot FROM terminal_connection_audit",
    ).fetch_one(&mut connection).await.expect("read audit");
    assert_eq!(stored, (None, "Fixture snapshot".into()));
}

#[tokio::test]
async fn latest_rows_preserve_timestamp_ties() {

    let mut connection = fixture_connection().await;
    for (id, time) in [("first","2026-12-04"),("latest-a","2026-12-05"),("latest-b","2026-12-05")] {
        let audit = audit_fixture(id, "legacy-profile", time);
        terminal_audit_repository::log(&mut connection, &audit)
            .await.expect("write fixture audit");
    }

    let recent = terminal_audit_repository::find_recent_for_profiles(&mut connection)
        .await.expect("read latest audit rows");
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].id, "latest-a");
    assert_eq!(recent[1].id, "latest-b");
}

#[tokio::test]
async fn deleting_legacy_profile_preserves_audit_snapshot() {

    let mut connection = fixture_connection().await;
    let audit = audit_fixture("audit-1", "legacy-profile", "2026-12-04");
    terminal_audit_repository::log(&mut connection, &audit)
        .await.expect("write fixture audit");

    sqlx::query("DELETE FROM terminal_profiles WHERE id = 'legacy-profile'")
        .execute(&mut connection).await.expect("delete disposable legacy profile");

    let stored: (Option<String>, String) = sqlx::query_as(
        "SELECT terminal_profile_id,profile_name_snapshot FROM terminal_connection_audit",
    ).fetch_one(&mut connection).await.expect("read retained audit");
    assert_eq!(stored, (None, "Fixture snapshot".into()));

    let recent = terminal_audit_repository::find_recent_for_profiles(&mut connection)
        .await.expect("read recent profiles");
    assert!(recent.is_empty());
}
