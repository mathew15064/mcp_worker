use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::worker_repository::{self, WorkerScope};

const SEEN_AT: &str = "2026-12-04T12:00:00.000Z";

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open isolated fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO workers
         (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
         VALUES ('admin-worker','Zeta','synthetic','[]',NULL,'legacy',1,'online','2026-12-04','2026-12-04'),
                ('owner-worker','Alpha','synthetic','[\"fixture\"]','owner-a','personal',1,'online','2026-12-04','2026-12-04'),
                ('disabled-worker','Beta','synthetic','bad-json','owner-a','personal',0,'offline','2026-12-04','2026-12-04'),
                ('other-worker','Alpha','synthetic','[]','owner-b','personal',1,'online','2026-12-04','2026-12-04');
         INSERT INTO worker_profiles (id,name,worker_id,tmux_session,enabled,created_at,updated_at)
         VALUES ('admin-profile','Admin','admin-worker','',1,'2026-12-04','2026-12-04'),
                ('owner-profile','Owner','owner-worker','',1,'2026-12-04','2026-12-04'),
                ('disabled-profile','Disabled','disabled-worker','',1,'2026-12-04','2026-12-04'),
                ('other-profile','Other','other-worker','',0,'2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed disposable Worker records");

    connection
}

#[tokio::test]
async fn admin_and_personal_fleet_reads_do_not_cross_scope() {

    let mut connection = fixture_connection().await;
    let admin = worker_repository::list_workers(&mut connection, &WorkerScope::Admin)
        .await.expect("list admin fleet");
    assert_eq!(admin.len(), 1);
    assert_eq!(admin[0].id, "admin-worker");

    let personal = worker_repository::list_workers(&mut connection, &WorkerScope::Owner("owner-a"))
        .await.expect("list personal fleet");
    assert_eq!(personal.len(), 2);
    assert_eq!(personal[0].id, "owner-worker");
    assert_eq!(personal[1].id, "disabled-worker");
    assert!(personal[1].capabilities.is_empty());

    let denied = worker_repository::find_worker_by_id(
        &mut connection, &WorkerScope::Admin, "owner-worker",
    ).await.expect("scoped read");
    assert!(denied.is_none());

    let denied = worker_repository::find_worker_by_id(
        &mut connection, &WorkerScope::Owner("owner-a"), "other-worker",
    ).await.expect("scoped read");
    assert!(denied.is_none());
}

#[tokio::test]
async fn profiles_use_worker_ownership_and_effective_enabled_flag() {

    let mut connection = fixture_connection().await;
    let owner_profiles = worker_repository::list_profiles(
        &mut connection, &WorkerScope::Owner("owner-a"),
    ).await.expect("read owner profiles");

    assert_eq!(owner_profiles.len(), 2);
    assert_eq!(owner_profiles[0].id, "disabled-profile");
    assert!(!owner_profiles[0].enabled);
    assert_eq!(owner_profiles[1].id, "owner-profile");
    assert!(owner_profiles[1].enabled);

    let other_profiles = worker_repository::list_profiles(
        &mut connection, &WorkerScope::Owner("owner-b"),
    ).await.expect("read other owner profiles");
    assert_eq!(other_profiles.len(), 1);
    assert!(!other_profiles[0].enabled);
}

#[tokio::test]
async fn disabling_a_worker_is_scoped_and_marks_it_offline() {

    let mut connection = fixture_connection().await;
    let denied = worker_repository::set_worker_enabled(
        &mut connection, &WorkerScope::Owner("owner-b"), "owner-worker", false, SEEN_AT,
    ).await.expect("scoped update");
    assert_eq!(denied, 0);

    let changed = worker_repository::set_worker_enabled(
        &mut connection, &WorkerScope::Owner("owner-a"), "owner-worker", false, SEEN_AT,
    ).await.expect("disable fixture");
    assert_eq!(changed, 1);

    let worker = worker_repository::find_worker_by_id(
        &mut connection, &WorkerScope::Owner("owner-a"), "owner-worker",
    ).await.expect("read disabled worker").expect("worker exists");
    assert!(!worker.enabled);
    assert_eq!(worker.status, "offline");
}

#[tokio::test]
async fn disabled_worker_cannot_be_marked_online_by_stale_heartbeat() {

    let mut connection = fixture_connection().await;
    let ignored = worker_repository::update_worker_presence(
        &mut connection, "disabled-worker", true, SEEN_AT,
    ).await.expect("reject stale presence");
    assert_eq!(ignored, 0);

    let updated = worker_repository::update_worker_presence(
        &mut connection, "owner-worker", true, SEEN_AT,
    ).await.expect("record fixture presence");
    assert_eq!(updated, 1);

    let worker = worker_repository::find_worker_by_id(
        &mut connection, &WorkerScope::Owner("owner-a"), "owner-worker",
    ).await.expect("read worker").expect("worker exists");
    assert_eq!(worker.status, "online");
    assert_eq!(worker.last_seen_at.as_deref(), Some(SEEN_AT));
}
