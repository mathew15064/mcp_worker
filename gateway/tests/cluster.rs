use std::fs;
use std::os::unix::fs::PermissionsExt;

use laravel::db::sqlx::{self, Connection, SqliteConnection};
use laravel::db::sqlx::sqlite::SqliteConnectOptions;

use app::database::migrations;
use app::repositories::gateway_ownership_repository as ownership;
use app::services::cluster_service::ClusterConfig;

const NOW: &str = "2026-12-04T00:00:00.000Z";

async fn fixture() -> (tempfile::TempDir, SqliteConnection) {

    let directory = tempfile::tempdir().expect("create disposable directory");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("restrict directory");
    let options = SqliteConnectOptions::new()
        .filename(directory.path().join("mcp_worker.sqlite"))
        .create_if_missing(true);
    let mut connection = SqliteConnection::connect_with(&options).await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("apply schema");
    sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,status,created_at,updated_at) VALUES ('w1','worker','key','[]','online',?,?)")
        .bind(NOW)
        .bind(NOW)
        .execute(&mut connection)
        .await
        .expect("insert worker");

    (directory, connection)
}

#[test]
fn cluster_config_accepts_a_well_formed_peer_set() {

    let config = ClusterConfig::parse("gw1", "gw1=http://127.0.0.1:3333, gw2=http://127.0.0.1:3334/").expect("valid cluster");
    assert_eq!(config.gateway_id, "gw1");
    assert_eq!(config.peer_base("gw1"), None, "this gateway is never its own peer");
    assert_eq!(config.peer_base("gw2"), Some("http://127.0.0.1:3334"));
    assert_eq!(config.peer_base("gw3"), None);
}

#[test]
fn cluster_config_refuses_malformed_or_self_referencing_sets() {

    for (id, peers) in [
        ("", "gw1=http://127.0.0.1:3333"),
        ("gw1", ""),
        ("gw1", "gw1"),
        ("gw1", "gw1=http://127.0.0.1:3333"),
        ("gw1", "gw2=http://127.0.0.1:3333,gw2=http://127.0.0.1:3334"),
        ("gw1", "gw2=ftp://127.0.0.1:3333"),
        ("gw1", "gw2=user:pass@127.0.0.1:3333"),
        ("gw1", "gw2=http://127.0.0.1:3333/path"),
        ("gw1", "gw2=http://127.0.0.1:3333?x=1"),
        ("gw1", "gw 2=http://127.0.0.1:3333"),
    ] {
        assert!(ClusterConfig::parse(id, peers).is_err(), "must refuse {id:?} {peers:?}");
    }
}

#[tokio::test]
async fn ownership_claim_refresh_release_are_generation_scoped() {

    let (_directory, mut connection) = fixture().await;

    ownership::claim(&mut connection, "w1", "gw1", "gen-1", NOW).await.expect("claim");
    assert_eq!(ownership::owner(&mut connection, "w1").await.expect("owner"), None,
        "a row older than the lease is not live ownership");

    let now = current_timestamp();
    ownership::claim(&mut connection, "w1", "gw1", "gen-1", &now).await.expect("claim live");
    assert_eq!(ownership::owner(&mut connection, "w1").await.expect("owner").as_deref(), Some("gw1"));
    assert!(ownership::owned_by(&mut connection, "w1", "gw1", "gen-1").await.expect("owned"));
    assert!(ownership::live_owners(&mut connection).await.expect("live").contains("w1"));

    assert_eq!(ownership::refresh(&mut connection, "w1", "gw1", "gen-2", &now).await.expect("stale refresh"), 0,
        "a replaced generation must not refresh the row");
    assert_eq!(ownership::release(&mut connection, "w1", "gw1", "gen-2").await.expect("stale release"), 0,
        "a replaced generation must not release the row");
    assert!(ownership::owned_by(&mut connection, "w1", "gw1", "gen-1").await.expect("still owned"));

    ownership::claim(&mut connection, "w1", "gw2", "gen-3", &now).await.expect("handover");
    assert_eq!(ownership::owner(&mut connection, "w1").await.expect("owner").as_deref(), Some("gw2"));
    assert_eq!(ownership::release(&mut connection, "w1", "gw1", "gen-1").await.expect("old owner release"), 0);
    assert_eq!(ownership::refresh(&mut connection, "w1", "gw2", "gen-3", &now).await.expect("owner refresh"), 1);
    assert_eq!(ownership::release(&mut connection, "w1", "gw2", "gen-3").await.expect("owner release"), 1);
    assert_eq!(ownership::owner(&mut connection, "w1").await.expect("owner"), None);
}

#[tokio::test]
async fn prune_expired_only_touches_stale_owners() {

    let (_directory, mut connection) = fixture().await;
    let now = current_timestamp();
    ownership::claim(&mut connection, "w1", "gw1", "gen-1", &now).await.expect("claim live");
    assert_eq!(ownership::prune_expired(&mut connection, &now).await.expect("prune live"), Vec::<String>::new());
    assert!(ownership::owned_by(&mut connection, "w1", "gw1", "gen-1").await.expect("live row kept"));

    ownership::claim(&mut connection, "w1", "gw1", "gen-1", NOW).await.expect("claim stale");
    sqlx::query("UPDATE workers SET status='online',updated_at=? WHERE id='w1'")
        .bind(NOW)
        .execute(&mut connection)
        .await
        .expect("reset presence");
    assert_eq!(ownership::prune_expired(&mut connection, &now).await.expect("prune stale"), vec!["w1".to_owned()]);
    let status: String = sqlx::query_scalar("SELECT status FROM workers WHERE id='w1'")
        .fetch_one(&mut connection)
        .await
        .expect("read status");
    assert_eq!(status, "offline");
    assert_eq!(ownership::owner(&mut connection, "w1").await.expect("owner"), None);
}

fn current_timestamp() -> String {

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now)
        .expect("timestamp")
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
