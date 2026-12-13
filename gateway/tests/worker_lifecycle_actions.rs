use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::database::migrations;
use app::repositories::worker_repository::WorkerScope;
use app::services::worker_lifecycle_service::{
    self as lifecycle, ProfileRequest, RemoveWorkerOutcome, RemoveWorkerRequest,
    WorkerLifecycleError,
};

const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";
const WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_WORKER_ID: &str = "22222222-2222-4222-8222-222222222222";
const DISABLED_WORKER_ID: &str = "33333333-3333-4333-8333-333333333333";
const PROFILE_ID: &str = "44444444-4444-4444-8444-444444444444";
const FOREIGN_PROFILE_ID: &str = "55555555-5555-4555-8555-555555555555";

fn now() -> DateTime<Utc> {

    DateTime::from_timestamp(1796385600,0).expect("fixture time")
}

fn owner_a() -> WorkerScope<'static> {

    WorkerScope::Owner(OWNER_A)
}

fn owner_b() -> WorkerScope<'static> {

    WorkerScope::Owner(OWNER_B)
}

async fn seed_user(connection: &mut SqliteConnection,user_id: &str) {

    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at)
        VALUES (?,?,'synthetic','user','active','2026-12-04','2026-12-04')")
        .bind(user_id).bind(user_id)
        .execute(&mut *connection).await.expect("fixture user");
}

async fn seed_worker(connection: &mut SqliteConnection,worker_id: &str,name: &str,owner_user_id: &str,enabled: bool,status: &str) {

    let enabled_flag = i64::from(enabled);
    sqlx::query("INSERT INTO workers
        (id,name,public_key,capabilities_json,owner_user_id,execution_mode,enabled,status,created_at,updated_at)
        VALUES (?,?,'synthetic','[]',?,'personal',?,?,'2026-12-04','2026-12-04')")
        .bind(worker_id).bind(name).bind(owner_user_id)
        .bind(enabled_flag).bind(status)
        .execute(&mut *connection).await.expect("fixture worker");
}

async fn seed_profile(connection: &mut SqliteConnection,profile_id: &str,name: &str,worker_id: &str) {

    sqlx::query("INSERT INTO worker_profiles
        (id,name,description,worker_id,tmux_session,enabled,created_at,updated_at)
        VALUES (?,?,NULL,?,'',1,'2026-12-04','2026-12-04')")
        .bind(profile_id).bind(name).bind(worker_id)
        .execute(&mut *connection).await.expect("fixture profile");
}

async fn database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate");
    seed_user(&mut connection,OWNER_A).await;
    seed_user(&mut connection,OWNER_B).await;
    seed_worker(&mut connection,WORKER_ID,"Active Worker",OWNER_A,true,"online").await;
    seed_worker(&mut connection,OTHER_WORKER_ID,"Other Worker",OWNER_B,true,"online").await;
    seed_worker(&mut connection,DISABLED_WORKER_ID,"Disabled Worker",OWNER_A,false,"offline").await;

    connection
}

async fn worker_row(connection: &mut SqliteConnection,worker_id: &str) -> (String,i64,String) {

    sqlx::query_as::<_,(String,i64,String)>(
        "SELECT name,enabled,status FROM workers WHERE id=?",)
        .bind(worker_id).fetch_one(&mut *connection).await.expect("worker row")
}

async fn worker_count(connection: &mut SqliteConnection) -> i64 {

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers")
        .fetch_one(&mut *connection).await.expect("worker count");

    count
}

#[tokio::test]
async fn enable_worker_restores_owner_scoped_record() {

    let mut connection = database().await;
    sqlx::query("UPDATE workers SET enabled=0,status='offline' WHERE id=?")
        .bind(WORKER_ID).execute(&mut connection).await.expect("seed disabled");

    let action = lifecycle::enable_worker(&mut connection,&owner_a(),WORKER_ID,now()).await.expect("enable");
    assert_eq!(action.worker.id,WORKER_ID);
    assert!(action.worker.enabled);
    assert!(!action.disconnect_broker);
    let (_,enabled,status) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(enabled,1);
    assert_eq!(status,"offline");
}

#[tokio::test]
async fn enable_worker_denies_wrong_owner_and_missing_worker() {

    let mut connection = database().await;

    let denied = lifecycle::enable_worker(&mut connection,&owner_b(),WORKER_ID,now()).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::WorkerNotFound)));

    let missing = lifecycle::enable_worker(&mut connection,&owner_a(),OTHER_WORKER_ID,now()).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::WorkerNotFound)));

    let (_,enabled,_) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(enabled,1);
}

#[tokio::test]
async fn disable_worker_marks_offline_and_requests_broker_disconnect() {

    let mut connection = database().await;

    let action = lifecycle::disable_worker(&mut connection,&owner_a(),WORKER_ID,now()).await.expect("disable");
    assert_eq!(action.worker.id,WORKER_ID);
    assert!(!action.worker.enabled);
    assert_eq!(action.worker.status,"offline");
    assert!(action.disconnect_broker);
    let (_,enabled,status) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(enabled,0);
    assert_eq!(status,"offline");
}

#[tokio::test]
async fn disable_worker_denies_wrong_owner_and_missing_worker() {

    let mut connection = database().await;

    let denied = lifecycle::disable_worker(&mut connection,&owner_b(),WORKER_ID,now()).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::WorkerNotFound)));

    let missing = lifecycle::disable_worker(&mut connection,&owner_a(),OTHER_WORKER_ID,now()).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::WorkerNotFound)));

    let (_,enabled,status) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(enabled,1);
    assert_eq!(status,"online");
}

#[tokio::test]
async fn rename_worker_trims_and_updates_owner_scoped_record() {

    let mut connection = database().await;

    let worker = lifecycle::rename_worker(&mut connection,&owner_a(),WORKER_ID,"  Renamed Worker  ",now())
        .await.expect("rename");
    assert_eq!(worker.name,"Renamed Worker");
    let (name,_,_) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(name,"Renamed Worker");
}

#[tokio::test]
async fn rename_worker_maps_invalid_and_conflicting_names() {

    let mut connection = database().await;

    let invalid = lifecycle::rename_worker(&mut connection,&owner_a(),WORKER_ID,"-leading",now()).await;
    assert!(matches!(invalid,Err(WorkerLifecycleError::InvalidWorkerName)));

    let empty = lifecycle::rename_worker(&mut connection,&owner_a(),WORKER_ID,"   ",now()).await;
    assert!(matches!(empty,Err(WorkerLifecycleError::InvalidWorkerName)));

    let conflict = lifecycle::rename_worker(&mut connection,&owner_a(),WORKER_ID,"disabled worker",now()).await;
    assert!(matches!(conflict,Err(WorkerLifecycleError::WorkerNameConflict)));

    let (name,_,_) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(name,"Active Worker");
}

#[tokio::test]
async fn rename_worker_denies_wrong_owner_and_missing_worker() {

    let mut connection = database().await;

    let denied = lifecycle::rename_worker(&mut connection,&owner_b(),WORKER_ID,"Stolen Name",now()).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::WorkerNotFound)));

    let missing = lifecycle::rename_worker(&mut connection,&owner_a(),OTHER_WORKER_ID,"Missing",now()).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::WorkerNotFound)));

    let (name,_,_) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(name,"Active Worker");
}

#[tokio::test]
async fn rename_worker_rolls_back_on_trigger_failure() {

    let mut connection = database().await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_rename BEFORE UPDATE ON workers
        BEGIN SELECT RAISE(ABORT,'synthetic rename error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");

    let result = lifecycle::rename_worker(&mut connection,&owner_a(),WORKER_ID,"Renamed Worker",now()).await;
    assert!(matches!(result,Err(WorkerLifecycleError::Database(_))));

    let (name,_,_) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(name,"Active Worker");
}

#[tokio::test]
async fn remove_worker_requires_remote_uninstall_before_deleting() {

    let mut connection = database().await;
    seed_profile(&mut connection,PROFILE_ID,"Fixture Profile",WORKER_ID).await;
    let request = RemoveWorkerRequest { worker_id:WORKER_ID,remote_uninstall_completed:false };

    let outcome = lifecycle::remove_worker(&mut connection,&owner_a(),&request).await.expect("outcome");
    match outcome {
        RemoveWorkerOutcome::RemoteUninstallRequired(worker) => assert_eq!(worker.id,WORKER_ID),
        RemoveWorkerOutcome::Removed(_) => panic!("expected remote uninstall required"),
    }
    assert_eq!(worker_count(&mut connection).await,3);
    let profiles: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE worker_id=?")
        .bind(WORKER_ID).fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(profiles,1);
}

#[tokio::test]
async fn remove_worker_deletes_record_and_cascades_profiles_after_ack() {

    let mut connection = database().await;
    seed_profile(&mut connection,PROFILE_ID,"Fixture Profile",WORKER_ID).await;
    let request = RemoveWorkerRequest { worker_id:WORKER_ID,remote_uninstall_completed:true };

    let outcome = lifecycle::remove_worker(&mut connection,&owner_a(),&request).await.expect("remove");
    match outcome {
        RemoveWorkerOutcome::Removed(removed) => {
            assert_eq!(removed.worker_id,WORKER_ID);
            assert!(removed.disconnect_broker);
        }
        RemoveWorkerOutcome::RemoteUninstallRequired(_) => panic!("expected removed record"),
    }
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers WHERE id=?")
        .bind(WORKER_ID).fetch_one(&mut connection).await.expect("worker gone");
    assert_eq!(remaining,0);
    let profiles: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles WHERE worker_id=?")
        .bind(WORKER_ID).fetch_one(&mut connection).await.expect("profiles gone");
    assert_eq!(profiles,0);
}

#[tokio::test]
async fn remove_worker_denies_wrong_owner_and_missing_worker() {

    let mut connection = database().await;
    let request = RemoveWorkerRequest { worker_id:WORKER_ID,remote_uninstall_completed:true };

    let denied = lifecycle::remove_worker(&mut connection,&owner_b(),&request).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::WorkerNotFound)));

    let missing_request = RemoveWorkerRequest { worker_id:OTHER_WORKER_ID,remote_uninstall_completed:true };
    let missing = lifecycle::remove_worker(&mut connection,&owner_a(),&missing_request).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::WorkerNotFound)));

    assert_eq!(worker_count(&mut connection).await,3);
}

#[tokio::test]
async fn remove_worker_rolls_back_when_delete_trigger_aborts() {

    let mut connection = database().await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_delete BEFORE DELETE ON workers
        BEGIN SELECT RAISE(ABORT,'synthetic delete error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");
    let request = RemoveWorkerRequest { worker_id:WORKER_ID,remote_uninstall_completed:true };

    let result = lifecycle::remove_worker(&mut connection,&owner_a(),&request).await;
    assert!(matches!(result,Err(WorkerLifecycleError::Database(_))));

    assert_eq!(worker_count(&mut connection).await,3);
}

#[tokio::test]
async fn force_remove_worker_deletes_record_only() {

    let mut connection = database().await;

    let removed = lifecycle::force_remove_worker(&mut connection,&owner_a(),WORKER_ID).await.expect("force remove");
    assert_eq!(removed.worker_id,WORKER_ID);
    assert!(removed.disconnect_broker);
    assert_eq!(worker_count(&mut connection).await,2);
}

#[tokio::test]
async fn force_remove_worker_rolls_back_when_delete_trigger_aborts() {

    let mut connection = database().await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_force_delete BEFORE DELETE ON workers
        BEGIN SELECT RAISE(ABORT,'synthetic force delete error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");

    let result = lifecycle::force_remove_worker(&mut connection,&owner_a(),WORKER_ID).await;
    assert!(matches!(result,Err(WorkerLifecycleError::Database(_))));

    assert_eq!(worker_count(&mut connection).await,3);
}

#[tokio::test]
async fn enable_and_disable_roll_back_on_update_trigger_failure() {

    let mut connection = database().await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_enable BEFORE UPDATE ON workers
        BEGIN SELECT RAISE(ABORT,'synthetic enable error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");

    let enable = lifecycle::enable_worker(&mut connection,&owner_a(),WORKER_ID,now()).await;
    assert!(matches!(enable,Err(WorkerLifecycleError::Database(_))));
    let disable = lifecycle::disable_worker(&mut connection,&owner_a(),WORKER_ID,now()).await;
    assert!(matches!(disable,Err(WorkerLifecycleError::Database(_))));

    let (_,enabled,status) = worker_row(&mut connection,WORKER_ID).await;
    assert_eq!(enabled,1);
    assert_eq!(status,"online");
}

#[tokio::test]
async fn delete_profile_rolls_back_on_trigger_failure() {

    let mut connection = database().await;
    seed_profile(&mut connection,PROFILE_ID,"Fixture Profile",WORKER_ID).await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_profile_delete BEFORE DELETE ON worker_profiles
        BEGIN SELECT RAISE(ABORT,'synthetic profile delete error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");

    let result = lifecycle::delete_profile(&mut connection,&owner_a(),PROFILE_ID).await;
    assert!(matches!(result,Err(WorkerLifecycleError::Database(_))));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,1);
}

#[tokio::test]
async fn force_remove_worker_denies_wrong_owner_and_missing_worker() {

    let mut connection = database().await;

    let denied = lifecycle::force_remove_worker(&mut connection,&owner_b(),WORKER_ID).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::WorkerNotFound)));

    let missing = lifecycle::force_remove_worker(&mut connection,&owner_a(),OTHER_WORKER_ID).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::WorkerNotFound)));

    assert_eq!(worker_count(&mut connection).await,3);
}

fn profile_request<'a>(name: &'a str,description: &'a str,worker_id: &'a str,enabled: bool) -> ProfileRequest<'a> {

    ProfileRequest { name,description,worker_id,enabled }
}

#[tokio::test]
async fn create_profile_under_enabled_owned_worker() {

    let mut connection = database().await;
    let request = profile_request("  New Profile  ","  Description  ",WORKER_ID,true);

    let profile = lifecycle::create_profile(&mut connection,&owner_a(),&request,now()).await.expect("create");
    assert_eq!(profile.name,"New Profile");
    assert_eq!(profile.description.as_deref(),Some("Description"));
    assert_eq!(profile.worker_id,WORKER_ID);
    assert!(profile.enabled);
    let tmux_session: String = sqlx::query_scalar("SELECT tmux_session FROM worker_profiles WHERE id=?")
        .bind(&profile.id).fetch_one(&mut connection).await.expect("profile row");
    assert_eq!(tmux_session,"");
}

#[tokio::test]
async fn create_profile_denies_disabled_worker() {

    let mut connection = database().await;
    let request = profile_request("Disabled Profile","",DISABLED_WORKER_ID,true);

    let result = lifecycle::create_profile(&mut connection,&owner_a(),&request,now()).await;
    assert!(matches!(result,Err(WorkerLifecycleError::WorkerNotEnabled)));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,0);
}

#[tokio::test]
async fn create_profile_denies_wrong_owner_worker() {

    let mut connection = database().await;
    let request = profile_request("Foreign Profile","",OTHER_WORKER_ID,true);

    let result = lifecycle::create_profile(&mut connection,&owner_a(),&request,now()).await;
    assert!(matches!(result,Err(WorkerLifecycleError::WorkerNotFound)));
}

#[tokio::test]
async fn create_profile_validates_name_description_and_worker_id() {

    let mut connection = database().await;

    let invalid_name = profile_request("   ","",WORKER_ID,true);
    assert!(matches!(
        lifecycle::create_profile(&mut connection,&owner_a(),&invalid_name,now()).await,
        Err(WorkerLifecycleError::InvalidProfileName)
    ));

    let control_name = profile_request("bad\u{1f}name","",WORKER_ID,true);
    assert!(matches!(
        lifecycle::create_profile(&mut connection,&owner_a(),&control_name,now()).await,
        Err(WorkerLifecycleError::InvalidProfileName)
    ));

    let long_description = "x".repeat(501);
    let invalid_description = profile_request("Valid Name",&long_description,WORKER_ID,true);
    assert!(matches!(
        lifecycle::create_profile(&mut connection,&owner_a(),&invalid_description,now()).await,
        Err(WorkerLifecycleError::InvalidProfileDescription)
    ));

    let invalid_worker = profile_request("Valid Name","","not-a-uuid",true);
    assert!(matches!(
        lifecycle::create_profile(&mut connection,&owner_a(),&invalid_worker,now()).await,
        Err(WorkerLifecycleError::InvalidProfileWorkerId)
    ));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,0);
}

#[tokio::test]
async fn create_profile_maps_global_name_conflict() {

    let mut connection = database().await;
    seed_profile(&mut connection,PROFILE_ID,"Existing Profile",OTHER_WORKER_ID).await;
    let request = profile_request("existing profile","",WORKER_ID,true);

    let result = lifecycle::create_profile(&mut connection,&owner_a(),&request,now()).await;
    assert!(matches!(result,Err(WorkerLifecycleError::ProfileNameConflict)));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,1);
}

#[tokio::test]
async fn create_profile_rolls_back_on_insert_trigger_failure() {

    let mut connection = database().await;
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_profile BEFORE INSERT ON worker_profiles
        BEGIN SELECT RAISE(ABORT,'synthetic profile error'); END;")
        .execute(&mut connection).await.expect("fixture trigger");
    let request = profile_request("New Profile","",WORKER_ID,true);

    let result = lifecycle::create_profile(&mut connection,&owner_a(),&request,now()).await;
    assert!(matches!(result,Err(WorkerLifecycleError::Database(_))));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,0);
}

#[tokio::test]
async fn delete_profile_removes_owner_scoped_record() {

    let mut connection = database().await;
    seed_profile(&mut connection,PROFILE_ID,"Fixture Profile",WORKER_ID).await;

    lifecycle::delete_profile(&mut connection,&owner_a(),PROFILE_ID).await.expect("delete");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,0);
}

#[tokio::test]
async fn delete_profile_denies_wrong_owner_and_missing_profile() {

    let mut connection = database().await;
    seed_profile(&mut connection,FOREIGN_PROFILE_ID,"Foreign Profile",OTHER_WORKER_ID).await;

    let denied = lifecycle::delete_profile(&mut connection,&owner_a(),FOREIGN_PROFILE_ID).await;
    assert!(matches!(denied,Err(WorkerLifecycleError::ProfileNotFound)));

    let missing = lifecycle::delete_profile(&mut connection,&owner_a(),PROFILE_ID).await;
    assert!(matches!(missing,Err(WorkerLifecycleError::ProfileNotFound)));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM worker_profiles")
        .fetch_one(&mut connection).await.expect("profile count");
    assert_eq!(count,1);
}
