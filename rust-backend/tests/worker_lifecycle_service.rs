use chrono::{DateTime, TimeDelta, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use serde_json::{json, Value};

use app::database::migrations;
use app::services::worker_lifecycle_service::{self as lifecycle, EnrollmentError, EnrollmentGrant, EnrollmentRequest, EnrollmentType};

fn now() -> DateTime<Utc> {

    DateTime::from_timestamp(1796385600,0).expect("fixture time")
}

async fn database() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:").await.expect("fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate");
    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at) VALUES ('owner-a','fixture','synthetic','user','active','2026-12-04','2026-12-04')")
        .execute(&mut connection).await.expect("fixture owner");

    connection
}

fn grant() -> EnrollmentGrant<'static> {

    EnrollmentGrant { owner_user_id:Some("owner-a"),enrollment_type:EnrollmentType::Personal,ttl_seconds:600 }
}

fn request<'a>(token: &'a str, public_key: &'a str, capabilities: &'a [Value]) -> EnrollmentRequest<'a> {

    EnrollmentRequest { token,name:"Fixture Worker",public_key,capabilities }
}

fn public_key() -> String {

    let fixture: Value = serde_json::from_str(include_str!("fixtures/worker-connect.json")).expect("public fixture");
    fixture["public_key"].as_str().expect("fixture public key").to_owned()
}

#[tokio::test]
async fn token_hash_and_single_use_owner_binding_are_preserved() {

    let mut connection = database().await;
    let issued = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue");
    let hash: String = sqlx::query_scalar("SELECT token_hash FROM worker_enrollment_tokens")
        .fetch_one(&mut connection).await.expect("read hash");
    assert_eq!(hash.len(),64);
    assert_ne!(hash,issued.token.as_str());
    let key = public_key();
    let capabilities = [json!("workspace.exec"),json!("unknown"),json!("workspace.exec")];
    let request = request(&issued.token,&key,&capabilities);

    let worker = lifecycle::enroll(&mut connection,&request,now()).await.expect("enroll");
    assert_eq!(worker.owner_user_id.as_deref(),Some("owner-a"));
    assert_eq!(worker.execution_mode,"personal");
    assert_eq!(worker.capabilities,["workspace.exec"]);
    assert!(matches!(lifecycle::enroll(&mut connection,&request,now()).await,Err(EnrollmentError::InvalidToken)));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers").fetch_one(&mut connection).await.expect("count");
    assert_eq!(count,1);
}

#[tokio::test]
async fn failed_worker_insert_rolls_back_token_consumption() {

    let mut connection = database().await;
    let issued = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue");
    sqlx::raw_sql("CREATE TRIGGER reject_fixture_worker BEFORE INSERT ON workers BEGIN SELECT RAISE(ABORT,'synthetic write error'); END;")
        .execute(&mut connection).await.expect("trigger");
    let key = public_key();
    let request = request(&issued.token,&key,&[]);
    assert!(lifecycle::enroll(&mut connection,&request,now()).await.is_err());
    let used: Option<String> = sqlx::query_scalar("SELECT used_at FROM worker_enrollment_tokens")
        .fetch_one(&mut connection).await.expect("check rollback");
    assert!(used.is_none());
    sqlx::raw_sql("DROP TRIGGER reject_fixture_worker").execute(&mut connection).await.expect("remove fixture trigger");
    assert!(lifecycle::enroll(&mut connection,&request,now()).await.is_ok());
}

#[tokio::test]
async fn owner_and_expiry_rechecked_before_consumption() {

    let mut connection = database().await;
    let issued = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue");
    let key = public_key();
    let request = request(&issued.token,&key,&[]);
    assert!(matches!(lifecycle::enroll(&mut connection,&request,now()+TimeDelta::seconds(600)).await,Err(EnrollmentError::ExpiredToken)));
    sqlx::query("UPDATE users SET status='disabled'").execute(&mut connection).await.expect("disable fixture");
    assert!(matches!(lifecycle::enroll(&mut connection,&request,now()).await,Err(EnrollmentError::OwnerDisabled)));
    let used: Option<String> = sqlx::query_scalar("SELECT used_at FROM worker_enrollment_tokens")
        .fetch_one(&mut connection).await.expect("check unused");
    assert!(used.is_none());
}

#[tokio::test]
async fn quotas_apply_at_issue_and_consumption() {

    let mut connection = database().await;
    let issued = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue");
    for _ in 0..2 {
        lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue within quota");
    }
    assert!(matches!(lifecycle::issue_token(&mut connection,&grant(),now()).await,Err(EnrollmentError::TokenLimit)));
    for index in 0..10 {
        sqlx::query("INSERT INTO workers (id,name,public_key,capabilities_json,owner_user_id,execution_mode,created_at,updated_at) VALUES (?,?,'synthetic','[]','owner-a','personal','2026-12-04','2026-12-04')")
            .bind(format!("fixture-{index}")).bind(format!("Fixture {index}")).execute(&mut connection).await.expect("seed quota");
    }
    let key = public_key();
    assert!(matches!(lifecycle::enroll(&mut connection,&request(&issued.token,&key,&[]),now()).await,Err(EnrollmentError::WorkerLimit)));
}

#[tokio::test]
async fn invalid_metadata_does_not_consume_and_historical_hosted_grant_is_refused() {

    let mut connection = database().await;
    let mut missing = grant();
    missing.owner_user_id = None;
    assert!(matches!(lifecycle::issue_token(&mut connection,&missing,now()).await,Err(EnrollmentError::OwnerRequired)));
    let issued = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("issue");
    let key = public_key();
    let historical = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("historical token fixture");
    sqlx::query("UPDATE worker_enrollment_tokens SET enrollment_type='hosted' WHERE id=?")
        .bind(&historical.id).execute(&mut connection).await.expect("historical hosted grant");
    assert!(matches!(lifecycle::enroll(&mut connection,&request(&historical.token,&key,&[]),now()).await,Err(EnrollmentError::InvalidMode)));
    let used:Option<String> = sqlx::query_scalar("SELECT used_at FROM worker_enrollment_tokens WHERE id=?")
        .bind(&historical.id).fetch_one(&mut connection).await.expect("unused hosted grant");
    assert!(used.is_none());
    let mut invalid = request(&issued.token,&key,&[]);
    invalid.name = "invalid\nname";
    assert!(matches!(lifecycle::enroll(&mut connection,&invalid,now()).await,Err(EnrollmentError::InvalidName)));
    invalid.name = "Fixture";
    invalid.public_key = "invalid";
    assert!(matches!(lifecycle::enroll(&mut connection,&invalid,now()).await,Err(EnrollmentError::InvalidPublicKey)));
    assert!(lifecycle::enroll(&mut connection,&request(&issued.token,&key,&[]),now()).await.is_ok());
}

#[tokio::test]
async fn duplicate_name_conflict_does_not_burn_token() {

    let mut connection = database().await;
    let first = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("first token");
    let second = lifecycle::issue_token(&mut connection,&grant(),now()).await.expect("second token");
    let key = public_key();
    lifecycle::enroll(&mut connection,&request(&first.token,&key,&[]),now()).await.expect("first worker");
    assert!(matches!(lifecycle::enroll(&mut connection,&request(&second.token,&key,&[]),now()).await,Err(EnrollmentError::NameConflict)));

    let mut distinct = request(&second.token,&key,&[]);
    distinct.name = "Different Fixture";
    assert!(lifecycle::enroll(&mut connection,&distinct,now()).await.is_ok());
}

#[tokio::test]
async fn concurrent_file_database_consumers_create_exactly_one_worker() {

    use std::str::FromStr;
    use std::time::Duration;
    use laravel::db::sqlx::sqlite::SqliteConnectOptions;

    let directory = tempfile::tempdir().expect("disposable directory");
    let path = directory.path().join("race.sqlite");
    let url = format!("sqlite://{}",path.display());
    let options = SqliteConnectOptions::from_str(&url).expect("fixture options")
        .create_if_missing(true).busy_timeout(Duration::from_secs(5));
    let mut first = SqliteConnection::connect_with(&options).await.expect("first connection");
    migrations::migrate_schema(&mut first).await.expect("migrate");
    sqlx::query("INSERT INTO users (id,username,password_hash,role,status,created_at,updated_at) VALUES ('owner-a','fixture','synthetic','user','active','2026-12-04','2026-12-04')")
        .execute(&mut first).await.expect("seed owner");
    let mut second = SqliteConnection::connect_with(&options).await.expect("second connection");
    let issued = lifecycle::issue_token(&mut first,&grant(),now()).await.expect("issue");
    let key = public_key();
    let request = request(&issued.token,&key,&[]);

    let (first_result,second_result) = tokio::join!(
        lifecycle::enroll(&mut first,&request,now()),
        lifecycle::enroll(&mut second,&request,now())
    );

    match (first_result,second_result) {
        (Ok(_),Err(EnrollmentError::InvalidToken)) | (Err(EnrollmentError::InvalidToken),Ok(_)) => {}
        _ => panic!("expected exactly one enrollment and one single-use denial"),
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workers")
        .fetch_one(&mut first).await.expect("count");
    assert_eq!(count,1);
}
