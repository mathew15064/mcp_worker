use std::path::Path;
use std::fs::{self,File,OpenOptions};
use std::os::unix::fs::{MetadataExt,OpenOptionsExt,PermissionsExt};

use laravel::db::sqlx::{self,Connection,SqliteConnection};
use laravel::db::sqlx::sqlite::{SqliteConnectOptions,SqliteJournalMode};
use tokio::sync::Mutex;

use crate::database::connection::{self, ConnectionError, DatabaseState};

/// OwnedDevDatabase
///
/// @description One private development connection, with a cooperating
/// application-process lock held until the connection is dropped.
pub struct OwnedDevDatabase {
    production:bool,
    connection:Mutex<SqliteConnection>,
    _lease:File,
}

pub enum DatabaseRuntime {
    Unconfigured,
    TestSqlite(Mutex<SqliteConnection>),
    FixtureReady(Mutex<SqliteConnection>),
    DevGateway(OwnedDevDatabase),
    Degraded(ConnectionError),
}

impl DatabaseRuntime {

    /// open_owned_dev
    ///
    /// @description Activate only an explicitly owned disposable /tmp
    /// directory after taking a process lease. A plain fixture activation
    /// never grants broker authority. This is not a lock against noncooperating
    /// database clients; the isolated runner must not mount real databases.
    pub async fn open_owned_dev(directory:&Path,applied_at:&str) -> Result<Self,ConnectionError> {

        if directory==Path::new("/tmp") || !directory.starts_with("/tmp") {
            return Err(ConnectionError::InvalidDirectory);
        }
        Self::open_owned(directory,applied_at,false).await
    }

    /// open_owned_production
    ///
    /// @description Require an explicitly selected existing private volume.
    /// The operator must stop Node before starting Rust; this lease coordinates Rust instances only.
    pub(crate) async fn open_owned_production(directory:&Path,applied_at:&str) -> Result<Self,ConnectionError> {

        if !directory.is_absolute() || directory==Path::new("/") {
            return Err(ConnectionError::InvalidDirectory);
        }
        Self::open_owned(directory,applied_at,true).await
    }

    /// open_shared_production
    ///
    /// @description Active-active member of a gateway cluster. Every member
    /// takes a shared lease on the same directory, so any number of cooperating
    /// processes may run against one database while a non-cooperating exclusive
    /// holder still blocks startup. Per-Worker socket ownership is enforced by
    /// the worker_gateway table instead of an exclusive process lease.
    pub(crate) async fn open_shared_production(directory:&Path,applied_at:&str) -> Result<Self,ConnectionError> {

        if !directory.is_absolute() || directory==Path::new("/") {
            return Err(ConnectionError::InvalidDirectory);
        }
        let lease = Self::acquire_shared_lease(directory)?;
        let database = match connection::open_existing_fixture(directory,applied_at).await? {
            DatabaseState::Ready(connection) => Self::DevGateway(OwnedDevDatabase {production:true,connection:Mutex::new(connection),_lease:lease}),
            DatabaseState::Unconfigured => return Err(ConnectionError::InvalidDatabaseFile),
        };

        Ok(database)
    }

    /// is_production
    ///
    /// @description Distinguish an explicitly activated production gateway from test and dev runtimes.
    pub(crate) fn is_production(&self) -> bool {

        matches!(self,Self::DevGateway(database) if database.production)
    }

    /// initialize_fresh_production
    /// @description Publish a new canonical SQLite file only after explicit
    /// initialization in an empty private directory. Never replace a database.
    pub(crate) async fn initialize_fresh_production(directory:&Path,username:&str,password:&str,applied_at:&str) -> Result<(),ConnectionError> {

        if !directory.is_absolute() || directory==Path::new("/") {
            return Err(ConnectionError::InvalidDirectory);
        }
        let _lease = Self::acquire_lease(directory)?;
        for entry in fs::read_dir(directory)? {
            if entry?.file_name()!="gateway.lock" {
                return Err(ConnectionError::FreshDirectoryNotEmpty);
            }
        }

        // Preserve the Node bootstrap account shape and bcrypt compatibility.
        let password = zeroize::Zeroizing::new(password.as_bytes().to_vec());
        let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&*password,10))
            .await.map_err(|_| ConnectionError::FreshInitializationFailed)?
            .map_err(|_| ConnectionError::FreshInitializationFailed)?;
        let staging_path = directory.join(".mcp_worker.init.sqlite");
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staging_path)?;
        let options = SqliteConnectOptions::new().filename(&staging_path)
            .create_if_missing(false).foreign_keys(true).journal_mode(SqliteJournalMode::Delete);
        let mut database = SqliteConnection::connect_with(&options).await?;
        super::activation::activate_schema(&mut database,applied_at).await.map_err(ConnectionError::Activation)?;
        crate::repositories::user_repository::seed_initial_admin(&mut database,username,&password_hash,applied_at).await?;
        let integrity:String = sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&mut database).await?;
        let foreign_key_error = sqlx::query("PRAGMA foreign_key_check").fetch_optional(&mut database).await?;
        if integrity!="ok" || foreign_key_error.is_some() {
            return Err(ConnectionError::FreshInitializationFailed);
        }
        database.close().await?;
        File::open(&staging_path)?.sync_all()?;

        // A failed initialization leaves a private staging file for inspection.
        // hard_link cannot clobber an existing canonical filename.
        fs::hard_link(&staging_path,directory.join("mcp_worker.sqlite"))?;
        fs::remove_file(&staging_path)?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }

    async fn open_owned(directory:&Path,applied_at:&str,production:bool) -> Result<Self,ConnectionError> {

        let lease = Self::acquire_lease(directory)?;
        let database = match connection::open_existing_fixture(directory,applied_at).await? {
            DatabaseState::Ready(connection) => Self::DevGateway(OwnedDevDatabase {production,connection:Mutex::new(connection),_lease:lease}),
            DatabaseState::Unconfigured => return Err(ConnectionError::InvalidDatabaseFile),
        };

        Ok(database)
    }

    fn acquire_lease(directory:&Path) -> Result<File,ConnectionError> {

        connection::validate_directory(directory)?;
        let lease_path = directory.join("gateway.lock");
        match std::fs::symlink_metadata(&lease_path) {
            Ok(metadata) if !metadata.is_file() || metadata.nlink()!=1 || metadata.permissions().mode()&0o077!=0 => {
                return Err(ConnectionError::InvalidDirectory);
            }
            Ok(_) => {}
            Err(error) if error.kind()==std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(ConnectionError::Filesystem(error)),
        }
        let lease = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&lease_path)?;
        lease.try_lock().map_err(|_| ConnectionError::GatewayLeaseUnavailable)?;
        Ok(lease)
    }

    /// acquire_shared_lease
    ///
    /// @description Shared variant used by an active-active cluster member.
    /// It validates the same private lease file, then takes a shared lock so
    /// sibling members may join while an exclusive holder is still refused.
    fn acquire_shared_lease(directory:&Path) -> Result<File,ConnectionError> {

        connection::validate_directory(directory)?;
        let lease_path = directory.join("gateway.lock");
        match std::fs::symlink_metadata(&lease_path) {
            Ok(metadata) if !metadata.is_file() || metadata.nlink()!=1 || metadata.permissions().mode()&0o077!=0 => {
                return Err(ConnectionError::InvalidDirectory);
            }
            Ok(_) => {}
            Err(error) if error.kind()==std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(ConnectionError::Filesystem(error)),
        }
        let lease = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&lease_path)?;
        lease.try_lock_shared().map_err(|_| ConnectionError::GatewayLeaseUnavailable)?;
        Ok(lease)
    }

    /// accepts_gateway
    ///
    /// @description Only the explicit in-memory test path or the privately
    /// leased dev runtime can admit the authenticated gateway.
    pub(crate) fn accepts_gateway(&self) -> bool {

        matches!(self,Self::TestSqlite(_)|Self::DevGateway(_))
    }

    /// initialize_fixture
    ///
    /// @description Activate an explicitly supplied private test directory.
    /// No environment-provided or default production path is consulted.
    pub async fn initialize_fixture(directory: &Path, applied_at: &str) -> Self {

        match connection::open_existing_fixture(directory, applied_at).await {
            Ok(DatabaseState::Unconfigured) => Self::Unconfigured,
            Ok(DatabaseState::Ready(connection)) => Self::FixtureReady(Mutex::new(connection)),
            Err(error) => Self::Degraded(error),
        }
    }

    /// for_tests
    ///
    /// @description Use an already initialized disposable connection supplied
    /// by the test harness. Never open a path implicitly.
    pub fn for_tests(connection: SqliteConnection) -> Self {

        Self::TestSqlite(Mutex::new(connection))
    }

    /// label
    ///
    /// @description Expose a sanitized development status without database
    /// paths, internal errors or configuration.
    pub fn label(&self) -> &'static str {

        (match self {
            Self::Unconfigured => "not-connected",
            Self::TestSqlite(_) => "test-sqlite",
            Self::FixtureReady(_) => "fixture-ready",
            Self::DevGateway(database) if database.production => "production-owned",
            Self::DevGateway(_) => "dev-owned",
            Self::Degraded(_) => "degraded",
        }) as _
    }

    /// status_state
    ///
    /// @description Project the runtime into the baseline browser status
    /// vocabulary. An operational database alone is not release readiness.
    pub fn status_state(&self) -> &'static str {

        (match self {
            Self::Unconfigured => "UNCONFIGURED",
            Self::TestSqlite(_) | Self::FixtureReady(_) | Self::DevGateway(_) => "READY",
            Self::Degraded(_) => "DEGRADED",
        }) as _
    }

    /// connection
    ///
    /// @description Return the single connection only for an operational
    /// database. Callers must hold the lock for an entire transaction.
    pub fn connection(&self) -> Option<&Mutex<SqliteConnection>> {

        match self {
            Self::TestSqlite(connection) | Self::FixtureReady(connection) => Some(connection),
            Self::DevGateway(database) => Some(&database.connection),
            Self::Unconfigured | Self::Degraded(_) => None,
        }
    }
}


#[cfg(test)]
mod fresh_initialization_tests {
    use super::*;

    const APPLIED_AT:&str = "2026-12-06T00:00:00.000Z";
    const USERNAME:&str = "fixture-admin";
    const PASSWORD:&str = "synthetic-bootstrap-password";

    fn private_directory() -> tempfile::TempDir {

        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(),fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[tokio::test]
    async fn fresh_initialization_publishes_baseline_admin_and_refuses_reinitialization() {

        let directory = private_directory();
        DatabaseRuntime::initialize_fresh_production(directory.path(),USERNAME,PASSWORD,APPLIED_AT).await.unwrap();
        let database_path = directory.path().join("mcp_worker.sqlite");
        let metadata = fs::metadata(&database_path).unwrap();
        assert_eq!(metadata.permissions().mode()&0o777,0o600);
        assert_eq!(metadata.nlink(),1);
        assert!(!directory.path().join(".mcp_worker.init.sqlite").exists());
        let before = fs::read(&database_path).unwrap();
        assert!(matches!(DatabaseRuntime::initialize_fresh_production(directory.path(),USERNAME,PASSWORD,APPLIED_AT).await,
            Err(ConnectionError::FreshDirectoryNotEmpty)));
        assert_eq!(before,fs::read(&database_path).unwrap());

        let runtime = DatabaseRuntime::open_owned_production(directory.path(),APPLIED_AT).await.unwrap();
        let mut connection = runtime.connection().unwrap().lock().await;
        let user = crate::repositories::user_repository::find_by_username(&mut connection,USERNAME).await.unwrap().unwrap();
        assert_eq!(user.user.role,"admin");
        assert_eq!(user.user.status,"active");
        assert_eq!(user.user.session_version,1);
        assert!(user.user.principal_id.is_none());
        assert!(user.user.profile_id.is_none());
        assert!(bcrypt::verify(PASSWORD,&user.password_hash).unwrap());
        let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&mut *connection).await.unwrap();
        assert_eq!(count,1);
    }

    #[tokio::test]
    async fn fresh_initialization_refuses_existing_markers_and_locked_directory() {

        for marker in ["bot_report.sqlite","bootstrap-config.json","mcp_worker.sqlite-wal",".mcp_worker.init.sqlite"] {
            let directory = private_directory();
            fs::write(directory.path().join(marker),"preserve").unwrap();
            assert!(matches!(DatabaseRuntime::initialize_fresh_production(directory.path(),USERNAME,PASSWORD,APPLIED_AT).await,
                Err(ConnectionError::FreshDirectoryNotEmpty)));
            assert_eq!(fs::read(directory.path().join(marker)).unwrap(),b"preserve");
            assert!(!directory.path().join("mcp_worker.sqlite").exists());
        }
        let directory = private_directory();
        let _lease = DatabaseRuntime::acquire_lease(directory.path()).unwrap();
        assert!(matches!(DatabaseRuntime::acquire_shared_lease(directory.path()),
            Err(ConnectionError::GatewayLeaseUnavailable)),"a shared lease must still respect an exclusive holder");
        assert!(matches!(DatabaseRuntime::initialize_fresh_production(directory.path(),USERNAME,PASSWORD,APPLIED_AT).await,
            Err(ConnectionError::GatewayLeaseUnavailable)));
        assert!(!directory.path().join("mcp_worker.sqlite").exists());
    }

    #[tokio::test]
    async fn cluster_members_share_the_lease_and_block_an_exclusive_owner() {

        let directory = private_directory();
        DatabaseRuntime::initialize_fresh_production(directory.path(),USERNAME,PASSWORD,APPLIED_AT).await.unwrap();

        let first = DatabaseRuntime::open_shared_production(directory.path(),APPLIED_AT).await
            .expect("first cluster member starts");
        let second = DatabaseRuntime::open_shared_production(directory.path(),APPLIED_AT).await
            .expect("second cluster member starts on the same directory");
        assert_eq!(first.label(),"production-owned");
        assert_eq!(second.label(),"production-owned");
        assert!(matches!(DatabaseRuntime::open_owned_production(directory.path(),APPLIED_AT).await,
            Err(ConnectionError::GatewayLeaseUnavailable)),
            "an exclusive owner must be refused while cluster members hold the lease");

        drop(first);
        drop(second);
        DatabaseRuntime::open_owned_production(directory.path(),APPLIED_AT).await
            .expect("exclusive ownership is possible again once every member stopped");
    }
}
