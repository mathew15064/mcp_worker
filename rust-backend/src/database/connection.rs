use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};
use laravel::db::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};

use crate::database::activation;

const DATABASE_FILENAME: &str = "mcp_worker.sqlite";
const LEGACY_DATABASE_FILENAME: &str = "bot_report.sqlite";
const BOOTSTRAP_FILENAME: &str = "bootstrap-config.json";
const BUSY_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug)]
pub enum ConnectionError {
    Filesystem(io::Error),
    InvalidDirectory,
    InvalidDatabaseFile,
    GatewayLeaseUnavailable,
    FreshDirectoryNotEmpty,
    FreshInitializationFailed,
    ObsoleteBootstrap,
    LegacyMigrationRequired,
    Database(sqlx::Error),
    Activation(activation::ActivationError),
}

impl From<io::Error> for ConnectionError {

    fn from(error: io::Error) -> Self {

        Self::Filesystem(error)
    }
}

impl From<sqlx::Error> for ConnectionError {

    fn from(error: sqlx::Error) -> Self {

        Self::Database(error)
    }
}

pub enum DatabaseState {
    Unconfigured,
    Ready(SqliteConnection),
}

/// open_existing_fixture
///
/// @description Open only an existing database in an explicitly supplied
/// private development directory. Never create an empty replacement database.
/// A trusted, exclusively controlled directory is required; path checks are
/// not a sandbox against a concurrent privileged filesystem writer.
pub async fn open_existing_fixture(
    directory: &Path,
    applied_at: &str,
) -> Result<DatabaseState, ConnectionError> {

    validate_directory(directory)?;

    if entry_exists(&directory.join(BOOTSTRAP_FILENAME))? {
        return Err(ConnectionError::ObsoleteBootstrap);
    }

    let database_path = directory.join(DATABASE_FILENAME);

    if !entry_exists(&database_path)? {
        if entry_exists(&directory.join(LEGACY_DATABASE_FILENAME))? {
            return Err(ConnectionError::LegacyMigrationRequired);
        }

        return Ok(DatabaseState::Unconfigured);
    }

    validate_database_files(&database_path)?;

    let options = SqliteConnectOptions::new()
        .filename(&database_path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS));

    let mut connection = SqliteConnection::connect_with(&options).await?;

    activation::activate_schema(&mut connection, applied_at)
        .await
        .map_err(ConnectionError::Activation)?;

    let state = DatabaseState::Ready(connection);

    Ok(state)
}

pub(super) fn validate_directory(directory: &Path) -> Result<(), ConnectionError> {

    let metadata = fs::symlink_metadata(directory)?;
    let canonical_directory = fs::canonicalize(directory)?;

    if !metadata.is_dir()
        || canonical_directory != directory
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(ConnectionError::InvalidDirectory);
    }

    Ok(())
}

fn validate_database_files(database_path: &Path) -> Result<(), ConnectionError> {

    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut filename = database_path.as_os_str().to_os_string();
        filename.push(suffix);
        let path = PathBuf::from(filename);

        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.nlink() != 1 {
                    return Err(ConnectionError::InvalidDatabaseFile);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && !suffix.is_empty() => {}
            Err(error) => return Err(ConnectionError::Filesystem(error)),
        }
    }

    Ok(())
}

fn entry_exists(path: &Path) -> Result<bool, ConnectionError> {

    let exists = match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(ConnectionError::Filesystem(error)),
    };

    Ok(exists)
}
