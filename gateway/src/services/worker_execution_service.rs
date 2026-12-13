use std::time::Instant;

use laravel::db::sqlx::{self, SqliteConnection};

use crate::repositories::worker_repository::{self, WorkerScope};
use crate::services::worker_connection_broker::{
    BrokerError, ConnectionHandle, JobRequest, PreparedJob, WorkerConnectionBroker,
};

#[derive(Debug)]
pub enum ExecutionError {
    Database(sqlx::Error),
    WorkerNotFound,
    Broker(BrokerError),
}

/// prepare_authorized_job
///
/// @description Prepare a single generation-bound job after checking the
/// currently persisted Worker key, owner, enabled state and grants.
/// The caller must already have authorized the MCP tool and derived scope
/// from its authenticated principal. This function does not send a frame.
/// The caller must hold broker and database locks through transport enqueue.
pub async fn prepare_authorized_job(
    connection: &mut SqliteConnection,
    broker: &mut WorkerConnectionBroker,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    request: JobRequest<'_>,
    now: Instant,
) -> Result<PreparedJob, ExecutionError> {

    let (worker, owner_status) = worker_repository::find_connect_identity(connection, handle.worker_id())
        .await.map_err(ExecutionError::Database)?
        .ok_or(ExecutionError::WorkerNotFound)?;

    let prepared = broker.prepare_job(handle, &worker, owner_status.as_deref(), scope, request, now)
        .map_err(ExecutionError::Broker)?;

    Ok(prepared)
}

/// prepare_authorized_update_check
///
/// @description Only the fixed read-only check can use the control reserve.
/// The caller authorizes the admin action; no caller-supplied control payload.
pub async fn prepare_authorized_update_check(
    connection: &mut SqliteConnection,
    broker: &mut WorkerConnectionBroker,
    handle: &ConnectionHandle,
    scope: &WorkerScope<'_>,
    now: Instant,
) -> Result<PreparedJob,ExecutionError> {

    let (worker,owner_status) = worker_repository::find_connect_identity(connection,handle.worker_id())
        .await.map_err(ExecutionError::Database)?.ok_or(ExecutionError::WorkerNotFound)?;
    let prepared = broker.prepare_update_check(handle,&worker,owner_status.as_deref(),scope,now)
        .map_err(ExecutionError::Broker)?;

    Ok(prepared)
}
