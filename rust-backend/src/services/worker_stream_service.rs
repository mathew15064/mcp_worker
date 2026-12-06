use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio::sync::{mpsc, OwnedSemaphorePermit};
use uuid::Uuid;

use crate::services::worker_connection_broker::ConnectionHandle;
use crate::services::worker_protocol::{OutboundMessage, WorkerError};

pub(crate) const MAX_STREAMS_GLOBAL: usize = 128;
pub(crate) const MAX_STREAMS_PER_WORKER: usize = 16;
pub(crate) const STREAM_EVENT_SLOTS: usize = 8;
pub(crate) const MAX_STREAM_BYTES: usize = 64 * 1024;
pub(crate) const STREAM_ACK_TIMEOUT: Duration = Duration::from_secs(5);

pub struct StreamHandle {
    pub(crate) connection: ConnectionHandle,
    pub(crate) id: String,
}

impl StreamHandle {

    pub fn id(&self) -> &str {

        self.id.as_str()
    }
}

pub struct StreamRequest<'a> {
    // Caller derives session key from its authorized terminal target.
    pub session_key: &'a str,
    pub cols: u32,
    pub rows: u32,
}

pub enum StreamCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

pub struct StreamOutput {
    pub bytes: Vec<u8>,
    // Keep the global buffer budget charged until the consumer drops it.
    pub(crate) _budget: OwnedSemaphorePermit,
}

pub enum StreamEvent {
    Connected,
    Output(StreamOutput),
    Error(Option<WorkerError>),
    Closed(Option<String>),
}

pub struct FixtureStream {
    pub handle: StreamHandle,
    pub events: mpsc::Receiver<StreamEvent>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StreamError {
    InvalidInput,
    InvalidState,
    UnknownStream,
    Capacity,
    Backpressure,
    Offline,
    Forbidden,
}

pub(crate) enum StreamState {
    Opening,
    Connected,
    Closing,
}

pub(crate) struct StreamRecord {
    pub state: StreamState,
    pub deadline: Option<Instant>,
    pub events: mpsc::Sender<StreamEvent>,
}

pub(crate) fn open_message(request: StreamRequest<'_>) -> Result<(String, OutboundMessage), StreamError> {

    let key = request.session_key.trim();
    if key.is_empty() || key.len() > 200 || key.chars().any(|character| character < '\u{20}' || character == '\u{7f}') {
        return Err(StreamError::InvalidInput);
    }

    let stream_id = format!("stream_{}", Uuid::new_v4());
    let payload = json!({"session_key":key,"cols":request.cols.clamp(2,500),"rows":request.rows.clamp(2,200)});
    let payload = payload.as_object().ok_or(StreamError::InvalidInput)?.clone();
    let message = OutboundMessage::StreamOpen { stream_id: stream_id.clone(), operation: "shell.attach".into(), payload };

    Ok((stream_id,message))
}

pub(crate) fn command_message(stream_id: &str, command: StreamCommand) -> Result<OutboundMessage, StreamError> {

    let message = match command {
        StreamCommand::Input(bytes) => {
            if bytes.is_empty() || bytes.len() > MAX_STREAM_BYTES {
                return Err(StreamError::InvalidInput);
            }

            OutboundMessage::StreamInput { stream_id:stream_id.to_owned(),data:STANDARD.encode(bytes) }
        }
        StreamCommand::Resize { cols,rows } => OutboundMessage::StreamResize {
            stream_id:stream_id.to_owned(),cols:cols.clamp(2,500),rows:rows.clamp(2,200),
        },
        StreamCommand::Close => OutboundMessage::StreamClose { stream_id:stream_id.to_owned() },
    };

    Ok(message)
}

pub(crate) fn decode_output(encoded: &str) -> Result<Vec<u8>, StreamError> {

    if encoded.len() > MAX_STREAM_BYTES.div_ceil(3)*4 {
        return Err(StreamError::InvalidInput);
    }

    let bytes = STANDARD.decode(encoded).map_err(|_| StreamError::InvalidInput)?;
    if bytes.len() > MAX_STREAM_BYTES {
        return Err(StreamError::InvalidInput);
    }

    Ok(bytes)
}
