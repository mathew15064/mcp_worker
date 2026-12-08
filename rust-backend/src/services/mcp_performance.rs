use std::io::Write;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;
use tokio::sync::mpsc;

const LOGS_PER_SECOND: u64 = 20;
const LOG_QUEUE_CAPACITY: usize = 64;
const STAGES: usize = 14;

#[derive(Clone, Copy)]
pub(crate) enum Stage {
    PublicBase, AuthDbWait, Auth, BodyRead, DispatchPrepare, DispatchStateWait,
    DispatchDbWait, QueueWait, WsAuthorize, WsSend, WorkerRoundtrip,
    ResultDbWait, AuditDbWait, AuditWrite,
}

const NAMES: [&str; STAGES] = [
    "public_base_us", "auth_db_wait_us", "auth_us", "body_read_us",
    "dispatch_prepare_us", "dispatch_state_wait_us", "dispatch_db_wait_us",
    "queue_wait_us", "ws_authorize_us", "ws_send_us", "worker_roundtrip_us",
    "result_db_wait_us", "audit_db_wait_us", "audit_write_us",
];

struct Config {
    enabled: bool,
    sample: u64,
    slow_ms: u64,
}

impl Config {
    fn parse(enabled: Option<&str>, sample: Option<&str>, slow: Option<&str>) -> Self {

        Self {
            enabled: enabled == Some("true"),
            sample: sample.and_then(|v| v.parse().ok()).filter(|v| *v <= 100).unwrap_or(5),
            slow_ms: slow.and_then(|v| v.parse().ok()).filter(|v| (1..=310_000).contains(v)).unwrap_or(1000),
        }
    }
}

fn config() -> &'static Config {

    static CONFIG: OnceLock<Config> = OnceLock::new();
    CONFIG.get_or_init(|| Config::parse(
        std::env::var("MCP_PERF_LOG_ENABLED").ok().as_deref(),
        std::env::var("MCP_PERF_LOG_SAMPLE_PERCENT").ok().as_deref(),
        std::env::var("MCP_PERF_SLOW_MS").ok().as_deref(),
    ))
}

#[derive(Default)]
struct Metrics {
    elapsed: [AtomicU64; STAGES],
    counts: [AtomicU64; STAGES],
    tool: AtomicU64,
    admission: AtomicU64,
    inflight: AtomicU64,
    tool_error: AtomicBool,
    audit_failed: AtomicBool,
    stream_failed: AtomicBool,
}

#[derive(Clone, Default)]
pub(crate) struct Perf(Option<Arc<Metrics>>);

impl Perf {
    pub(crate) fn start(&self) -> Option<Instant> {

        self.0.as_ref().map(|_| Instant::now())
    }

    pub(crate) fn record(&self, stage: Stage, started: Option<Instant>) {

        if let (Some(metrics), Some(started)) = (&self.0, started) {
            metrics.elapsed[stage as usize].fetch_add(micros(started), Relaxed);
            metrics.counts[stage as usize].fetch_add(1, Relaxed);
        }
    }

    pub(crate) fn tool(&self, name: &str) {

        if let Some(metrics) = &self.0
            && let Some(index) = crate::mcp_tools::IMPLEMENTED_TOOLS.iter().position(|known| *known == name)
        {
            metrics.tool.store(index as u64 + 1, Relaxed);
        }
    }

    pub(crate) fn admission(&self, admitted: bool, inflight: usize) {

        if let Some(metrics) = &self.0 {
            metrics.admission.store(if admitted {1} else {2}, Relaxed);
            metrics.inflight.store(inflight as u64, Relaxed);
        }
    }

    pub(crate) fn tool_error(&self) {
        if let Some(metrics) = &self.0 { metrics.tool_error.store(true, Relaxed); }
    }

    pub(crate) fn audit_failed(&self) {
        if let Some(metrics) = &self.0 { metrics.audit_failed.store(true, Relaxed); }
    }

    pub(crate) fn stream_failed(&self) {
        if let Some(metrics) = &self.0 { metrics.stream_failed.store(true, Relaxed); }
    }
}

fn micros(started: Instant) -> u64 {

    started.elapsed().as_micros().min(u64::MAX as u128) as u64
}

/// Own one completion event. Worker tasks share only bounded numeric counters.
pub(crate) struct RequestPerf {
    pub(crate) perf: Perf,
    started: Instant,
    response_started: Option<Instant>,
    status: Option<u16>,
    outcome: &'static str,
    sampled: bool,
    sink: Option<Arc<Telemetry>>,
}

impl RequestPerf {
    pub(crate) fn begin() -> Option<Self> {

        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let config = config();
        if !config.enabled { return None; }
        let sink = telemetry()?.clone();
        let sampled = (SEQUENCE.fetch_add(1, Relaxed) % 100 * 37) % 100 < config.sample;
        Some(Self {
            perf: Perf(Some(Arc::new(Metrics::default()))),
            started: Instant::now(), response_started: None,
            status: None, outcome: "canceled", sampled, sink:Some(sink),
        })
    }

    pub(crate) fn response(&mut self, status: u16) {

        self.status = Some(status);
        self.response_started = Some(Instant::now());
        self.outcome = "body_dropped";
    }

    pub(crate) fn complete(&mut self, outcome: &'static str) {

        // EOF after an error must not relabel a failed stream as complete.
        if self.outcome != "stream_error" {
            self.outcome = outcome;
        }
    }

    fn snapshot(&self, elapsed_us: u64) -> Option<PerfEvent> {

        let metrics = self.perf.0.as_ref()?;
        let tool = metrics.tool.load(Relaxed).checked_sub(1)
            .and_then(|index| crate::mcp_tools::IMPLEMENTED_TOOLS.get(index as usize));
        let admission = match metrics.admission.load(Relaxed) {
            1 => "admitted", 2 => "rejected", _ => "not_checked",
        };
        Some(PerfEvent {
            tool:tool.copied(), status:self.status, outcome:self.outcome, admission,
            inflight:metrics.inflight.load(Relaxed), tool_error:metrics.tool_error.load(Relaxed),
            audit_failed:metrics.audit_failed.load(Relaxed), stream_failed:metrics.stream_failed.load(Relaxed),
            elapsed_us, response_us:self.response_started.map(micros),
            // Freeze the request snapshot before sending it. Later Worker
            // updates after cancellation cannot mutate a queued log event.
            counts:std::array::from_fn(|i| metrics.counts[i].load(Relaxed)),
            elapsed:std::array::from_fn(|i| metrics.elapsed[i].load(Relaxed)),
        })
    }
}

impl Drop for RequestPerf {
    fn drop(&mut self) {

        let elapsed_us = micros(self.started);
        let Some(metrics) = &self.perf.0 else { return; };
        let failed = self.status.is_some_and(|status| status >= 400)
            || metrics.tool_error.load(Relaxed) || metrics.audit_failed.load(Relaxed)
            || metrics.stream_failed.load(Relaxed) || !matches!(self.outcome, "complete" | "handler_return");
        if !self.sampled && !failed && elapsed_us < config().slow_ms * 1000 { return; }
        if let Some(sink) = &self.sink
            && allow_at(&sink.window,sink.epoch.elapsed().as_secs())
        {
            sink.try_enqueue(|| self.snapshot(elapsed_us));
        }
    }
}

/// Fixed-size, allowlisted data only. Formatting happens off the async runtime.
struct PerfEvent {
    tool: Option<&'static str>,
    status: Option<u16>,
    outcome: &'static str,
    admission: &'static str,
    inflight: u64,
    tool_error: bool,
    audit_failed: bool,
    stream_failed: bool,
    elapsed_us: u64,
    response_us: Option<u64>,
    counts: [u64; STAGES],
    elapsed: [u64; STAGES],
}

impl PerfEvent {
    fn json(&self) -> serde_json::Value {

        let mut event = serde_json::json!({
            "event":"mcp_performance", "tool":self.tool, "status":self.status,
            "outcome":self.outcome, "admission":self.admission,
            "inflight_snapshot":self.inflight, "tool_error":self.tool_error,
            "audit_failed":self.audit_failed, "stream_failed":self.stream_failed,
            "request_total_us":self.elapsed_us, "response_duration_us":self.response_us,
        });
        if let Some(fields) = event.as_object_mut() {
            for (index,name) in NAMES.iter().enumerate() {
                if self.counts[index] != 0 {
                    fields.insert((*name).to_owned(),self.elapsed[index].into());
                    fields.insert(format!("{name}_count"),self.counts[index].into());
                }
            }
        }
        event
    }
}

struct Telemetry {
    sender: mpsc::Sender<PerfEvent>,
    epoch: Instant,
    window: AtomicU64,
}

impl Telemetry {
    fn spawn(mut write: impl FnMut(PerfEvent) -> std::io::Result<()> + Send + 'static) -> std::io::Result<Self> {

        let (sender,mut receiver) = mpsc::channel(LOG_QUEUE_CAPACITY);
        // A stuck stderr can occupy only this dedicated thread. Never await,
        // join, retry or fall back to synchronous I/O on a request task.
        std::thread::Builder::new().name("mcp-perf-log".into()).stack_size(256*1024).spawn(move || {
            while let Some(event) = receiver.blocking_recv() {
                if write(event).is_err() { break; }
            }
        })?;
        Ok(Self {sender,epoch:Instant::now(),window:AtomicU64::new(0)})
    }

    fn try_enqueue(&self, snapshot: impl FnOnce() -> Option<PerfEvent>) -> bool {

        let Ok(permit) = self.sender.try_reserve() else { return false; };
        let Some(event) = snapshot() else { return false; };
        permit.send(event);
        true
    }
}

fn telemetry() -> Option<&'static Arc<Telemetry>> {

    static SINK: OnceLock<Option<Arc<Telemetry>>> = OnceLock::new();
    SINK.get_or_init(|| {
        use std::os::fd::AsFd;
        // Duplicate stderr without taking Rust's global stderr write lock.
        // Do not change the underlying descriptor's blocking mode.
        let fd = std::io::stderr().as_fd().try_clone_to_owned().ok()?;
        let mut output = std::fs::File::from(fd);
        Telemetry::spawn(move |event| {
            let mut line = event.json().to_string();
            line.push('\n');
            output.write_all(line.as_bytes())
        }).ok().map(Arc::new)
    }).as_ref()
}

fn allow_at(window: &AtomicU64, seconds: u64) -> bool {

    loop {
        let previous = window.load(Relaxed);
        let previous_seconds = previous >> 8;
        if seconds < previous_seconds { return false; }
        let count = if previous_seconds == seconds {previous & 255} else {0};
        if count >= LOGS_PER_SECOND { return false; }
        let next = (seconds << 8) | (count + 1);
        if window.compare_exchange_weak(previous, next, Relaxed, Relaxed).is_ok() { return true; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_off_and_invalid_bounds() {

        let default = Config::parse(None, None, None);
        assert!(!default.enabled);
        assert_eq!((default.sample, default.slow_ms), (5, 1000));
        let invalid = Config::parse(Some("true"), Some("101"), Some("0"));
        assert!(invalid.enabled);
        assert_eq!((invalid.sample, invalid.slow_ms), (5, 1000));
        assert_eq!(Config::parse(Some("true"), Some("0"), Some("1")).sample, 0);
    }

    #[test]
    fn cap_bounds_all_events_and_rejects_stale_windows() {

        let window = AtomicU64::new(0);
        for _ in 0..LOGS_PER_SECOND { assert!(allow_at(&window, 2)); }
        assert!(!allow_at(&window, 2));
        assert!(allow_at(&window, 3));
        assert!(!allow_at(&window, 2));
    }

    #[test]
    fn event_has_only_allowlisted_labels_and_numeric_timings() {

        let mut request = RequestPerf {
            perf: Perf(Some(Arc::new(Metrics::default()))), started: Instant::now(),
            response_started: None, status: None, outcome: "canceled", sampled: false, sink:None,
        };
        request.perf.tool("secret-fixture-token");
        assert!(request.snapshot(100).unwrap().json()["tool"].is_null());
        request.perf.tool("workspace_exec");
        request.perf.record(Stage::Auth, Some(Instant::now()));
        request.perf.audit_failed();
        request.response(200);
        request.complete("complete");
        let event = request.snapshot(100).unwrap().json();
        assert_eq!(event["tool"], "workspace_exec");
        assert_eq!(event["auth_us_count"], 1);
        assert_eq!(event["audit_failed"], true);
        assert!(!event.to_string().contains("secret-fixture-token"));
        request.perf = Perf::default();
    }

    fn request_for(sink: Option<Arc<Telemetry>>) -> RequestPerf {

        RequestPerf {
            perf:Perf(Some(Arc::new(Metrics::default()))), started:Instant::now(),
            response_started:None,status:None,outcome:"canceled",sampled:true,sink,
        }
    }

    #[test]
    fn blocked_writer_and_full_queue_do_not_block_request_drop() {

        use std::sync::mpsc as channel;
        use std::time::Duration;
        let (entered_tx,entered_rx) = channel::channel();
        let (release_tx,release_rx) = channel::channel();
        let sink = Arc::new(Telemetry::spawn(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            Err(std::io::Error::other("synthetic blocked writer"))
        }).unwrap());
        let snapshot = request_for(None);
        assert!(sink.try_enqueue(|| snapshot.snapshot(10)));
        entered_rx.recv_timeout(Duration::from_secs(2)).expect("writer is blocked");
        for _ in 0..LOG_QUEUE_CAPACITY {
            assert!(sink.try_enqueue(|| snapshot.snapshot(10)));
        }
        assert!(!sink.try_enqueue(|| panic!("full queue must not construct an event")));
        let (done_tx,done_rx) = channel::channel();
        let producer = std::thread::spawn(move || {
            // Exercise the real Drop path, with the writer still blocked.
            drop(request_for(Some(sink)));
            done_tx.send(()).unwrap();
        });
        let completed = done_rx.recv_timeout(Duration::from_secs(1));
        release_tx.send(()).unwrap();
        producer.join().unwrap();
        completed.expect("request drop must not wait for a blocked writer");
    }

    #[test]
    fn closed_queue_drops_without_fallback() {

        let (sender,receiver) = mpsc::channel(1);
        drop(receiver);
        let sink = Telemetry {sender,epoch:Instant::now(),window:AtomicU64::new(0)};
        assert!(!sink.try_enqueue(|| panic!("closed queue must not construct an event")));
        drop(request_for(Some(Arc::new(sink))));
    }

    #[tokio::test]
    async fn writer_error_closes_queue_without_retry() {

        let sink = Telemetry::spawn(|_| Err(std::io::Error::other("synthetic sink failure"))).unwrap();
        let request = request_for(None);
        assert!(sink.try_enqueue(|| request.snapshot(10)));
        tokio::time::timeout(std::time::Duration::from_secs(2),sink.sender.closed())
            .await.expect("writer exits on error");
        assert!(!sink.try_enqueue(|| panic!("closed writer must drop telemetry")));
    }

    #[test]
    fn canceled_and_dropped_body_emit_frozen_snapshots_once() {

        use std::sync::mpsc as channel;
        use std::time::Duration;
        let (sent,received) = channel::channel();
        let sink = Arc::new(Telemetry::spawn(move |event| {
            sent.send(event).map_err(std::io::Error::other)
        }).unwrap());
        let request = request_for(Some(sink.clone()));
        let late_worker = request.perf.clone();
        drop(request);
        late_worker.tool_error();
        let event = received.recv_timeout(Duration::from_secs(2)).unwrap().json();
        assert_eq!(event["outcome"],"canceled");
        assert_eq!(event["tool_error"],false);
        assert!(event["status"].is_null());

        let mut request = request_for(Some(sink));
        request.response(200);
        drop(request);
        let event = received.recv_timeout(Duration::from_secs(2)).unwrap().json();
        assert_eq!(event["outcome"],"body_dropped");
        assert_eq!(event["status"],200);
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn stream_failure_is_not_overwritten_by_eof() {

        let mut request = request_for(None);
        request.response(200);
        request.perf.stream_failed();
        request.complete("stream_error");
        request.complete("complete");
        let event = request.snapshot(10).unwrap().json();
        assert_eq!(event["outcome"],"stream_error");
        assert_eq!(event["stream_failed"],true);
    }
}
