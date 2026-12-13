use std::collections::{HashMap,VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::Mutex;

// Baseline has two distinct hourly limits: OAuth dynamic client registration
// allows ten, while the public /register form allows five.
const REGISTRATION_LIMIT: u32 = 10;
const REGISTRATION_WINDOW_SECONDS: u64 = 3600;
const SIGNUP_LIMIT: u32 = 5;
const OAUTH_WINDOW_SECONDS: u64 = 60;
const MAX_TRACKED_ADDRESSES: usize = 4096;

struct RequestWindow {
    started_at: Instant,
    count: u32,
}

pub struct RateLimiter {
    limit: u32,
    duration: Duration,
    addresses: HashMap<IpAddr, RequestWindow>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RateLimitError {
    InvalidLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub reset_seconds: u64,
}

impl RateLimiter {

    /// registration
    ///
    /// @description Match the baseline ten public registrations per hour.
    pub fn registration() -> Self {

        Self {
            limit: REGISTRATION_LIMIT,
            duration: Duration::from_secs(REGISTRATION_WINDOW_SECONDS),
            addresses: HashMap::new(),
        }
    }

    /// signup
    ///
    /// @description Match the baseline five public sign-up attempts per hour.
    /// This is deliberately independent from OAuth dynamic client registration.
    pub fn signup() -> Self {

        Self {
            limit: SIGNUP_LIMIT,
            duration: Duration::from_secs(REGISTRATION_WINDOW_SECONDS),
            addresses: HashMap::new(),
        }
    }

    /// login
    ///
    /// @description Bound password verification attempts for fixture routes.
    /// Counting successful attempts too is stricter than the Node baseline.
    pub fn login() -> Self {

        Self::configured_login(5,Duration::from_secs(15 * 60))
    }

    /// configured_login
    ///
    /// @description Apply the validated production password attempt budget.
    pub(crate) fn configured_login(limit:u32,duration:Duration) -> Self {

        Self {limit,duration,addresses:HashMap::new()}
    }

    /// oauth
    ///
    /// @description Create an independent per-minute endpoint limiter using
    /// the existing runtime configuration range.
    pub fn oauth(limit: u32) -> Result<Self, RateLimitError> {

        if !(1..=10_000).contains(&limit) {
            return Err(RateLimitError::InvalidLimit);
        }

        let limiter = Self {
            limit,
            duration: Duration::from_secs(OAUTH_WINDOW_SECONDS),
            addresses: HashMap::new(),
        };

        Ok(limiter)
    }

    /// check
    ///
    /// @description Enforce a fixed window with bounded memory. Never evict
    /// an active address to admit a new one, which would reset its budget.
    pub fn check(&mut self, address: IpAddr, now: Instant) -> RateLimitDecision {

        let address = match address {
            IpAddr::V6(address) => address.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(address)),
            IpAddr::V4(_) => address,
        };

        if self.addresses.get(&address).is_some_and(|window| {
            now.saturating_duration_since(window.started_at) >= self.duration
        }) {
            self.addresses.remove(&address);
        }

        if !self.addresses.contains_key(&address) {
            if self.addresses.len() >= MAX_TRACKED_ADDRESSES {
                self.addresses.retain(|_, window| {
                    now.saturating_duration_since(window.started_at) < self.duration
                });
            }

            if self.addresses.len() >= MAX_TRACKED_ADDRESSES {
                let denied = RateLimitDecision {
                    allowed: false,
                    remaining: 0,
                    reset_seconds: self.duration.as_secs(),
                };

                return denied;
            }

            self.addresses.insert(address, RequestWindow { started_at: now, count: 0 });
        }

        let Some(window) = self.addresses.get_mut(&address) else {
            let denied = RateLimitDecision { allowed: false, remaining: 0, reset_seconds: self.duration.as_secs() };
            return denied;
        };

        let allowed = window.count < self.limit;
        if allowed {
            window.count += 1;
        }

        let elapsed = now.saturating_duration_since(window.started_at);
        let remaining_time = self.duration.saturating_sub(elapsed);
        let reset_seconds = remaining_time.as_secs() + u64::from(remaining_time.subsec_nanos() > 0);
        RateLimitDecision {
            allowed,
            remaining: self.limit.saturating_sub(window.count),
            reset_seconds,
        }
    }
}

// Unlike the IP-based OAuth endpoint windows, Code Mode needs an exact
// rolling budget keyed by the verified client (not token or script input).
// Bound global retained timestamps as well as client count.
const MAX_SUBCALL_TIMESTAMPS:usize=65_536;

#[derive(Default)]
pub(crate) struct SubcallRateLimiter {
    events:VecDeque<(Instant,String)>,
    clients:HashMap<String,usize>,
}

impl SubcallRateLimiter {
    pub(crate) fn admit(&mut self,client:&str,limit:u32,now:Instant)->bool {
        let window=Duration::from_secs(OAUTH_WINDOW_SECONDS);
        if !(1..=10_000).contains(&limit) {return false;}
        // One global queue bounds allocated timestamp capacity even when
        // thousands of clients alternate between active and expired windows.
        while self.events.front().is_some_and(|(time,_)|now.saturating_duration_since(*time)>=window) {
            let Some((_,expired_client))=self.events.pop_front() else {break;};
            if let Some(count)=self.clients.get_mut(&expired_client) {
                *count-=1;
                if *count==0 {self.clients.remove(&expired_client);}
            }
        }
        let used=self.clients.get(client).copied().unwrap_or(0);
        if used>=limit as usize || self.events.len()>=MAX_SUBCALL_TIMESTAMPS
            || (used==0 && self.clients.len()>=MAX_TRACKED_ADDRESSES)
        {
            return false;
        }
        self.events.push_back((now,client.to_owned()));
        *self.clients.entry(client.to_owned()).or_default()+=1;
        true
    }
}

/// enforce
///
/// @description Rate-limit before invoking the handler. Only transport
/// ConnectInfo is trusted; reverse-proxy address policy is separate.
pub async fn enforce(
    State(limiter): State<Arc<Mutex<RateLimiter>>>,
    request: Request,
    next: Next,
) -> Response {

    enforce_with_limit(limiter,None,request,next).await
}

/// enforce_oauth
///
/// @description Apply persisted limits only to the actual dev gateway.
/// Preserve the existing endpoint-specific windows and their counters.
pub async fn enforce_oauth(
    State((limiter,database)): State<(Arc<Mutex<RateLimiter>>,Arc<crate::database::runtime::DatabaseRuntime>)>,
    request:Request,next:Next,
) -> Response {

    let limit = if matches!(database.as_ref(),crate::database::runtime::DatabaseRuntime::DevGateway(_)) {
        let Some(connection) = database.connection() else { return StatusCode::SERVICE_UNAVAILABLE.into_response(); };
        let mut connection = connection.lock().await;
        match crate::services::admin_settings_service::runtime_oauth_rate(&mut connection).await {
            Ok(limit) => Some(limit),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else { None };
    enforce_with_limit(limiter,limit,request,next).await
}

async fn enforce_with_limit(limiter:Arc<Mutex<RateLimiter>>,limit:Option<u32>,request:Request,next:Next) -> Response {

    let Some(peer) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        let response = (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "error": "temporarily_unavailable",
        }))).into_response();

        return response;
    };

    let mut limiter_guard = limiter.lock().await;
    if let Some(limit) = limit {
        limiter_guard.limit = limit;
    }
    let decision = limiter_guard.check(peer.0.ip(), Instant::now());
    let limit = limiter_guard.limit;
    let duration_seconds = limiter_guard.duration.as_secs();
    drop(limiter_guard);

    let mut response = if decision.allowed {
        next.run(request).await
    } else {
        let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({
            "error": "slow_down",
            "error_description": "Too many requests. Please try again later.",
        }))).into_response();
        response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(decision.reset_seconds));
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

        response
    };

    let policy = format!("{limit};w={duration_seconds}");
    if let Ok(value) = HeaderValue::from_str(&policy) {
        response.headers_mut().insert("ratelimit-policy", value);
    }
    response.headers_mut().insert("ratelimit-limit", HeaderValue::from(limit));
    response.headers_mut().insert("ratelimit-remaining", HeaderValue::from(decision.remaining));
    response.headers_mut().insert("ratelimit-reset", HeaderValue::from(decision.reset_seconds));

    response
}

#[cfg(test)]
mod subcall_tests {
    use super::*;

    #[test]
    fn rolling_limit_is_client_scoped_and_live_changes_do_not_reset() {
        let mut limiter=SubcallRateLimiter::default();
        let start=Instant::now();
        assert!(limiter.admit("a",2,start));
        assert!(limiter.admit("a",2,start+Duration::from_secs(30)));
        assert!(!limiter.admit("a",2,start+Duration::from_secs(59)));
        assert!(limiter.admit("b",2,start+Duration::from_secs(59)));
        assert!(!limiter.admit("a",1,start+Duration::from_secs(60)));
        assert!(limiter.admit("a",2,start+Duration::from_secs(60)));
        assert!(!limiter.admit("a",2,start+Duration::from_secs(89)));
        assert!(limiter.admit("a",2,start+Duration::from_secs(90)));
        assert!(limiter.admit("a",3,start+Duration::from_secs(90)));
        assert!(!limiter.admit("a",1,start+Duration::from_secs(91)));
    }

    #[test]
    fn capacity_does_not_evict_active_budgets() {
        let mut limiter=SubcallRateLimiter::default();
        let now=Instant::now();
        for i in 0..MAX_TRACKED_ADDRESSES {assert!(limiter.admit(&i.to_string(),1,now));}
        assert!(!limiter.admit("new",1,now));
        assert!(!limiter.admit("0",1,now));
        assert!(limiter.admit("new",1,now+Duration::from_secs(60)));
        assert_eq!(limiter.events.len(),1);
        let mut limiter=SubcallRateLimiter::default();
        for i in 0..MAX_SUBCALL_TIMESTAMPS {
            assert!(limiter.admit(&(i/10_000).to_string(),10_000,now));
        }
        assert!(!limiter.admit("extra",10_000,now));
        assert_eq!(limiter.events.len(),MAX_SUBCALL_TIMESTAMPS);
        assert!(limiter.admit("extra",10_000,now+Duration::from_secs(60)));
        assert_eq!(limiter.events.len(),1);
    }
}
