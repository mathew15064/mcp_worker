//! Per-IP rate limiter for the public Worker enrollment endpoint.
//!
//! Mirrors the Node baseline `enrollmentLimiter`: a fixed 60 second window
//! that admits at most 20 requests per source address. The decision type is
//! reused from `rate_limiter` because that type is already public and carries
//! the exact `allowed`/`remaining`/`reset_seconds` fields the HTTP controller
//! needs for the standard `RateLimit-*` headers and `Retry-After`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub use crate::auth::rate_limiter::RateLimitDecision;

/// Enrollment budget per address: 20 requests in a 60 second window.
pub const REQUESTS_PER_WINDOW: u32 = 20;

/// Fixed window length in seconds for the enrollment budget.
pub const WINDOW_SECONDS: u64 = 60;

/// Bounded address map. Never evict a live budget to admit a new address.
const MAX_TRACKED_ADDRESSES: usize = 4096;

/// EnrollmentLimitDecision
///
/// @description Named result of an enrollment limiter check. It is an alias
/// for the shared rate limiter decision so callers cannot accidentally apply
/// an incompatible window policy.
pub type EnrollmentLimitDecision = RateLimitDecision;

struct RequestWindow {
    started_at: Instant,
    count: u32,
}

pub struct EnrollmentLimiter {
    limit: u32,
    duration: Duration,
    addresses: HashMap<IpAddr, RequestWindow>,
}

impl EnrollmentLimiter {

    /// new
    ///
    /// @description Construct the fixed baseline enrollment budget. The
    /// policy is not caller-configurable so a misconfiguration cannot widen
    /// the public enrollment limit.
    pub fn new() -> Self {

        Self::enrollment()
    }

    /// enrollment
    ///
    /// @description Named constructor matching the `RateLimiter::registration`
    /// style used elsewhere in the fixture controllers. Kept alongside `new`
    /// so callers can read the intended policy at the call site.
    pub fn enrollment() -> Self {

        let limit = REQUESTS_PER_WINDOW;
        let duration = Duration::from_secs(WINDOW_SECONDS);
        Self {
            limit,
            duration,
            addresses: HashMap::new(),
        }
    }

    /// check
    ///
    /// @description Count one request for the normalized source address.
    /// IPv4-mapped IPv6 addresses share the IPv4 budget. Expired windows are
    /// pruned before admitting a new address, and an address whose budget is
    /// live can never be evicted to make room.
    pub fn check(&mut self, address: IpAddr, now: Instant) -> EnrollmentLimitDecision {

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
                let denied = EnrollmentLimitDecision {
                    allowed: false,
                    remaining: 0,
                    reset_seconds: self.duration.as_secs(),
                };

                return denied;
            }

            self.addresses.insert(address, RequestWindow { started_at: now, count: 0 });
        }

        let Some(window) = self.addresses.get_mut(&address) else {
            let denied = EnrollmentLimitDecision {
                allowed: false,
                remaining: 0,
                reset_seconds: self.duration.as_secs(),
            };

            return denied;
        };

        let allowed = window.count < self.limit;
        if allowed {
            window.count += 1;
        }

        let elapsed = now.saturating_duration_since(window.started_at);
        let remaining_time = self.duration.saturating_sub(elapsed);
        let reset_seconds = remaining_time.as_secs() + u64::from(remaining_time.subsec_nanos() > 0);
        EnrollmentLimitDecision {
            allowed,
            remaining: self.limit.saturating_sub(window.count),
            reset_seconds,
        }
    }
}

impl Default for EnrollmentLimiter {

    fn default() -> Self {

        Self::new()
    }
}

/// Personal enrollment budget per account: 5 attempts in a 3600 second window.
///
/// Matches the Node baseline `personalEnrollmentRateLimit` policy: five
/// personal enrollment attempts per account per hour.
pub const PERSONAL_REQUESTS_PER_WINDOW: u32 = 5;

/// Fixed window length in seconds for the personal enrollment budget.
pub const PERSONAL_WINDOW_SECONDS: u64 = 3600;

/// Bounded account map. Never evict a live budget to admit a new account.
///
/// Public so tests and operators can reason about the memory bound; it is not
/// a caller-configurable policy value.
pub const MAX_TRACKED_ACCOUNTS: usize = 4096;

/// PersonalEnrollmentDecision
///
/// @description Named result of an account-keyed personal enrollment check. It
/// mirrors the `allowed`/`remaining`/`reset_seconds` shape of the shared
/// `RateLimitDecision` so the controller can build the same standard
/// `RateLimit-*` headers, while keeping this module's account policy distinct
/// from the IP-keyed limiter that owns that type. Kept local so a future
/// change to the IP budget cannot silently widen the account budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonalEnrollmentDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub reset_seconds: u64,
}

struct PersonalWindow {
    started_at: Instant,
    count: u32,
}

/// PersonalEnrollmentLimiter
///
/// @description Fixed-window limiter keyed on the authenticated account, not
/// on the transport peer: separate users can share one network, so the
/// baseline `req.currentUser.id` key keeps their budgets independent.
pub struct PersonalEnrollmentLimiter {
    limit: u32,
    duration: Duration,
    accounts: HashMap<String, PersonalWindow>,
}

impl PersonalEnrollmentLimiter {

    /// new
    ///
    /// @description Construct the fixed baseline personal enrollment budget
    /// (five attempts per account per hour). The policy is not
    /// caller-configurable so a misconfiguration cannot widen the limit.
    pub fn new() -> Self {

        let limit = PERSONAL_REQUESTS_PER_WINDOW;
        let duration = Duration::from_secs(PERSONAL_WINDOW_SECONDS);
        Self {
            limit,
            duration,
            accounts: HashMap::new(),
        }
    }

    /// check
    ///
    /// @description Count one attempt for the given account. Expired windows
    /// are pruned before admitting a new account, and an account whose budget
    /// is live can never be evicted to make room. Counts only attempts that are
    /// allowed, so a denied attempt never extends the window. When the tracked
    /// map is full of live windows the check fails closed rather than dropping
    /// a legitimate budget.
    pub fn check(&mut self, user_id: &str, now: Instant) -> PersonalEnrollmentDecision {

        if self.accounts.get(user_id).is_some_and(|window| {
            now.saturating_duration_since(window.started_at) >= self.duration
        }) {
            self.accounts.remove(user_id);
        }

        if !self.accounts.contains_key(user_id) {
            if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                self.accounts.retain(|_, window| {
                    now.saturating_duration_since(window.started_at) < self.duration
                });
            }

            if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                let denied = PersonalEnrollmentDecision {
                    allowed: false,
                    remaining: 0,
                    reset_seconds: self.duration.as_secs(),
                };

                return denied;
            }

            self.accounts.insert(user_id.to_string(), PersonalWindow { started_at: now, count: 0 });
        }

        let Some(window) = self.accounts.get_mut(user_id) else {
            let denied = PersonalEnrollmentDecision {
                allowed: false,
                remaining: 0,
                reset_seconds: self.duration.as_secs(),
            };

            return denied;
        };

        let allowed = window.count < self.limit;
        if allowed {
            window.count += 1;
        }

        let elapsed = now.saturating_duration_since(window.started_at);
        let remaining_time = self.duration.saturating_sub(elapsed);
        let reset_seconds = remaining_time.as_secs() + u64::from(remaining_time.subsec_nanos() > 0);
        PersonalEnrollmentDecision {
            allowed,
            remaining: self.limit.saturating_sub(window.count),
            reset_seconds,
        }
    }

    /// reset
    ///
    /// @description Clear exactly one account key, matching the baseline
    /// `store.resetKey(userId)`. Every other account keeps its independent
    /// budget; resetting an untracked account is a no-op.
    pub fn reset(&mut self, user_id: &str) {

        self.accounts.remove(user_id);
    }
}

impl Default for PersonalEnrollmentLimiter {

    fn default() -> Self {

        Self::new()
    }
}
