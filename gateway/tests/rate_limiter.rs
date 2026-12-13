use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{Router, body::Body, extract::ConnectInfo, http::{Request, StatusCode, header}, middleware, routing::post};
use tokio::sync::Mutex;
use tower::ServiceExt;

use app::auth::rate_limiter::{self, RateLimiter};

#[test]
fn registration_budget_and_expiry_match_baseline() {

    let mut limiter = RateLimiter::registration();
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let now = Instant::now();

    for remaining in (0..10).rev() {
        let decision = limiter.check(address, now);
        assert!(decision.allowed);
        assert_eq!(decision.remaining, remaining);
    }

    assert!(!limiter.check(address, now + Duration::from_secs(3599)).allowed);
    assert!(limiter.check(address, now + Duration::from_secs(3600)).allowed);
}

#[test]
fn independent_addresses_and_mapped_ipv6_share_expected_budget() {

    let mut limiter = RateLimiter::oauth(1).expect("valid limit");
    let now = Instant::now();
    let address: IpAddr = "192.0.2.1".parse().expect("fixture IP");
    let mapped: IpAddr = "::ffff:192.0.2.1".parse().expect("fixture IP");
    let other: IpAddr = "192.0.2.2".parse().expect("fixture IP");

    assert!(limiter.check(address, now).allowed);
    assert!(!limiter.check(mapped, now).allowed);
    assert!(limiter.check(other, now).allowed);
    assert!(limiter.check(address, now + Duration::from_secs(60)).allowed);
}

#[test]
fn capacity_never_evicts_live_budgets_and_recovers_after_expiry() {

    let mut limiter = RateLimiter::oauth(1).expect("valid limit");
    let now = Instant::now();
    let initial = IpAddr::V4(Ipv4Addr::from(1_u32));

    for index in 1..=4096 {
        assert!(limiter.check(IpAddr::V4(Ipv4Addr::from(index)), now).allowed);
    }

    let overflow = IpAddr::V4(Ipv4Addr::from(4097_u32));
    assert!(!limiter.check(overflow, now).allowed);
    assert!(!limiter.check(initial, now).allowed);
    assert!(limiter.check(overflow, now + Duration::from_secs(60)).allowed);
}

#[test]
fn configured_limit_and_fractional_reset_are_bounded() {

    assert!(RateLimiter::oauth(0).is_err());
    assert!(RateLimiter::oauth(10_001).is_err());
    let mut limiter = RateLimiter::oauth(1).expect("valid limit");
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let now = Instant::now();

    assert!(limiter.check(address, now).allowed);
    let denied = limiter.check(address, now + Duration::from_millis(59_001));
    assert!(!denied.allowed);
    assert_eq!(denied.reset_seconds, 1);
}

#[tokio::test]
async fn middleware_uses_transport_peer_not_forwarded_header_and_returns_429() {

    let limiter = Arc::new(Mutex::new(RateLimiter::oauth(1).expect("valid limit")));
    let router = Router::new()
        .route("/fixture", post(|| async { StatusCode::OK }))
        .layer(middleware::from_fn_with_state(limiter, rate_limiter::enforce));

    let address: SocketAddr = "192.0.2.1:1234".parse().expect("fixture peer");

    for (forwarded, expected) in [("192.0.2.3", StatusCode::OK), ("192.0.2.4", StatusCode::TOO_MANY_REQUESTS)] {
        let mut request = Request::builder().method("POST").uri("/fixture")
            .header("x-forwarded-for", forwarded)
            .body(Body::empty()).expect("build request");
        request.extensions_mut().insert(ConnectInfo(address));
        let response = router.clone().oneshot(request).await.expect("invoke middleware");

        assert_eq!(response.status(), expected);
        assert_eq!(response.headers()["ratelimit-limit"], "1");
        assert_eq!(response.headers()["ratelimit-remaining"], "0");
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert!(response.headers().contains_key(header::RETRY_AFTER));
        }
    }

    let missing = Request::builder().method("POST").uri("/fixture")
        .body(Body::empty()).expect("build missing transport request");
    let response = router.oneshot(missing).await.expect("invoke middleware");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
