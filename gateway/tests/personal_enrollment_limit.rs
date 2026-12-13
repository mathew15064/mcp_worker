use std::time::{Duration, Instant};

use app::auth::enrollment_limiter::{
    PersonalEnrollmentLimiter, MAX_TRACKED_ACCOUNTS, PERSONAL_REQUESTS_PER_WINDOW, PERSONAL_WINDOW_SECONDS,
};

#[test]
fn five_attempts_allowed_then_denied_and_accounts_are_independent() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    for remaining in (0..5).rev() {
        let decision = limiter.check("user-a", now);
        assert!(decision.allowed);
        assert_eq!(decision.remaining, remaining);
    }

    let denied = limiter.check("user-a", now);
    assert!(!denied.allowed);
    assert_eq!(denied.remaining, 0);

    // A distinct account keeps its own budget: the denial is keyed on the
    // account, not on the network shared with user-a.
    for remaining in (0..5).rev() {
        let decision = limiter.check("user-b", now);
        assert!(decision.allowed);
        assert_eq!(decision.remaining, remaining);
    }
}

#[test]
fn window_expires_at_exactly_one_hour() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    for _ in 0..PERSONAL_REQUESTS_PER_WINDOW {
        assert!(limiter.check("user-a", now).allowed);
    }
    assert!(!limiter.check("user-a", now).allowed);

    let expires_at = now + Duration::from_secs(PERSONAL_WINDOW_SECONDS);
    let refreshed = limiter.check("user-a", expires_at);
    assert!(refreshed.allowed);
    assert_eq!(refreshed.remaining, PERSONAL_REQUESTS_PER_WINDOW - 1);
}

#[test]
fn reset_restores_only_the_named_account() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    for _ in 0..PERSONAL_REQUESTS_PER_WINDOW {
        assert!(limiter.check("user-a", now).allowed);
        assert!(limiter.check("user-b", now).allowed);
    }
    assert!(!limiter.check("user-a", now).allowed);
    assert!(!limiter.check("user-b", now).allowed);

    limiter.reset("user-a");

    assert!(limiter.check("user-a", now).allowed);
    assert!(!limiter.check("user-b", now).allowed);
}

#[test]
fn denied_attempt_does_not_extend_or_refill_the_window() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    for _ in 0..PERSONAL_REQUESTS_PER_WINDOW {
        assert!(limiter.check("user-a", now).allowed);
    }

    let sixth = limiter.check("user-a", now);
    assert!(!sixth.allowed);

    // The denied attempt neither counts toward nor restarts the window: a
    // later attempt inside the same window is still denied.
    let later = limiter.check("user-a", now + Duration::from_secs(1_000));
    assert!(!later.allowed);
    assert_eq!(later.remaining, 0);
}

#[test]
fn bounded_map_fails_closed_and_keeps_existing_budgets() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    for index in 0..MAX_TRACKED_ACCOUNTS {
        let user_id = format!("user-{index}");
        let decision = limiter.check(&user_id, now);
        assert!(decision.allowed, "seeding account {user_id} must be admitted");
    }

    let overflow = limiter.check("user-overflow", now);
    assert!(!overflow.allowed, "a full map must not evict a live budget to admit a new account");
    assert_eq!(overflow.remaining, 0);

    let existing = limiter.check("user-0", now);
    assert!(existing.allowed);
    assert_eq!(existing.remaining, PERSONAL_REQUESTS_PER_WINDOW - 2);

    // After the seeded windows expire the denied account can be admitted.
    let after_expiry = limiter.check("user-overflow", now + Duration::from_secs(PERSONAL_WINDOW_SECONDS));
    assert!(after_expiry.allowed);
}

#[test]
fn reset_seconds_rounds_up_sub_second_remainder() {

    let mut limiter = PersonalEnrollmentLimiter::new();
    let now = Instant::now();

    let first = limiter.check("user-a", now);
    assert_eq!(first.reset_seconds, PERSONAL_WINDOW_SECONDS);

    let near_expiry = now + Duration::from_millis(PERSONAL_WINDOW_SECONDS * 1_000 - 1);
    let decision = limiter.check("user-a", near_expiry);
    assert!(decision.allowed);
    assert_eq!(decision.reset_seconds, 1);
}

// IPv4-mapped normalization is intentionally absent: the baseline
// personalEnrollmentRateLimit keys on req.currentUser.id, an account identity,
// never on the transport peer, so no address normalization applies here.
