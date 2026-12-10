//! Decisions the Worker makes that need neither D1 nor the Workers runtime.
//! This module also builds for the host, where its tests run.

pub(crate) mod catalog;
pub(crate) mod marmot;
pub(crate) mod transport_health;

/// The time left before `deadline_ms`, capped at the configured request timeout.
pub(crate) fn remaining_ms(deadline_ms: i64, now_ms: i64, configured_ms: u64) -> u64 {
    deadline_ms
        .saturating_sub(now_ms)
        .max(0)
        .min(i64::try_from(configured_ms).unwrap_or(i64::MAX)) as u64
}

/// How long the scheduled run gives health checks: twelve seconds, plus up
/// to six more when an enabled check asks for a longer timeout or a liveness
/// fallback.
pub(crate) fn health_budget_ms(extra_probe_budget_ms: i64) -> i64 {
    12_000 + extra_probe_budget_ms.clamp(0, 6_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_gets_the_time_that_is_left_and_never_more_than_its_timeout() {
        assert_eq!(remaining_ms(10_000, 4_000, 8_000), 6_000);
        assert_eq!(remaining_ms(10_000, 1_000, 8_000), 8_000);
        assert_eq!(remaining_ms(10_000, 10_000, 8_000), 0);
        // A deadline that has passed leaves nothing, not a negative wait.
        assert_eq!(remaining_ms(10_000, 12_000, 8_000), 0);
        assert_eq!(remaining_ms(i64::MAX, i64::MIN, u64::MAX), i64::MAX as u64);
    }

    #[test]
    fn the_health_budget_grows_with_the_checks_and_stops_at_eighteen_seconds() {
        assert_eq!(health_budget_ms(0), 12_000);
        assert_eq!(health_budget_ms(2_500), 14_500);
        assert_eq!(health_budget_ms(6_000), 18_000);
        assert_eq!(health_budget_ms(60_000), 18_000);
        assert_eq!(health_budget_ms(-1), 12_000);
    }
}
