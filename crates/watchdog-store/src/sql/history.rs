//! Check history: one row per committed check, and daily totals per monitor.
//!
//! Both writes run in the same transaction or batch as the check result and
//! are fenced on the commit token that check wrote to `monitor_state`, so a
//! check that lost its race records nothing.

/// The first millisecond of the UTC day that holds `at`.
pub fn day_of(at: i64) -> i64 {
    at - at.rem_euclid(86_400_000)
}

statements! {
    /// Counts one check in its monitor's total for the UTC day `?2`. A second check at the same
    /// millisecond `?7` is not counted, because [`RECORD_CHECK`] keeps one row per millisecond.
    /// This statement runs before [`RECORD_CHECK`].
    RECORD_ROLLUP = "INSERT INTO check_rollups (
    monitor_id, day, checks, healthy, degraded, down, inconclusive,
    latency_sum_ms, latency_count, latency_max_ms
)
SELECT ?1, ?2, 1, ?3 = 'healthy', ?3 = 'degraded', ?3 = 'down',
       ?3 NOT IN ('healthy', 'degraded', 'down'), COALESCE(?4, 0), ?4 IS NOT NULL, ?4
FROM monitor_state WHERE monitor_id = ?1 AND generation = ?5 AND commit_token = ?6
  AND NOT EXISTS (SELECT 1 FROM check_history WHERE monitor_id = ?1 AND checked_at = ?7)
ON CONFLICT(monitor_id, day) DO UPDATE SET
    checks = check_rollups.checks + 1,
    healthy = check_rollups.healthy + excluded.healthy,
    degraded = check_rollups.degraded + excluded.degraded,
    down = check_rollups.down + excluded.down,
    inconclusive = check_rollups.inconclusive + excluded.inconclusive,
    latency_sum_ms = check_rollups.latency_sum_ms + excluded.latency_sum_ms,
    latency_count = check_rollups.latency_count + excluded.latency_count,
    latency_max_ms = CASE
        WHEN excluded.latency_max_ms IS NULL THEN check_rollups.latency_max_ms
        WHEN check_rollups.latency_max_ms IS NULL THEN excluded.latency_max_ms
        ELSE MAX(check_rollups.latency_max_ms, excluded.latency_max_ms)
    END";

    /// Records one check when the monitor row still carries this cycle's commit token.
    RECORD_CHECK = "INSERT OR IGNORE INTO check_history (
    monitor_id, checked_at, status, latency_ms, error_class, catalog_revision
)
SELECT ?1, ?2, ?3, ?4, ?5, NULLIF(?8, 0) FROM monitor_state
WHERE monitor_id = ?1 AND generation = ?6 AND commit_token = ?7";

    /// The checks of one monitor before `?2`, newest first.
    RECENT_CHECKS = "SELECT checked_at, status, latency_ms, error_class FROM check_history
WHERE monitor_id = ?1 AND checked_at < ?2 ORDER BY checked_at DESC LIMIT ?3";

    /// The catalog revision recorded on the newest check that has one.
    LATEST_REVISION = "SELECT catalog_revision FROM check_history
WHERE catalog_revision IS NOT NULL ORDER BY checked_at DESC LIMIT 1";

    /// Totals over the individual checks of one monitor since `?2`.
    RECENT_TOTALS = "SELECT COUNT(*) AS checks,
       COALESCE(SUM(status = 'healthy'), 0) AS healthy,
       COALESCE(SUM(status = 'degraded'), 0) AS degraded,
       COALESCE(SUM(status = 'down'), 0) AS down,
       COALESCE(SUM(status NOT IN ('healthy', 'degraded', 'down')), 0) AS inconclusive,
       COALESCE(SUM(latency_ms), 0) AS latency_sum_ms,
       COUNT(latency_ms) AS latency_count,
       MAX(latency_ms) AS latency_max_ms
FROM check_history WHERE monitor_id = ?1 AND checked_at >= ?2";

    /// The daily totals of one monitor from the day `?2`, oldest first.
    DAILY_TOTALS = "SELECT day, checks, healthy, degraded, down, inconclusive,
       latency_sum_ms, latency_count, latency_max_ms
FROM check_rollups WHERE monitor_id = ?1 AND day >= ?2 ORDER BY day";

    /// The daily totals of every monitor from the day `?1`, by monitor and then oldest first.
    /// Naming the monitors lets the read walk the primary key, as the prunes do.
    ALL_DAILY_TOTALS = "SELECT monitor_id, day, checks, healthy, degraded, down, inconclusive,
       latency_sum_ms, latency_count, latency_max_ms
FROM check_rollups
WHERE monitor_id IN (SELECT monitor_id FROM monitor_state) AND day >= ?1
ORDER BY monitor_id, day";

    /// Removes checks older than `?1`. Naming the monitors lets the delete walk the primary key,
    /// one short range per monitor, in place of the whole table. It runs every cycle.
    PRUNE_CHECKS = "DELETE FROM check_history
WHERE monitor_id IN (SELECT monitor_id FROM monitor_state) AND checked_at < ?1";

    /// Removes daily totals for days before `?1`.
    PRUNE_ROLLUPS = "DELETE FROM check_rollups
WHERE monitor_id IN (SELECT monitor_id FROM monitor_state) AND day < ?1";
}
