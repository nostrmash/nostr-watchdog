//! Stored check results, one row per monitor.

statements! {
    /// The stored decision state for one monitor.
    LOAD_STATE = "SELECT status, consecutive_successes, consecutive_failures, failure_kind, observed_version, generation, consecutive_unknowns, unknown_since, last_unknown_reason FROM monitor_state WHERE monitor_id = ?1";

    /// Writes a check result only when its monitor generation is still `?20` and
    /// `catalog_head` is still generation `?21` and revision `?22` (0 when
    /// nothing is published). Both predicates are in this statement. A miss
    /// matches zero rows, so the history, incident, and outbox statements that
    /// follow, which require this commit token, match nothing either.
    COMMIT_STATE = "INSERT INTO monitor_state (
    monitor_id, project_id, status, consecutive_successes, consecutive_failures, failure_kind,
    last_check_at, last_success_at, last_failure_at, last_error_class, last_latency_ms, last_summary,
    observed_version, generation, updated_at, consecutive_unknowns, unknown_since, last_unknown_reason,
    commit_token
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
WHERE COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) = ?21
  AND COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) = ?22
ON CONFLICT(monitor_id) DO UPDATE SET
    project_id = excluded.project_id,
    status = excluded.status,
    consecutive_successes = excluded.consecutive_successes,
    consecutive_failures = excluded.consecutive_failures,
    failure_kind = excluded.failure_kind,
    last_check_at = excluded.last_check_at,
    last_success_at = COALESCE(excluded.last_success_at, monitor_state.last_success_at),
    last_failure_at = COALESCE(excluded.last_failure_at, monitor_state.last_failure_at),
    last_error_class = excluded.last_error_class,
    last_latency_ms = excluded.last_latency_ms,
    last_summary = excluded.last_summary,
    observed_version = COALESCE(excluded.observed_version, monitor_state.observed_version),
    generation = monitor_state.generation + 1,
    updated_at = excluded.updated_at,
    consecutive_unknowns = excluded.consecutive_unknowns,
    unknown_since = excluded.unknown_since,
    last_unknown_reason = excluded.last_unknown_reason,
    commit_token = excluded.commit_token
WHERE monitor_state.generation = ?20
  AND COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) = ?21
  AND COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) = ?22";

    /// When each monitor was last checked.
    LAST_CHECKS = "SELECT monitor_id, last_check_at FROM monitor_state";

    /// The version the last successful check of a monitor reported.
    INSTALLED_VERSION = "SELECT observed_version FROM monitor_state WHERE monitor_id = ?1";
}
