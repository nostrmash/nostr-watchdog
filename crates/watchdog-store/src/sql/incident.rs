//! Incident writes and reads. Writes made by a check cycle are fenced on the
//! commit token that cycle wrote to `monitor_state`.

statements! {
    /// Opens an incident when the monitor row still carries this cycle's commit token and no
    /// incident of the same kind is open. An incident that opens critical is critical from then.
    OPEN = "INSERT INTO incidents (
    id, monitor_id, project_id, status, kind, severity, opened_at, open_reason,
    reminder_count, updated_at, critical_at, catalog_revision
)
SELECT ?1, ?2, ?3, 'open', ?4, ?5, ?6, ?7, 0, ?8, CASE WHEN ?5 = 'critical' THEN ?6 END, NULLIF(?11, 0)
FROM monitor_state
WHERE monitor_id = ?2 AND generation = ?9 AND commit_token = ?10 AND NOT EXISTS (
   SELECT 1 FROM incidents WHERE monitor_id = ?2 AND status = 'open' AND kind = ?4
)";

    /// Closes an open incident when the monitor row still carries this cycle's commit token.
    CLOSE = "UPDATE incidents SET status = 'closed', closed_at = ?1, close_reason = ?2, updated_at = ?1
WHERE id = ?3 AND status = 'open' AND EXISTS (
   SELECT 1 FROM monitor_state WHERE monitor_id = ?4 AND generation = ?5 AND commit_token = ?6
)";

    /// Counts a reminder. Nothing changes when the incident was acknowledged, silenced, or reminded
    /// since the decision was made.
    REMIND = "UPDATE incidents SET reminder_count = reminder_count + 1, last_reminder_at = ?1, updated_at = ?1
WHERE id = ?2 AND status = 'open'
  AND decision_generation = ?3 AND reminder_count = ?4
  AND acked_at IS NULL
  AND (silenced_until IS NULL OR silenced_until <= ?1)
  AND EXISTS (
   SELECT 1 FROM monitor_state WHERE monitor_id = ?5 AND generation = ?6 AND commit_token = ?7
)";

    /// Pages the secondary route once. Nothing changes when the incident was acknowledged or
    /// silenced since the decision was made, or was paged already.
    PAGE_SECONDARY = "UPDATE incidents SET secondary_paged_at = ?1, updated_at = ?1
WHERE id = ?2 AND status = 'open'
  AND decision_generation = ?3 AND secondary_paged_at IS NULL
  AND acked_at IS NULL
  AND (silenced_until IS NULL OR silenced_until <= ?1)
  AND EXISTS (
   SELECT 1 FROM monitor_state WHERE monitor_id = ?4 AND generation = ?5 AND commit_token = ?6
)";

    /// Queues an alert when the monitor row still carries this cycle's commit token. A reminder
    /// (`?14 = 1`) is queued only when [`REMIND`] counted it, and a page of the secondary route
    /// (`?14 = 2`) only when [`PAGE_SECONDARY`] recorded it.
    ENQUEUE = "INSERT OR IGNORE INTO alert_outbox (
   id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
   state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
FROM monitor_state WHERE monitor_id = ?4 AND generation = ?12 AND commit_token = ?13
  AND (
    ?14 = 0
    OR (?14 = 1 AND EXISTS (
      SELECT 1 FROM incidents WHERE id = ?15 AND status = 'open'
        AND decision_generation = ?16 AND reminder_count = ?17
        AND last_reminder_at = ?10 AND acked_at IS NULL
    ))
    OR (?14 = 2 AND EXISTS (
      SELECT 1 FROM incidents WHERE id = ?15 AND status = 'open'
        AND decision_generation = ?16 AND secondary_paged_at = ?10 AND acked_at IS NULL
    ))
  )";

    /// Raises an open warning to a critical outage.
    ESCALATE = "UPDATE incidents
SET kind = 'outage', severity = 'critical', last_reminder_at = ?1, critical_at = ?1, updated_at = ?1
WHERE id = ?2 AND status = 'open'
  AND EXISTS (SELECT 1 FROM monitor_state WHERE monitor_id = ?3 AND generation = ?4 AND commit_token = ?5)";

    /// The open incidents for one monitor.
    LOAD_OPEN = "SELECT id, kind, severity, opened_at, reminder_count, last_reminder_at, silenced_until, acked_at, decision_generation, critical_at, secondary_paged_at FROM incidents WHERE monitor_id = ?1 AND status = 'open'";

    /// Acknowledges an open incident. The decision generation moves, so a reminder decided before
    /// the acknowledgement is not sent.
    ACK = "UPDATE incidents SET acked_at = ?1, updated_at = ?1, decision_generation = decision_generation + 1
WHERE id = ?2 AND status = 'open' AND acked_at IS NULL";

    /// Silences an open incident until `?1`. A silence is never shortened. The decision generation
    /// moves, so a reminder decided before the silence is not sent.
    SILENCE = "UPDATE incidents SET silenced_until = ?1, updated_at = ?2, decision_generation = decision_generation + 1
WHERE id = ?3 AND status = 'open' AND (silenced_until IS NULL OR silenced_until < ?1)";

    /// Whether an acknowledgement (`?2` null) or a silence until `?2` is in effect on an open
    /// incident.
    CONTROL = "SELECT monitor_id,
    CASE WHEN ?2 IS NULL THEN acked_at IS NOT NULL ELSE COALESCE(silenced_until >= ?2, 0) END AS applied
    FROM incidents WHERE id = ?1 AND status = 'open'";

    /// Monitors that have an open incident.
    OPEN_MONITORS = "SELECT DISTINCT monitor_id FROM incidents WHERE status = 'open'";

    /// Incidents, newest first. An empty `?1` matches every status and an empty `?2` every
    /// monitor.
    LIST = "SELECT id, monitor_id, project_id, status, kind, severity, opened_at, closed_at,
       open_reason, close_reason, reminder_count, acked_at, silenced_until, secondary_paged_at,
       catalog_revision,
       (SELECT error_class FROM check_history
        WHERE check_history.monitor_id = incidents.monitor_id
          AND check_history.checked_at <= incidents.opened_at
        ORDER BY checked_at DESC LIMIT 1) AS error_class
FROM incidents
WHERE (?1 = '' OR status = ?1) AND (?2 = '' OR monitor_id = ?2)
ORDER BY opened_at DESC, id LIMIT ?3";

    /// Open incidents counted per project and severity.
    OPEN_COUNTS = "SELECT project_id, severity, COUNT(*) AS count FROM incidents
WHERE status = 'open' GROUP BY project_id, severity";

    /// Removes incidents that closed before `?1`. An incident closed by an older release has no
    /// close time, so its last update counts instead.
    PRUNE_CLOSED = "DELETE FROM incidents WHERE status = 'closed' AND COALESCE(closed_at, updated_at) < ?1";
}
