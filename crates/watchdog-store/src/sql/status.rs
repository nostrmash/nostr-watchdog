//! Reads for the status report.

statements! {
    /// The stored status of every monitor.
    MONITOR_STATES = "SELECT monitor_id, status, last_check_at FROM monitor_state";

    /// What the metrics page reports for every monitor.
    MONITOR_GAUGES = "SELECT monitor_id, project_id, status, last_check_at, last_success_at,
       last_latency_ms, consecutive_failures, last_error_class FROM monitor_state";

    /// Outbox rows counted per destination and state.
    OUTBOX_COUNTS = "SELECT destination, state, COUNT(*) AS count FROM alert_outbox
GROUP BY destination, state";

    /// The last run of every scheduled job.
    SCHEDULER_RUNS = "SELECT job_name, last_started_at, last_finished_at, last_success_at, last_error FROM scheduler_runs";

    /// When each heartbeat monitor last reported.
    HEARTBEAT_TIMES = "SELECT monitor_id, received_at FROM heartbeats";

    /// What each monitor last observed: its check state joined with its heartbeat.
    MONITOR_OBSERVATIONS = "SELECT monitors.monitor_id, s.status, s.last_check_at, s.last_error_class,
                    h.received_at, h.reported_at, h.loop_at, h.progress_changed_at, h.idle
             FROM (SELECT monitor_id FROM monitor_state UNION SELECT monitor_id FROM heartbeats) AS monitors
             LEFT JOIN monitor_state s ON s.monitor_id = monitors.monitor_id
             LEFT JOIN heartbeats h ON h.monitor_id = monitors.monitor_id";

    /// When the check cycle last finished without an error.
    CHECK_SUCCESS = "SELECT last_success_at FROM scheduler_runs WHERE job_name = 'checks'";

    /// The check scheduler's last success and its error, when a row exists.
    CHECK_SCHEDULER = "SELECT last_success_at, last_error FROM scheduler_runs WHERE job_name = 'checks'";

    /// Delivery errors on rows that are retrying or failed, counted per monitor.
    DELIVERY_ERRORS = "SELECT monitor_id, last_error, COUNT(*) AS count
    FROM alert_outbox WHERE state IN ('retrying', 'failed') AND last_error IS NOT NULL
    GROUP BY monitor_id, last_error";

    /// Outbox rows counted per monitor and state, with the age of the oldest critical alert still
    /// waiting. Test alerts do not count toward that age.
    OUTBOX = "SELECT monitor_id, state, COUNT(*) AS count,
       CASE WHEN alert_class = 'transport_health' THEN project_id END AS transport_project,
       MIN(CASE WHEN state IN ('queued', 'retrying') AND severity = 'critical'
                     AND alert_class <> 'test'
                THEN MIN(created_at, COALESCE(operation_started_at, created_at)) END) AS oldest_critical_pending_at
FROM alert_outbox
GROUP BY monitor_id, state, transport_project";
}
