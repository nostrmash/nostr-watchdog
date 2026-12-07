//! Heartbeats reported by monitored applications.

statements! {
    /// The last heartbeat a monitor reported.
    READ = "SELECT received_at, progress_token, progress_changed_at, idle, loop_at FROM heartbeats WHERE monitor_id = ?1";

    /// Removes nonces that have expired.
    PRUNE_NONCES = "DELETE FROM heartbeat_nonces WHERE expires_at < ?1";

    /// Records a nonce. A repeated nonce violates the primary key, which is how a replayed request
    /// is detected.
    INSERT_NONCE = "INSERT INTO heartbeat_nonces (monitor_id, nonce, expires_at) VALUES (?1, ?2, ?3)";

    /// Stores a heartbeat. A report older than the stored one changes nothing. The progress time
    /// moves only when the progress token changes.
    STORE = "INSERT INTO heartbeats (
    monitor_id, project_id, received_at, reported_at, progress_token, progress_changed_at, idle, loop_at, summary
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)
ON CONFLICT(monitor_id) DO UPDATE SET
    received_at = excluded.received_at,
    reported_at = excluded.reported_at,
    progress_token = excluded.progress_token,
    progress_changed_at = CASE
        WHEN heartbeats.progress_token IS excluded.progress_token THEN heartbeats.progress_changed_at
        ELSE excluded.received_at
    END,
    idle = excluded.idle,
    loop_at = excluded.loop_at
WHERE excluded.reported_at > heartbeats.reported_at";
}
