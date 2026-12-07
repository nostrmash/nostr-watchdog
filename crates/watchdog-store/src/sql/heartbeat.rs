//! Heartbeats reported by monitored applications.

statements! {
    /// The last heartbeat a monitor reported.
    READ = "SELECT received_at, progress_token, progress_changed_at, idle, loop_at FROM heartbeats WHERE monitor_id = ?1";

    /// Removes nonces that have expired.
    PRUNE_NONCES = "DELETE FROM heartbeat_nonces WHERE expires_at < ?1";

    /// Records a nonce. A repeated nonce violates the primary key, which is how a replayed request
    /// is detected.
    INSERT_NONCE = "INSERT INTO heartbeat_nonces (monitor_id, nonce, expires_at) VALUES (?1, ?2, ?3)";
}
