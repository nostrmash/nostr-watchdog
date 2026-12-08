//! Maintenance windows. A monitor inside a window is not checked.

statements! {
    /// Stores a window, unless `?7` windows that have not ended exist already.
    CREATE = "INSERT INTO maintenance_windows (id, monitor_id, starts_at, ends_at, note, created_at)
SELECT ?1, ?2, ?3, ?4, ?5, ?6
WHERE (SELECT COUNT(*) FROM maintenance_windows WHERE ends_at > ?6) < ?7";

    /// Windows that have not ended at `?1`, the earliest first.
    LIST = "SELECT id, monitor_id, starts_at, ends_at, note, created_at
FROM maintenance_windows WHERE ends_at > ?1 ORDER BY starts_at, id LIMIT ?2";

    /// Ends a window at `?1`. A window that has not started never starts.
    END = "UPDATE maintenance_windows SET ends_at = ?1 WHERE id = ?2 AND ends_at > ?1";

    /// Monitors inside a window at `?1`.
    ACTIVE = "SELECT DISTINCT monitor_id FROM maintenance_windows
WHERE ends_at > ?1 AND starts_at <= ?1";

    /// Removes windows that ended before `?1`.
    PRUNE = "DELETE FROM maintenance_windows WHERE ends_at < ?1";
}
