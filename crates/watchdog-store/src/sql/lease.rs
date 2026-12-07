//! Job leases and run records for the scheduler.

statements! {
    /// Takes a job lease when no one holds it or the previous lease expired at or before `?4`.
    ACQUIRE = "INSERT INTO scheduler_leases (job_name, owner, lease_until) VALUES (?1, ?2, ?3)
ON CONFLICT(job_name) DO UPDATE SET owner = excluded.owner, lease_until = excluded.lease_until
WHERE scheduler_leases.lease_until <= ?4";

    /// Sets the expiry of a lease the caller owns, which is how a lease is given up early.
    RELEASE = "UPDATE scheduler_leases SET lease_until = ?1 WHERE job_name = ?2 AND owner = ?3";

    /// Extends a lease the caller owns and that has not expired. A lease is never shortened.
    RENEW = "UPDATE scheduler_leases
SET lease_until = CASE WHEN ?1 > lease_until THEN ?1 ELSE lease_until END
WHERE job_name = ?2 AND owner = ?3 AND lease_until >= ?4";

    /// Records the start or the end of a job run. An older run cannot overwrite a newer one, and a
    /// failed run keeps the previous success time.
    MARK_RUN = "INSERT INTO scheduler_runs (
   job_name, last_started_at, last_finished_at, last_error, last_success_at, run_owner
) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT(job_name) DO UPDATE SET
  last_started_at = excluded.last_started_at,
  last_finished_at = excluded.last_finished_at,
  last_error = excluded.last_error,
  last_success_at = CASE
    WHEN excluded.last_error IS NULL AND excluded.last_success_at IS NOT NULL
      THEN excluded.last_success_at
    ELSE scheduler_runs.last_success_at
  END,
  run_owner = excluded.run_owner
WHERE scheduler_runs.last_started_at IS NULL
   OR excluded.last_started_at > scheduler_runs.last_started_at
   OR (
     excluded.last_started_at = scheduler_runs.last_started_at
     AND excluded.run_owner = scheduler_runs.run_owner
     AND COALESCE(excluded.last_finished_at, 0) >= COALESCE(scheduler_runs.last_finished_at, 0)
   )";
}
