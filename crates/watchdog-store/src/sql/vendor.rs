//! Release and advisory feeds, vendor check outcomes and observed versions.

statements! {
    /// Stores one release or advisory feed response.
    WRITE_UPSTREAM = "INSERT INTO upstream_cache (source_key, etag, payload_json, fetched_at, rate_limited_until)
VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT(source_key) DO UPDATE SET
  etag = excluded.etag,
  payload_json = excluded.payload_json,
  fetched_at = excluded.fetched_at,
  rate_limited_until = excluded.rate_limited_until";

    /// Stores the outcome of one vendor check. A time that is absent keeps the stored time.
    WRITE_VENDOR = "INSERT INTO vendor_checks (
    monitor_id, vendor, attempted_at, succeeded_at, partial_succeeded_at, releases_checked_at,
    advisories_checked_at, releases_stale, advisories_stale, releases_state, advisories_state,
    coverage, error_code, consecutive_failures, releases_failures, advisories_failures, updated_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
ON CONFLICT(monitor_id) DO UPDATE SET
    vendor = excluded.vendor,
    attempted_at = COALESCE(excluded.attempted_at, vendor_checks.attempted_at),
    succeeded_at = COALESCE(excluded.succeeded_at, vendor_checks.succeeded_at),
    partial_succeeded_at = COALESCE(excluded.partial_succeeded_at, vendor_checks.partial_succeeded_at),
    releases_checked_at = COALESCE(excluded.releases_checked_at, vendor_checks.releases_checked_at),
    advisories_checked_at = COALESCE(excluded.advisories_checked_at, vendor_checks.advisories_checked_at),
    releases_stale = excluded.releases_stale,
    advisories_stale = excluded.advisories_stale,
    releases_state = excluded.releases_state,
    advisories_state = excluded.advisories_state,
    coverage = excluded.coverage,
    error_code = excluded.error_code,
    consecutive_failures = excluded.consecutive_failures,
    releases_failures = excluded.releases_failures,
    advisories_failures = excluded.advisories_failures,
    updated_at = excluded.updated_at";

    /// Writes the version row for a vendor cycle. An existing row changes only when its generation
    /// is still `?12`.
    COMMIT_VERSION = "INSERT INTO observed_versions (
   monitor_id, installed_version, latest_version, latest_url, security_status,
   advisory_fingerprint, notice_fingerprint, updated_at, security_reminded_at,
   generation, commit_token
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
ON CONFLICT(monitor_id) DO UPDATE SET
   installed_version = excluded.installed_version,
   latest_version = excluded.latest_version,
   latest_url = excluded.latest_url,
   security_status = excluded.security_status,
   advisory_fingerprint = excluded.advisory_fingerprint,
   notice_fingerprint = excluded.notice_fingerprint,
   updated_at = excluded.updated_at,
   security_reminded_at = excluded.security_reminded_at,
   generation = excluded.generation,
   commit_token = excluded.commit_token
WHERE observed_versions.generation = ?12";

    /// Queues a vendor alert only when the vendor row carries this cycle's commit token.
    ENQUEUE_ALERT = "INSERT OR IGNORE INTO alert_outbox (
   id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
   state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
FROM vendor_checks WHERE monitor_id = ?4 AND generation = ?12 AND commit_token = ?13";
}
