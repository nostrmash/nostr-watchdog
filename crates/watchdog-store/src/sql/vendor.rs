//! Release and advisory feeds, vendor check outcomes and observed versions.

/// The columns of a vendor check, in the order the SQLite adapter reads them.
macro_rules! vendor_columns {
    () => {
        "SELECT monitor_id, vendor, attempted_at, succeeded_at, partial_succeeded_at, releases_checked_at,
       advisories_checked_at, releases_stale, advisories_stale, releases_state, advisories_state,
       coverage, error_code, consecutive_failures, releases_failures, advisories_failures, generation"
    };
}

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
WHERE observed_versions.generation = ?12
  AND COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) = ?13
  AND COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) = ?14";

    /// Queues a vendor alert only when the vendor row carries this cycle's commit token.
    ENQUEUE_ALERT = "INSERT OR IGNORE INTO alert_outbox (
   id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
   state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
FROM vendor_checks WHERE monitor_id = ?4 AND generation = ?12 AND commit_token = ?13";

    /// The version row for one monitor.
    READ_VERSION = "SELECT installed_version, latest_version, latest_url, security_status, advisory_fingerprint, notice_fingerprint, security_reminded_at, generation FROM observed_versions WHERE monitor_id = ?1";

    /// Stores the version row for one monitor without a generation fence.
    WRITE_VERSION = "INSERT INTO observed_versions (
    monitor_id, installed_version, latest_version, latest_url, security_status,
    advisory_fingerprint, notice_fingerprint, updated_at, security_reminded_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
ON CONFLICT(monitor_id) DO UPDATE SET
    installed_version = excluded.installed_version,
    latest_version = excluded.latest_version,
    latest_url = excluded.latest_url,
    security_status = excluded.security_status,
    advisory_fingerprint = excluded.advisory_fingerprint,
    notice_fingerprint = excluded.notice_fingerprint,
    updated_at = excluded.updated_at,
    security_reminded_at = excluded.security_reminded_at";

    /// The cached response of one release or advisory feed.
    READ_UPSTREAM = "SELECT etag, payload_json, fetched_at, rate_limited_until FROM upstream_cache WHERE source_key = ?1";

    /// The outcome of the last vendor check for one monitor.
    READ_VENDOR = concat!(vendor_columns!(), "\nFROM vendor_checks WHERE monitor_id = ?1");

    /// The outcome of the last vendor check for every monitor.
    LIST_VENDORS = concat!(vendor_columns!(), "\nFROM vendor_checks ORDER BY monitor_id");

    /// Writes the vendor row for a vendor cycle. An existing row changes only when its generation
    /// is still `?20`. When `?21` is 1 the write also requires the version row to carry generation
    /// `?22` and this cycle's commit token. D1 sets it because its batch cannot stop after the
    /// version write fails. SQLite passes 0 and rolls its transaction back instead.
    COMMIT_VENDOR = "INSERT INTO vendor_checks (
   monitor_id, vendor, attempted_at, succeeded_at, partial_succeeded_at, releases_checked_at,
   advisories_checked_at, releases_stale, advisories_stale, releases_state, advisories_state,
   coverage, error_code, consecutive_failures, releases_failures, advisories_failures, updated_at,
   generation, commit_token
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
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
   updated_at = excluded.updated_at,
   generation = excluded.generation,
   commit_token = excluded.commit_token
WHERE vendor_checks.generation = ?20
  AND (?21 = 0 OR EXISTS (
    SELECT 1 FROM observed_versions
    WHERE monitor_id = ?1 AND generation = ?22 AND commit_token = ?19
  ))
  AND COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) = ?23
  AND COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) = ?24";

    /// Removes feed responses fetched before `?1`. A row that still carries a rate limit after `?2`
    /// stays, so the limit is not forgotten.
    PRUNE_UPSTREAM = "DELETE FROM upstream_cache WHERE fetched_at < ?1 AND (rate_limited_until IS NULL OR rate_limited_until < ?2)";
}
