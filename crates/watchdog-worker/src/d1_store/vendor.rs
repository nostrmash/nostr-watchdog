//! Versions, release feeds and vendor check outcomes.

use serde_json::Value;
use watchdog_core::status::VendorView;
use watchdog_store::sql;
use watchdog_store::{CommitOutcome, StoreError, UpstreamRow, VendorCommit, VersionRow};

use super::{as_i64, as_opt_i64, as_text, number, optional_number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn installed_version(
        &self,
        monitor_id: &str,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .first(sql::monitor::INSTALLED_VERSION, &[text(monitor_id)])
            .await?
            .and_then(|row| row["observed_version"].as_str().map(str::to_string)))
    }

    pub(crate) async fn read_version(
        &self,
        monitor_id: &str,
    ) -> Result<Option<VersionRow>, StoreError> {
        Ok(self
            .first(sql::vendor::READ_VERSION, &[text(monitor_id)])
            .await?
            .map(|row| VersionRow {
                installed: row["installed_version"].as_str().map(str::to_string),
                latest: row["latest_version"].as_str().map(str::to_string),
                latest_url: row["latest_url"].as_str().map(str::to_string),
                security_status: as_text(&row["security_status"]),
                advisory_fingerprint: row["advisory_fingerprint"].as_str().map(str::to_string),
                notice_fingerprint: row["notice_fingerprint"].as_str().map(str::to_string),
                security_reminded_at: as_opt_i64(&row["security_reminded_at"]),
                generation: as_i64(&row["generation"]),
            }))
    }

    pub(crate) async fn write_version(
        &self,
        monitor_id: &str,
        row: &VersionRow,
        now: i64,
    ) -> Result<(), StoreError> {
        self.run(
            sql::vendor::WRITE_VERSION,
            &[
                text(monitor_id),
                optional_text(row.installed.as_deref()),
                optional_text(row.latest.as_deref()),
                optional_text(row.latest_url.as_deref()),
                text(&row.security_status),
                optional_text(row.advisory_fingerprint.as_deref()),
                optional_text(row.notice_fingerprint.as_deref()),
                number(now),
                optional_number(row.security_reminded_at),
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn read_upstream(&self, key: &str) -> Result<Option<UpstreamRow>, StoreError> {
        Ok(self
            .first(sql::vendor::READ_UPSTREAM, &[text(key)])
            .await?
            .map(|row| UpstreamRow {
                etag: row["etag"].as_str().map(str::to_string),
                payload_json: row["payload_json"].as_str().map(str::to_string),
                fetched_at: as_i64(&row["fetched_at"]),
                rate_limited_until: as_opt_i64(&row["rate_limited_until"]),
            }))
    }

    pub(crate) async fn write_upstream(
        &self,
        key: &str,
        row: &UpstreamRow,
    ) -> Result<(), StoreError> {
        self.run(
            sql::vendor::WRITE_UPSTREAM,
            &[
                text(key),
                optional_text(row.etag.as_deref()),
                optional_text(row.payload_json.as_deref()),
                number(row.fetched_at),
                optional_number(row.rate_limited_until),
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn read_vendor(
        &self,
        monitor_id: &str,
    ) -> Result<Option<VendorView>, StoreError> {
        Ok(self
            .first(sql::vendor::READ_VENDOR, &[text(monitor_id)])
            .await?
            .map(vendor_view))
    }

    pub(crate) async fn write_vendor(&self, row: &VendorView, now: i64) -> Result<(), StoreError> {
        self.run(
            sql::vendor::WRITE_VENDOR,
            &[
                text(&row.monitor_id),
                text(&row.vendor),
                optional_number(row.attempted_at),
                optional_number(row.succeeded_at),
                optional_number(row.partial_succeeded_at),
                optional_number(row.releases_checked_at),
                optional_number(row.advisories_checked_at),
                number(i64::from(row.releases_stale)),
                number(i64::from(row.advisories_stale)),
                text(&row.releases_state),
                text(&row.advisories_state),
                text(&row.coverage),
                optional_text(row.error_code.as_deref()),
                number(row.consecutive_failures),
                number(row.releases_failures),
                number(row.advisories_failures),
                number(now),
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn commit_vendor_cycle(
        &self,
        commit: &VendorCommit<'_>,
    ) -> Result<CommitOutcome, StoreError> {
        let VendorCommit {
            monitor_id,
            version_generation,
            version,
            vendor_generation,
            vendor,
            alerts,
            now,
            catalog,
        } = *commit;
        let token = uuid::Uuid::new_v4().to_string();
        let mut statements = Vec::new();
        let version_next = version_generation.map(|generation| generation + 1);
        if let (Some(generation), Some(version)) = (version_generation, version) {
            statements.push(self.prepare(
                sql::vendor::COMMIT_VERSION,
                &[
                    text(monitor_id),
                    optional_text(version.installed.as_deref()),
                    optional_text(version.latest.as_deref()),
                    optional_text(version.latest_url.as_deref()),
                    text(&version.security_status),
                    optional_text(version.advisory_fingerprint.as_deref()),
                    optional_text(version.notice_fingerprint.as_deref()),
                    number(now),
                    optional_number(version.security_reminded_at),
                    number(generation + 1),
                    text(&token),
                    number(generation),
                    number(catalog.generation),
                    number(catalog.revision_id),
                ],
            )?);
        }
        let vendor_index = statements.len();
        statements.push(self.prepare(
            sql::vendor::COMMIT_VENDOR,
            &[
                text(&vendor.monitor_id),
                text(&vendor.vendor),
                optional_number(vendor.attempted_at),
                optional_number(vendor.succeeded_at),
                optional_number(vendor.partial_succeeded_at),
                optional_number(vendor.releases_checked_at),
                optional_number(vendor.advisories_checked_at),
                number(i64::from(vendor.releases_stale)),
                number(i64::from(vendor.advisories_stale)),
                text(&vendor.releases_state),
                text(&vendor.advisories_state),
                text(&vendor.coverage),
                optional_text(vendor.error_code.as_deref()),
                number(vendor.consecutive_failures),
                number(vendor.releases_failures),
                number(vendor.advisories_failures),
                number(now),
                number(vendor_generation + 1),
                text(&token),
                number(vendor_generation),
                number(i64::from(version_next.is_some())),
                number(version_next.unwrap_or(0)),
                number(catalog.generation),
                number(catalog.revision_id),
            ],
        )?);
        if version_next.is_some() {
            statements.push(self.prepare(
                "INSERT INTO alert_outbox (
                    id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
                    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at
                 )
                 SELECT NULL, 'fence', ?1, 'fence', 'fence-' || ?2, 'telegram', 'info',
                        'queued', '', 0, 0, 0, 0
                 WHERE EXISTS (
                   SELECT 1 FROM observed_versions
                   WHERE monitor_id = ?1 AND commit_token = ?2 AND generation = ?3
                 )
                 AND NOT EXISTS (
                   SELECT 1 FROM vendor_checks
                   WHERE monitor_id = ?1 AND commit_token = ?2 AND generation = ?4
                 )",
                &[
                    text(monitor_id),
                    text(&token),
                    number(version_next.unwrap_or(0)),
                    number(vendor_generation + 1),
                ],
            )?);
        }
        for alert in alerts {
            statements.push(self.prepare(
                sql::vendor::ENQUEUE_ALERT,
                &[
                    text(&alert.id),
                    text(alert.alert_class.as_str()),
                    optional_text(alert.incident_id.as_deref()),
                    text(&alert.monitor_id),
                    text(&alert.project_id),
                    text(&alert.dedupe_key),
                    text(alert.destination.as_str()),
                    text(alert.severity.as_str()),
                    text(&alert.text),
                    number(now),
                    text(watchdog_core::settings::logical_notification_key(
                        &alert.dedupe_key,
                    )),
                    number(vendor_generation + 1),
                    text(&token),
                ],
            )?);
        }
        let results = match self.db.batch(statements).await {
            Ok(results) => results,
            Err(error) => {
                let message = error.to_string();
                if message.to_ascii_lowercase().contains("not null")
                    || message.to_ascii_lowercase().contains("constraint")
                {
                    return Ok(CommitOutcome { committed: false });
                }
                return Err(StoreError::Database(message));
            }
        };
        let changed = results
            .get(vendor_index)
            .and_then(|result| result.meta().ok().flatten())
            .and_then(|meta| meta.changes)
            .unwrap_or(0);
        Ok(CommitOutcome {
            committed: changed > 0,
        })
    }
}

pub(super) fn vendor_view(row: Value) -> VendorView {
    VendorView {
        monitor_id: as_text(&row["monitor_id"]),
        vendor: as_text(&row["vendor"]),
        attempted_at: as_opt_i64(&row["attempted_at"]),
        succeeded_at: as_opt_i64(&row["succeeded_at"]),
        partial_succeeded_at: as_opt_i64(&row["partial_succeeded_at"]),
        releases_checked_at: as_opt_i64(&row["releases_checked_at"]),
        advisories_checked_at: as_opt_i64(&row["advisories_checked_at"]),
        releases_stale: as_i64(&row["releases_stale"]) == 1,
        advisories_stale: as_i64(&row["advisories_stale"]) == 1,
        releases_state: as_text(&row["releases_state"]),
        advisories_state: as_text(&row["advisories_state"]),
        coverage: as_text(&row["coverage"]),
        error_code: row["error_code"].as_str().map(str::to_string),
        consecutive_failures: as_i64(&row["consecutive_failures"]),
        releases_failures: as_i64(&row["releases_failures"]),
        advisories_failures: as_i64(&row["advisories_failures"]),
        generation: as_i64(&row["generation"]),
    }
}
