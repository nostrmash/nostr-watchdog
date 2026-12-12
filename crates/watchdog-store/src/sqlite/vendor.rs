//! Versions, release feeds and vendor check outcomes.

use rusqlite::{params, OptionalExtension};
use watchdog_core::status::VendorView;

use crate::model::{CommitOutcome, StoreError, UpstreamRow, VersionRow};
use crate::request::VendorCommit;
use crate::sql;

use super::{logical_notification_id, SqliteStore};

impl SqliteStore {
    pub fn installed_version(&self, monitor_id: &str) -> Result<Option<String>, StoreError> {
        self.lock()?
            .query_row(
                sql::monitor::INSTALLED_VERSION,
                params![monitor_id],
                |row| row.get(0),
            )
            .optional()
            .map(|value| value.flatten())
            .map_err(StoreError::from)
    }

    pub fn read_version(&self, monitor_id: &str) -> Result<Option<VersionRow>, StoreError> {
        self.lock()?
            .query_row(sql::vendor::READ_VERSION, params![monitor_id], |row| {
                Ok(VersionRow {
                    installed: row.get(0)?,
                    latest: row.get(1)?,
                    latest_url: row.get(2)?,
                    security_status: row.get(3)?,
                    advisory_fingerprint: row.get(4)?,
                    notice_fingerprint: row.get(5)?,
                    security_reminded_at: row.get(6)?,
                    generation: row.get(7)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn write_version(
        &self,
        monitor_id: &str,
        row: &VersionRow,
        now: i64,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::vendor::WRITE_VERSION,
            params![
                monitor_id,
                row.installed,
                row.latest,
                row.latest_url,
                row.security_status,
                row.advisory_fingerprint,
                row.notice_fingerprint,
                now,
                row.security_reminded_at,
            ],
        )?;
        Ok(())
    }

    pub fn read_upstream(&self, key: &str) -> Result<Option<UpstreamRow>, StoreError> {
        self.lock()?
            .query_row(sql::vendor::READ_UPSTREAM, params![key], |row| {
                Ok(UpstreamRow {
                    etag: row.get(0)?,
                    payload_json: row.get(1)?,
                    fetched_at: row.get(2)?,
                    rate_limited_until: row.get(3)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn write_upstream(&self, key: &str, row: &UpstreamRow) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::vendor::WRITE_UPSTREAM,
            params![
                key,
                row.etag,
                row.payload_json,
                row.fetched_at,
                row.rate_limited_until
            ],
        )?;
        Ok(())
    }

    pub fn read_vendor(&self, monitor_id: &str) -> Result<Option<VendorView>, StoreError> {
        self.lock()?
            .query_row(sql::vendor::READ_VENDOR, params![monitor_id], |row| {
                Ok(VendorView {
                    monitor_id: row.get(0)?,
                    vendor: row.get(1)?,
                    attempted_at: row.get(2)?,
                    succeeded_at: row.get(3)?,
                    partial_succeeded_at: row.get(4)?,
                    releases_checked_at: row.get(5)?,
                    advisories_checked_at: row.get(6)?,
                    releases_stale: row.get::<_, i64>(7)? == 1,
                    advisories_stale: row.get::<_, i64>(8)? == 1,
                    releases_state: row.get(9)?,
                    advisories_state: row.get(10)?,
                    coverage: row.get(11)?,
                    error_code: row.get(12)?,
                    consecutive_failures: row.get(13)?,
                    releases_failures: row.get(14)?,
                    advisories_failures: row.get(15)?,
                    generation: row.get(16)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn write_vendor(&self, row: &VendorView, now: i64) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::vendor::WRITE_VENDOR,
            params![
                row.monitor_id,
                row.vendor,
                row.attempted_at,
                row.succeeded_at,
                row.partial_succeeded_at,
                row.releases_checked_at,
                row.advisories_checked_at,
                i64::from(row.releases_stale),
                i64::from(row.advisories_stale),
                row.releases_state,
                row.advisories_state,
                row.coverage,
                row.error_code,
                row.consecutive_failures,
                row.releases_failures,
                row.advisories_failures,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn commit_vendor_cycle(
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
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let token = uuid::Uuid::new_v4().to_string();
        if let (Some(generation), Some(version)) = (version_generation, version) {
            let changed = tx.execute(
                sql::vendor::COMMIT_VERSION,
                params![
                    monitor_id,
                    version.installed,
                    version.latest,
                    version.latest_url,
                    version.security_status,
                    version.advisory_fingerprint,
                    version.notice_fingerprint,
                    now,
                    version.security_reminded_at,
                    generation + 1,
                    token,
                    generation,
                    catalog.generation,
                    catalog.revision_id,
                ],
            )?;
            if changed == 0 {
                tx.rollback()?;
                return Ok(CommitOutcome { committed: false });
            }
        }
        let vendor_changed = tx.execute(
            sql::vendor::COMMIT_VENDOR,
            params![
                vendor.monitor_id,
                vendor.vendor,
                vendor.attempted_at,
                vendor.succeeded_at,
                vendor.partial_succeeded_at,
                vendor.releases_checked_at,
                vendor.advisories_checked_at,
                i64::from(vendor.releases_stale),
                i64::from(vendor.advisories_stale),
                vendor.releases_state,
                vendor.advisories_state,
                vendor.coverage,
                vendor.error_code,
                vendor.consecutive_failures,
                vendor.releases_failures,
                vendor.advisories_failures,
                now,
                vendor_generation + 1,
                token,
                vendor_generation,
                // The version gate is off: this transaction has already rolled
                // back when the version write lost.
                0,
                0,
                catalog.generation,
                catalog.revision_id,
            ],
        )?;
        if vendor_changed == 0 {
            tx.rollback()?;
            return Ok(CommitOutcome { committed: false });
        }
        for alert in alerts {
            tx.execute(
                sql::vendor::ENQUEUE_ALERT,
                params![
                    alert.id,
                    alert.alert_class.as_str(),
                    alert.incident_id,
                    alert.monitor_id,
                    alert.project_id,
                    alert.dedupe_key,
                    alert.destination.as_str(),
                    alert.severity.as_str(),
                    alert.text,
                    now,
                    logical_notification_id(&alert.dedupe_key),
                    vendor_generation + 1,
                    token,
                ],
            )?;
        }
        tx.commit()?;
        Ok(CommitOutcome { committed: true })
    }
}
