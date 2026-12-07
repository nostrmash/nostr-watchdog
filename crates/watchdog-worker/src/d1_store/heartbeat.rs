//! Heartbeats and their replay nonces.

use watchdog_store::sql;
use watchdog_store::{HeartbeatReport, HeartbeatStored, StoreError};

use super::{as_i64, as_opt_i64, number, optional_number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn read_heartbeat(
        &self,
        monitor_id: &str,
    ) -> Result<Option<HeartbeatStored>, StoreError> {
        let Some(row) = self
            .first(sql::heartbeat::READ, &[text(monitor_id)])
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(HeartbeatStored {
            received_at: as_i64(&row["received_at"]),
            progress_token: row["progress_token"].as_str().map(str::to_string),
            progress_changed_at: as_i64(&row["progress_changed_at"]),
            idle: as_i64(&row["idle"]) == 1,
            loop_at: as_opt_i64(&row["loop_at"]),
        }))
    }

    pub(crate) async fn store_heartbeat(
        &self,
        report: &HeartbeatReport<'_>,
    ) -> Result<watchdog_store::HeartbeatWrite, StoreError> {
        let HeartbeatReport {
            monitor_id,
            project_id,
            now,
            reported_at,
            nonce,
            nonce_expires_at,
            progress,
            idle,
            loop_at,
        } = *report;
        let statements = vec![
            self.prepare(sql::heartbeat::PRUNE_NONCES, &[number(now)])?,
            self.prepare(
                sql::heartbeat::INSERT_NONCE,
                &[text(monitor_id), text(nonce), number(nonce_expires_at)],
            )?,
            self.prepare(
                sql::heartbeat::STORE,
                &[
                    text(monitor_id),
                    text(project_id),
                    number(now),
                    number(reported_at),
                    optional_text(progress),
                    number(now),
                    number(i64::from(idle)),
                    optional_number(loop_at),
                ],
            )?,
        ];
        match self.db.batch(statements).await {
            Ok(results) => {
                let changed = results
                    .get(2)
                    .and_then(|result| result.meta().ok().flatten())
                    .and_then(|meta| meta.changes)
                    .unwrap_or(0);
                Ok(if changed == 0 {
                    watchdog_store::HeartbeatWrite::Stale
                } else {
                    watchdog_store::HeartbeatWrite::Stored
                })
            }
            Err(error) => {
                let text = error.to_string();
                if text.to_ascii_lowercase().contains("unique") {
                    Ok(watchdog_store::HeartbeatWrite::Replay)
                } else {
                    Err(StoreError::Database(text))
                }
            }
        }
    }
}
