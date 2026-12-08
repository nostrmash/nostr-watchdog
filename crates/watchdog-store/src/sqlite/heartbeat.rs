//! Heartbeats and their replay nonces.

use rusqlite::{params, OptionalExtension};

use crate::model::{HeartbeatStored, HeartbeatWrite, StoreError};
use crate::request::HeartbeatReport;
use crate::sql;

use super::{is_constraint, SqliteStore};

impl SqliteStore {
    pub fn read_heartbeat(&self, monitor_id: &str) -> Result<Option<HeartbeatStored>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(sql::heartbeat::READ, params![monitor_id], |row| {
            Ok(HeartbeatStored {
                received_at: row.get(0)?,
                progress_token: row.get(1)?,
                progress_changed_at: row.get(2)?,
                idle: row.get::<_, i64>(3)? == 1,
                loop_at: row.get(4)?,
            })
        })
        .optional()
        .map_err(StoreError::from)
    }

    pub fn store_heartbeat(
        &self,
        report: &HeartbeatReport<'_>,
    ) -> Result<HeartbeatWrite, StoreError> {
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
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(sql::heartbeat::PRUNE_NONCES, params![now])?;
        let inserted = tx.execute(
            sql::heartbeat::INSERT_NONCE,
            params![monitor_id, nonce, nonce_expires_at],
        );
        if let Err(error) = inserted {
            tx.rollback()?;
            return if is_constraint(&error) {
                Ok(HeartbeatWrite::Replay)
            } else {
                Err(error.into())
            };
        }
        let changed = tx.execute(
            sql::heartbeat::STORE,
            params![
                monitor_id,
                project_id,
                now,
                reported_at,
                progress,
                now,
                i64::from(idle),
                loop_at,
            ],
        )?;
        tx.commit()?;
        Ok(if changed == 0 {
            HeartbeatWrite::Stale
        } else {
            HeartbeatWrite::Stored
        })
    }
}
