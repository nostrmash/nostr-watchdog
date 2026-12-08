//! Marmot project metadata and onboarding records.

use rusqlite::{params, OptionalExtension};

use crate::model::{MarmotProjectRow, OnboardReceipt, StoreError};
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn upsert_marmot_project(
        &self,
        row: &MarmotProjectRow,
        now: i64,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::marmot::UPSERT_PROJECT,
            params![
                row.project_id,
                row.pubkey,
                row.conversation_id,
                row.group_id_hex,
                row.peer_pubkey,
                row.last_sync_at,
                row.last_sync_error,
                row.key_package_published_at,
                row.engine_status,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn marmot_project(&self, project_id: &str) -> Result<Option<MarmotProjectRow>, StoreError> {
        self.lock()?
            .query_row(sql::marmot::READ_PROJECT, params![project_id], |row| {
                Ok(MarmotProjectRow {
                    project_id: row.get(0)?,
                    pubkey: row.get(1)?,
                    conversation_id: row.get(2)?,
                    group_id_hex: row.get(3)?,
                    peer_pubkey: row.get(4)?,
                    last_sync_at: row.get(5)?,
                    last_sync_error: row.get(6)?,
                    key_package_published_at: row.get(7)?,
                    engine_status: row.get(8)?,
                })
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn complete_marmot_onboarding(
        &self,
        project: &str,
        operation: &str,
        account: &str,
        recipient: &str,
        group: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE marmot_projects SET engine_status = 'mdk_helper', pubkey = ?3, peer_pubkey = ?4,
             group_id_hex = ?5, conversation_id = ?5, updated_at = MAX(updated_at, ?6)
             WHERE project_id = ?1 AND onboard_idempotency_key = ?2",
            params![project, operation, account, recipient, group, now],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "UPDATE marmot_onboard_history SET engine_status = 'mdk_helper'
             WHERE project_id = ?1 AND operation_id = ?2",
            params![project, operation],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Records a committed migration. The row must belong to this sender and
    /// recipient and must not name some other conversation. A row with no
    /// conversation recorded, which is its state after every delivery, is
    /// updated too.
    pub fn switch_marmot_conversation(
        &self,
        project: &str,
        account: &str,
        recipient: &str,
        source: &str,
        target: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let changed = self.lock()?.execute(
            "UPDATE marmot_projects SET group_id_hex = ?5, conversation_id = ?5, updated_at = MAX(updated_at, ?6)
             WHERE project_id = ?1 AND pubkey = ?2 AND peer_pubkey = ?3
               AND (group_id_hex IS NULL OR group_id_hex IN (?4, ?5))",
            params![project, account, recipient, source, target, now],
        )?;
        Ok(changed != 0)
    }

    pub fn record_onboarding(
        &self,
        project_id: &str,
        operation_id: &str,
        replace: bool,
        now: i64,
    ) -> Result<Option<OnboardReceipt>, StoreError> {
        self.lock()?.execute(
            "INSERT INTO marmot_projects (
                project_id, engine_status, updated_at, onboard_idempotency_key, onboard_requested_at
             ) VALUES (?1, 'onboard_requested', ?2, ?3, ?2)
             ON CONFLICT(project_id) DO UPDATE SET
               onboard_idempotency_key = excluded.onboard_idempotency_key,
               onboard_requested_at = excluded.onboard_requested_at,
               engine_status = 'onboard_requested',
               updated_at = excluded.updated_at
             WHERE marmot_projects.onboard_idempotency_key IS NULL
                OR marmot_projects.onboard_idempotency_key = excluded.onboard_idempotency_key
                OR ?4 = 1",
            params![project_id, now, operation_id, i64::from(replace)],
        )?;
        self.lock()?.execute(
            sql::marmot::RECORD_ONBOARD_HISTORY,
            params![project_id, operation_id, i64::from(replace), now],
        )?;
        self.lock()?
            .query_row(sql::marmot::ONBOARD_STATE, params![project_id], |row| {
                Ok(OnboardReceipt {
                    engine_status: row.get(0)?,
                    idempotency_key: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                })
            })
            .optional()
            .map_err(StoreError::from)
    }
}
