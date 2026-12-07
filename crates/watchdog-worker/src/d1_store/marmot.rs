//! Marmot project metadata and onboarding records.

use watchdog_store::sql;
use watchdog_store::{MarmotProjectRow, StoreError};

use super::{as_opt_i64, as_text, number, optional_number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn upsert_marmot_project(
        &self,
        row: &MarmotProjectRow,
        now: i64,
    ) -> Result<(), StoreError> {
        self.run(
            sql::marmot::UPSERT_PROJECT,
            &[
                text(&row.project_id),
                optional_text(row.pubkey.as_deref()),
                optional_text(row.conversation_id.as_deref()),
                optional_text(row.group_id_hex.as_deref()),
                optional_text(row.peer_pubkey.as_deref()),
                optional_number(row.last_sync_at),
                optional_text(row.last_sync_error.as_deref()),
                optional_number(row.key_package_published_at),
                text(&row.engine_status),
                number(now),
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn marmot_project(
        &self,
        project_id: &str,
    ) -> Result<Option<MarmotProjectRow>, StoreError> {
        Ok(self
            .first(sql::marmot::READ_PROJECT, &[text(project_id)])
            .await?
            .map(|row| MarmotProjectRow {
                project_id: as_text(&row["project_id"]),
                pubkey: row["pubkey"].as_str().map(str::to_string),
                conversation_id: row["conversation_id"].as_str().map(str::to_string),
                group_id_hex: row["group_id_hex"].as_str().map(str::to_string),
                peer_pubkey: row["peer_pubkey"].as_str().map(str::to_string),
                last_sync_at: as_opt_i64(&row["last_sync_at"]),
                last_sync_error: row["last_sync_error"].as_str().map(str::to_string),
                key_package_published_at: as_opt_i64(&row["key_package_published_at"]),
                engine_status: as_text(&row["engine_status"]),
            }))
    }

    pub(crate) async fn record_onboarding(
        &self,
        project_id: &str,
        operation_id: &str,
        replace: bool,
        now: i64,
    ) -> Result<Option<watchdog_store::OnboardReceipt>, StoreError> {
        self.run(
            "INSERT INTO marmot_projects (
                project_id, engine_status, updated_at, onboard_idempotency_key, onboard_requested_at
             ) VALUES (?1, 'onboard_requested', ?2, ?3, ?2)
             ON CONFLICT(project_id) DO UPDATE SET
               onboard_idempotency_key = excluded.onboard_idempotency_key,
               onboard_requested_at = excluded.onboard_requested_at,
               engine_status = CASE
                 WHEN marmot_projects.onboard_idempotency_key = excluded.onboard_idempotency_key
                 THEN marmot_projects.engine_status ELSE 'onboard_requested' END,
               updated_at = excluded.updated_at
             WHERE marmot_projects.onboard_idempotency_key IS NULL
                OR marmot_projects.onboard_idempotency_key = excluded.onboard_idempotency_key
                OR ?4 = 1",
            &[
                text(project_id),
                number(now),
                text(operation_id),
                number(i64::from(replace)),
            ],
        )
        .await?;
        self.run(
            sql::marmot::RECORD_ONBOARD_HISTORY,
            &[
                text(project_id),
                text(operation_id),
                number(i64::from(replace)),
                number(now),
            ],
        )
        .await?;
        Ok(self
            .first(sql::marmot::ONBOARD_STATE, &[text(project_id)])
            .await?
            .map(|row| watchdog_store::OnboardReceipt {
                engine_status: as_text(&row["engine_status"]),
                idempotency_key: row["onboard_idempotency_key"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            }))
    }

    pub(crate) async fn complete_onboarding(
        &self,
        project: &str,
        operation: &str,
        account: &str,
        recipient: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let updated = self
            .run(
                "UPDATE marmot_projects SET
                    pubkey = ?3, peer_pubkey = ?4, engine_status = 'account_initialized',
                    conversation_id = CASE WHEN pubkey = ?3 AND peer_pubkey = ?4 THEN conversation_id END,
                    group_id_hex = CASE WHEN pubkey = ?3 AND peer_pubkey = ?4 THEN group_id_hex END,
                    updated_at = MAX(updated_at, ?5)
                 WHERE project_id = ?1 AND onboard_idempotency_key = ?2",
                &[text(project), text(operation), text(account), text(recipient), number(now)],
            )
            .await?;
        if updated == 0 {
            return Ok(false);
        }
        self.run(
            "UPDATE marmot_onboard_history SET engine_status = 'account_initialized'
             WHERE project_id = ?1 AND operation_id = ?2",
            &[text(project), text(operation)],
        )
        .await?;
        Ok(true)
    }

    pub(crate) async fn record_marmot_sync(
        &self,
        project: &str,
        sender: &str,
        recipient: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.run(
            "UPDATE marmot_projects SET last_sync_at = MAX(COALESCE(last_sync_at, 0), ?4),
               last_sync_error = NULL, updated_at = MAX(updated_at, ?4)
             WHERE project_id = ?1 AND pubkey = ?2 AND peer_pubkey = ?3",
            &[text(project), text(sender), text(recipient), number(now)],
        )
        .await?;
        Ok(())
    }
}
