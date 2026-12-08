//! Maintenance windows.

use watchdog_store::sql;
use watchdog_store::{MaintenanceWindow, StoreError};

use super::{as_i64, as_text, number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn create_maintenance(
        &self,
        window: &MaintenanceWindow,
        limit: i64,
    ) -> Result<bool, StoreError> {
        let changed = self
            .run(
                sql::maintenance::CREATE,
                &[
                    text(&window.id),
                    text(&window.monitor_id),
                    number(window.starts_at),
                    number(window.ends_at),
                    optional_text(window.note.as_deref()),
                    number(window.created_at),
                    number(limit),
                ],
            )
            .await?;
        Ok(changed > 0)
    }

    pub(crate) async fn list_maintenance(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<MaintenanceWindow>, StoreError> {
        let rows = self
            .all(sql::maintenance::LIST, &[number(now), number(limit)])
            .await?;
        Ok(rows
            .iter()
            .map(|row| MaintenanceWindow {
                id: as_text(&row["id"]),
                monitor_id: as_text(&row["monitor_id"]),
                starts_at: as_i64(&row["starts_at"]),
                ends_at: as_i64(&row["ends_at"]),
                note: row["note"].as_str().map(str::to_string),
                created_at: as_i64(&row["created_at"]),
            })
            .collect())
    }

    pub(crate) async fn end_maintenance(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        let changed = self
            .run(sql::maintenance::END, &[number(now), text(id)])
            .await?;
        Ok(changed > 0)
    }

    pub(crate) async fn monitors_in_maintenance(
        &self,
        now: i64,
    ) -> Result<Vec<String>, StoreError> {
        let rows = self.all(sql::maintenance::ACTIVE, &[number(now)]).await?;
        Ok(rows.iter().map(|row| as_text(&row["monitor_id"])).collect())
    }
}
