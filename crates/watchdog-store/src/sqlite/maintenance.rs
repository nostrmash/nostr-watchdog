//! Maintenance windows.

use rusqlite::params;

use crate::model::{MaintenanceWindow, StoreError};
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn create_maintenance(
        &self,
        window: &MaintenanceWindow,
        limit: i64,
    ) -> Result<bool, StoreError> {
        let changed = self.lock()?.execute(
            sql::maintenance::CREATE,
            params![
                window.id,
                window.monitor_id,
                window.starts_at,
                window.ends_at,
                window.note,
                window.created_at,
                limit,
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn list_maintenance(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<MaintenanceWindow>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::maintenance::LIST)?;
        let rows = stmt.query_map(params![now, limit], |row| {
            Ok(MaintenanceWindow {
                id: row.get(0)?,
                monitor_id: row.get(1)?,
                starts_at: row.get(2)?,
                ends_at: row.get(3)?,
                note: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn end_maintenance(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        let changed = self
            .lock()?
            .execute(sql::maintenance::END, params![now, id])?;
        Ok(changed > 0)
    }

    pub fn monitors_in_maintenance(&self, now: i64) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::maintenance::ACTIVE)?;
        let rows = stmt.query_map(params![now], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}
