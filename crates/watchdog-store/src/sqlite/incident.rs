//! Operator actions on open incidents.

use rusqlite::{params, OptionalExtension};

use crate::model::StoreError;
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn ack_incident(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        let changed = self.lock()?.execute(sql::incident::ACK, params![now, id])?;
        Ok(changed > 0)
    }

    pub fn silence_incident(&self, id: &str, until: i64, now: i64) -> Result<bool, StoreError> {
        let changed = self
            .lock()?
            .execute(sql::incident::SILENCE, params![until, now, id])?;
        Ok(changed > 0)
    }

    pub fn open_incident_control(
        &self,
        id: &str,
        silence_until: Option<i64>,
    ) -> Result<Option<(String, bool)>, StoreError> {
        self.lock()?
            .query_row(sql::incident::CONTROL, params![id, silence_until], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(StoreError::from)
    }
}
