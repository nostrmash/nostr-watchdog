//! Cached NIP-17 inbox relay lists.

use rusqlite::{params, OptionalExtension};

use crate::model::StoreError;
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn save_relay_cache(
        &self,
        pubkey: &str,
        relays_json: &str,
        negative: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::relay_cache::SAVE,
            params![
                pubkey,
                relays_json,
                fetched_at,
                expires_at,
                i64::from(negative)
            ],
        )?;
        Ok(())
    }

    pub fn relay_cache(
        &self,
        pubkey: &str,
        now: i64,
    ) -> Result<Option<(String, bool)>, StoreError> {
        self.lock()?
            .query_row(sql::relay_cache::FRESH, params![pubkey, now], |row| {
                Ok((row.get(0)?, row.get::<_, i64>(1)? == 1))
            })
            .optional()
            .map_err(StoreError::from)
    }

    pub fn remembered_inbox(&self, pubkey: &str) -> Result<Vec<String>, StoreError> {
        let json: Option<String> = self
            .lock()?
            .query_row(sql::relay_cache::REMEMBERED, params![pubkey], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(json) = json else {
            return Ok(Vec::new());
        };
        Ok(serde_json::from_str(&json).unwrap_or_default())
    }
}
