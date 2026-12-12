//! Job leases and run records.

use rusqlite::params;

use crate::model::StoreError;
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn acquire_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let changed = conn.execute(sql::lease::ACQUIRE, params![name, owner, until, now])?;
        Ok(changed > 0)
    }

    pub fn release_lease(&self, name: &str, owner: &str, now: i64) -> Result<(), StoreError> {
        self.lock()?
            .execute(sql::lease::RELEASE, params![now, name, owner])?;
        Ok(())
    }

    pub fn renew_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let changed = self
            .lock()?
            .execute(sql::lease::RENEW, params![until, name, owner, now])?;
        Ok(changed > 0)
    }

    pub fn mark_run(
        &self,
        name: &str,
        owner: &str,
        started_at: Option<i64>,
        finished_at: Option<i64>,
        error: Option<&str>,
        success_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        let changed = self.lock()?.execute(
            sql::lease::MARK_RUN,
            params![name, started_at, finished_at, error, success_at, owner],
        )?;
        Ok(changed > 0)
    }
}
