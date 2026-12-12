//! Job leases and run records.

use watchdog_store::sql;
use watchdog_store::StoreError;

use super::{as_opt_i64, number, optional_number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn acquire_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let changed = self
            .run(
                sql::lease::ACQUIRE,
                &[text(name), text(owner), number(until), number(now)],
            )
            .await?;
        Ok(changed > 0)
    }

    pub(crate) async fn release_lease(
        &self,
        name: &str,
        owner: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.run(sql::lease::RELEASE, &[number(now), text(name), text(owner)])
            .await?;
        Ok(())
    }

    pub(crate) async fn renew_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .run(
                sql::lease::RENEW,
                &[number(until), text(name), text(owner), number(now)],
            )
            .await?
            > 0)
    }

    pub(crate) async fn mark_run(
        &self,
        name: &str,
        owner: &str,
        started_at: Option<i64>,
        finished_at: Option<i64>,
        error: Option<&str>,
        success_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        let changed = self
            .run(
                sql::lease::MARK_RUN,
                &[
                    text(name),
                    optional_number(started_at),
                    optional_number(finished_at),
                    optional_text(error),
                    optional_number(success_at),
                    text(owner),
                ],
            )
            .await?;
        Ok(changed > 0)
    }

    pub(crate) async fn last_check_success(&self) -> Result<Option<i64>, StoreError> {
        Ok(self
            .first(sql::status::CHECK_SUCCESS, &[])
            .await?
            .and_then(|row| as_opt_i64(&row["last_success_at"])))
    }
}
