//! Operator actions on open incidents.

use watchdog_store::sql;
use watchdog_store::StoreError;

use super::{as_i64, as_text, number, optional_number, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn ack_incident(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        Ok(self
            .run(sql::incident::ACK, &[number(now), text(id)])
            .await?
            > 0)
    }

    pub(crate) async fn silence_incident(
        &self,
        id: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .run(
                sql::incident::SILENCE,
                &[number(until), number(now), text(id)],
            )
            .await?
            > 0)
    }

    pub(crate) async fn open_incident_control(
        &self,
        id: &str,
        silence_until: Option<i64>,
    ) -> Result<Option<(String, bool)>, StoreError> {
        Ok(self
            .first(
                sql::incident::CONTROL,
                &[text(id), optional_number(silence_until)],
            )
            .await?
            .map(|row| (as_text(&row["monitor_id"]), as_i64(&row["applied"]) != 0)))
    }
}
