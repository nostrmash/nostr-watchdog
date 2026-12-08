//! Cached NIP-17 inbox relay lists.

use watchdog_store::sql;
use watchdog_store::StoreError;

use super::{as_i64, as_text, number, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn save_relay_cache(
        &self,
        pubkey: &str,
        relays_json: &str,
        negative: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        self.run(
            sql::relay_cache::SAVE,
            &[
                text(pubkey),
                text(relays_json),
                number(fetched_at),
                number(expires_at),
                number(i64::from(negative)),
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn relay_cache(
        &self,
        pubkey: &str,
        now: i64,
    ) -> Result<Option<(String, bool)>, StoreError> {
        Ok(self
            .first(sql::relay_cache::FRESH, &[text(pubkey), number(now)])
            .await?
            .map(|row| (as_text(&row["relays_json"]), as_i64(&row["negative"]) == 1)))
    }

    pub(crate) async fn remembered_inbox(&self, pubkey: &str) -> Result<Vec<String>, StoreError> {
        let Some(row) = self
            .first(sql::relay_cache::REMEMBERED, &[text(pubkey)])
            .await?
        else {
            return Ok(Vec::new());
        };
        Ok(serde_json::from_str(&as_text(&row["relays_json"])).unwrap_or_default())
    }
}
