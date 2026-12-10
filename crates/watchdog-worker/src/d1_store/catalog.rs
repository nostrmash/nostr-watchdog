//! The published catalog revision. The document names bindings. It does not
//! hold a sender secret.

use watchdog_store::StoreError;
use worker::D1Database;

use super::{as_opt_i64, as_text, number, D1Store};

/// The document `catalog_head` points at. `Ok(None)` means nothing is published.
/// A head that names a missing row is an error, so the caller does not fall
/// through to the environment catalog.
pub async fn published_catalog(db: &D1Database) -> Result<Option<(i64, String)>, StoreError> {
    let store = D1Store::new(db);
    let head = store
        .first(
            "SELECT revision_id FROM catalog_head WHERE singleton = 1",
            &[],
        )
        .await?;
    let Some(head) = head else {
        return Ok(None);
    };
    let Some(revision_id) = as_opt_i64(&head["revision_id"]) else {
        return Ok(None);
    };
    let row = store
        .first(
            "SELECT document FROM catalog_revisions WHERE id = ?1",
            &[number(revision_id)],
        )
        .await?;
    let Some(row) = row else {
        return Err(StoreError::Database(
            "catalog head names a missing revision".into(),
        ));
    };
    Ok(Some((revision_id, as_text(&row["document"]))))
}
