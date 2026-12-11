//! The published catalog revision. The document names bindings. It does not
//! hold a sender secret.

use watchdog_core::catalog::Runtime;
use watchdog_core::catalog_book::{CatalogBook, DocumentChange, StoredRevision};
use watchdog_store::StoreError;
use worker::D1Database;

use super::{as_i64, as_opt_i64, as_text, number, text, D1Store};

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

/// Stores a self-hosted document and moves the head. Sealed credentials are
/// not read. A generation mismatch stores nothing.
pub async fn publish_self_hosted(
    db: &D1Database,
    document: &str,
    expected_active: Option<u64>,
    at: i64,
) -> Result<u64, StoreError> {
    activate(
        db,
        DocumentChange::Publish { document },
        expected_active,
        at,
    )
    .await
}

/// Stores a new revision whose text is an older revision. The older row stays.
pub async fn rollback_self_hosted(
    db: &D1Database,
    revision_id: u64,
    expected_active: Option<u64>,
    at: i64,
) -> Result<u64, StoreError> {
    activate(
        db,
        DocumentChange::Rollback { revision_id },
        expected_active,
        at,
    )
    .await
}

async fn activate(
    db: &D1Database,
    change: DocumentChange<'_>,
    expected_active: Option<u64>,
    at: i64,
) -> Result<u64, StoreError> {
    let store = D1Store::new(db);
    let head = store
        .first(
            "SELECT revision_id, generation FROM catalog_head WHERE singleton = 1",
            &[],
        )
        .await?;
    let generation = head
        .as_ref()
        .map(|row| as_i64(&row["generation"]))
        .unwrap_or(0);
    let active = head
        .as_ref()
        .and_then(|row| as_opt_i64(&row["revision_id"]))
        .map(u64_id)
        .transpose()?;
    let loaded = store
        .all(
            "SELECT id, hash, author, created_at, document FROM catalog_revisions ORDER BY id",
            &[],
        )
        .await?;
    let mut revisions = Vec::with_capacity(loaded.len());
    for row in loaded {
        revisions.push(StoredRevision {
            id: u64_id(as_i64(&row["id"]))?,
            hash: as_text(&row["hash"]),
            author: as_text(&row["author"]),
            at: as_i64(&row["created_at"]),
            document: as_text(&row["document"]),
        });
    }
    let planned = CatalogBook::plan_self_hosted(
        revisions,
        active,
        change,
        expected_active,
        at,
        Runtime::Cloudflare,
    )
    .map_err(StoreError::Database)?;
    let seq_row = store
        .first(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS seq FROM catalog_audits",
            &[],
        )
        .await?;
    let seq = seq_row.as_ref().map(|row| as_i64(&row["seq"])).unwrap_or(1);
    let new_generation = generation.checked_add(1).ok_or(StoreError::Invalid)?;
    let id = i64::try_from(planned.id).map_err(|_| StoreError::Invalid)?;
    // Both publishers read the head before either batch runs, so both plan the
    // same revision id. The revision row is inserted first: catalog_head
    // references it. The head write then matches only the generation this
    // caller read. A lost race leaves the head where it was, and the delete
    // removes a revision row that the head does not name.
    let revision = store.prepare(
        "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5
         WHERE NOT EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
        &[
            number(id),
            text(&planned.document),
            text(&planned.hash),
            text(&planned.author),
            number(planned.at),
        ],
    )?;
    let head_write = if head.is_none() {
        store.prepare(
            "INSERT INTO catalog_head (singleton, revision_id, generation)
             SELECT 1, ?1, ?2
             WHERE NOT EXISTS (SELECT 1 FROM catalog_head WHERE singleton = 1)
               AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
            &[number(id), number(new_generation)],
        )?
    } else {
        store.prepare(
            "UPDATE catalog_head
             SET revision_id = ?1, generation = ?2
             WHERE singleton = 1 AND generation = ?3
               AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
            &[number(id), number(new_generation), number(generation)],
        )?
    };
    let forget = store.prepare(
        "DELETE FROM catalog_revisions
         WHERE id = ?1
           AND NOT EXISTS (
             SELECT 1 FROM catalog_head
             WHERE singleton = 1 AND revision_id = ?1 AND generation = ?2
           )",
        &[number(id), number(new_generation)],
    )?;
    let audit = store.prepare(
        "INSERT INTO catalog_audits
         (seq, operation, credential_id, previous_credential_id, revision_id, at)
         SELECT ?1, ?2, NULL, NULL, ?3, ?4
         WHERE (SELECT generation FROM catalog_head WHERE singleton = 1) = ?5
           AND (SELECT revision_id FROM catalog_head WHERE singleton = 1) = ?3
           AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?3)
           AND NOT EXISTS (SELECT 1 FROM catalog_audits WHERE seq = ?1)",
        &[
            number(seq),
            text(&planned.operation),
            number(id),
            number(planned.at),
            number(new_generation),
        ],
    )?;
    let results = db
        .batch(vec![revision, head_write, forget, audit])
        .await
        .map_err(|error| StoreError::Database(error.to_string()))?;
    let stored = results
        .get(1)
        .and_then(|result| result.meta().ok().flatten())
        .and_then(|meta| meta.changes)
        .unwrap_or(0);
    if stored != 1 {
        return Err(StoreError::Database("catalog publish conflict".into()));
    }
    Ok(planned.id)
}

fn u64_id(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Invalid)
}
