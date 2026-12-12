//! The published catalog revision. The document names bindings. It does not
//! hold a sender secret.

use watchdog_core::catalog::Runtime;
use watchdog_core::catalog_book::{
    AuditRow, CatalogBook, CatalogSnapshot as BookSnapshot, CredentialRecord, DocumentChange,
    PlannedRevision, StoredRevision,
};
use watchdog_store::{open_secret, seal_secret, CatalogFence, StoreError};
use worker::D1Database;

use super::{as_i64, as_opt_i64, as_text, number, text, D1Store};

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
    let prepared = prepare(db, change, expected_active, at).await?;
    commit_plan(db, &prepared).await
}

/// One catalog read and the revision it planned. The batch re-checks the head
/// instead of trusting this value across an await.
struct PreparedPublish {
    planned: PlannedRevision,
    new_generation: i64,
    expected_generation: i64,
    expected_revision: Option<i64>,
    head_present: bool,
    seq: i64,
}

/// Inserts the revision only while the head is still the one that was read,
/// then advances that head. A stale caller writes no row and deletes nothing.
async fn commit_plan(db: &D1Database, plan: &PreparedPublish) -> Result<u64, StoreError> {
    let store = D1Store::new(db);
    let id = i64::try_from(plan.planned.id).map_err(|_| StoreError::Invalid)?;
    let expected_revision = plan.expected_revision.unwrap_or(0);
    let revision = store.prepare(
        "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5
         WHERE COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) = ?6
           AND COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) = ?7
           AND NOT EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
        &[
            number(id),
            text(&plan.planned.document),
            text(&plan.planned.hash),
            text(&plan.planned.author),
            number(plan.planned.at),
            number(plan.expected_generation),
            number(expected_revision),
        ],
    )?;
    // The revision row exists before the head names it. Foreign keys stay on.
    // changes() is the revision insert: a lost race changed zero rows, so the
    // head statement matches nothing and the historical revision stays.
    let head_write = if plan.head_present {
        store.prepare(
            "UPDATE catalog_head
             SET revision_id = ?1, generation = ?2
             WHERE changes() = 1
               AND singleton = 1
               AND generation = ?3
               AND COALESCE(revision_id, 0) = ?4
               AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
            &[
                number(id),
                number(plan.new_generation),
                number(plan.expected_generation),
                number(expected_revision),
            ],
        )?
    } else {
        store.prepare(
            "INSERT INTO catalog_head (singleton, revision_id, generation)
             SELECT 1, ?1, ?2
             WHERE changes() = 1
               AND NOT EXISTS (SELECT 1 FROM catalog_head WHERE singleton = 1)
               AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
            &[number(id), number(plan.new_generation)],
        )?
    };
    let audit = store.prepare(
        "INSERT INTO catalog_audits
         (seq, operation, credential_id, previous_credential_id, revision_id, at)
         SELECT ?1, ?2, NULL, NULL, ?3, ?4
         WHERE changes() = 1
           AND (SELECT generation FROM catalog_head WHERE singleton = 1) = ?5
           AND (SELECT revision_id FROM catalog_head WHERE singleton = 1) = ?3
           AND EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?3)
           AND NOT EXISTS (SELECT 1 FROM catalog_audits WHERE seq = ?1)",
        &[
            number(plan.seq),
            text(&plan.planned.operation),
            number(id),
            number(plan.planned.at),
            number(plan.new_generation),
        ],
    )?;
    let results = db
        .batch(vec![revision, head_write, audit])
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
    Ok(plan.planned.id)
}

/// The head and its document from one statement. `document` is absent when
/// nothing is published. A head that names a missing row is an error.
pub async fn catalog_snapshot(db: &D1Database) -> Result<CatalogSnapshot, StoreError> {
    let store = D1Store::new(db);
    let row = store
        .first(
            "SELECT COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) AS generation,
                    COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) AS revision_id,
                    (SELECT document FROM catalog_revisions WHERE id = (
                        SELECT revision_id FROM catalog_head WHERE singleton = 1
                    )) AS document",
            &[],
        )
        .await?;
    let Some(row) = row else {
        return Ok(CatalogSnapshot {
            fence: CatalogFence::NONE,
            document: None,
        });
    };
    let fence = CatalogFence {
        generation: as_i64(&row["generation"]),
        revision_id: as_i64(&row["revision_id"]),
    };
    let document = match &row["document"] {
        serde_json::Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    };
    if fence.revision_id != 0 && document.is_none() {
        return Err(StoreError::Database(
            "catalog head names a missing revision".into(),
        ));
    }
    Ok(CatalogSnapshot { fence, document })
}

/// Generation, revision, and document captured together.
pub struct CatalogSnapshot {
    pub fence: CatalogFence,
    pub document: Option<String>,
}

/// What a stale publisher leaves behind. Successful documents stay. The stale
/// document and the stale rollback document do not.
pub struct StalePublishDrill {
    pub stale_conflict: bool,
    pub rollback_conflict: bool,
    pub unexpected_conflict: bool,
    pub documents: Vec<String>,
    pub head_document: String,
    pub head_generation: i64,
    pub audit_revisions: Vec<i64>,
}

fn sample_catalog(url_var: &str) -> String {
    format!(
        r#"{{"version":1,"projects":[{{"id":"orders","name":"Orders","senderSecret":"ORDERS_BOT_NSEC"}}],"monitors":[{{"id":"orders-api","project":"orders","name":"Orders API","kind":"http","enableVar":"ORDERS_ENABLED","severity":"critical","http":{{"urlVar":"{url_var}","path":"/ready"}}}}]}}"#
    )
}

/// Publishes two revisions after a caller has already planned the next id,
/// then runs that stale plan. Also runs a stale rollback after one more
/// publish. Neither stale batch may remove or replace a stored revision.
pub async fn stale_publisher_drill(
    db: &D1Database,
    at: i64,
) -> Result<StalePublishDrill, StoreError> {
    let base_doc = sample_catalog("RACE_BASE_URL");
    let stale_doc = sample_catalog("RACE_STALE_URL");
    let second_doc = sample_catalog("RACE_SECOND_URL");
    let third_doc = sample_catalog("RACE_THIRD_URL");
    let later_doc = sample_catalog("RACE_LATER_URL");
    let snapshot = catalog_snapshot(db).await?;
    let expected = (snapshot.fence.revision_id > 0).then_some(snapshot.fence.revision_id as u64);
    let base = publish_self_hosted(db, &base_doc, expected, at).await?;
    let stale = prepare(
        db,
        DocumentChange::Publish {
            document: &stale_doc,
        },
        Some(base),
        at + 1,
    )
    .await?;
    let second = publish_self_hosted(db, &second_doc, Some(base), at + 2).await?;
    let third = publish_self_hosted(db, &third_doc, Some(second), at + 3).await?;
    let stale_result = commit_plan(db, &stale).await;
    let rollback = prepare(
        db,
        DocumentChange::Rollback { revision_id: base },
        Some(third),
        at + 4,
    )
    .await?;
    let _later = publish_self_hosted(db, &later_doc, Some(third), at + 5).await?;
    let rollback_result = commit_plan(db, &rollback).await;
    let mut unexpected = stale;
    unexpected.expected_generation = -1;
    let unexpected_result = commit_plan(db, &unexpected).await;
    let store = D1Store::new(db);
    let loaded = store
        .all("SELECT document FROM catalog_revisions ORDER BY id", &[])
        .await?;
    let documents = loaded
        .into_iter()
        .map(|row| as_text(&row["document"]))
        .collect::<Vec<_>>();
    let head = catalog_snapshot(db).await?;
    let audits = store
        .all("SELECT revision_id FROM catalog_audits ORDER BY seq", &[])
        .await?;
    Ok(StalePublishDrill {
        stale_conflict: stale_result
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().contains("conflict")),
        rollback_conflict: rollback_result
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().contains("conflict")),
        unexpected_conflict: unexpected_result
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().contains("conflict")),
        documents,
        head_document: head.document.unwrap_or_default(),
        head_generation: head.fence.generation,
        audit_revisions: audits
            .into_iter()
            .map(|row| as_i64(&row["revision_id"]))
            .collect(),
    })
}

/// A catalog book plus the generation a later commit must still observe.
pub struct LoadedBook {
    pub book: CatalogBook,
    pub generation: i64,
    pub head_present: bool,
}

/// Opens sealed credentials with `key`. A missing seal is the caller's concern.
pub async fn load_book(db: &D1Database, key: &[u8; 32]) -> Result<LoadedBook, StoreError> {
    let store = D1Store::new(db);
    let head = catalog_snapshot(db).await?;
    let revision_rows = store
        .all(
            "SELECT id, hash, author, created_at, document FROM catalog_revisions ORDER BY id",
            &[],
        )
        .await?;
    let credential_rows = store
        .all(
            "SELECT id, project_id, nonce, ciphertext, usable FROM catalog_credentials ORDER BY id",
            &[],
        )
        .await?;
    let audit_rows = store
        .all(
            "SELECT operation, credential_id, previous_credential_id, revision_id, at
             FROM catalog_audits ORDER BY seq",
            &[],
        )
        .await?;
    let mut revisions = Vec::new();
    for row in revision_rows {
        revisions.push(StoredRevision {
            id: u64::try_from(as_i64(&row["id"])).map_err(|_| StoreError::Invalid)?,
            hash: as_text(&row["hash"]),
            author: as_text(&row["author"]),
            at: as_i64(&row["created_at"]),
            document: as_text(&row["document"]),
        });
    }
    let mut credentials = Vec::new();
    for row in credential_rows {
        let id = as_text(&row["id"]);
        let usable = as_i64(&row["usable"]) == 1;
        let nonce = decode_stored(&row["nonce"])?;
        let ciphertext = decode_stored(&row["ciphertext"])?;
        let secret = match (usable, nonce.as_deref(), ciphertext.as_deref()) {
            (false, _, _) => String::new(),
            (true, Some(nonce), Some(ciphertext)) => open_secret(key, &id, nonce, ciphertext)?,
            _ => return Err(StoreError::Invalid),
        };
        credentials.push(CredentialRecord {
            id,
            project_id: as_text(&row["project_id"]),
            secret,
            usable,
        });
    }
    let mut audits = Vec::new();
    for row in audit_rows {
        audits.push(AuditRow {
            operation: as_text(&row["operation"]),
            credential_id: optional_string(&row["credential_id"]),
            previous_credential_id: optional_string(&row["previous_credential_id"]),
            revision_id: match &row["revision_id"] {
                serde_json::Value::Null => None,
                value => Some(u64::try_from(as_i64(value)).map_err(|_| StoreError::Invalid)?),
            },
            at: as_i64(&row["at"]),
        });
    }
    let active = (head.fence.revision_id > 0)
        .then_some(u64::try_from(head.fence.revision_id).map_err(|_| StoreError::Invalid)?);
    let book = CatalogBook::restore(BookSnapshot {
        revisions,
        active,
        credentials,
        audits,
    })
    .map_err(StoreError::Database)?;
    Ok(LoadedBook {
        book,
        generation: head.fence.generation,
        head_present: head.fence.generation != 0 || head.fence.revision_id != 0,
    })
}

/// Writes the book in one batch. The head generation must still be the one
/// `load_book` observed. Credential plaintext is sealed before the batch.
pub async fn commit_book(
    db: &D1Database,
    key: &[u8; 32],
    loaded: &LoadedBook,
) -> Result<(), StoreError> {
    let snapshot = loaded.book.snapshot();
    let store = D1Store::new(db);
    let next = loaded
        .generation
        .checked_add(1)
        .ok_or(StoreError::Invalid)?;
    let revision = snapshot
        .active
        .map(|id| i64::try_from(id).map_err(|_| StoreError::Invalid))
        .transpose()?;
    let mut statements = Vec::new();
    if loaded.head_present {
        statements.push(store.prepare(
            "UPDATE catalog_head SET revision_id = ?1, generation = ?2
             WHERE singleton = 1 AND generation = ?3",
            &[
                optional_number(revision),
                number(next),
                number(loaded.generation),
            ],
        )?);
    } else {
        statements.push(store.prepare(
            "INSERT INTO catalog_head (singleton, revision_id, generation)
             SELECT 1, ?1, ?2
             WHERE NOT EXISTS (SELECT 1 FROM catalog_head WHERE singleton = 1)",
            &[optional_number(revision), number(next)],
        )?);
    }
    for row in &snapshot.revisions {
        let id = i64::try_from(row.id).map_err(|_| StoreError::Invalid)?;
        statements.push(store.prepare(
            "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5
             WHERE (SELECT generation FROM catalog_head WHERE singleton = 1) = ?6
               AND NOT EXISTS (SELECT 1 FROM catalog_revisions WHERE id = ?1)",
            &[
                number(id),
                text(&row.document),
                text(&row.hash),
                text(&row.author),
                number(row.at),
                number(next),
            ],
        )?);
    }
    for row in &snapshot.credentials {
        let (nonce, ciphertext) = if row.secret.is_empty() {
            (String::new(), String::new())
        } else {
            let (nonce, ciphertext) = seal_secret(key, &row.id, &row.secret)?;
            (encode_hex(&nonce), encode_hex(&ciphertext))
        };
        statements.push(store.prepare(
            "INSERT INTO catalog_credentials (id, project_id, nonce, ciphertext, usable)
             SELECT ?1, ?2, ?3, ?4, ?5
             WHERE (SELECT generation FROM catalog_head WHERE singleton = 1) = ?6
               AND NOT EXISTS (SELECT 1 FROM catalog_credentials WHERE id = ?1)",
            &[
                text(&row.id),
                text(&row.project_id),
                if nonce.is_empty() {
                    wasm_bindgen::JsValue::NULL
                } else {
                    text(&nonce)
                },
                if ciphertext.is_empty() {
                    wasm_bindgen::JsValue::NULL
                } else {
                    text(&ciphertext)
                },
                number(i64::from(row.usable)),
                number(next),
            ],
        )?);
        statements.push(store.prepare(
            "UPDATE catalog_credentials
             SET project_id = ?2, nonce = ?3, ciphertext = ?4, usable = ?5
             WHERE id = ?1
               AND (SELECT generation FROM catalog_head WHERE singleton = 1) = ?6",
            &[
                text(&row.id),
                text(&row.project_id),
                if nonce.is_empty() {
                    wasm_bindgen::JsValue::NULL
                } else {
                    text(&nonce)
                },
                if ciphertext.is_empty() {
                    wasm_bindgen::JsValue::NULL
                } else {
                    text(&ciphertext)
                },
                number(i64::from(row.usable)),
                number(next),
            ],
        )?);
    }
    for (index, row) in snapshot.audits.iter().enumerate() {
        let seq = i64::try_from(index + 1).map_err(|_| StoreError::Invalid)?;
        statements.push(store.prepare(
            "INSERT INTO catalog_audits
             (seq, operation, credential_id, previous_credential_id, revision_id, at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6
             WHERE (SELECT generation FROM catalog_head WHERE singleton = 1) = ?7
               AND NOT EXISTS (SELECT 1 FROM catalog_audits WHERE seq = ?1)",
            &[
                number(seq),
                text(&row.operation),
                optional_text(row.credential_id.as_deref()),
                optional_text(row.previous_credential_id.as_deref()),
                match row.revision_id {
                    Some(id) => number(i64::try_from(id).map_err(|_| StoreError::Invalid)?),
                    None => wasm_bindgen::JsValue::NULL,
                },
                number(row.at),
                number(next),
            ],
        )?);
    }
    let results = db
        .batch(statements)
        .await
        .map_err(|error| StoreError::Database(error.to_string()))?;
    let stored = results
        .first()
        .and_then(|result| result.meta().ok().flatten())
        .and_then(|meta| meta.changes)
        .unwrap_or(0);
    if stored != 1 {
        return Err(StoreError::Database("catalog commit conflict".into()));
    }
    Ok(())
}

fn optional_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn optional_text(value: Option<&str>) -> wasm_bindgen::JsValue {
    value
        .filter(|text| !text.is_empty())
        .map(text)
        .unwrap_or(wasm_bindgen::JsValue::NULL)
}

fn optional_number(value: Option<i64>) -> wasm_bindgen::JsValue {
    value.map(number).unwrap_or(wasm_bindgen::JsValue::NULL)
}

fn decode_stored(value: &serde_json::Value) -> Result<Option<Vec<u8>>, StoreError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(text) if text.is_empty() => Ok(None),
        serde_json::Value::String(text) => {
            decode_hex(text).map(Some).map_err(|_| StoreError::Invalid)
        }
        serde_json::Value::Array(items) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                let byte = item.as_u64().ok_or(StoreError::Invalid)?;
                if byte > 255 {
                    return Err(StoreError::Invalid);
                }
                bytes.push(byte as u8);
            }
            if bytes.is_empty() {
                Ok(None)
            } else {
                Ok(Some(bytes))
            }
        }
        _ => Err(StoreError::Invalid),
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        out.push(u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| ())?);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

async fn prepare(
    db: &D1Database,
    change: DocumentChange<'_>,
    expected_active: Option<u64>,
    at: i64,
) -> Result<PreparedPublish, StoreError> {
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
    Ok(PreparedPublish {
        planned,
        new_generation,
        expected_generation: generation,
        expected_revision: active
            .map(|id| i64::try_from(id).map_err(|_| StoreError::Invalid))
            .transpose()?,
        head_present: head.is_some(),
        seq,
    })
}

fn u64_id(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Invalid)
}
