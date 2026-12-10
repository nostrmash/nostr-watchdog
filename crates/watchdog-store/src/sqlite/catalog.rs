//! Persisted catalog revisions and encrypted sender credentials.
//!
//! The policy lives in [`CatalogBook`](watchdog_core::catalog_book::CatalogBook).
//! This module writes that book's snapshot. Two commits that started from the
//! same generation cannot both succeed. A credential secret is sealed with
//! ChaCha20-Poly1305 under the caller-supplied key and is not written as text.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use watchdog_core::catalog::{CatalogTrust, Runtime};
use watchdog_core::catalog_book::AuditRow;
use watchdog_core::catalog_book::{CatalogBook, CatalogSnapshot, CredentialRecord, StoredRevision};

use super::SqliteStore;
use crate::model::StoreError;

pub struct CatalogSession {
    pub book: CatalogBook,
    generation: i64,
}

impl SqliteStore {
    /// The document named by `catalog_head`, when a revision has been published.
    /// An empty head is `Ok(None)`. A head that names a missing revision is an
    /// error, so startup does not fall through to another catalog.
    pub fn active_catalog_document(&self) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        let revision_id: Option<i64> = conn
            .query_row(
                "SELECT revision_id FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(revision_id) = revision_id else {
            return Ok(None);
        };
        let document: Option<String> = conn
            .query_row(
                "SELECT document FROM catalog_revisions WHERE id = ?1",
                params![revision_id],
                |row| row.get(0),
            )
            .optional()?;
        document
            .map(Some)
            .ok_or_else(|| StoreError::Database("catalog head names a missing revision".into()))
    }

    pub fn open_catalog(&self, key: &[u8; 32]) -> Result<CatalogSession, StoreError> {
        let conn = self.lock()?;
        let generation = conn
            .query_row(
                "SELECT generation FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        let active = conn
            .query_row(
                "SELECT revision_id FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten()
            .map(u64_from_i64)
            .transpose()?;
        let mut revisions = Vec::new();
        {
            let mut statement = conn.prepare(
                "SELECT id, hash, author, created_at, document FROM catalog_revisions ORDER BY id",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (id, hash, author, at, document) = row?;
                revisions.push(StoredRevision {
                    id: u64_from_i64(id)?,
                    hash,
                    author,
                    at,
                    document,
                });
            }
        }
        let mut credentials = Vec::new();
        {
            let mut statement = conn.prepare(
                "SELECT id, project_id, nonce, ciphertext, usable FROM catalog_credentials ORDER BY id",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows {
                let (id, project_id, nonce, ciphertext, usable) = row?;
                let secret = match (usable, nonce, ciphertext) {
                    (0, None, None) => String::new(),
                    (1, Some(nonce), Some(ciphertext)) => {
                        open_secret(key, &id, &nonce, &ciphertext)?
                    }
                    _ => return Err(StoreError::Invalid),
                };
                credentials.push(CredentialRecord {
                    id,
                    project_id,
                    secret,
                    usable: usable == 1,
                });
            }
        }
        let mut audits = Vec::new();
        {
            let mut statement = conn.prepare(
                "SELECT operation, credential_id, previous_credential_id, revision_id, at
                 FROM catalog_audits ORDER BY seq",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows {
                let (operation, credential_id, previous_credential_id, revision_id, at) = row?;
                audits.push(AuditRow {
                    operation,
                    credential_id,
                    previous_credential_id,
                    revision_id: revision_id.map(u64_from_i64).transpose()?,
                    at,
                });
            }
        }
        let book = CatalogBook::restore(CatalogSnapshot {
            revisions,
            active,
            credentials,
            audits,
        })
        .map_err(StoreError::Database)?;
        Ok(CatalogSession { book, generation })
    }

    pub fn commit_catalog(
        &self,
        key: &[u8; 32],
        session: &CatalogSession,
    ) -> Result<(), StoreError> {
        let snapshot = session.book.snapshot();
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                "SELECT generation FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        if current != session.generation {
            return Err(StoreError::Database("catalog commit conflict".into()));
        }
        for row in &snapshot.revisions {
            let existing: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT document, hash, author FROM catalog_revisions WHERE id = ?1",
                    params![i64_from_u64(row.id)?],
                    |record| Ok((record.get(0)?, record.get(1)?, record.get(2)?)),
                )
                .optional()?;
            if let Some((document, hash, author)) = existing {
                if document != row.document || hash != row.hash || author != row.author {
                    return Err(StoreError::Database("catalog revision changed".into()));
                }
            } else {
                tx.execute(
                    "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        i64_from_u64(row.id)?,
                        row.document,
                        row.hash,
                        row.author,
                        row.at
                    ],
                )?;
            }
        }
        for row in &snapshot.credentials {
            let (nonce, ciphertext) = if row.secret.is_empty() {
                (None, None)
            } else {
                let sealed = seal_secret(key, &row.id, &row.secret)?;
                (Some(sealed.0), Some(sealed.1))
            };
            tx.execute(
                "INSERT INTO catalog_credentials (id, project_id, nonce, ciphertext, usable)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   project_id = excluded.project_id,
                   nonce = excluded.nonce,
                   ciphertext = excluded.ciphertext,
                   usable = excluded.usable",
                params![
                    row.id,
                    row.project_id,
                    nonce,
                    ciphertext,
                    i64::from(row.usable)
                ],
            )?;
        }
        tx.execute("DELETE FROM catalog_audits", [])?;
        for (index, row) in snapshot.audits.iter().enumerate() {
            tx.execute(
                "INSERT INTO catalog_audits
                 (seq, operation, credential_id, previous_credential_id, revision_id, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    i64_from_u64((index as u64) + 1)?,
                    row.operation,
                    row.credential_id,
                    row.previous_credential_id,
                    row.revision_id.map(i64_from_u64).transpose()?,
                    row.at
                ],
            )?;
        }
        let next = session
            .generation
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        let updated = tx.execute(
            "INSERT INTO catalog_head (singleton, revision_id, generation)
             VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET
               revision_id = excluded.revision_id,
               generation = excluded.generation
             WHERE catalog_head.generation = ?3",
            params![
                snapshot.active.map(i64_from_u64).transpose()?,
                next,
                session.generation
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::Database("catalog commit conflict".into()));
        }
        tx.commit()?;
        Ok(())
    }

    /// Publishes one self-hosted catalog document.
    ///
    /// The document names environment variables. This does not open sealed
    /// credentials and does not rewrite them. `expected_active` is the revision
    /// the caller read, or `None` when nothing is published. A mismatch is a
    /// conflict and leaves the head where it was.
    pub fn publish_self_hosted(
        &self,
        document: &str,
        expected_active: Option<u64>,
        at: i64,
    ) -> Result<u64, StoreError> {
        self.activate_self_hosted(SelfHostedChange::Publish { document }, expected_active, at)
    }

    /// Publishes a new revision whose document is an older revision's document.
    /// The older row stays unchanged.
    pub fn rollback_self_hosted(
        &self,
        revision_id: u64,
        expected_active: Option<u64>,
        at: i64,
    ) -> Result<u64, StoreError> {
        self.activate_self_hosted(
            SelfHostedChange::Rollback { revision_id },
            expected_active,
            at,
        )
    }

    fn activate_self_hosted(
        &self,
        change: SelfHostedChange<'_>,
        expected_active: Option<u64>,
        at: i64,
    ) -> Result<u64, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let generation = tx
            .query_row(
                "SELECT generation FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        let active = tx
            .query_row(
                "SELECT revision_id FROM catalog_head WHERE singleton = 1",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten()
            .map(u64_from_i64)
            .transpose()?;
        let mut revisions = Vec::new();
        {
            let mut statement = tx.prepare(
                "SELECT id, hash, author, created_at, document FROM catalog_revisions ORDER BY id",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (id, hash, author, created_at, document) = row?;
                revisions.push(StoredRevision {
                    id: u64_from_i64(id)?,
                    hash,
                    author,
                    at: created_at,
                    document,
                });
            }
        }
        let mut book = CatalogBook::restore(CatalogSnapshot {
            revisions,
            active,
            credentials: Vec::new(),
            audits: Vec::new(),
        })
        .map_err(StoreError::Database)?;
        let id = match change {
            SelfHostedChange::Publish { document } => book.publish(
                document,
                expected_active,
                "operator",
                at,
                Runtime::Native,
                CatalogTrust::SelfHosted,
            ),
            SelfHostedChange::Rollback { revision_id } => book.rollback(
                revision_id,
                expected_active,
                "operator",
                at,
                Runtime::Native,
                CatalogTrust::SelfHosted,
            ),
        }
        .map_err(StoreError::Database)?;
        let snapshot = book.snapshot();
        let row = snapshot
            .revisions
            .iter()
            .find(|row| row.id == id)
            .ok_or(StoreError::Invalid)?;
        tx.execute(
            "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                i64_from_u64(row.id)?,
                row.document,
                row.hash,
                row.author,
                row.at
            ],
        )?;
        let audit = snapshot.audits.last().ok_or(StoreError::Invalid)?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM catalog_audits",
            [],
            |record| record.get(0),
        )?;
        tx.execute(
            "INSERT INTO catalog_audits
             (seq, operation, credential_id, previous_credential_id, revision_id, at)
             VALUES (?1, ?2, NULL, NULL, ?3, ?4)",
            params![seq, audit.operation, i64_from_u64(id)?, audit.at],
        )?;
        let next = generation.checked_add(1).ok_or(StoreError::Invalid)?;
        let updated = tx.execute(
            "INSERT INTO catalog_head (singleton, revision_id, generation)
             VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET
               revision_id = excluded.revision_id,
               generation = excluded.generation
             WHERE catalog_head.generation = ?3",
            params![i64_from_u64(id)?, next, generation],
        )?;
        if updated != 1 {
            return Err(StoreError::Database("catalog commit conflict".into()));
        }
        tx.commit()?;
        Ok(id)
    }
}

enum SelfHostedChange<'a> {
    Publish { document: &'a str },
    Rollback { revision_id: u64 },
}

fn seal_secret(key: &[u8; 32], id: &str, secret: &str) -> Result<([u8; 12], Vec<u8>), StoreError> {
    let mut digest = Sha256::new();
    digest.update(b"watchdog-catalog-credential-v1");
    digest.update(id.as_bytes());
    digest.update(secret.as_bytes());
    let hashed = digest.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hashed[..12]);
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::Invalid)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| StoreError::Invalid)?;
    Ok((nonce, ciphertext))
}

fn open_secret(
    key: &[u8; 32],
    id: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<String, StoreError> {
    if nonce.len() != 12 {
        return Err(StoreError::Invalid);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::Invalid)?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| StoreError::Invalid)?;
    String::from_utf8(plain).map_err(|_| StoreError::Invalid)
}

fn i64_from_u64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Invalid)
}

fn u64_from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use watchdog_core::catalog::{CatalogTrust, Runtime};

    use super::*;

    fn http_catalog(sender: &str, enable: &str, url: &str) -> String {
        format!(
            r#"{{"version":1,"projects":[{{"id":"orders","name":"Orders","senderSecret":"{sender}"}}],"monitors":[{{"id":"orders-api","project":"orders","name":"Orders API","kind":"http","enableVar":"{enable}","severity":"critical","http":{{"urlVar":"{url}","path":"/ready"}}}}]}}"#
        )
    }

    fn publish_hosted(
        book: &mut CatalogBook,
        document: &str,
        expected: Option<u64>,
        at: i64,
    ) -> Result<u64, String> {
        let ids = book.issued_ids();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        book.publish(
            document,
            expected,
            "op-1",
            at,
            Runtime::Native,
            CatalogTrust::Hosted { issued: &refs },
        )
    }

    fn text_dump(store: &SqliteStore) -> String {
        let conn = store.lock().unwrap();
        let mut dump = String::new();
        for table in [
            "catalog_revisions",
            "catalog_head",
            "catalog_credentials",
            "catalog_audits",
        ] {
            let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let count = statement.column_count();
            let rows = statement
                .query_map([], |row| {
                    let mut cells = Vec::new();
                    for index in 0..count {
                        cells.push(format!("{:?}", row.get_ref(index).unwrap()));
                    }
                    Ok(cells.join(" "))
                })
                .unwrap();
            for row in rows {
                dump.push_str(&row.unwrap());
                dump.push('\n');
            }
        }
        dump
    }

    #[test]
    fn rotate_revoke_and_rollback_round_trip_without_storing_the_secret() {
        let store = SqliteStore::memory().unwrap();
        let key = [4u8; 32];
        let mut session = store.open_catalog(&key).unwrap();
        let old_id = session.book.issue_sender("orders", &[7u8; 32], 1).unwrap();
        let old_secret = session.book.resolve(&old_id).unwrap().to_string();
        let new_id = session.book.rotate(&old_id, &[9u8; 32], 2).unwrap();
        let new_secret = session.book.resolve(&new_id).unwrap().to_string();
        let enable = session.book.issue_sender("orders", &[5u8; 32], 3).unwrap();
        let url = session.book.issue_sender("orders", &[6u8; 32], 4).unwrap();
        session.book.revoke(&old_id, 5).unwrap();
        let first_doc = http_catalog(&old_id, &enable, &url);
        let second_doc = http_catalog(&new_id, &enable, &url);
        let first = publish_hosted(&mut session.book, &first_doc, None, 6).unwrap();
        let second = publish_hosted(&mut session.book, &second_doc, Some(first), 7).unwrap();
        let ids = session.book.issued_ids();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        session
            .book
            .rollback(
                first,
                Some(second),
                "op-1",
                8,
                Runtime::Native,
                CatalogTrust::Hosted { issued: &refs },
            )
            .unwrap();
        store.commit_catalog(&key, &session).unwrap();

        let dump = text_dump(&store);
        assert!(!dump.contains(&old_secret), "{dump}");
        assert!(!dump.contains(&new_secret), "{dump}");
        let loaded = store.open_catalog(&key).unwrap();
        assert!(loaded.book.resolve(&old_id).is_none());
        assert_eq!(loaded.book.resolve(&new_id), Some(new_secret.as_str()));
        let export = loaded.book.export_document().unwrap();
        assert_eq!(
            store.active_catalog_document().unwrap().as_deref(),
            Some(export)
        );
        assert!(export.contains(&old_id));
        assert!(!export.contains(&old_secret));
        assert!(loaded
            .book
            .audits()
            .iter()
            .any(|row| row.operation == "revoke"
                && row.credential_id.as_deref() == Some(old_id.as_str())));
        assert!(loaded
            .book
            .audits()
            .iter()
            .any(|row| row.operation == "rollback"));
        assert!(store.open_catalog(&[1u8; 32]).is_err());
    }

    #[test]
    fn a_second_writer_and_an_invalid_document_do_not_replace_the_book() {
        let store = SqliteStore::memory().unwrap();
        let key = [4u8; 32];
        let mut first = store.open_catalog(&key).unwrap();
        let mut second = store.open_catalog(&key).unwrap();
        first.book.issue_sender("orders", &[2u8; 32], 1).unwrap();
        store.commit_catalog(&key, &first).unwrap();
        second.book.issue_sender("orders", &[3u8; 32], 2).unwrap();
        let conflict = store.commit_catalog(&key, &second).unwrap_err();
        assert!(conflict.to_string().contains("conflict"), "{conflict}");

        let mut session = store.open_catalog(&key).unwrap();
        let before = session.book.issued_ids();
        assert!(session
            .book
            .publish(
                "{",
                None,
                "op-1",
                3,
                Runtime::Native,
                CatalogTrust::SelfHosted
            )
            .is_err());
        store.commit_catalog(&key, &session).unwrap();
        let loaded = store.open_catalog(&key).unwrap();
        assert_eq!(loaded.book.issued_ids(), before);
        assert!(loaded.book.active_id().is_none());
        assert!(loaded.book.export_document().is_none());
        assert!(store.active_catalog_document().unwrap().is_none());
    }

    #[test]
    fn a_self_hosted_publish_leaves_sealed_credentials_and_rolls_back() {
        let store = SqliteStore::memory().unwrap();
        let key = [4u8; 32];
        let mut session = store.open_catalog(&key).unwrap();
        let id = session.book.issue_sender("orders", &[7u8; 32], 1).unwrap();
        let secret = session.book.resolve(&id).unwrap().to_string();
        store.commit_catalog(&key, &session).unwrap();

        let document = http_catalog("ORDERS_BOT_NSEC", "ORDERS_ENABLED", "ORDERS_URL");
        let first = store.publish_self_hosted(&document, None, 10).unwrap();
        assert_eq!(first, 1);
        assert_eq!(
            store.active_catalog_document().unwrap().as_deref(),
            Some(document.as_str())
        );
        let loaded = store.open_catalog(&key).unwrap();
        assert_eq!(loaded.book.resolve(&id), Some(secret.as_str()));
        assert!(!text_dump(&store).contains(&secret));

        let conflict = store.publish_self_hosted(&document, None, 11).unwrap_err();
        assert!(conflict.to_string().contains("conflict"), "{conflict}");
        let invalid = store.publish_self_hosted("{", Some(first), 12).unwrap_err();
        assert!(!invalid.to_string().contains("conflict"), "{invalid}");
        assert_eq!(
            store.active_catalog_document().unwrap().as_deref(),
            Some(document.as_str())
        );

        let edited = http_catalog("ORDERS_BOT_NSEC", "ORDERS_ENABLED", "ORDERS_READY_URL");
        let second = store.publish_self_hosted(&edited, Some(first), 13).unwrap();
        let rolled = store.rollback_self_hosted(first, Some(second), 14).unwrap();
        assert_ne!(rolled, first);
        assert_eq!(
            store.active_catalog_document().unwrap().as_deref(),
            Some(document.as_str())
        );
        let embedded = store
            .publish_self_hosted(&format!("{document}nsec1"), Some(rolled), 15)
            .unwrap_err();
        assert!(embedded.to_string().contains("credential"), "{embedded}");
        assert_eq!(
            store.open_catalog(&key).unwrap().book.resolve(&id),
            Some(secret.as_str())
        );
    }
}
