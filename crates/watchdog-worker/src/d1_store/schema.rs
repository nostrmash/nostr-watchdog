//! Migration and schema readiness for D1.

use serde_json::Value;
use wasm_bindgen::JsValue;
use watchdog_store::sql;
use watchdog_store::StoreError;
use worker::D1Database;

use super::{as_text, D1Store};

/// Applies the shared migration list. Ordinary requests only validate the
/// schema. Local setup and tests call this; production uses Wrangler.
#[allow(dead_code)]
pub async fn migrate(db: &D1Database) -> Result<(), StoreError> {
    db.exec(sql::migration::CREATE_LEDGER)
        .await
        .map_err(|error| StoreError::Database(error.to_string()))?;
    for (id, sql) in watchdog_store::MIGRATIONS {
        let present = db
            .prepare("SELECT id FROM schema_migrations WHERE id = ?1")
            .bind(&[JsValue::from_str(id)])
            .map_err(|error| StoreError::Database(error.to_string()))?
            .first::<Value>(None)
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?
            .is_some();
        if present {
            continue;
        }
        db.exec(sql)
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        db.prepare("INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)")
            .bind(&[JsValue::from_str(id)])
            .map_err(|error| StoreError::Database(error.to_string()))?
            .run()
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
    }
    Ok(())
}

pub async fn schema_ready(db: &D1Database) -> Result<(), StoreError> {
    let store = D1Store::new(db);
    // Native open writes schema_migrations. Wrangler writes d1_migrations and
    // does not create the native ledger. Either list is accepted. Names in
    // the Wrangler ledger include the `.sql` suffix.
    let applied = match store.all(sql::migration::APPLIED, &[]).await {
        Ok(rows) if !rows.is_empty() => rows
            .into_iter()
            .map(|row| as_text(&row["id"]))
            .collect::<Vec<_>>(),
        _ => {
            let rows = store
                .all("SELECT name FROM d1_migrations", &[])
                .await
                .map_err(|_| StoreError::Database("schema_not_ready".to_string()))?;
            rows.into_iter()
                .map(|row| as_text(&row["name"]).trim_end_matches(".sql").to_string())
                .collect::<Vec<_>>()
        }
    };
    // SQLite resolves every referenced column when preparing the statement.
    // Batch the zero-row reads within one D1 request to keep the schema
    // checks out of the signed heartbeat client's deadline.
    let mut by_table = std::collections::BTreeMap::<_, Vec<_>>::new();
    for &(table, column) in watchdog_store::REQUIRED_COLUMNS {
        by_table.entry(table).or_default().push(column);
    }
    let mut probes: Vec<_> = by_table
        .into_iter()
        .map(|(table, columns)| {
            db.prepare(format!(
                "SELECT {} FROM {table} LIMIT 0",
                columns.join(", ")
            ))
        })
        .collect();
    probes.push(db.prepare("SELECT name FROM sqlite_master WHERE type = 'index'"));
    let schema_error = |_| StoreError::Database("schema_not_ready".to_owned());
    let replies = db.batch(probes).await.map_err(schema_error)?;
    let indexes = replies
        .last()
        .ok_or(StoreError::Invalid)?
        .results::<Value>()
        .map_err(schema_error)?;
    let missing: Vec<_> = watchdog_store::REQUIRED_INDEXES
        .iter()
        .filter(|&&index| !indexes.iter().any(|row| row["name"] == index))
        .map(|index| format!("index:{index}"))
        .collect();
    match watchdog_store::schema_status(&applied, &missing) {
        Ok(()) => Ok(()),
        Err(error) => Err(StoreError::Database(error.to_string())),
    }
}
