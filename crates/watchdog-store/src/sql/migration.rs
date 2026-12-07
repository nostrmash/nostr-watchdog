//! The migration ledger.

statements! {
    /// Creates the migration ledger on a database that has none.
    CREATE_LEDGER = "CREATE TABLE IF NOT EXISTS schema_migrations (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);";

    /// Every migration id the ledger records.
    APPLIED = "SELECT id FROM schema_migrations";
}
