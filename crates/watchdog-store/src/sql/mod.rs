//! Statements that both storage adapters run.
//!
//! Native SQLite and Cloudflare D1 accept the same SQL. A statement both
//! adapters need is written once here, so the two cannot drift apart. A
//! statement only one adapter runs stays beside the code that runs it.
//!
//! Each module lists its statements in `ALL`. A host test prepares every one
//! against the migrated schema, which catches a misspelled column or table
//! before either adapter runs it.

/// Declares named statements and an `ALL` list of them for the schema test.
macro_rules! statements {
    ($( $(#[$meta:meta])* $name:ident = $sql:expr; )+) => {
        $( $(#[$meta])* pub const $name: &str = $sql; )+

        /// Every statement in this module, with its name.
        pub const ALL: &[(&str, &str)] = &[ $( (stringify!($name), $name) ),+ ];
    };
}

pub mod heartbeat;
pub mod history;
pub mod incident;
pub mod lease;
pub mod maintenance;
pub mod marmot;
pub mod migration;
pub mod monitor;
pub mod outbox;
pub mod relay_cache;
pub mod status;
pub mod vendor;

/// How long finished rows are kept, in milliseconds.
pub mod retention {
    const DAY_MS: i64 = 86_400_000;
    /// Alerts a relay or Telegram accepted.
    pub const ACCEPTED_MS: i64 = 14 * DAY_MS;
    /// Alerts that failed for good.
    pub const DEAD_LETTER_MS: i64 = 30 * DAY_MS;
    /// Closed incidents.
    pub const CLOSED_INCIDENT_MS: i64 = 90 * DAY_MS;
    /// Release and advisory feed responses.
    pub const UPSTREAM_MS: i64 = 7 * DAY_MS;
    /// Individual check results.
    pub const CHECK_HISTORY_MS: i64 = 7 * DAY_MS;
    /// Daily check totals.
    pub const CHECK_ROLLUP_MS: i64 = 400 * DAY_MS;
    /// Maintenance windows that have ended.
    pub const MAINTENANCE_MS: i64 = 7 * DAY_MS;
}

/// The retention deletes for one prune at `now`, each with the values it binds.
/// Both adapters run exactly this list.
pub fn prune_plan(now: i64) -> Vec<(&'static str, Vec<i64>)> {
    vec![
        (heartbeat::PRUNE_NONCES, vec![now]),
        (relay_cache::PRUNE_NEGATIVE, vec![now]),
        (outbox::PRUNE_ACCEPTED, vec![now - retention::ACCEPTED_MS]),
        (outbox::PRUNE_FAILED, vec![now - retention::DEAD_LETTER_MS]),
        (
            incident::PRUNE_CLOSED,
            vec![now - retention::CLOSED_INCIDENT_MS],
        ),
        (
            vendor::PRUNE_UPSTREAM,
            vec![now - retention::UPSTREAM_MS, now],
        ),
        (
            history::PRUNE_CHECKS,
            vec![now - retention::CHECK_HISTORY_MS],
        ),
        (
            history::PRUNE_ROLLUPS,
            vec![now - retention::CHECK_ROLLUP_MS],
        ),
        (maintenance::PRUNE, vec![now - retention::MAINTENANCE_MS]),
    ]
}

/// Every shared statement, as `(module, name, sql)`.
pub fn all() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    [
        ("heartbeat", heartbeat::ALL),
        ("history", history::ALL),
        ("incident", incident::ALL),
        ("lease", lease::ALL),
        ("maintenance", maintenance::ALL),
        ("marmot", marmot::ALL),
        ("migration", migration::ALL),
        ("monitor", monitor::ALL),
        ("outbox", outbox::ALL),
        ("relay_cache", relay_cache::ALL),
        ("status", status::ALL),
        ("vendor", vendor::ALL),
    ]
    .into_iter()
    .flat_map(|(module, statements)| {
        statements
            .iter()
            .map(move |(name, sql)| (module, *name, *sql))
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use rusqlite::Connection;

    fn migrated() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(super::migration::CREATE_LEDGER).unwrap();
        for (_, migration) in crate::MIGRATIONS {
            conn.execute_batch(migration).unwrap();
        }
        conn
    }

    #[test]
    fn every_statement_prepares_against_the_migrated_schema() {
        let conn = migrated();
        let mut count = 0;
        for (module, name, sql) in super::all() {
            if let Err(error) = conn.prepare(sql) {
                panic!("sql::{module}::{name} does not prepare: {error}");
            }
            count += 1;
        }
        assert!(count > 40, "only {count} statements were checked");
    }

    #[test]
    fn a_statement_naming_a_missing_column_is_caught() {
        let conn = migrated();
        assert!(conn
            .prepare("SELECT no_such_column FROM alert_outbox")
            .is_err());
    }

    #[test]
    fn statement_names_are_unique_within_a_module() {
        let mut seen = std::collections::BTreeSet::new();
        for (module, name, _) in super::all() {
            assert!(seen.insert((module, name)), "sql::{module}::{name} twice");
        }
    }
}
