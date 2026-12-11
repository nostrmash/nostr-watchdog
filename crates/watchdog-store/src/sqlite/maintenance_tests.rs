//! The secondary page of an incident, and maintenance windows.

use rusqlite::params;
use watchdog_core::domain::{
    check_result, AlertClass, AlertDraft, Destination, IncidentKind, MonitorStatus, Notice,
    NoticeEvent, Severity,
};
use watchdog_core::transition::{transition, TransitionInput};

use super::SqliteStore;
use crate::model::{LoadedMemory, MaintenanceWindow};
use crate::request::{CatalogFence, CheckCommit};
use crate::sql;

const DAY: i64 = 86_400_000;

fn failed() -> watchdog_core::domain::CheckResult {
    check_result(
        MonitorStatus::Down,
        Some("http_status"),
        "down",
        Some(10),
        None,
    )
}

/// A store with one open critical incident on `web`, opened at 2000.
fn critical_incident() -> (SqliteStore, LoadedMemory) {
    let store = SqliteStore::memory().unwrap();
    let mut loaded = store.load_memory("web").unwrap();
    for now in [1_000_i64, 2_000] {
        let result = failed();
        let next = transition(TransitionInput {
            memory: &loaded.memory,
            result: &result,
            now,
            failure_threshold: 2,
            recovery_threshold: 2,
            severity: Severity::Critical,
            incident_on_degraded: false,
            unknown_threshold: 5,
            reminder_seconds: 0,
            secondary_page_seconds: 60,
            new_incident_id: "inc_one",
            new_integrity_incident_id: "inc_integrity",
        });
        assert!(
            store
                .commit_check(&CheckCommit {
                    monitor_id: "web",
                    project_id: "shop",
                    previous_generation: loaded.generation,
                    memory: &next.memory,
                    check: &result,
                    now,
                    notices: &next.notices,
                    alerts: &[],
                    record_history: false,
                    catalog: CatalogFence::NONE,
                })
                .unwrap()
                .committed
        );
        loaded = store.load_memory("web").unwrap();
    }
    (store, loaded)
}

/// Commits a check at `now` that decided, from `loaded`, to page the
/// secondary route. Returns whether the page was queued.
fn page(store: &SqliteStore, loaded: &LoadedMemory, alert_id: &str, now: i64) -> bool {
    let incident = loaded.memory.open_incident.clone().unwrap();
    let notice = Notice {
        opened_at: incident.opened_at,
        event: NoticeEvent::Unacknowledged,
        incident_id: incident.id.clone(),
        kind: IncidentKind::Outage,
        severity: Severity::Critical,
        reason: "still down".to_string(),
        occurred_at: now,
        monitor_status: MonitorStatus::Down,
        decision_generation: incident.decision_generation,
        reminder_count: incident.reminder_count,
        secondary_paged: true,
    };
    let alert = AlertDraft {
        id: alert_id.to_string(),
        alert_class: AlertClass::Unacknowledged,
        incident_id: Some(incident.id.clone()),
        monitor_id: "web".to_string(),
        project_id: "shop".to_string(),
        dedupe_key: format!("incident:{}:unacknowledged:secondary_webhook", incident.id),
        destination: Destination::SecondaryWebhook,
        severity: Severity::Critical,
        text: "still down".to_string(),
    };
    assert!(
        store
            .commit_check(&CheckCommit {
                monitor_id: "web",
                project_id: "shop",
                previous_generation: loaded.generation,
                memory: &loaded.memory,
                check: &failed(),
                now,
                notices: &[notice],
                alerts: &[alert],
                record_history: false,
                catalog: CatalogFence::NONE,
            })
            .unwrap()
            .committed
    );
    store.read_outbox_row(alert_id).unwrap().is_some()
}

#[test]
fn a_critical_incident_records_when_it_became_critical_and_when_it_was_paged() {
    let (store, loaded) = critical_incident();
    let incident = loaded.memory.open_incident.clone().unwrap();
    assert_eq!(incident.critical_at, Some(2_000));
    assert_eq!(incident.secondary_paged_at, None);

    assert!(page(&store, &loaded, "page_1", 70_000));

    let row = store.read_outbox_row("page_1").unwrap().unwrap();
    assert_eq!(row.destination, Destination::SecondaryWebhook);
    assert_eq!(row.alert_class, AlertClass::Unacknowledged);
    let after = store.load_memory("web").unwrap();
    assert_eq!(
        after.memory.open_incident.unwrap().secondary_paged_at,
        Some(70_000)
    );
}

#[test]
fn the_secondary_route_is_paged_once_even_when_two_checks_decide_to() {
    let (store, loaded) = critical_incident();
    assert!(page(&store, &loaded, "page_1", 70_000));

    // A second decision made from the same reading is no longer current.
    let again = store.load_memory("web").unwrap();
    let mut stale = again.clone();
    stale
        .memory
        .open_incident
        .as_mut()
        .unwrap()
        .secondary_paged_at = None;
    assert!(!page(&store, &stale, "page_2", 80_000));
    let after = store.load_memory("web").unwrap();
    assert_eq!(
        after.memory.open_incident.unwrap().secondary_paged_at,
        Some(70_000)
    );
}

#[test]
fn an_incident_acknowledged_or_silenced_after_the_decision_is_not_paged() {
    let (store, loaded) = critical_incident();
    assert!(store.ack_incident("inc_one", 60_000).unwrap());
    assert!(!page(&store, &loaded, "page_acked", 70_000));

    let (store, loaded) = critical_incident();
    assert!(store.silence_incident("inc_one", 500_000, 60_000).unwrap());
    assert!(!page(&store, &loaded, "page_silenced", 70_000));
    let after = store.load_memory("web").unwrap();
    assert_eq!(after.memory.open_incident.unwrap().secondary_paged_at, None);
}

#[test]
fn an_incident_opened_before_the_migration_has_no_critical_time() {
    let (store, _) = critical_incident();
    store
        .lock()
        .unwrap()
        .execute("UPDATE incidents SET critical_at = NULL", [])
        .unwrap();
    let incident = store
        .load_memory("web")
        .unwrap()
        .memory
        .open_incident
        .unwrap();
    assert_eq!(incident.critical_at, None);
    assert_eq!(incident.opened_at, 2_000);
}

fn window(id: &str, monitor_id: &str, starts_at: i64, ends_at: i64) -> MaintenanceWindow {
    MaintenanceWindow {
        id: id.to_string(),
        monitor_id: monitor_id.to_string(),
        starts_at,
        ends_at,
        note: None,
        created_at: 1_000,
    }
}

#[test]
fn a_monitor_is_in_maintenance_from_the_start_of_a_window_until_its_end() {
    let store = SqliteStore::memory().unwrap();
    assert!(store
        .create_maintenance(&window("mw_1", "web", 10_000, 20_000), 10)
        .unwrap());
    assert!(store
        .create_maintenance(&window("mw_2", "web", 15_000, 30_000), 10)
        .unwrap());
    assert!(store
        .create_maintenance(&window("mw_3", "api", 25_000, 40_000), 10)
        .unwrap());

    let active = |now| {
        let mut ids = store.monitors_in_maintenance(now).unwrap();
        ids.sort();
        ids
    };
    assert!(active(9_999).is_empty());
    assert_eq!(active(10_000), ["web"]);
    // Two windows on one monitor name it once.
    assert_eq!(active(16_000), ["web"]);
    assert_eq!(active(29_999), ["api", "web"]);
    assert_eq!(active(30_000), ["api"]);
    assert!(active(40_000).is_empty());
}

#[test]
fn windows_are_listed_until_they_end_and_carry_their_note() {
    let store = SqliteStore::memory().unwrap();
    let mut noted = window("mw_1", "web", 30_000, 40_000);
    noted.note = Some("database upgrade".to_string());
    assert!(store.create_maintenance(&noted, 10).unwrap());
    assert!(store
        .create_maintenance(&window("mw_2", "api", 10_000, 20_000), 10)
        .unwrap());

    let listed = store.list_maintenance(5_000, 10).unwrap();
    assert_eq!(
        listed.iter().map(|item| &item.id[..]).collect::<Vec<_>>(),
        ["mw_2", "mw_1"]
    );
    assert_eq!(listed[1], noted);
    assert_eq!(store.list_maintenance(5_000, 1).unwrap().len(), 1);
    assert_eq!(store.list_maintenance(20_000, 10).unwrap(), [noted]);
    assert!(store.list_maintenance(40_000, 10).unwrap().is_empty());
}

#[test]
fn ending_a_window_takes_effect_at_once_and_only_once() {
    let store = SqliteStore::memory().unwrap();
    assert!(store
        .create_maintenance(&window("mw_1", "web", 10_000, 90_000), 10)
        .unwrap());
    assert!(store
        .create_maintenance(&window("mw_2", "api", 50_000, 90_000), 10)
        .unwrap());

    assert!(store.end_maintenance("mw_1", 20_000).unwrap());
    assert!(store.monitors_in_maintenance(20_000).unwrap().is_empty());
    assert!(!store.end_maintenance("mw_1", 21_000).unwrap());
    assert!(!store.end_maintenance("mw_missing", 21_000).unwrap());

    // A window that has not started is cancelled: it never becomes active.
    assert!(store.end_maintenance("mw_2", 20_000).unwrap());
    assert!(store.monitors_in_maintenance(60_000).unwrap().is_empty());
    assert!(store.list_maintenance(20_000, 10).unwrap().is_empty());
}

#[test]
fn no_more_windows_are_stored_than_the_limit_of_those_still_to_end() {
    let store = SqliteStore::memory().unwrap();
    assert!(store
        .create_maintenance(&window("mw_1", "web", 10_000, 20_000), 2)
        .unwrap());
    assert!(store
        .create_maintenance(&window("mw_2", "web", 10_000, 20_000), 2)
        .unwrap());
    assert!(!store
        .create_maintenance(&window("mw_3", "web", 10_000, 20_000), 2)
        .unwrap());

    // An ended window no longer counts.
    let mut later = window("mw_4", "web", 30_000, 40_000);
    later.created_at = 20_000;
    assert!(store.create_maintenance(&later, 2).unwrap());
}

#[test]
fn prune_removes_windows_a_week_after_they_end() {
    let store = SqliteStore::memory().unwrap();
    let now = 100 * DAY;
    for (id, ends_at) in [
        ("mw_old", now - 7 * DAY - 1),
        ("mw_recent", now - 7 * DAY),
        ("mw_live", now + DAY),
    ] {
        assert!(store
            .create_maintenance(&window(id, "web", ends_at - 1_000, ends_at), 10)
            .unwrap());
    }

    store.prune(now).unwrap();

    let mut ids: Vec<String> = store
        .lock()
        .unwrap()
        .prepare("SELECT id FROM maintenance_windows")
        .unwrap()
        .query_map(params![], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    ids.sort();
    assert_eq!(ids, ["mw_live", "mw_recent"]);
}

#[test]
fn the_active_window_lookup_reads_the_end_index() {
    let store = SqliteStore::memory().unwrap();
    let conn = store.lock().unwrap();
    let plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", sql::maintenance::ACTIVE))
        .unwrap()
        .query_map(params![1_000], |row| row.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.contains("maintenance_windows_ends")),
        "{plan:?}"
    );
}
