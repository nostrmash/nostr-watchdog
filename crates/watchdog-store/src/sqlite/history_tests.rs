use rusqlite::params;
use watchdog_core::domain::{
    check_result, AlertClass, AlertDraft, Destination, IncidentKind, MonitorStatus, Notice,
    NoticeEvent, Severity,
};

use super::SqliteStore;
use crate::model::CheckTotals;
use crate::request::{CatalogFence, CheckCommit, IncidentFilter};
use crate::sql;

const DAY: i64 = 86_400_000;

fn record(
    store: &SqliteStore,
    monitor_id: &str,
    status: MonitorStatus,
    latency_ms: Option<i64>,
    now: i64,
) -> bool {
    let mut loaded = store.load_memory(monitor_id).unwrap();
    loaded.memory.status = status;
    let error = (status != MonitorStatus::Healthy).then_some("http_status");
    store
        .commit_check(&CheckCommit {
            monitor_id,
            project_id: "shop",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check_result(status, error, "summary text", latency_ms, None),
            now,
            notices: &[],
            alerts: &[],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap()
        .committed
}

fn count(store: &SqliteStore, table: &str) -> i64 {
    store
        .lock()
        .unwrap()
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn every_committed_check_is_one_history_row_and_one_count_in_the_day() {
    let store = SqliteStore::memory().unwrap();
    let start = 20 * DAY;
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(120),
        start + 1_000
    ));
    assert!(record(
        &store,
        "web",
        MonitorStatus::Down,
        None,
        start + 61_000
    ));
    assert!(record(
        &store,
        "web",
        MonitorStatus::Degraded,
        Some(900),
        start + 121_000
    ));

    let checks = store.recent_checks("web", i64::MAX, 10).unwrap();
    assert_eq!(
        checks
            .iter()
            .map(|check| (check.checked_at - start, check.status.as_str()))
            .collect::<Vec<_>>(),
        [(121_000, "degraded"), (61_000, "down"), (1_000, "healthy")]
    );
    assert_eq!(checks[1].latency_ms, None);
    assert_eq!(checks[1].error_class.as_deref(), Some("http_status"));
    assert_eq!(checks[2].latency_ms, Some(120));
    assert_eq!(checks[2].error_class, None);

    let days = store.daily_totals("web", 0).unwrap();
    assert_eq!(days.len(), 1);
    assert_eq!(days[0].day, start);
    let expected = CheckTotals {
        checks: 3,
        healthy: 1,
        degraded: 1,
        down: 1,
        inconclusive: 0,
        latency_sum_ms: 1_020,
        latency_count: 2,
        latency_max_ms: Some(900),
    };
    assert_eq!(days[0].totals, expected);
    // The totals over the individual rows agree with the daily totals.
    assert_eq!(store.check_totals_since("web", start).unwrap(), expected);
}

#[test]
fn a_check_that_lost_its_generation_records_nothing() {
    let store = SqliteStore::memory().unwrap();
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(10),
        1_000
    ));
    let stale = store
        .commit_check(&CheckCommit {
            monitor_id: "web",
            project_id: "shop",
            previous_generation: 0,
            memory: &store.load_memory("web").unwrap().memory,
            check: &check_result(MonitorStatus::Down, Some("http_status"), "down", None, None),
            now: 2_000,
            notices: &[],
            alerts: &[],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap();
    assert!(!stale.committed);
    assert_eq!(count(&store, "check_history"), 1);
    assert_eq!(store.daily_totals("web", 0).unwrap()[0].totals.checks, 1);
    assert_eq!(store.daily_totals("web", 0).unwrap()[0].totals.down, 0);
}

#[test]
fn history_is_not_written_when_it_is_switched_off() {
    let store = SqliteStore::memory().unwrap();
    let committed = store
        .commit_check(&CheckCommit {
            monitor_id: "web",
            project_id: "shop",
            previous_generation: 0,
            memory: &store.load_memory("web").unwrap().memory,
            check: &check_result(MonitorStatus::Healthy, None, "ok", Some(5), None),
            now: 1_000,
            notices: &[],
            alerts: &[],
            record_history: false,
            catalog: CatalogFence::NONE,
        })
        .unwrap()
        .committed;
    assert!(committed);
    assert_eq!(count(&store, "check_history"), 0);
    assert_eq!(count(&store, "check_rollups"), 0);
}

#[test]
fn two_checks_in_the_same_millisecond_are_counted_once() {
    let store = SqliteStore::memory().unwrap();
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(10),
        1_000
    ));
    assert!(record(&store, "web", MonitorStatus::Down, None, 1_000));
    assert_eq!(count(&store, "check_history"), 1);
    let totals = store.daily_totals("web", 0).unwrap()[0].totals;
    assert_eq!((totals.checks, totals.healthy, totals.down), (1, 1, 0));
}

#[test]
fn unknown_and_misconfigured_checks_are_inconclusive_and_leave_uptime_alone() {
    let store = SqliteStore::memory().unwrap();
    for (offset, status) in [
        MonitorStatus::Healthy,
        MonitorStatus::Healthy,
        MonitorStatus::Healthy,
        MonitorStatus::Down,
        MonitorStatus::Unknown,
        MonitorStatus::Misconfigured,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(record(&store, "web", status, None, 1_000 + offset as i64));
    }
    let totals = store.check_totals_since("web", 0).unwrap();
    assert_eq!(totals.checks, 6);
    assert_eq!(totals.inconclusive, 2);
    assert_eq!(totals.uptime(), Some(0.75));
    assert_eq!(totals.average_latency_ms(), None);
    assert_eq!(totals.latency_max_ms, None);
    assert_eq!(store.daily_totals("web", 0).unwrap()[0].totals, totals);
}

#[test]
fn uptime_is_unknown_without_a_conclusive_check() {
    assert_eq!(CheckTotals::default().uptime(), None);
    let store = SqliteStore::memory().unwrap();
    assert_eq!(
        store.check_totals_since("never-checked", 0).unwrap(),
        CheckTotals::default()
    );
    assert!(record(&store, "web", MonitorStatus::Unknown, None, 1_000));
    assert_eq!(store.check_totals_since("web", 0).unwrap().uptime(), None);
}

#[test]
fn a_day_ends_at_utc_midnight_and_monitors_are_kept_apart() {
    let store = SqliteStore::memory().unwrap();
    let midnight = 30 * DAY;
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(10),
        midnight - 1
    ));
    assert!(record(&store, "web", MonitorStatus::Down, None, midnight));
    assert!(record(
        &store,
        "api",
        MonitorStatus::Healthy,
        Some(30),
        midnight + 5
    ));

    let web = store.daily_totals("web", 0).unwrap();
    assert_eq!(
        web.iter()
            .map(|day| (day.day, day.totals.healthy, day.totals.down))
            .collect::<Vec<_>>(),
        [(midnight - DAY, 1, 0), (midnight, 0, 1)]
    );
    // Only days from the requested one on are returned.
    assert_eq!(store.daily_totals("web", midnight).unwrap().len(), 1);
    let api = store.daily_totals("api", 0).unwrap();
    assert_eq!(api.len(), 1);
    assert_eq!(api[0].totals.latency_max_ms, Some(30));

    let mut sum = CheckTotals::default();
    for day in &web {
        sum.add(&day.totals);
    }
    assert_eq!(sum, store.check_totals_since("web", 0).unwrap());
    assert_eq!(sum.uptime(), Some(0.5));
    assert_eq!(sql::history::day_of(midnight - 1), midnight - DAY);
    assert_eq!(sql::history::day_of(midnight), midnight);
}

#[test]
fn recent_checks_page_backwards_from_a_time() {
    let store = SqliteStore::memory().unwrap();
    for minute in 1..=5 {
        assert!(record(
            &store,
            "web",
            MonitorStatus::Healthy,
            Some(minute),
            minute * 60_000
        ));
    }
    let times = |before: i64, limit: i64| -> Vec<i64> {
        store
            .recent_checks("web", before, limit)
            .unwrap()
            .iter()
            .map(|check| check.checked_at / 60_000)
            .collect()
    };
    assert_eq!(times(i64::MAX, 2), [5, 4]);
    // The next page starts before the oldest row of the page before.
    assert_eq!(times(4 * 60_000, 2), [3, 2]);
    assert_eq!(times(2 * 60_000, 2), [1]);
    assert!(store.recent_checks("api", i64::MAX, 10).unwrap().is_empty());
}

#[test]
fn prune_removes_checks_after_a_week_and_daily_totals_after_400_days() {
    let store = SqliteStore::memory().unwrap();
    let now = 1_000 * DAY + 5_000;
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(1),
        now - 401 * DAY
    ));
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(1),
        now - 399 * DAY
    ));
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(1),
        now - 7 * DAY - 1
    ));
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(1),
        now - 7 * DAY
    ));
    assert!(record(&store, "web", MonitorStatus::Down, None, now - 1));

    store.prune(now).unwrap();

    let kept = store.recent_checks("web", i64::MAX, 10).unwrap();
    assert_eq!(
        kept.iter()
            .map(|check| check.checked_at)
            .collect::<Vec<_>>(),
        [now - 1, now - 7 * DAY]
    );
    let days = store.daily_totals("web", 0).unwrap();
    assert_eq!(
        days.iter().map(|day| day.day).collect::<Vec<_>>(),
        [
            sql::history::day_of(now - 399 * DAY),
            sql::history::day_of(now - 7 * DAY),
            sql::history::day_of(now - 1),
        ]
    );
    // A daily total still counts a check whose own row has been removed.
    assert_eq!(days[1].totals.checks, 2);
}

#[test]
fn frequent_history_statements_walk_the_primary_key_and_not_the_whole_table() {
    // Prune runs after every check cycle, and the pages read the daily totals
    // on every load. On D1 a full scan would read every history row each time.
    let store = SqliteStore::memory().unwrap();
    let conn = store.lock().unwrap();
    for statement in [
        sql::history::PRUNE_CHECKS,
        sql::history::PRUNE_ROLLUPS,
        // The dashboard and the public status page read this one.
        sql::history::ALL_DAILY_TOTALS,
    ] {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
            .unwrap();
        let plan = stmt
            .query_map(params![0_i64], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join(" | ");
        assert!(
            plan.contains("USING PRIMARY KEY (monitor_id=? AND"),
            "{statement}: {plan}"
        );
        assert!(
            !plan.contains("SCAN check_"),
            "{statement} scans the table: {plan}"
        );
    }
}

#[test]
fn the_daily_totals_of_every_monitor_come_back_grouped_and_oldest_first() {
    let store = SqliteStore::memory().unwrap();
    let today = 30 * DAY;
    record(&store, "web", MonitorStatus::Down, None, today - 5 * DAY);
    record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(40),
        today + 1_000,
    );
    record(&store, "api", MonitorStatus::Healthy, Some(10), today - DAY);
    record(
        &store,
        "api",
        MonitorStatus::Healthy,
        Some(30),
        today + 2_000,
    );
    record(&store, "api", MonitorStatus::Down, None, today + 62_000);

    let all = store.all_daily_totals(0).unwrap();
    let days: Vec<(&str, i64, i64, i64)> = all
        .iter()
        .map(|(monitor, day)| {
            (
                monitor.as_str(),
                day.day,
                day.totals.checks,
                day.totals.down,
            )
        })
        .collect();
    assert_eq!(
        days,
        [
            ("api", today - DAY, 1, 0),
            ("api", today, 2, 1),
            ("web", today - 5 * DAY, 1, 1),
            ("web", today, 1, 0),
        ]
    );
    // Days before the first one asked for are left out.
    let recent = store.all_daily_totals(today).unwrap();
    assert_eq!(recent.len(), 2);
    assert!(recent.iter().all(|(_, day)| day.day == today));
    assert!(store.all_daily_totals(today + DAY).unwrap().is_empty());
}

#[test]
fn monitor_gauges_carry_the_last_result_of_each_monitor() {
    let store = SqliteStore::memory().unwrap();
    assert!(store.monitor_gauges().unwrap().is_empty());
    record(&store, "web", MonitorStatus::Healthy, Some(40), 1_000);
    record(&store, "api", MonitorStatus::Down, None, 2_000);

    let mut gauges = store.monitor_gauges().unwrap();
    gauges.sort_by(|left, right| left.monitor_id.cmp(&right.monitor_id));
    assert_eq!(gauges.len(), 2);
    assert_eq!(gauges[0].monitor_id, "api");
    assert_eq!(gauges[0].status, "down");
    assert_eq!(gauges[0].last_check_at, Some(2_000));
    assert_eq!(gauges[0].last_success_at, None);
    assert_eq!(gauges[0].last_error_class.as_deref(), Some("http_status"));
    assert_eq!(gauges[1].monitor_id, "web");
    assert_eq!(gauges[1].status, "healthy");
    assert_eq!(gauges[1].last_success_at, Some(1_000));
    assert_eq!(gauges[1].last_latency_ms, Some(40));
    assert_eq!(gauges[1].last_error_class, None);
    // The metrics snapshot reads the same rows.
    assert_eq!(store.metrics().unwrap().monitors.len(), 2);
}

fn insert_incident(
    store: &SqliteStore,
    id: &str,
    monitor: &str,
    status: &str,
    severity: &str,
    opened: i64,
) {
    let closed = (status == "closed").then_some(opened + 60_000);
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO incidents (
                id, monitor_id, project_id, status, kind, severity, opened_at, closed_at,
                open_reason, close_reason, updated_at
             ) VALUES (?1, ?2, 'shop', ?3, ?4, ?5, ?6, ?7, 'HTTP 503', ?8, ?6)",
            params![
                id,
                monitor,
                status,
                if severity == "critical" {
                    "outage"
                } else {
                    "degraded"
                },
                severity,
                opened,
                closed,
                closed.map(|_| "Recovered."),
            ],
        )
        .unwrap();
}

#[test]
fn incidents_are_listed_newest_first_and_filtered_by_status_and_monitor() {
    let store = SqliteStore::memory().unwrap();
    insert_incident(&store, "inc_1", "web", "closed", "critical", 1_000);
    insert_incident(&store, "inc_2", "api", "closed", "warning", 2_000);
    insert_incident(&store, "inc_3", "web", "open", "critical", 3_000);
    let ids = |status: Option<&str>, monitor_id: Option<&str>, limit: i64| -> Vec<String> {
        store
            .list_incidents(&IncidentFilter {
                status,
                monitor_id,
                limit,
            })
            .unwrap()
            .into_iter()
            .map(|incident| incident.id)
            .collect()
    };
    assert_eq!(ids(None, None, 10), ["inc_3", "inc_2", "inc_1"]);
    assert_eq!(ids(Some("open"), None, 10), ["inc_3"]);
    assert_eq!(ids(Some("closed"), None, 10), ["inc_2", "inc_1"]);
    assert_eq!(ids(None, Some("web"), 10), ["inc_3", "inc_1"]);
    assert_eq!(ids(Some("closed"), Some("web"), 10), ["inc_1"]);
    assert_eq!(ids(None, None, 2), ["inc_3", "inc_2"]);

    let all = store
        .list_incidents(&IncidentFilter {
            status: None,
            monitor_id: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(all[0].closed_at, None);
    assert_eq!(all[0].close_reason, None);
    assert_eq!(all[2].closed_at, Some(61_000));
    assert_eq!(all[2].close_reason.as_deref(), Some("Recovered."));
    assert_eq!(all[2].open_reason, "HTTP 503");
    assert_eq!(all[1].severity, "warning");
}

#[test]
fn the_metrics_snapshot_reports_monitors_incidents_outbox_and_jobs() {
    let store = SqliteStore::memory().unwrap();
    assert!(record(
        &store,
        "web",
        MonitorStatus::Healthy,
        Some(42),
        5_000
    ));
    assert!(record(&store, "api", MonitorStatus::Down, None, 6_000));
    insert_incident(&store, "inc_1", "api", "open", "critical", 6_000);
    insert_incident(&store, "inc_2", "web", "closed", "critical", 1_000);
    store
        .mark_run(
            "checks",
            "owner",
            Some(5_000),
            Some(6_000),
            None,
            Some(6_000),
        )
        .unwrap();

    let metrics = store.metrics().unwrap();
    let web = metrics
        .monitors
        .iter()
        .find(|monitor| monitor.monitor_id == "web")
        .unwrap();
    assert_eq!(web.project_id, "shop");
    assert_eq!(web.status, "healthy");
    assert_eq!(web.last_check_at, Some(5_000));
    assert_eq!(web.last_success_at, Some(5_000));
    assert_eq!(web.last_latency_ms, Some(42));
    let api = metrics
        .monitors
        .iter()
        .find(|monitor| monitor.monitor_id == "api")
        .unwrap();
    assert_eq!(api.last_success_at, None);
    assert_eq!(api.last_latency_ms, None);

    // Only the open incident is counted.
    assert_eq!(metrics.open_incidents.len(), 1);
    assert_eq!(metrics.open_incidents[0].first, "shop");
    assert_eq!(metrics.open_incidents[0].second, "critical");
    assert_eq!(metrics.open_incidents[0].count, 1);
    assert!(metrics.outbox.is_empty());
    assert_eq!(metrics.runs.len(), 1);
    assert_eq!(metrics.runs[0].name, "checks");
    assert_eq!(metrics.runs[0].success_at, Some(6_000));
}

#[test]
fn a_stale_catalog_revision_writes_nothing_and_the_current_one_is_recorded() {
    let store = SqliteStore::memory().unwrap();
    assert!(record(
        &store,
        "edge",
        MonitorStatus::Healthy,
        Some(10),
        1_000
    ));
    let revision: Option<i64> = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT catalog_revision FROM check_history WHERE monitor_id = 'edge'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(revision, None);

    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
             VALUES (7, '{}', 'h', 'operator', 2_000)",
            [],
        )
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO catalog_head (singleton, revision_id, generation) VALUES (1, 7, 3)",
            [],
        )
        .unwrap();
    let loaded = store.load_memory("edge").unwrap();
    let notice = Notice {
        opened_at: 3_000,
        event: NoticeEvent::Open,
        incident_id: "inc_stale".into(),
        kind: IncidentKind::Outage,
        severity: Severity::Critical,
        reason: "down".into(),
        occurred_at: 3_000,
        monitor_status: MonitorStatus::Down,
        decision_generation: 0,
        reminder_count: 0,
        secondary_paged: false,
    };
    let alert = AlertDraft {
        id: "alert_stale".into(),
        alert_class: AlertClass::Outage,
        incident_id: Some("inc_stale".into()),
        monitor_id: "edge".into(),
        project_id: "shop".into(),
        dedupe_key: "edge:outage".into(),
        destination: Destination::Marmot,
        severity: Severity::Critical,
        text: "down".into(),
    };
    let stale = store
        .commit_check(&CheckCommit {
            monitor_id: "edge",
            project_id: "shop",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check_result(MonitorStatus::Down, Some("http_status"), "down", None, None),
            now: 3_000,
            notices: &[notice],
            alerts: &[alert],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap();
    assert!(!stale.committed);
    assert_eq!(count(&store, "check_history"), 1);
    assert_eq!(count(&store, "incidents"), 0);
    assert_eq!(count(&store, "alert_outbox"), 0);
    assert_eq!(
        store.load_memory("edge").unwrap().generation,
        loaded.generation
    );

    let current = store.catalog_fence().unwrap();
    assert_eq!(current.generation, 3);
    assert_eq!(current.revision_id, 7);
    let kept = store
        .commit_check(&CheckCommit {
            monitor_id: "edge",
            project_id: "shop",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check_result(MonitorStatus::Healthy, None, "ok", Some(12), None),
            now: 4_000,
            notices: &[],
            alerts: &[],
            record_history: true,
            catalog: current,
        })
        .unwrap();
    assert!(kept.committed);
    let recorded: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT catalog_revision FROM check_history WHERE monitor_id = 'edge' AND checked_at = 4000",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(recorded, 7);
}
