//! Check history, uptime, the incident list and the metrics page, as written
//! by the check cycle and read through the shared API.

use std::cell::RefCell;
use std::collections::VecDeque;

use serde_json::{json, Value};
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, ApiResponse, DeliveryOutcome, Engine, HttpClient,
    Notifier, ProbeRequest, ProbeResponse, JSON_CONTENT_TYPE,
};
use watchdog_store::{OutboxRow, SqliteStore};

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const MINUTE: i64 = 60_000;
/// Noon UTC, so an hour either side is the same day.
const NOW: i64 = 20_000 * DAY + 12 * HOUR;
const OPERATOR: &str = "operator-token-for-history-tests-0001";
const READER: &str = "reader-token-for-history-tests-000001";

/// Answers each probe with the next scripted HTTP status.
struct Scripted {
    statuses: RefCell<VecDeque<u16>>,
}

impl HttpClient for Scripted {
    async fn send(&self, _: ProbeRequest) -> Result<ProbeResponse, String> {
        let status = self
            .statuses
            .borrow_mut()
            .pop_front()
            .expect("an unscripted probe");
        Ok(ProbeResponse {
            status,
            headers: Default::default(),
            body: json!({"status": "ok"}).to_string().into_bytes(),
            too_large: false,
        })
    }
}

struct Silent;

impl Notifier for Silent {
    async fn deliver_nostr(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_marmot(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_telegram(&self, _: &OutboxRow) -> DeliveryOutcome {
        unreachable!()
    }
}

type Vars<'a> = &'a [(&'a str, &'a str)];

const BASE: Vars<'static> = &[
    ("ENABLE_SFS_WEB", "true"),
    ("SFS_WEB_READY_URL", "https://sfs.example/healthcheck"),
    ("ALERTS_ENABLED", "false"),
    ("OPERATOR_TOKEN", OPERATOR),
    ("STATUS_READ_TOKEN", READER),
];

fn lookup(vars: Vars<'_>, key: &str) -> String {
    vars.iter()
        .chain(BASE)
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
        .unwrap_or_default()
        .to_owned()
}

/// Runs one check cycle at `now` in which the monitor answers `status`.
async fn check(store: &SqliteStore, vars: Vars<'_>, now: i64, status: u16) {
    let get = |key: &str| lookup(vars, key);
    let http = Scripted {
        statuses: RefCell::new(VecDeque::from([status])),
    };
    run_check_cycle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        &http,
        now,
        now + 30_000,
    )
    .await
    .unwrap();
    assert!(http.statuses.borrow().is_empty(), "the monitor was not due");
}

async fn request(store: &SqliteStore, vars: Vars<'_>, api: ApiRequest, now: i64) -> ApiResponse {
    let get = |key: &str| lookup(vars, key);
    handle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        api,
        now,
    )
    .await
}

fn bearer(token: &str) -> Option<String> {
    Some(format!("Bearer {token}"))
}

async fn history(store: &SqliteStore, vars: Vars<'_>, query: &str) -> ApiResponse {
    request(
        store,
        vars,
        ApiRequest::MonitorHistory {
            authorization: bearer(READER),
            monitor_id: "sfs-web".into(),
            query: query.into(),
        },
        NOW,
    )
    .await
}

async fn uptime(store: &SqliteStore, vars: Vars<'_>) -> Value {
    let response = request(
        store,
        vars,
        ApiRequest::MonitorUptime {
            authorization: bearer(READER),
            monitor_id: "sfs-web".into(),
        },
        NOW,
    )
    .await;
    assert_eq!(response.status, 200);
    response.body
}

/// Five checks spread over 40 days: two failed, three passed.
async fn forty_days(store: &SqliteStore, vars: Vars<'_>) {
    check(store, vars, NOW - 40 * DAY, 503).await;
    check(store, vars, NOW - 10 * DAY, 200).await;
    check(store, vars, NOW - 3 * DAY, 503).await;
    check(store, vars, NOW - 2 * HOUR, 200).await;
    check(store, vars, NOW - HOUR, 200).await;
}

#[tokio::test]
async fn uptime_is_reported_for_a_day_a_week_a_month_and_a_quarter() {
    let store = SqliteStore::memory().unwrap();
    forty_days(&store, &[]).await;

    let body = uptime(&store, &[]).await;
    assert_eq!(body["monitorId"], "sfs-web");
    assert_eq!(body["recording"], true);
    let window = |name: &str| {
        let window = &body["windows"][name];
        (
            window["checks"].as_i64().unwrap(),
            window["down"].as_i64().unwrap(),
            window["uptime"].as_f64().unwrap(),
        )
    };
    assert_eq!(window("24h"), (2, 0, 1.0));
    assert_eq!(window("7d"), (3, 1, 0.666667));
    assert_eq!(window("30d"), (4, 1, 0.75));
    assert_eq!(window("90d"), (5, 2, 0.6));

    // One entry per day that had a check, oldest first.
    let days = body["days"].as_array().unwrap();
    assert_eq!(days.len(), 4);
    assert_eq!(days[0]["dayStart"], json!(NOW - 12 * HOUR - 40 * DAY));
    assert_eq!(days[0]["uptime"], json!(0.0));
    assert_eq!(days[3]["date"], "2024-10-04");
    assert_eq!(days[3]["checks"], 2);
    assert_eq!(days[3]["uptime"], json!(1.0));
}

#[tokio::test]
async fn daily_totals_outlive_the_individual_checks() {
    let store = SqliteStore::memory().unwrap();
    forty_days(&store, &[]).await;

    // The cycle prunes. Checks older than a week are gone, and the uptime
    // above was still computed from their daily totals.
    let response = history(&store, &[], "").await;
    assert_eq!(response.status, 200);
    let checks = response.body["checks"].as_array().unwrap();
    assert_eq!(
        checks
            .iter()
            .map(|check| (
                check["at"].as_i64().unwrap(),
                check["status"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [
            (NOW - HOUR, "healthy"),
            (NOW - 2 * HOUR, "healthy"),
            (NOW - 3 * DAY, "down"),
        ]
    );
    assert_eq!(checks[0]["errorClass"], Value::Null);
    assert!(checks[2]["errorClass"].is_string());
    assert_eq!(response.body["nextBefore"], Value::Null);
    assert_eq!(uptime(&store, &[]).await["windows"]["90d"]["checks"], 5);
}

#[tokio::test]
async fn history_pages_backwards_with_a_limit() {
    let store = SqliteStore::memory().unwrap();
    for minute in (1..=5).rev() {
        check(&store, &[], NOW - minute * MINUTE, 200).await;
    }
    let times = |body: &Value| -> Vec<i64> {
        body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| (NOW - check["at"].as_i64().unwrap()) / MINUTE)
            .collect()
    };
    let first = history(&store, &[], "limit=2").await.body;
    assert_eq!(times(&first), [1, 2]);
    let next = first["nextBefore"].as_i64().unwrap();
    assert_eq!(next, NOW - 2 * MINUTE);
    let second = history(&store, &[], &format!("limit=2&before={next}"))
        .await
        .body;
    assert_eq!(times(&second), [3, 4]);
    let last = history(
        &store,
        &[],
        &format!("limit=2&before={}", second["nextBefore"]),
    )
    .await
    .body;
    assert_eq!(times(&last), [5]);
    // A short page is the last one.
    assert_eq!(last["nextBefore"], Value::Null);
}

#[tokio::test]
async fn a_bad_query_or_an_unknown_monitor_is_refused() {
    let store = SqliteStore::memory().unwrap();
    for query in [
        "limit=0",
        "limit=1001",
        "limit=ten",
        "before=yesterday",
        "limit=1%30",
    ] {
        let response = history(&store, &[], query).await;
        assert_eq!(response.status, 400, "{query}");
        assert_eq!(response.body["error"], "invalid_query");
    }
    for api in [
        ApiRequest::MonitorHistory {
            authorization: bearer(READER),
            monitor_id: "no-such-monitor".into(),
            query: String::new(),
        },
        ApiRequest::MonitorUptime {
            authorization: bearer(READER),
            monitor_id: "no-such-monitor".into(),
        },
    ] {
        let response = request(&store, &[], api, NOW).await;
        assert_eq!(response.status, 404);
        assert_eq!(response.body["error"], "unknown_monitor");
    }
    for query in ["status=acknowledged", "limit=201", "monitor=a%20b"] {
        let response = request(
            &store,
            &[],
            ApiRequest::Incidents {
                authorization: bearer(OPERATOR),
                query: query.into(),
            },
            NOW,
        )
        .await;
        assert_eq!(response.status, 400, "{query}");
    }
}

#[tokio::test]
async fn the_read_token_reads_history_and_metrics_but_not_incidents() {
    let store = SqliteStore::memory().unwrap();
    let requests = |authorization: Option<String>| {
        [
            ApiRequest::MonitorHistory {
                authorization: authorization.clone(),
                monitor_id: "sfs-web".into(),
                query: String::new(),
            },
            ApiRequest::MonitorUptime {
                authorization: authorization.clone(),
                monitor_id: "sfs-web".into(),
            },
            ApiRequest::Metrics {
                authorization: authorization.clone(),
            },
            ApiRequest::Incidents {
                authorization,
                query: String::new(),
            },
        ]
    };
    let statuses = |authorization: Option<String>| {
        let store = &store;
        async move {
            let mut statuses = Vec::new();
            for api in requests(authorization) {
                statuses.push(request(store, &[], api, NOW).await.status);
            }
            statuses
        }
    };
    assert_eq!(statuses(None).await, [401, 401, 401, 401]);
    assert_eq!(statuses(bearer("not-a-token")).await, [401, 401, 401, 401]);
    assert_eq!(statuses(bearer(OPERATOR)).await, [200, 200, 200, 200]);
    // Incident reasons can quote what a service answered, so the read token
    // does not list them.
    assert_eq!(statuses(bearer(READER)).await, [200, 200, 200, 401]);

    // With no token configured nothing is served.
    let unset: Vars = &[("OPERATOR_TOKEN", ""), ("STATUS_READ_TOKEN", "")];
    for api in requests(bearer(OPERATOR)) {
        assert_eq!(request(&store, unset, api, NOW).await.status, 503);
    }
}

#[tokio::test]
async fn incidents_are_listed_while_open_and_after_they_close() {
    let store = SqliteStore::memory().unwrap();
    let start = NOW - 10 * MINUTE;
    // Two failures open an incident. Two passes close it.
    for (minute, status) in [(0, 503), (1, 503), (2, 200), (3, 200), (4, 503), (5, 503)] {
        check(&store, &[], start + minute * MINUTE, status).await;
    }
    let list = |query: &'static str| {
        let store = &store;
        async move {
            let response = request(
                store,
                &[],
                ApiRequest::Incidents {
                    authorization: bearer(OPERATOR),
                    query: query.into(),
                },
                NOW,
            )
            .await;
            assert_eq!(response.status, 200);
            response.body["incidents"].as_array().unwrap().clone()
        }
    };
    let all = list("").await;
    assert_eq!(all.len(), 2);
    // Newest first: the open one, then the closed one.
    assert_eq!(all[0]["status"], "open");
    assert_eq!(all[0]["monitorId"], "sfs-web");
    assert_eq!(all[0]["projectId"], "smartflowsocial");
    assert_eq!(all[0]["severity"], "critical");
    assert_eq!(all[0]["openedAt"], json!(start + 5 * MINUTE));
    assert_eq!(all[0]["closedAt"], Value::Null);
    assert_eq!(all[0]["durationMs"], Value::Null);
    assert_eq!(all[1]["status"], "closed");
    assert_eq!(all[1]["openedAt"], json!(start + MINUTE));
    assert_eq!(all[1]["closedAt"], json!(start + 3 * MINUTE));
    assert_eq!(all[1]["durationMs"], json!(2 * MINUTE));
    assert!(all[1]["openReason"].is_string());

    assert_eq!(list("status=open").await.len(), 1);
    assert_eq!(list("status=closed").await[0]["id"], all[1]["id"]);
    assert_eq!(list("monitor=sfs-web&limit=1").await.len(), 1);
    assert!(list("monitor=sfs-blossom").await.is_empty());
}

#[tokio::test]
async fn the_metrics_page_is_prometheus_text_for_the_enabled_monitors() {
    let store = SqliteStore::memory().unwrap();
    check(&store, &[], NOW - 2 * MINUTE, 503).await;
    check(&store, &[], NOW - MINUTE, 503).await;

    let response = request(
        &store,
        &[],
        ApiRequest::Metrics {
            authorization: bearer(READER),
        },
        NOW,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(
        response.content_type,
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(response.signature, None);
    let text = String::from_utf8(response.body_bytes).unwrap();
    let labels = "project=\"smartflowsocial\",monitor=\"sfs-web\"";
    assert!(text.contains(&format!(
        "watchdog_monitor_status{{{labels},status=\"down\"}} 1\n"
    )));
    assert!(text.contains(&format!(
        "watchdog_monitor_consecutive_failures{{{labels}}} 2\n"
    )));
    assert!(text.contains(&format!(
        "watchdog_monitor_last_check_timestamp_seconds{{{labels}}} {}\n",
        (NOW - MINUTE) / 1000
    )));
    assert!(text.contains(
        "watchdog_incidents_open{project=\"smartflowsocial\",severity=\"critical\"} 1\n"
    ));
    assert!(text.contains("watchdog_job_last_run_failed{job=\"checks\"} 0\n"));
    assert!(text.contains("watchdog_alerts_enabled 0\n"));
    // A monitor that is not switched on has no series.
    assert!(!text.contains("sfs-blossom"));

    // A refusal is still JSON.
    let refused = request(
        &store,
        &[],
        ApiRequest::Metrics {
            authorization: None,
        },
        NOW,
    )
    .await;
    assert_eq!(refused.status, 401);
    assert_eq!(refused.content_type, JSON_CONTENT_TYPE);
}

#[tokio::test]
async fn nothing_is_recorded_when_check_history_is_switched_off() {
    let store = SqliteStore::memory().unwrap();
    let off: Vars = &[("CHECK_HISTORY", "false")];
    check(&store, off, NOW - 2 * MINUTE, 200).await;
    check(&store, off, NOW - MINUTE, 503).await;

    let response = history(&store, off, "").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body["recording"], false);
    assert!(response.body["checks"].as_array().unwrap().is_empty());
    let body = uptime(&store, off).await;
    assert_eq!(body["recording"], false);
    assert_eq!(body["windows"]["24h"]["checks"], 0);
    assert_eq!(body["windows"]["24h"]["uptime"], Value::Null);
    assert!(body["days"].as_array().unwrap().is_empty());

    // The check itself was still stored: the metrics page reads the monitor row.
    let metrics = request(
        &store,
        off,
        ApiRequest::Metrics {
            authorization: bearer(READER),
        },
        NOW,
    )
    .await;
    assert!(String::from_utf8(metrics.body_bytes)
        .unwrap()
        .contains("watchdog_monitor_last_check_timestamp_seconds{"));
}
