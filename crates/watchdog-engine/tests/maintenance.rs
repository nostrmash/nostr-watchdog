//! Maintenance windows, from the request that starts one to what the check
//! cycle and the read routes do while it lasts.

use std::collections::HashMap;

use serde_json::{json, Value};
use watchdog_core::catalog::{self, Runtime};
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, ApiResponse, DeliveryOutcome, Engine, HttpClient,
    Notifier, ProbeRequest, ProbeResponse,
};
use watchdog_store::{IncidentFilter, IncidentRecord, OutboxRow, SqliteStore};

const DAY: i64 = 86_400_000;
const MINUTE: i64 = 60_000;
/// Noon UTC.
const NOW: i64 = 20_000 * DAY + 12 * 3_600_000;
const OPERATOR: &str = "operator-token-for-window-tests-0001";
const READER: &str = "reader-token-for-window-tests-000001";

const CATALOG: &str = r#"{
  "version": 1,
  "projects": [
    {"id": "shop", "name": "Shop", "senderSecret": "SHOP_BOT_NSEC"}
  ],
  "monitors": [
    {"id": "shop-page", "project": "shop", "name": "Shop front page", "kind": "http",
     "enableVar": "ENABLE_SHOP_PAGE", "severity": "critical", "public": true,
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_PAGE_URL", "path": "/"}},
    {"id": "shop-api", "project": "shop", "name": "Shop API", "kind": "http",
     "enableVar": "ENABLE_SHOP_API", "severity": "critical", "public": true,
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_API_URL", "path": "/"}}
  ]
}"#;

const PAGE: &str = "https://shop.example/";
const API: &str = "https://api.shop.example/";

/// Answers each scripted URL. A probe of any other URL fails the test, which
/// is how these tests show that a monitor was not checked.
struct Scripted(HashMap<&'static str, u16>);

impl HttpClient for Scripted {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        let status = *self
            .0
            .get(request.url.as_str())
            .unwrap_or_else(|| panic!("an unexpected probe of {}", request.url));
        Ok(ProbeResponse {
            status,
            headers: Default::default(),
            body: b"ok".to_vec(),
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

fn lookup(key: &str) -> String {
    match key {
        "ENABLE_SHOP_PAGE" | "ENABLE_SHOP_API" | "PUBLIC_STATUS_PAGE" => "true",
        "SHOP_PAGE_URL" => PAGE,
        "SHOP_API_URL" => API,
        "ALERTS_ENABLED" => "false",
        "CRITICAL_REMINDER_SECONDS" => "300",
        "OPERATOR_TOKEN" => OPERATOR,
        "STATUS_READ_TOKEN" => READER,
        _ => "",
    }
    .to_string()
}

fn store() -> SqliteStore {
    catalog::configure(Some(CATALOG), Runtime::Native).unwrap();
    SqliteStore::memory().unwrap()
}

/// Runs one check cycle at `now`. A monitor without an answer must not be probed.
async fn check(store: &SqliteStore, now: i64, answers: &[(&'static str, u16)]) {
    run_check_cycle(
        &Engine {
            store,
            settings: &load_settings(lookup),
            get: &lookup,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        &Scripted(answers.iter().copied().collect()),
        now,
        now + 30_000,
    )
    .await
    .unwrap();
}

async fn request(store: &SqliteStore, api: ApiRequest, now: i64) -> ApiResponse {
    handle(
        &Engine {
            store,
            settings: &load_settings(lookup),
            get: &lookup,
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

async fn start(store: &SqliteStore, monitor_id: &str, body: Value, now: i64) -> ApiResponse {
    request(
        store,
        ApiRequest::MaintenanceStart {
            authorization: bearer(OPERATOR),
            monitor_id: monitor_id.into(),
            body: body.to_string().into_bytes(),
        },
        now,
    )
    .await
}

async fn end(store: &SqliteStore, id: &str, now: i64) -> ApiResponse {
    request(
        store,
        ApiRequest::MaintenanceEnd {
            authorization: bearer(OPERATOR),
            id: id.into(),
        },
        now,
    )
    .await
}

async fn windows(store: &SqliteStore, now: i64) -> Vec<Value> {
    let response = request(
        store,
        ApiRequest::MaintenanceList {
            authorization: bearer(READER),
        },
        now,
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.body);
    response.body["windows"].as_array().unwrap().clone()
}

fn open_incidents(store: &SqliteStore) -> Vec<IncidentRecord> {
    store
        .list_incidents(&IncidentFilter {
            status: Some("open"),
            monitor_id: None,
            limit: 10,
        })
        .unwrap()
}

fn checks_of(store: &SqliteStore, monitor_id: &str) -> usize {
    store
        .recent_checks(monitor_id, i64::MAX, 100)
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_monitor_inside_a_window_is_not_checked_and_nothing_is_recorded_for_it() {
    let store = store();
    check(&store, NOW, &[(PAGE, 200), (API, 200)]).await;

    let started = start(&store, "shop-page", json!({"minutes": 30}), NOW + 1_000).await;
    assert_eq!(started.status, 201, "{}", started.body);
    assert_eq!(started.body["monitorId"], "shop-page");
    assert_eq!(started.body["startsAt"], NOW + 1_000);
    assert_eq!(started.body["endsAt"], NOW + 1_000 + 30 * MINUTE);
    assert_eq!(started.body["active"], true);
    assert_eq!(started.body["note"], Value::Null);

    // The page is down for the whole window. Only the other monitor is probed.
    for minute in 1..=30 {
        check(&store, NOW + minute * MINUTE, &[(API, 200)]).await;
    }
    assert_eq!(checks_of(&store, "shop-page"), 1);
    assert_eq!(checks_of(&store, "shop-api"), 31);
    assert!(open_incidents(&store).is_empty());

    // The window has ended, and the first check after it counts.
    check(&store, NOW + 31 * MINUTE, &[(PAGE, 500), (API, 200)]).await;
    assert_eq!(checks_of(&store, "shop-page"), 2);
    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].monitor_id, "shop-page");
    assert_eq!(open[0].opened_at, NOW + 31 * MINUTE);
}

#[tokio::test]
async fn an_open_incident_stays_open_through_a_window_and_is_not_reminded() {
    let store = store();
    check(&store, NOW, &[(PAGE, 500), (API, 200)]).await;
    assert_eq!(open_incidents(&store).len(), 1);

    let started = start(&store, "shop-page", json!({"minutes": 120}), NOW + 1_000).await;
    let id = started.body["id"].as_str().unwrap().to_string();
    for minute in 1..=30 {
        check(&store, NOW + minute * MINUTE, &[(API, 200)]).await;
    }
    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].reminder_count, 0);

    // Ending the window early brings the checks, and the reminders, back.
    let ended = end(&store, &id, NOW + 30 * MINUTE + 1_000).await;
    assert_eq!(ended.status, 200, "{}", ended.body);
    assert_eq!(ended.body, json!({"id": id, "status": "ended"}));
    check(&store, NOW + 31 * MINUTE, &[(PAGE, 500), (API, 200)]).await;
    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].reminder_count, 1);
}

#[tokio::test]
async fn a_window_that_starts_later_changes_nothing_until_then() {
    let store = store();
    let later = NOW + 10 * MINUTE;
    let planned = start(
        &store,
        "shop-page",
        json!({"minutes": 5, "startsAt": later, "note": "database upgrade"}),
        NOW,
    )
    .await;
    assert_eq!(planned.status, 201, "{}", planned.body);
    assert_eq!(planned.body["active"], false);
    assert_eq!(planned.body["note"], "database upgrade");

    for minute in 0..10 {
        check(&store, NOW + minute * MINUTE, &[(PAGE, 200), (API, 200)]).await;
    }
    for minute in 10..15 {
        check(&store, NOW + minute * MINUTE, &[(API, 200)]).await;
    }
    check(&store, NOW + 15 * MINUTE, &[(PAGE, 200), (API, 200)]).await;
    assert_eq!(checks_of(&store, "shop-page"), 11);

    let listed = windows(&store, NOW).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], planned.body["id"]);
    assert_eq!(windows(&store, later).await[0]["active"], true);
    assert!(windows(&store, later + 5 * MINUTE).await.is_empty());
}

#[tokio::test]
async fn only_the_operator_token_starts_or_ends_a_window() {
    let store = store();
    let body = || json!({"minutes": 30}).to_string().into_bytes();
    for authorization in [None, bearer(READER), bearer("wrong")] {
        let refused = request(
            &store,
            ApiRequest::MaintenanceStart {
                authorization: authorization.clone(),
                monitor_id: "shop-page".into(),
                body: body(),
            },
            NOW,
        )
        .await;
        assert_eq!(refused.status, 401, "{authorization:?}");
        let refused = request(
            &store,
            ApiRequest::MaintenanceEnd {
                authorization,
                id: "mw_any".into(),
            },
            NOW,
        )
        .await;
        assert_eq!(refused.status, 401);
    }
    let unread = request(
        &store,
        ApiRequest::MaintenanceList {
            authorization: None,
        },
        NOW,
    )
    .await;
    assert_eq!(unread.status, 401);
    assert!(windows(&store, NOW).await.is_empty());
}

#[tokio::test]
async fn a_request_for_an_unknown_monitor_or_window_or_with_a_bad_body_is_refused() {
    let store = store();
    let unknown = start(&store, "shop-missing", json!({"minutes": 30}), NOW).await;
    assert_eq!(unknown.status, 404);
    for body in [
        json!({"minutes": 0}),
        json!({"minutes": 50_000}),
        json!({"startsAt": NOW - DAY}),
        json!({"hours": 2}),
        json!([30]),
    ] {
        let refused = start(&store, "shop-page", body.clone(), NOW).await;
        assert_eq!(refused.status, 400, "{body}");
        assert_eq!(refused.body["error"], "bad_request");
    }
    assert!(windows(&store, NOW).await.is_empty());

    assert_eq!(end(&store, "mw_missing", NOW).await.status, 404);
    let started = start(&store, "shop-page", json!({}), NOW).await;
    let id = started.body["id"].as_str().unwrap().to_string();
    assert_eq!(started.body["endsAt"], NOW + 60 * MINUTE);
    assert_eq!(end(&store, &id, NOW + MINUTE).await.status, 200);
    assert_eq!(end(&store, &id, NOW + 2 * MINUTE).await.status, 404);
}

#[tokio::test]
async fn no_more_than_a_hundred_windows_wait_at_once() {
    let store = store();
    for _ in 0..100 {
        let started = start(&store, "shop-page", json!({"minutes": 5}), NOW).await;
        assert_eq!(started.status, 201);
    }
    let refused = start(&store, "shop-api", json!({"minutes": 5}), NOW).await;
    assert_eq!(refused.status, 409);
    assert_eq!(refused.body["error"], "maintenance_limit");

    // Once they have ended there is room again.
    let later = start(&store, "shop-api", json!({"minutes": 5}), NOW + 5 * MINUTE).await;
    assert_eq!(later.status, 201);
}

#[tokio::test]
async fn the_read_routes_say_maintenance_and_do_not_call_the_old_result_stale() {
    let store = store();
    check(&store, NOW, &[(PAGE, 200), (API, 200)]).await;
    let started = start(
        &store,
        "shop-page",
        json!({"minutes": 120, "note": "moving hosts"}),
        NOW + 1_000,
    )
    .await;
    for minute in 1..=60 {
        check(&store, NOW + minute * MINUTE, &[(API, 200)]).await;
    }
    let now = NOW + 60 * MINUTE + 1_000;

    let overview = request(
        &store,
        ApiRequest::MonitorsOverview {
            authorization: bearer(READER),
            query: String::new(),
        },
        now,
    )
    .await;
    assert_eq!(overview.status, 200, "{}", overview.body);
    let monitors = overview.body["monitors"].as_array().unwrap();
    assert_eq!(monitors[0]["id"], "shop-page");
    assert_eq!(monitors[0]["status"], "healthy");
    assert_eq!(monitors[0]["stale"], false);
    assert_eq!(monitors[0]["maintenance"]["id"], started.body["id"]);
    assert_eq!(monitors[0]["maintenance"]["note"], "moving hosts");
    assert_eq!(monitors[0]["maintenance"]["endsAt"], started.body["endsAt"]);
    assert_eq!(monitors[1]["maintenance"], Value::Null);
    assert_eq!(
        overview.body["maintenanceWindows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let status = request(
        &store,
        ApiRequest::Status {
            authorization: bearer(READER),
            marmot_supported: false,
        },
        now,
    )
    .await;
    assert_eq!(status.body["monitors"]["inMaintenance"], 1);
    assert_eq!(status.body["staleMonitorResults"], 0);

    let public = request(&store, ApiRequest::PublicStatus, now).await;
    assert_eq!(public.status, 200);
    assert_eq!(public.body["status"], "maintenance");
    let services = public.body["groups"][0]["monitors"].as_array().unwrap();
    assert_eq!(services[0]["status"], "maintenance");
    assert_eq!(services[1]["status"], "operational");
    // A visitor is not told why.
    assert!(!public.body.to_string().contains("moving hosts"));

    let metrics = request(
        &store,
        ApiRequest::Metrics {
            authorization: bearer(READER),
        },
        now,
    )
    .await;
    let text = String::from_utf8(metrics.body_bytes).unwrap();
    assert!(
        text.contains("watchdog_monitor_maintenance{project=\"shop\",monitor=\"shop-page\"} 1\n")
    );
    assert!(
        text.contains("watchdog_monitor_maintenance{project=\"shop\",monitor=\"shop-api\"} 0\n")
    );

    // Without the window the same stored result is stale.
    let id = started.body["id"].as_str().unwrap();
    assert_eq!(end(&store, id, now).await.status, 200);
    let overview = request(
        &store,
        ApiRequest::MonitorsOverview {
            authorization: bearer(READER),
            query: String::new(),
        },
        now,
    )
    .await;
    assert_eq!(overview.body["monitors"][0]["stale"], true);
    assert_eq!(overview.body["monitors"][0]["maintenance"], Value::Null);
    let public = request(&store, ApiRequest::PublicStatus, now).await;
    assert_eq!(public.body["groups"][0]["monitors"][0]["status"], "unknown");
}

#[tokio::test]
async fn an_outage_elsewhere_outranks_maintenance_on_the_public_page() {
    let store = store();
    check(&store, NOW, &[(PAGE, 200), (API, 500)]).await;
    start(&store, "shop-page", json!({"minutes": 30}), NOW + 1_000).await;

    let public = request(&store, ApiRequest::PublicStatus, NOW + 2_000).await;

    assert_eq!(public.body["status"], "outage");
    let services = public.body["groups"][0]["monitors"].as_array().unwrap();
    assert_eq!(services[0]["status"], "maintenance");
    assert_eq!(services[1]["status"], "outage");
}
