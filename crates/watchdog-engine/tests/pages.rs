//! The dashboard overview, the public status and the two HTML pages, read
//! through the shared API after real check cycles.

use std::collections::HashMap;

use serde_json::{json, Value};
use watchdog_core::catalog::{self, Runtime};
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, ApiResponse, DeliveryOutcome, Engine, HttpClient,
    Notifier, Page, ProbeRequest, ProbeResponse, DAILY_DAYS, HTML_CONTENT_TYPE,
};
use watchdog_store::{OutboxRow, SqliteStore};

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const MINUTE: i64 = 60_000;
/// Noon UTC, so an hour either side is the same day.
const NOW: i64 = 20_000 * DAY + 12 * HOUR;
const OPERATOR: &str = "operator-token-for-page-tests-000001";
const READER: &str = "reader-token-for-page-tests-00000001";

/// Two projects. `shop-db` is not public, and `billing-legacy` is public but
/// is never enabled.
const CATALOG: &str = r#"{
  "version": 1,
  "projects": [
    {"id": "shop", "name": "Shop", "senderSecret": "SHOP_BOT_NSEC"},
    {"id": "billing", "name": "Billing", "senderSecret": "BILLING_BOT_NSEC"}
  ],
  "monitors": [
    {"id": "shop-page", "project": "shop", "name": "Shop front page", "kind": "http",
     "enableVar": "ENABLE_SHOP_PAGE", "severity": "critical", "public": true,
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_PAGE_URL", "path": "/"}},
    {"id": "shop-db", "project": "shop", "name": "Shop database proxy", "kind": "http",
     "enableVar": "ENABLE_SHOP_DB", "severity": "critical",
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_DB_URL", "path": "/"}},
    {"id": "billing-api", "project": "billing", "name": "Billing API", "kind": "http",
     "enableVar": "ENABLE_BILLING_API", "severity": "warning", "public": true,
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "BILLING_API_URL", "path": "/"}},
    {"id": "billing-legacy", "project": "billing", "name": "Billing legacy gateway", "kind": "http",
     "enableVar": "ENABLE_BILLING_LEGACY", "severity": "warning", "public": true,
     "http": {"urlVar": "BILLING_LEGACY_URL", "path": "/"}}
  ]
}"#;

const PAGE: &str = "https://shop.example/";
const DB: &str = "https://db.shop.example/";
const BILLING: &str = "https://billing.example/";

/// Answers each monitor's URL with the status scripted for it.
struct Scripted(HashMap<&'static str, u16>);

impl HttpClient for Scripted {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        let status = *self
            .0
            .get(request.url.as_str())
            .unwrap_or_else(|| panic!("an unscripted probe of {}", request.url));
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

type Vars<'a> = &'a [(&'a str, &'a str)];

const BASE: Vars<'static> = &[
    ("ENABLE_SHOP_PAGE", "true"),
    ("ENABLE_SHOP_DB", "true"),
    ("ENABLE_BILLING_API", "true"),
    ("SHOP_PAGE_URL", PAGE),
    ("SHOP_DB_URL", DB),
    ("BILLING_API_URL", BILLING),
    ("ALERTS_ENABLED", "false"),
    ("PUBLIC_STATUS_PAGE", "true"),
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

fn store() -> SqliteStore {
    catalog::configure(Some(CATALOG), Runtime::Native).unwrap();
    SqliteStore::memory().unwrap()
}

/// Runs one check cycle at `now` with the given answer for each monitor.
async fn check(store: &SqliteStore, now: i64, page: u16, db: u16, billing: u16) {
    let get = |key: &str| lookup(&[], key);
    run_check_cycle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        &Scripted(HashMap::from([(PAGE, page), (DB, db), (BILLING, billing)])),
        now,
        now + 30_000,
    )
    .await
    .unwrap();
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

async fn public(store: &SqliteStore, vars: Vars<'_>, now: i64) -> ApiResponse {
    request(store, vars, ApiRequest::PublicStatus, now).await
}

async fn overview(store: &SqliteStore, token: Option<&str>, query: &str) -> ApiResponse {
    request(
        store,
        &[],
        ApiRequest::MonitorsOverview {
            authorization: token.map(|token| format!("Bearer {token}")),
            query: query.into(),
        },
        NOW,
    )
    .await
}

fn header<'a>(response: &'a ApiResponse, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.as_str())
}

/// The services of the public answer as `(group, name, status)`.
fn services(body: &Value) -> Vec<(String, String, String)> {
    body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| {
            group["monitors"].as_array().unwrap().iter().map(|monitor| {
                (
                    group["name"].as_str().unwrap().to_owned(),
                    monitor["name"].as_str().unwrap().to_owned(),
                    monitor["status"].as_str().unwrap().to_owned(),
                )
            })
        })
        .collect()
}

fn service(group: &str, name: &str, status: &str) -> (String, String, String) {
    (group.into(), name.into(), status.into())
}

#[tokio::test]
async fn the_public_status_shows_only_enabled_public_monitors_by_name() {
    let store = store();
    check(&store, NOW - MINUTE, 200, 200, 200).await;

    let response = public(&store, &[], NOW).await;
    assert_eq!(response.status, 200);
    assert_eq!(
        header(&response, "cache-control"),
        Some("public, max-age=30")
    );
    assert_eq!(header(&response, "x-content-type-options"), Some("nosniff"));
    let body = &response.body;
    assert_eq!(body["title"], "Service status");
    assert_eq!(body["status"], "operational");
    assert_eq!(body["generatedAt"], NOW);
    assert_eq!(
        services(body),
        [
            service("Shop", "Shop front page", "operational"),
            service("Billing", "Billing API", "operational"),
        ]
    );

    // Nothing but names, states and ratios leaves the server: no monitor or
    // project id, target, error text, or monitor that is private or off.
    let text = String::from_utf8(response.body_bytes.clone()).unwrap();
    for private in [
        "shop-page",
        "shop-db",
        "billing-api",
        "billing-legacy",
        "Shop database proxy",
        "Billing legacy gateway",
        "example",
        "https",
        "error",
        "latency",
        "\"id\"",
        "incident",
    ] {
        assert!(!text.contains(private), "{private} is in {text}");
    }
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["firstDay", "generatedAt", "groups", "status", "title"]
    );
    let monitor = body["groups"][0]["monitors"][0].as_object().unwrap();
    let mut keys: Vec<&str> = monitor.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["dailyUptime", "name", "status", "uptime"]);
}

#[tokio::test]
async fn the_public_status_is_absent_unless_it_is_turned_on() {
    let store = store();
    check(&store, NOW - MINUTE, 200, 200, 200).await;

    for off in [
        &[("PUBLIC_STATUS_PAGE", "false")][..],
        &[("PUBLIC_STATUS_PAGE", "")],
    ] {
        let response = public(&store, off, NOW).await;
        assert_eq!(response.status, 404);
        assert_eq!(response.body, json!({"error": "not_found"}));
        assert_eq!(
            request(&store, off, ApiRequest::Page(Page::Status), NOW)
                .await
                .status,
            404
        );
    }
    // It never asks for a token, so one that is wrong changes nothing.
    assert_eq!(public(&store, &[], NOW).await.status, 200);
    assert_eq!(
        public(&store, &[("OPERATOR_TOKEN", "")], NOW).await.status,
        200
    );
}

#[tokio::test]
async fn the_overall_state_is_the_worst_public_one_and_ignores_private_monitors() {
    let store = store();
    // Only the private monitor is down.
    check(&store, NOW - 10 * MINUTE, 200, 503, 200).await;
    let body = public(&store, &[], NOW - 9 * MINUTE).await.body;
    assert_eq!(body["status"], "operational");

    // A public monitor of the second project goes down.
    check(&store, NOW - 5 * MINUTE, 200, 503, 503).await;
    let body = public(&store, &[], NOW - 4 * MINUTE).await.body;
    assert_eq!(body["status"], "outage");
    assert_eq!(
        services(&body),
        [
            service("Shop", "Shop front page", "operational"),
            service("Billing", "Billing API", "outage"),
        ]
    );

    // It recovers.
    check(&store, NOW - MINUTE, 200, 503, 200).await;
    assert_eq!(public(&store, &[], NOW).await.body["status"], "operational");
}

#[tokio::test]
async fn a_result_that_is_old_or_was_never_made_is_shown_as_unknown() {
    let store = store();
    // Before the first check there is nothing to report.
    let body = public(&store, &[], NOW).await.body;
    assert_eq!(body["status"], "unknown");
    assert_eq!(
        services(&body),
        [
            service("Shop", "Shop front page", "unknown"),
            service("Billing", "Billing API", "unknown"),
        ]
    );

    check(&store, NOW, 200, 200, 200).await;
    assert_eq!(
        public(&store, &[], NOW + MINUTE).await.body["status"],
        "operational"
    );
    // The checks stopped: the last result is no longer a statement about now.
    let stale = public(&store, &[], NOW + HOUR).await.body;
    assert_eq!(stale["status"], "unknown");
    assert!(services(&stale)
        .iter()
        .all(|(_, _, status)| status == "unknown"));
    // Monitoring is switched off.
    let off = public(&store, &[("WATCHDOG_ENABLED", "false")], NOW + MINUTE)
        .await
        .body;
    assert_eq!(off["status"], "unknown");
}

#[tokio::test]
async fn a_deployment_with_no_public_monitor_publishes_an_empty_page() {
    let store = store();
    check(&store, NOW - MINUTE, 200, 200, 200).await;
    let none: Vars<'_> = &[
        ("ENABLE_SHOP_PAGE", "false"),
        ("ENABLE_BILLING_API", "false"),
    ];
    let body = public(&store, none, NOW).await.body;
    assert_eq!(body["status"], "unknown");
    assert_eq!(body["groups"], json!([]));
}

#[tokio::test]
async fn daily_uptime_covers_ninety_days_and_ends_today() {
    let store = store();
    // Ninety-five days ago is outside the page. Forty days ago one of two
    // checks failed. Today both passed.
    check(&store, NOW - 95 * DAY, 503, 200, 200).await;
    check(&store, NOW - 40 * DAY, 503, 200, 200).await;
    check(&store, NOW - 40 * DAY + HOUR, 200, 200, 200).await;
    check(&store, NOW - HOUR, 200, 200, 200).await;
    check(&store, NOW - MINUTE, 200, 200, 200).await;

    let body = public(&store, &[("PUBLIC_STATUS_TITLE", "Shop status")], NOW)
        .await
        .body;
    assert_eq!(body["title"], "Shop status");
    let today = NOW - NOW % DAY;
    assert_eq!(body["firstDay"], today - (DAILY_DAYS - 1) * DAY);
    let page = &body["groups"][0]["monitors"][0];
    let days = page["dailyUptime"].as_array().unwrap();
    assert_eq!(days.len(), 90);
    assert_eq!(days[89], json!(1.0));
    assert_eq!(days[49], json!(0.5));
    let recorded = days.iter().filter(|day| !day.is_null()).count();
    assert_eq!(recorded, 2);
    assert_eq!(page["uptime"], json!({"7d": 1.0, "30d": 1.0, "90d": 0.75}));

    // The same numbers reach the dashboard, under the monitor's id.
    let response = overview(&store, Some(READER), "days=90").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body["firstDay"], body["firstDay"]);
    let monitor = &response.body["monitors"][0];
    assert_eq!(monitor["id"], "shop-page");
    assert_eq!(monitor["dailyUptime"], page["dailyUptime"]);
    assert_eq!(monitor["uptime"], page["uptime"]);
}

#[tokio::test]
async fn the_overview_lists_every_monitor_with_its_state() {
    let store = store();
    check(&store, NOW - 2 * MINUTE, 200, 503, 200).await;

    let response = overview(&store, Some(OPERATOR), "").await;
    assert_eq!(response.status, 200);
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    let body = &response.body;
    assert_eq!(body["operator"], true);
    assert_eq!(body["generatedAt"], NOW);
    assert_eq!(body["monitoringEnabled"], true);
    assert_eq!(body["alertsEnabled"], false);
    assert_eq!(body["recording"], true);
    assert_eq!(body["scheduler"]["state"], "fresh");
    assert!(body["scheduler"]["catalogRevision"].is_null());
    assert!(body["scheduler"]["headRevision"].is_null());
    assert_eq!(
        body["projects"],
        json!([{"id": "shop", "name": "Shop"}, {"id": "billing", "name": "Billing"}])
    );
    // Without `days` the daily totals are not read.
    assert!(body.get("firstDay").is_none());
    let monitors = body["monitors"].as_array().unwrap();
    let summary: Vec<(&str, &str, bool, bool)> = monitors
        .iter()
        .map(|monitor| {
            assert!(monitor.get("dailyUptime").is_none());
            (
                monitor["id"].as_str().unwrap(),
                monitor["status"].as_str().unwrap(),
                monitor["enabled"].as_bool().unwrap(),
                monitor["public"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("shop-page", "healthy", true, true),
            ("shop-db", "down", true, false),
            ("billing-api", "healthy", true, true),
            ("billing-legacy", "disabled", false, true),
        ]
    );
    let db = &monitors[1];
    assert_eq!(db["name"], "Shop database proxy");
    assert_eq!(db["projectId"], "shop");
    assert_eq!(db["kind"], "http");
    assert_eq!(db["severity"], "critical");
    assert_eq!(db["intervalSeconds"], 60);
    assert_eq!(db["lastCheckAt"], NOW - 2 * MINUTE);
    assert_eq!(db["lastSuccessAt"], Value::Null);
    assert_eq!(db["consecutiveFailures"], 1);
    assert!(db["errorClass"].is_string());
    assert_eq!(db["stale"], false);
    // A monitor that is off has no result to be stale.
    assert_eq!(monitors[3]["stale"], false);
    assert_eq!(monitors[3]["lastCheckAt"], Value::Null);
}

#[tokio::test]
async fn the_overview_needs_a_token_and_says_which_one_it_was_given() {
    let store = store();
    check(&store, NOW - MINUTE, 200, 200, 200).await;

    assert_eq!(overview(&store, None, "").await.status, 401);
    assert_eq!(overview(&store, Some("wrong"), "").await.status, 401);
    let reader = overview(&store, Some(READER), "").await;
    assert_eq!(reader.status, 200);
    assert_eq!(reader.body["operator"], false);
    assert_eq!(
        overview(&store, Some(OPERATOR), "").await.body["operator"],
        true
    );

    // With no token configured the route is closed, not open.
    let unset: Vars<'_> = &[("OPERATOR_TOKEN", ""), ("STATUS_READ_TOKEN", "")];
    let closed = request(
        &store,
        unset,
        ApiRequest::MonitorsOverview {
            authorization: None,
            query: String::new(),
        },
        NOW,
    )
    .await;
    assert_eq!(closed.status, 503);
    assert_eq!(closed.body["error"], "not_configured");
}

#[tokio::test]
async fn the_overview_takes_days_of_zero_or_ninety_only() {
    let store = store();
    assert!(overview(&store, Some(READER), "days=0")
        .await
        .body
        .get("firstDay")
        .is_none());
    assert!(overview(&store, Some(READER), "days=90").await.body["firstDay"].is_i64());
    for bad in ["days=30", "days=91", "days=-1", "days=all", "days="] {
        let response = overview(&store, Some(READER), bad).await;
        assert_eq!(response.status, 400, "{bad}");
        assert_eq!(response.body["error"], "invalid_query");
    }
}

#[tokio::test]
async fn a_stale_result_is_flagged_in_the_overview() {
    let store = store();
    check(&store, NOW - 2 * HOUR, 200, 200, 200).await;
    let body = overview(&store, Some(READER), "").await.body;
    let page = &body["monitors"][0];
    // The stored state is still the last result; the flag says it is old.
    assert_eq!(page["status"], "healthy");
    assert_eq!(page["stale"], true);
}

#[tokio::test]
async fn both_pages_are_served_as_html_without_a_token() {
    let store = store();
    let dashboard = request(&store, &[], ApiRequest::Page(Page::Dashboard), NOW).await;
    assert_eq!(dashboard.status, 200);
    assert_eq!(dashboard.content_type, HTML_CONTENT_TYPE);
    assert!(header(&dashboard, "content-security-policy").is_some());
    let html = String::from_utf8(dashboard.body_bytes).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    // The page holds no data: neither token nor any monitor is in it.
    for secret in [OPERATOR, READER, "shop-page", "Shop front page"] {
        assert!(!html.contains(secret), "{secret}");
    }

    let titled: Vars<'_> = &[("PUBLIC_STATUS_TITLE", "Shop status")];
    let status = request(&store, titled, ApiRequest::Page(Page::Status), NOW).await;
    assert_eq!(status.status, 200);
    assert!(String::from_utf8(status.body_bytes)
        .unwrap()
        .contains("<title>Shop status</title>"));

    let off: Vars<'_> = &[("DASHBOARD_ENABLED", "false")];
    assert_eq!(
        request(&store, off, ApiRequest::Page(Page::Dashboard), NOW)
            .await
            .status,
        404
    );
}
