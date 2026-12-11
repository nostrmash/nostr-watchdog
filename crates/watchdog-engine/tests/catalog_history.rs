use std::sync::{Arc, Mutex};

use serde_json::json;
use watchdog_core::catalog::Runtime;
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, DeliveryOutcome, Engine, HttpClient, Notifier,
    ProbeRequest, ProbeResponse,
};
use watchdog_store::{OutboxRow, SqliteStore};

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");

struct Ready;

impl HttpClient for Ready {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        assert!(
            request.url.starts_with("https://orders.example/"),
            "{}",
            request.url
        );
        Ok(ProbeResponse {
            status: 200,
            headers: Default::default(),
            body: json!({"status": "ready"}).to_string().into_bytes(),
            too_large: false,
        })
    }
}

impl Notifier for Ready {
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

#[tokio::test]
async fn history_for_a_monitor_id_survives_a_catalog_edit_and_removal() {
    catalog::reload(Some(EXAMPLE), Runtime::Native).unwrap();
    let store = SqliteStore::memory().unwrap();
    let url = Arc::new(Mutex::new("https://orders.example/ready".to_string()));
    let urls = Arc::clone(&url);
    let get = move |key: &str| match key {
        "ENABLE_ORDERS_API" => "true".to_owned(),
        "ORDERS_READY_URL" => urls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone(),
        "OPERATOR_TOKEN" => "operator-token-for-removed-history".to_owned(),
        _ => String::new(),
    };
    let settings = load_settings(&get);
    let now = 1_780_000_000_000;
    let later = now + 61_000;
    let gone = later + 61_000;
    let start_clock = ManualClock::new(now);
    let later_clock = ManualClock::new(later);
    let gone_clock = ManualClock::new(gone);
    let engine = Engine {
        store: &store,
        settings: &settings,
        get: &get,
        notifier: &Ready,
        clock: &start_clock,
    };
    run_check_cycle(&engine, &Ready, now, now + 30_000)
        .await
        .unwrap();
    let first = store.recent_checks("orders-api", i64::MAX, 10).unwrap();
    assert_eq!(first.len(), 1, "{first:?}");
    let checked_at = first[0].checked_at;

    *url.lock().unwrap_or_else(|error| error.into_inner()) =
        "https://orders.example/live".to_string();
    let edited = EXAMPLE.replace("\"path\": \"/ready\"", "\"path\": \"/live\"");
    catalog::reload(Some(&edited), Runtime::Native).unwrap();
    run_check_cycle(
        &Engine {
            clock: &later_clock,
            ..engine
        },
        &Ready,
        later,
        later + 30_000,
    )
    .await
    .unwrap();
    let after_edit = store.recent_checks("orders-api", i64::MAX, 10).unwrap();
    assert!(
        after_edit
            .iter()
            .any(|check| check.checked_at == checked_at),
        "{after_edit:?}"
    );
    assert!(after_edit.len() > 1, "{after_edit:?}");

    let removed = EXAMPLE.replace("\"id\": \"orders-api\"", "\"id\": \"orders-edge\"");
    catalog::reload(Some(&removed), Runtime::Native).unwrap();
    assert!(!catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));
    run_check_cycle(
        &Engine {
            clock: &gone_clock,
            ..engine
        },
        &Ready,
        gone,
        gone + 30_000,
    )
    .await
    .unwrap();
    let kept = store.recent_checks("orders-api", i64::MAX, 10).unwrap();
    assert!(
        kept.iter().any(|check| check.checked_at == checked_at),
        "{kept:?}"
    );

    let authorization = Some("Bearer operator-token-for-removed-history".to_string());
    let history = handle(
        &Engine {
            clock: &gone_clock,
            ..engine
        },
        ApiRequest::MonitorHistory {
            authorization: authorization.clone(),
            monitor_id: "orders-api".into(),
            query: String::new(),
        },
        gone,
    )
    .await;
    assert_eq!(history.status, 200, "{:?}", history.body);
    assert!(history.body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["at"] == checked_at));
    let uptime = handle(
        &Engine {
            clock: &gone_clock,
            ..engine
        },
        ApiRequest::MonitorUptime {
            authorization,
            monitor_id: "orders-api".into(),
        },
        gone,
    )
    .await;
    assert_eq!(uptime.status, 200, "{:?}", uptime.body);
    assert!(uptime.body["windows"]["24h"]["checks"].as_i64().unwrap() >= 1);
    let missing = handle(
        &Engine {
            clock: &gone_clock,
            ..engine
        },
        ApiRequest::MonitorHistory {
            authorization: Some("Bearer operator-token-for-removed-history".to_string()),
            monitor_id: "never-stored".into(),
            query: String::new(),
        },
        gone,
    )
    .await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body["error"], "unknown_monitor");
    catalog::reload(None, Runtime::Native).unwrap();
}
