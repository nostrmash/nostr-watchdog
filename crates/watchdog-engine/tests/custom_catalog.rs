use std::sync::{Mutex, MutexGuard};

use serde_json::{json, Value};
use watchdog_core::catalog::Runtime;
use watchdog_core::domain::{AlertClass, Destination};
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, DeliveryOutcome, Engine, HttpClient, Notifier,
    ProbeRequest, ProbeResponse,
};
use watchdog_store::{ClaimKind, OutboxClaim, OutboxRow, SqliteStore};

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");

struct Fixture(bool);

impl HttpClient for Fixture {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        assert_eq!(request.url, "https://orders.example/ready");
        Ok(ProbeResponse {
            status: 200,
            headers: Default::default(),
            body: json!({"status": if self.0 { "ready" } else { "down" }})
                .to_string()
                .into_bytes(),
            too_large: false,
        })
    }
}

impl Notifier for Fixture {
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

fn catalog_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

#[tokio::test]
async fn external_catalog_drives_readiness_heartbeat_and_project_pages() {
    let _lock = catalog_lock();
    // Invalid catalogs fail closed and never replace the active catalog.
    for bad in [
        "",
        &EXAMPLE.replace(
            "\"urlVar\"",
            "\"bearerSecret\":\"OPERATOR_TOKEN\",\"urlVar\"",
        ),
        "{}",
        &EXAMPLE.replace("orders-worker", "orders-api"),
        &EXAMPLE.replace("\"project\": \"orders\"", "\"project\": \"missing\""),
        &EXAMPLE.replace("\"enableVar\"", "\"enableTypo\""),
    ] {
        assert!(catalog::configure(Some(bad), Runtime::Native).is_err());
    }
    catalog::configure(Some(EXAMPLE), Runtime::Native).unwrap();
    catalog::configure(Some(EXAMPLE), Runtime::Native).unwrap();
    assert!(catalog::configure(None, Runtime::Native).is_err());
    assert_eq!(catalog::projects().len(), 1);
    assert!(!catalog::known_project("smartflowsocial"));

    let store = SqliteStore::memory().unwrap();
    let get = |key: &str| {
        match key {
            "ENABLE_ORDERS_API" | "ENABLE_MARMOT" => "true",
            "ENABLE_NIP17" | "ALERTS_ENABLED" => "false",
            "ORDERS_READY_URL" => "https://orders.example/ready",
            "HEARTBEAT_KEYS" => r#"{"orders-worker":"public-heartbeat-test-vector-key-0001"}"#,
            _ => "",
        }
        .to_owned()
    };
    let settings = load_settings(get);
    let at = 1_780_000_000_000;
    let ts = (at / 1000i64).to_string();
    let nonce = "catalog-test-nonce-01";
    let body = br#"{"idle":true}"#;
    let canonical = watchdog_core::crypto::canonical_heartbeat(
        &ts,
        nonce,
        "POST",
        "/v1/heartbeats/orders-worker",
        body,
    );
    let signature =
        watchdog_core::crypto::hmac_sha256_hex("public-heartbeat-test-vector-key-0001", &canonical);
    let result = handle(
        &Engine {
            store: &store,
            settings: &settings,
            get: &get,
            notifier: &Fixture(true),
            clock: &ManualClock::new(at),
        },
        ApiRequest::Heartbeat {
            monitor_id: "orders-worker".into(),
            content_type: "application/json".into(),
            timestamp: ts,
            nonce: nonce.into(),
            signature,
            body: body.to_vec(),
        },
        at,
    )
    .await;
    assert_eq!(result.status, 200, "{}", result.body);

    for (i, ready) in [true, false, false, true, true].into_iter().enumerate() {
        let now = at + i as i64 * 61_000;
        run_check_cycle(
            &Engine {
                store: &store,
                settings: &settings,
                get: &get,
                notifier: &Fixture(ready),
                clock: &ManualClock::new(now),
            },
            &Fixture(ready),
            now,
            now + 30_000,
        )
        .await
        .unwrap();
    }
    let rows = store
        .claim_outbox(&OutboxClaim {
            now: at + 305_000,
            claim_until: at + 365_000,
            destination: Some(Destination::Marmot),
            limit: 10,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|r| r.alert_class == AlertClass::Outage));
    assert!(rows.iter().any(|r| r.alert_class == AlertClass::Recovery));
    assert!(rows[0].incident_id.is_some());
    assert_eq!(rows[0].incident_id, rows[1].incident_id);
    assert!(rows.iter().all(|r| r.project_id == "orders"
        && r.monitor_id == "orders-api"
        && r.payload_text.contains("Orders API readiness")));
    let observations = store.monitor_observations().unwrap();
    let view = watchdog_engine::monitor_diagnostics(&settings, &get, &observations);
    assert_eq!(view["monitors"][0]["status"], "healthy");
    assert_eq!(
        view["monitors"][1]["heartbeat"]["receivedAt"],
        Value::from(at)
    );
    assert_eq!(
        store.transport_evidence().unwrap()["projects"][0]["projectId"],
        "orders"
    );

    let running = catalog::active_source().expect("the example catalog is installed");
    let broken = running.replacen("\"version\": 1", "\"version\": 9", 1);
    let rejected = catalog::reload(Some(&broken), Runtime::Native).unwrap_err();
    assert!(!rejected.is_empty(), "{rejected}");
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));
    catalog::reload(
        Some(&running.replacen("Orders API readiness", "Orders Edge readiness", 1)),
        Runtime::Native,
    )
    .unwrap();
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.display_name == "Orders Edge readiness"));
    catalog::reload(Some(&running), Runtime::Native).unwrap();
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.display_name == "Orders API readiness"));
    catalog::reload(None, Runtime::Native).unwrap();
    assert!(catalog::active_source().is_none());
    assert!(catalog::project_by_id("smartflowsocial").is_some());
}

struct ReplaceOnProbe;

impl HttpClient for ReplaceOnProbe {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        assert_eq!(request.url, "https://orders.example/ready");
        let current = catalog::active_source().expect("example catalog");
        catalog::reload(
            Some(&current.replace("\"path\": \"/ready\"", "\"path\": \"/live\"")),
            Runtime::Native,
        )
        .unwrap();
        Ok(ProbeResponse {
            status: 500,
            headers: Default::default(),
            body: Vec::new(),
            too_large: false,
        })
    }
}

impl Notifier for ReplaceOnProbe {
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
async fn a_probe_is_discarded_when_the_catalog_target_changes() {
    let _lock = catalog_lock();
    catalog::reload(Some(EXAMPLE), Runtime::Native).unwrap();
    let store = SqliteStore::memory().unwrap();
    let get = |key: &str| {
        match key {
            "ENABLE_ORDERS_API" => "true",
            "ORDERS_READY_URL" => "https://orders.example/ready",
            _ => "",
        }
        .to_owned()
    };
    let settings = load_settings(get);
    let now = 1_780_000_000_000;
    run_check_cycle(
        &Engine {
            store: &store,
            settings: &settings,
            get: &get,
            notifier: &ReplaceOnProbe,
            clock: &watchdog_core::clock::ManualClock::new(now),
        },
        &ReplaceOnProbe,
        now,
        now + 30_000,
    )
    .await
    .unwrap();
    assert!(store.last_checks().unwrap().is_empty());
    catalog::reload(None, Runtime::Native).unwrap();
}
