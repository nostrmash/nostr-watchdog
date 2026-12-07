//! The `http`, `tcp`, `dns` and `tls_expiry` kinds, from a catalog through
//! the check cycle to the alerts they queue.

use std::cell::{Cell, RefCell};

use serde_json::{json, Value};
use watchdog_core::catalog::Runtime;
use watchdog_core::domain::{AlertClass, Destination};
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    run_check_cycle, ConnectRequest, DeliveryOutcome, Engine, HttpClient, Notifier, ProbeRequest,
    ProbeResponse,
};
use watchdog_store::{ClaimKind, OutboxClaim, OutboxRow, SqliteStore};

const CATALOG: &str = include_str!("../../../examples/shop/catalog.json");

const DAY_MS: i64 = 86_400_000;

/// What the outside world answers, and what the checks asked of it.
struct World {
    page: RefCell<&'static str>,
    port_open: Cell<bool>,
    address: RefCell<&'static str>,
    certificate_days: Cell<i64>,
    now: Cell<i64>,
    connections: RefCell<Vec<(String, u16, u128)>>,
    urls: RefCell<Vec<String>>,
}

impl HttpClient for World {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        self.urls.borrow_mut().push(request.url.clone());
        let body = if request
            .url
            .starts_with("https://cloudflare-dns.com/dns-query?")
        {
            assert_eq!(request.headers["accept"], "application/dns-json");
            json!({"Status": 0, "Answer": [{"name": "shop.example", "type": 1, "TTL": 60,
                                             "data": *self.address.borrow()}]})
            .to_string()
        } else {
            assert_eq!(request.url, "https://shop.example/");
            self.page.borrow().to_string()
        };
        Ok(ProbeResponse {
            status: 200,
            headers: Default::default(),
            body: body.into_bytes(),
            too_large: false,
        })
    }

    async fn connect(&self, request: ConnectRequest) -> Result<(), String> {
        self.connections.borrow_mut().push((
            request.host,
            request.port,
            request.timeout.as_millis(),
        ));
        if self.port_open.get() {
            Ok(())
        } else {
            Err("probe_connect_failed".to_string())
        }
    }

    async fn certificate_expiry(&self, request: ConnectRequest) -> Result<i64, String> {
        assert_eq!((request.host.as_str(), request.port), ("shop.example", 443));
        Ok((self.now.get() + self.certificate_days.get() * DAY_MS + 3_600_000) / 1000)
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

fn get(key: &str) -> String {
    match key {
        "ENABLE_SHOP_PAGE" | "ENABLE_SHOP_DB" | "ENABLE_SHOP_DNS" | "ENABLE_SHOP_CERT"
        | "ENABLE_MARMOT" => "true",
        "ENABLE_NIP17" | "ALERTS_ENABLED" => "false",
        "SHOP_URL" => "https://shop.example/",
        "SHOP_DB_ADDRESS" => "db.shop.example:5432",
        "SHOP_DNS_NAME" => "Shop.Example.",
        "SHOP_TLS_ADDRESS" => "shop.example",
        _ => "",
    }
    .to_owned()
}

async fn cycle(store: &SqliteStore, world: &World, now: i64) -> Value {
    world.now.set(now);
    let settings = load_settings(get);
    run_check_cycle(
        &Engine {
            store,
            settings: &settings,
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        world,
        now,
        now + 30_000,
    )
    .await
    .unwrap();
    let observations = store.monitor_observations().unwrap();
    watchdog_engine::monitor_diagnostics(&settings, &get, &observations)
}

fn states(view: &Value) -> Vec<(&str, &str, Option<&str>)> {
    view["monitors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|monitor| {
            (
                monitor["id"].as_str().unwrap(),
                monitor["status"].as_str().unwrap(),
                monitor["errorCode"].as_str(),
            )
        })
        .collect()
}

#[tokio::test]
async fn page_port_name_and_certificate_checks_report_and_alert() {
    catalog::configure(Some(CATALOG), Runtime::Native).unwrap();
    let store = SqliteStore::memory().unwrap();
    let world = World {
        page: RefCell::new("<html><a href=\"/cart\">Checkout</a></html>"),
        port_open: Cell::new(true),
        address: RefCell::new("192.0.2.10"),
        certificate_days: Cell::new(60),
        now: Cell::new(0),
        connections: RefCell::default(),
        urls: RefCell::default(),
    };
    let at = 1_780_000_000_000;

    let view = cycle(&store, &world, at).await;

    assert_eq!(
        states(&view),
        vec![
            ("shop-page", "healthy", None),
            ("shop-db", "healthy", None),
            ("shop-dns", "healthy", None),
            ("shop-cert", "healthy", None),
        ]
    );
    assert_eq!(
        *world.connections.borrow(),
        vec![("db.shop.example".to_string(), 5432, 2000)]
    );
    assert!(world
        .urls
        .borrow()
        .contains(&"https://cloudflare-dns.com/dns-query?name=shop.example&type=A".to_string()));

    // The page loses its keyword, the port closes, the record changes and
    // the certificate comes within its warning period.
    *world.page.borrow_mut() = "<html>Down for maintenance</html>";
    world.port_open.set(false);
    *world.address.borrow_mut() = "198.51.100.7";
    world.certificate_days.set(5);
    let mut view = Value::Null;
    for step in 1..=2 {
        view = cycle(&store, &world, at + step * 61_000).await;
    }

    assert_eq!(
        states(&view),
        vec![
            ("shop-page", "down", Some("keyword")),
            ("shop-db", "down", Some("network")),
            ("shop-dns", "down", Some("dns_mismatch")),
            ("shop-cert", "degraded", Some("certificate_expiring")),
        ]
    );
    let rows = store
        .claim_outbox(&OutboxClaim {
            now: at + 200_000,
            claim_until: at + 260_000,
            destination: Some(Destination::Marmot),
            limit: 10,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    let text = |monitor: &str| {
        let row = rows
            .iter()
            .find(|row| row.monitor_id == monitor)
            .unwrap_or_else(|| panic!("no alert for {monitor}"));
        assert_eq!(row.alert_class, AlertClass::Outage, "{monitor}");
        row.payload_text.clone()
    };
    assert_eq!(rows.len(), 4);
    assert!(text("shop-page").contains("The response did not contain the expected text."));
    assert!(text("shop-db").contains("The probe could not connect."));
    assert!(text("shop-dns").contains("The A records do not include every expected value."));
    assert!(text("shop-cert").contains("The certificate expires in 5 days."));

    // Everything is put right, and each incident recovers.
    *world.page.borrow_mut() = "<html>Checkout</html>";
    world.port_open.set(true);
    *world.address.borrow_mut() = "192.0.2.10";
    world.certificate_days.set(89);
    for step in 3..=6 {
        view = cycle(&store, &world, at + step * 61_000).await;
    }
    assert!(states(&view)
        .iter()
        .all(|(_, status, code)| *status == "healthy" && code.is_none()));
}
