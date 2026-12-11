//! When a monitor is due, as seen through the check cycle.

use std::cell::Cell;

use serde_json::json;
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    run_check_cycle, run_check_cycle_fenced, DeliveryOutcome, Engine, HttpClient, NoLocations,
    Notifier, ProbeRequest, ProbeResponse,
};
use watchdog_store::{CatalogFence, OutboxRow, SqliteStore};

#[derive(Default)]
struct Counting {
    probes: Cell<usize>,
}

impl HttpClient for Counting {
    async fn send(&self, _: ProbeRequest) -> Result<ProbeResponse, String> {
        self.probes.set(self.probes.get() + 1);
        Ok(ProbeResponse {
            status: 200,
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

fn get(key: &str) -> String {
    match key {
        "ENABLE_SFS_WEB" => "true",
        "SFS_WEB_READY_URL" => "https://sfs.example/healthcheck",
        "ALERTS_ENABLED" => "false",
        _ => "",
    }
    .to_owned()
}

/// Runs one cycle at `now` and returns how many probes it sent.
async fn cycle(store: &SqliteStore, now: i64) -> usize {
    let http = Counting::default();
    let settings = load_settings(get);
    run_check_cycle(
        &Engine {
            store,
            settings: &settings,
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
    http.probes.get()
}

#[tokio::test]
async fn a_monitor_is_checked_once_per_interval_despite_scheduler_jitter() {
    let store = SqliteStore::memory().unwrap();
    let start = 1_780_000_000_000;
    assert_eq!(cycle(&store, start).await, 1, "a new monitor is due");

    // A scheduler that fires every 60 seconds never fires exactly 60,000 ms
    // apart. A cycle that starts a little early is still this monitor's turn.
    let early = start + 60_000 - 40;
    assert_eq!(cycle(&store, early).await, 1, "40 ms early is still due");
    let late = early + 60_000 + 900;
    assert_eq!(cycle(&store, late).await, 1, "900 ms late is due");

    // A cycle well inside the interval does not probe again.
    assert_eq!(cycle(&store, late + 10_000).await, 0);
    assert_eq!(cycle(&store, late + 50_000).await, 0);
    assert_eq!(cycle(&store, late + 57_000).await, 1);
}

#[tokio::test]
async fn a_cycle_keeps_the_catalog_fence_from_when_its_configuration_was_read() {
    let store = SqliteStore::memory().unwrap();
    let start = 1_780_000_000_000;
    assert_eq!(cycle(&store, start).await, 1);
    let generation = store.load_memory("sfs-web").unwrap().generation;
    let document = r#"{"version":1,"projects":[{"id":"orders","name":"Orders","senderSecret":"ORDERS_BOT_NSEC"}],"monitors":[{"id":"orders-api","project":"orders","name":"Orders API","kind":"http","enableVar":"ORDERS_ENABLED","severity":"critical","http":{"urlVar":"ORDERS_URL","path":"/ready"}}]}"#;
    store.publish_self_hosted(document, None, start).unwrap();
    let http = Counting::default();
    let settings = load_settings(get);
    run_check_cycle_fenced(
        &Engine {
            store: &store,
            settings: &settings,
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(start + 120_000),
        },
        &http,
        &NoLocations,
        start + 120_000,
        start + 150_000,
        CatalogFence::NONE,
    )
    .await
    .unwrap();
    assert_eq!(http.probes.get(), 1, "the probe still runs");
    assert_eq!(
        store.load_memory("sfs-web").unwrap().generation,
        generation,
        "the commit keeps the fence from before the publish"
    );
}
