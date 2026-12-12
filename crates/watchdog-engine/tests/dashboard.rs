//! The dashboard reads scheduler freshness, why an incident opened, and the
//! delivery words already stored on the outbox.

use rusqlite::Connection;
use serde_json::json;
use watchdog_core::clock::ManualClock;
use watchdog_core::settings::load_settings;
use watchdog_engine::{handle, ApiRequest, DeliveryOutcome, Engine, Notifier};
use watchdog_store::{OutboxRow, SqliteStore};

const NOW: i64 = 1_700_000_000_000;
const OPERATOR: &str = "operator-token-for-dashboard-evidence";

struct Quiet;

impl Notifier for Quiet {
    async fn deliver_nostr(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_marmot(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_telegram(&self, _: &OutboxRow) -> DeliveryOutcome {
        unreachable!()
    }
    async fn post_webhook(&self, _: watchdog_engine::WebhookRequest) -> Result<u16, String> {
        unreachable!()
    }
}

fn get(key: &str) -> String {
    match key {
        "OPERATOR_TOKEN" => OPERATOR.into(),
        "STATUS_READ_TOKEN" => "reader-token-for-dashboard-evidence".into(),
        _ => String::new(),
    }
}

fn insert(sql: &Connection) {
    sql.execute(
        "INSERT INTO scheduler_runs (job_name, last_started_at, last_finished_at, last_success_at, last_error)
         VALUES ('checks', ?1, ?1, ?1, NULL)",
        [NOW - 30_000],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO check_history (monitor_id, checked_at, status, latency_ms, error_class, catalog_revision)
         VALUES ('sfs-web', ?1, 'down', 900, 'timeout', 4)",
        [NOW - 60_000],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO incidents (
            id, monitor_id, project_id, status, kind, severity, opened_at, open_reason, updated_at, catalog_revision
         ) VALUES ('inc_web', 'sfs-web', 'smartflowsocial', 'open', 'outage', 'critical', ?1, 'connection timed out', ?1, 4)",
        [NOW - 60_000],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO catalog_revisions (id, document, hash, author, created_at)
         VALUES (4, '{}', 'abc', 'test', 1)",
        [],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO catalog_head (singleton, revision_id, generation) VALUES (1, 4, 1)",
        [],
    )
    .unwrap();
    for (id, destination, state, message, push, at) in [
        (
            "alt_published",
            "marmot",
            "relay_accepted",
            Some("published"),
            Some("push_trigger_accepted"),
            NOW - 50_000,
        ),
        (
            "alt_failed",
            "webhook",
            "failed",
            Some("rejected"),
            None,
            NOW - 40_000,
        ),
    ] {
        sql.execute(
            "INSERT INTO alert_outbox (
                id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination,
                severity, state, payload_text, attempt_count, next_attempt_at, created_at, updated_at,
                message_state, push_state
             ) VALUES (?1, 'outage', 'inc_web', 'sfs-web', 'smartflowsocial', ?1, ?2,
                'critical', ?3, 'fixture', 1, ?4, ?4, ?4, ?5, ?6)",
            rusqlite::params![id, destination, state, at, message, push],
        )
        .unwrap();
    }
}

#[tokio::test]
async fn the_dashboard_reads_scheduler_cause_and_delivery_words() {
    let dir = std::env::temp_dir().join(format!("watchdog-dashboard-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    insert(&sql);
    let request = |api| {
        let store = &store;
        async move {
            handle(
                &Engine {
                    store,
                    settings: &load_settings(get),
                    get: &get,
                    notifier: &Quiet,
                    clock: &ManualClock::new(NOW),
                },
                api,
                NOW,
            )
            .await
        }
    };
    let overview = request(ApiRequest::MonitorsOverview {
        authorization: Some(format!("Bearer {OPERATOR}")),
        query: String::new(),
    })
    .await;
    assert_eq!(overview.status, 200);
    assert_eq!(overview.body["scheduler"]["state"], "fresh");
    assert_eq!(overview.body["scheduler"]["catalogRevision"], 4);
    assert_eq!(overview.body["scheduler"]["headRevision"], 4);
    assert!(overview.body["scheduler"]["successAt"].is_number());

    let incidents = request(ApiRequest::Incidents {
        authorization: Some(format!("Bearer {OPERATOR}")),
        query: "status=open&limit=10".into(),
    })
    .await;
    assert_eq!(incidents.status, 200);
    let incident = &incidents.body["incidents"][0];
    assert_eq!(incident["openReason"], "connection timed out");
    assert_eq!(incident["errorClass"], "timeout");
    assert_eq!(incident["catalogRevision"], 4);

    let evidence = request(ApiRequest::DeliveryEvidence {
        authorization: Some(format!("Bearer {OPERATOR}")),
    })
    .await;
    assert_eq!(evidence.status, 200);
    let deliveries = evidence.body["deliveries"].as_array().unwrap();
    let published = deliveries
        .iter()
        .find(|row| row["id"] == "alt_published")
        .unwrap();
    assert_eq!(
        published["words"],
        json!(["published", "push_trigger_accepted"])
    );
    let failed = deliveries
        .iter()
        .find(|row| row["id"] == "alt_failed")
        .unwrap();
    assert_eq!(failed["words"], json!(["failed", "dead_letter"]));

    let reader = request(ApiRequest::DeliveryEvidence {
        authorization: Some("Bearer reader-token-for-dashboard-evidence".into()),
    })
    .await;
    assert_eq!(reader.status, 401);

    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
