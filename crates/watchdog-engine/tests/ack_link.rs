//! A notification link acknowledges one incident, and only from a POST.

use rusqlite::Connection;
use watchdog_core::ack_link::{self, issue};
use watchdog_core::clock::ManualClock;
use watchdog_core::settings::load_settings;
use watchdog_engine::{handle, ApiRequest, Engine, Notifier};
use watchdog_store::SqliteStore;

const SECRET: &str = "ack-link-test-secret";
const NOW: i64 = 1_700_000_000_000;

struct Quiet;

impl Notifier for Quiet {
    async fn deliver_nostr(
        &self,
        _: &watchdog_store::OutboxRow,
        _: &str,
    ) -> watchdog_engine::DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_marmot(
        &self,
        _: &watchdog_store::OutboxRow,
        _: &str,
    ) -> watchdog_engine::DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_telegram(
        &self,
        _: &watchdog_store::OutboxRow,
    ) -> watchdog_engine::DeliveryOutcome {
        unreachable!()
    }
    async fn post_webhook(&self, _: watchdog_engine::WebhookRequest) -> Result<u16, String> {
        unreachable!()
    }
}

fn vars(key: &str) -> String {
    match key {
        "ACK_LINK_BASE" => "https://watchdog.example".into(),
        "ACK_LINK_SECRET" => SECRET.into(),
        _ => String::new(),
    }
}

async fn call(
    store: &SqliteStore,
    token: &str,
    post: bool,
    now: i64,
) -> watchdog_engine::ApiResponse {
    let get = vars;
    handle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &Quiet,
            clock: &ManualClock::new(now),
        },
        ApiRequest::AckLink {
            token: token.to_string(),
            post,
        },
        now,
    )
    .await
}

fn html(response: &watchdog_engine::ApiResponse) -> String {
    String::from_utf8(response.body_bytes.clone()).unwrap()
}

fn acked_at(sql: &Connection, id: &str) -> Option<i64> {
    sql.query_row(
        "SELECT acked_at FROM incidents WHERE id = ?1",
        [id],
        |row| row.get(0),
    )
    .unwrap()
}

#[tokio::test]
async fn get_does_not_acknowledge_and_a_post_works_once_for_one_incident() {
    let dir = std::env::temp_dir().join(format!("watchdog-ack-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    sql.execute_batch(
        "INSERT INTO incidents (id,monitor_id,project_id,status,kind,severity,opened_at,open_reason,updated_at)
         VALUES
         ('inc_a','sfs-web','smartflowsocial','open','outage','critical',1,'fixture',1),
         ('inc_b','sfs-worker','smartflowsocial','open','outage','critical',1,'fixture',1),
         ('inc_closed','sfs-web','smartflowsocial','closed','outage','critical',1,'fixture',1)",
    )
    .unwrap();
    let token_a = issue(SECRET, "inc_a", NOW).unwrap();
    let token_b = issue(SECRET, "inc_b", NOW).unwrap();
    let token_closed = issue(SECRET, "inc_closed", NOW).unwrap();

    let preview = call(&store, &token_a, false, NOW).await;
    assert_eq!(preview.status, 200);
    assert_eq!(
        preview
            .headers
            .iter()
            .find(|(name, _)| *name == "referrer-policy")
            .map(|(_, value)| value.as_str()),
        Some("no-referrer")
    );
    let page = html(&preview);
    assert!(page.contains("<form method=\"post\""));
    assert!(!page.contains("src="));
    assert!(!page.contains("http"));
    assert!(!page.contains(SECRET));
    assert!(acked_at(&sql, "inc_a").is_none());

    let posted = call(&store, &token_a, true, NOW).await;
    assert_eq!(posted.status, 200);
    assert!(!html(&posted).contains("<form"));
    assert_eq!(acked_at(&sql, "inc_a"), Some(NOW));
    assert!(acked_at(&sql, "inc_b").is_none());

    let replay = call(&store, &token_a, true, NOW + 1).await;
    assert_eq!(replay.status, 409);
    assert_eq!(acked_at(&sql, "inc_a"), Some(NOW));

    let other = call(&store, &token_b, true, NOW).await;
    assert_eq!(other.status, 200);
    assert_eq!(acked_at(&sql, "inc_b"), Some(NOW));

    let closed = call(&store, &token_closed, true, NOW).await;
    assert_eq!(closed.status, 409);
    assert!(acked_at(&sql, "inc_closed").is_none());

    let expired = issue(SECRET, "inc_b", NOW - ack_link::TTL_MS - 1).unwrap();
    let stale = call(&store, &expired, true, NOW).await;
    assert_eq!(stale.status, 403);

    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_link_is_absent_until_a_base_and_a_secret_are_configured() {
    let url = ack_link::link_for(
        ack_link::ack_base("https://watchdog.example").as_deref(),
        SECRET,
        "inc_a",
        watchdog_core::NoticeEvent::Open,
        NOW,
    );
    assert!(url.unwrap().contains("/a/"));
    assert!(
        ack_link::link_for(None, SECRET, "inc_a", watchdog_core::NoticeEvent::Open, NOW).is_none()
    );
    assert!(ack_link::link_for(
        ack_link::ack_base("https://watchdog.example").as_deref(),
        SECRET,
        "inc_a",
        watchdog_core::NoticeEvent::Close,
        NOW,
    )
    .is_none());
}
