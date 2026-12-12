//! The local NIP-01 fixture covers connect, NIP-11, and EOSE.
//! A public relay is used only when `WATCHDOG_RELAY_PROBE` is set.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use watchdog_core::catalog::{validate_catalog, CatalogTrust, Runtime};
use watchdog_core::domain::MonitorStatus;
use watchdog_core::protocol::{
    judge_nip11, judge_relay_session, note_relay_frame, subscription_request, RelayProgress,
};

struct Fixture(Child);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_fixture() -> (Fixture, String) {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/fixture-relay.mjs");
    let mut child = Command::new("node")
        .arg(&script)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("node fixture relay");
    let stdout = child.stdout.take().expect("fixture stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("fixture address");
    let url = line.trim().to_string();
    assert!(url.starts_with("ws://127.0.0.1:"), "{url}");
    (Fixture(child), url)
}

#[tokio::test]
async fn the_local_fixture_answers_nip11_and_eose_and_active_publish_is_refused() {
    let (fixture, url) = start_fixture();
    let http = url.replacen("ws://", "http://", 1);
    let document = reqwest::Client::new()
        .get(&http)
        .header("accept", "application/nostr+json")
        .send()
        .await
        .expect("nip11")
        .bytes()
        .await
        .expect("nip11 body");
    let nip11 = judge_nip11(&document, &[1, 11], 1, None);
    assert_eq!(nip11.status, MonitorStatus::Healthy);

    let (mut socket, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("connect");
    socket
        .send(Message::Text(subscription_request("fixture").into()))
        .await
        .expect("req");
    let mut progress = RelayProgress::default();
    let read = async {
        while let Some(message) = socket.next().await {
            let message = message.expect("frame");
            let Message::Text(text) = message else {
                continue;
            };
            if note_relay_frame(&mut progress, "fixture", &text) {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .expect("eose deadline");
    let judged = judge_relay_session(false, &progress, false, Some(false), 1, None);
    assert_eq!(judged.status, MonitorStatus::Healthy);
    assert!(judged.summary.contains("EOSE"));
    assert!(judged.summary.contains("AUTH is not required"));

    let trace = reqwest::get(format!("{http}/trace"))
        .await
        .expect("trace")
        .text()
        .await
        .expect("trace body");
    assert!(trace.contains("\"type\":\"nip11\""));
    assert!(trace.contains("\"type\":\"eose\""));
    assert!(!trace.contains("\"type\":\"publish\""));
    drop(fixture);

    let active = r#"{"version":1,"projects":[{"id":"shop","name":"Shop","senderSecret":"SHOP_NSEC"}],
        "monitors":[{"id":"relay","project":"shop","name":"Relay","kind":"nostr_relay",
        "enableVar":"ENABLE_RELAY","severity":"warning","relay":{"urlVar":"RELAY_URL","active":true}}]}"#;
    for runtime in [Runtime::Native, Runtime::Cloudflare] {
        let error = validate_catalog(active, runtime, CatalogTrust::SelfHosted).unwrap_err();
        assert!(error.contains("publish"), "{error}");
    }
}

#[tokio::test]
#[ignore]
async fn a_public_relay_is_contacted_only_when_requested() {
    let Ok(url) = std::env::var("WATCHDOG_RELAY_PROBE") else {
        return;
    };
    let result = watchdog_native::relay::read_relay_subscription(&url, false, 8_000)
        .await
        .expect("subscription");
    assert!(result.progress.eose);
    assert!(!result.progress.malformed);
}
