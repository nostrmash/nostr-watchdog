//! Two-member Marmot conversation against the actual Worker bundle in workerd.
//!
//! Run after `worker-build` has written `worker/build/worker/shim.mjs`:
//!
//! ```text
//! cargo test -p marmot-worker-interop --test workerd_conversation -- --ignored --nocapture
//! ```

use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use std::fs::{self, File};
use std::io::Write;
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use cgka_traits::transport::TransportEnvelope;
use cgka_traits::{KeyPackageSource, MessageId, TransportMessage};
use marmot_worker_interop::OfficialRecipient;
use marmot_worker_runtime::push::{self, Platform, TokenRecord};
use nostr::event::FinalizeEvent;
use nostr::key::{Keys, SecretKey};
use nostr::nips::nip59::UnwrappedGift;
use nostr::prelude::{EventBuilder, Kind, Tag, Timestamp, ToBech32};
use serde_json::{json, Value};
use sha2::Digest;
use storage_sqlite::ChatConversationKind;

const SENDER: &str = "workerdtest";
const TOKEN: &str = "local-test-token";
static STANDALONE_PORT: AtomicU16 = AtomicU16::new(0);
static STANDALONE_FIXTURE: Mutex<()> = Mutex::new(());

#[tokio::test]
#[ignore = "starts wrangler and the loopback relay; requires the built worker bundle"]
async fn cloudflare_sender_talks_to_official_mdk_across_a_workerd_restart() {
    let _standalone = choose_standalone_port();
    let worker_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../worker");
    let shim = worker_dir.join("build/worker/shim.mjs");
    assert!(
        shim.is_file(),
        "worker bundle is missing at {}",
        shim.display()
    );
    let wasm_bytes = fs::metadata(worker_dir.join("build/index_bg.wasm"))
        .expect("wasm")
        .len();
    write_dev_vars(&worker_dir);

    let mut relay = start_relay(&worker_dir);
    let relay_url = relay.url.clone();
    let persist = worker_dir.join(".wrangler/workerd-conversation");
    let _ = fs::remove_dir_all(&persist);
    fs::create_dir_all(&persist).expect("persist dir");

    let mut workerd = start_workerd(&worker_dir, &persist);
    let mut workerd_guard = KillProcess(workerd.id());
    let relay_guard = KillProcess(relay.child.id());
    let native = OfficialRecipient::generate().expect("official recipient");
    let recipient = native.public_key_hex();

    let denied = post_raw(standalone_port(), SENDER, b"{\"op\":\"status\"}", false);
    assert_eq!(denied.0, 401, "{}", denied.1);
    let huge = vec![b' '; 300 * 1024];
    let mut limited = Command::new("curl")
        .args([
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "30",
            "-X",
            "POST",
            &endpoint(),
            "-H",
            &format!("authorization: Bearer {TOKEN}"),
            "-H",
            "content-type: application/json",
            "--data-binary",
            "@-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("curl");
    {
        let mut stdin = limited.stdin.take().unwrap();
        stdin.write_all(&huge).unwrap();
    }
    let limited = limited.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&limited.stdout).trim(), "413");

    let onboard = post(json!({
        "op": "onboard",
        "generateTestIdentity": true,
        "projectId": SENDER,
        "operationId": "onboarding-operation-id",
        "replace": false,
        "recipient": recipient,
        "relays": [relay_url]
    }));
    assert_eq!(onboard["ok"], true, "{onboard}");
    assert_eq!(onboard["reused"], false);
    assert_eq!(onboard["messagePhase"], "not_submitted");
    let pubkey = onboard["pubkey"].as_str().unwrap().to_owned();
    assert_eq!(pubkey.len(), 64);

    let again = post(json!({
        "op": "onboard",
        "generateTestIdentity": true,
        "projectId": SENDER,
        "operationId": "onboarding-operation-id",
        "replace": false,
        "recipient": recipient
    }));
    assert_eq!(again["reused"], true, "{again}");
    let wrong_recipient = "ab".repeat(32);
    let mismatch = post_status(json!({
        "op": "onboard",
        "generateTestIdentity": true,
        "projectId": SENDER,
        "operationId": "onboarding-operation-id",
        "replace": false,
        "recipient": wrong_recipient
    }));
    assert_eq!(mismatch.0, 400, "{}", mismatch.1);

    let package = post(json!({"op": "key_package", "operationId": "kp-1"}));
    assert!(
        package["bytesHex"].as_str().unwrap().len() > 64,
        "{package}"
    );
    assert_eq!(package["event"]["kind"], 30443, "{package}");
    assert_eq!(package["pubkey"], pubkey);
    let published_package = post(json!({
        "op": "key_package",
        "operationId": "kp-2",
        "publish": true,
        "relays": [relay_url]
    }));
    assert_eq!(published_package["event"]["kind"], 30443);
    let stats = relay_stats(&relay.http);
    assert!(
        stats["counts"]["30443"].as_u64().unwrap_or(0) >= 1,
        "{stats}"
    );

    let cas = post(json!({"op": "cas_self_test"}));
    assert_eq!(cas["firstRows"], 1, "{cas}");
    assert_eq!(cas["secondRows"], 0, "{cas}");
    assert_eq!(cas["winner"], true, "{cas}");
    assert_eq!(cas["loserWon"], false, "{cas}");
    let stale = post(json!({"op": "stale_write"}));
    assert_eq!(stale["accepted"], false, "{stale}");
    assert!(stale["ciphertext"].is_null());

    let mut member = native
        .fresh_key_package()
        .await
        .expect("recipient key package");
    member.source = Some(KeyPackageSource {
        event_id: MessageId::new(vec![0x44; 32]),
    });
    let created = post(json!({
        "op": "create_group",
        "operationId": "create-1",
        "name": "watchdog",
        "relays": [relay_url],
        "members": [{
            "bytesHex": hex::encode(&member.bytes),
            "protocolProfile": "current",
            "eventIdHex": "44".repeat(32)
        }]
    }));
    assert_eq!(created["messagePhase"], "accepted_pending", "{created}");
    assert_eq!(created["settled"], false);
    let group_hex = created["groupIdHex"].as_str().unwrap().to_owned();
    let welcome: TransportMessage =
        serde_json::from_value(created["welcomes"][0].clone()).expect("welcome");
    native.join_welcome(welcome).await.expect("process welcome");

    let placeholder = post_status(json!({
        "op": "create_group",
        "operationId": "create-bad",
        "relays": ["wss://relay.example"],
        "members": []
    }));
    assert_eq!(placeholder.0, 400, "{}", placeholder.1);
    assert!(placeholder.1.contains("placeholder") || placeholder.1.contains("relay"));

    let started = Instant::now();
    let first = post(json!({
        "op": "send",
        "operationId": "alert-1",
        "groupIdHex": group_hex,
        "text": "relay down"
    }));
    let send_ms = started.elapsed().as_millis();
    assert_eq!(first["messagePhase"], "accepted_pending", "{first}");
    assert_eq!(first["pushPhase"], "not_attempted");
    assert_eq!(first["evidence"], "prepared_message");
    assert!(first["reconcileAfterMs"].as_u64().unwrap() > 0);
    let first_message: TransportMessage =
        serde_json::from_value(first["message"].clone()).expect("first message");
    assert_eq!(
        native.ingest(first_message).await.expect("decrypt first"),
        vec!["relay down".to_owned()]
    );
    let wrong_group = post_status(json!({
        "op": "send",
        "operationId": "alert-1",
        "groupIdHex": "99".repeat(16),
        "text": "relay down"
    }));
    assert_eq!(wrong_group.0, 400, "{}", wrong_group.1);

    let server_secret = SecretKey::from_slice(&[7u8; 32]).expect("server secret");
    let server_keys = Keys::new(server_secret.clone());
    let server_hex = hex::encode(server_keys.public_key().to_bytes());
    let device_token = b"fcm-device-token".to_vec();
    let encrypted =
        push::encrypt_token(Platform::Fcm, &device_token, &server_hex).expect("encrypt token");
    let too_early = post_status(json!({
        "op": "stage_push",
        "operationId": "alert-1",
        "serverPubkeyHex": server_hex,
        "encryptedTokenHex": hex::encode(&encrypted)
    }));
    assert_eq!(too_early.0, 400, "{}", too_early.1);
    assert!(too_early.1.contains("accepted"), "{}", too_early.1);
    let published_message = post(json!({
        "op": "send",
        "operationId": "alert-1",
        "groupIdHex": group_hex,
        "text": "relay down",
        "publish": true,
        "relays": [relay_url]
    }));
    assert_eq!(
        published_message["messagePhase"], "relay_accepted",
        "{published_message}"
    );
    assert_eq!(published_message["messageEventId"], first["messageEventId"]);
    assert_eq!(
        published_message["messageAttempts"].as_u64().unwrap(),
        1,
        "{published_message}"
    );
    let staged = post(json!({
        "op": "stage_push",
        "operationId": "alert-1",
        "serverPubkeyHex": server_hex,
        "encryptedTokenHex": hex::encode(&encrypted)
    }));
    assert_eq!(staged["messagePhase"], "relay_accepted", "{staged}");
    assert_eq!(staged["pushPhase"], "prepared");
    assert_eq!(staged["messageEventId"], first["messageEventId"]);
    let opened = push::unwrap_notification(
        &server_keys,
        &serde_json::to_vec(&staged["trigger"]).unwrap(),
    )
    .expect("independent server unwrap");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(opened)
        .expect("token blob");
    assert!(raw
        .windows(encrypted.len())
        .any(|window| window == encrypted));
    let restaged = post(json!({
        "op": "stage_push",
        "operationId": "alert-1",
        "serverPubkeyHex": server_hex,
        "encryptedTokenHex": hex::encode(vec![9u8; encrypted.len()])
    }));
    assert_eq!(restaged["trigger"], staged["trigger"]);
    assert_eq!(restaged["messageEventId"], first["messageEventId"]);

    let pushed = post(json!({
        "op": "stage_push",
        "operationId": "alert-1",
        "publish": true,
        "relays": [relay_url],
        "serverPubkeyHex": server_hex,
        "encryptedTokenHex": hex::encode(&encrypted)
    }));
    assert_eq!(pushed["pushPhase"], "relay_accepted", "{pushed}");
    assert_eq!(pushed["messagePhase"], "relay_accepted", "{pushed}");
    assert_eq!(pushed["messageEventId"], first["messageEventId"]);
    let stats = relay_stats(&relay.http);
    assert!(
        stats["counts"]["1059"].as_u64().unwrap_or(0) >= 1,
        "{stats}"
    );

    let reply = native
        .send_chat(&group_from_hex(&group_hex), "ack")
        .await
        .expect("native reply");
    let ingested = post(json!({
        "op": "ingest",
        "message": reply
    }));
    assert_eq!(ingested["chats"], json!(["ack"]), "{ingested}");

    let crashed = post_status(json!({
        "op": "send",
        "operationId": "alert-crash",
        "groupIdHex": group_hex,
        "text": "lost",
        "fault": "before_store"
    }));
    assert_eq!(crashed.0, 400, "{}", crashed.1);
    assert!(crashed.1.contains("crash_injected:before_store"));
    assert!(!crashed.1.contains("payload"));
    let missing = post_status(json!({"op": "publication", "operationId": "alert-crash"}));
    assert_eq!(missing.0, 400, "{}", missing.1);

    let hidden = post_status(json!({
        "op": "send",
        "operationId": "alert-held",
        "groupIdHex": group_hex,
        "text": "held",
        "fault": "after_store"
    }));
    assert_eq!(hidden.0, 500, "{}", hidden.1);
    assert!(!hidden.1.contains("held"));
    let recovered = post(json!({"op": "publication", "operationId": "alert-held"}));
    let recovered_message = recovered["message"].clone();
    let repeated = post(json!({
        "op": "send",
        "operationId": "alert-held",
        "groupIdHex": group_hex,
        "text": "held"
    }));
    assert_eq!(
        repeated["message"], recovered_message,
        "retry minted a second ciphertext"
    );
    assert_eq!(
        native
            .ingest(serde_json::from_value(repeated["message"].clone()).unwrap())
            .await
            .expect("decrypt held"),
        vec!["held".to_owned()]
    );

    let group_left = group_hex.clone();
    let group_right = group_hex.clone();
    let left = thread::spawn(move || {
        post_status(json!({
            "op": "send",
            "operationId": "alert-left",
            "groupIdHex": group_left,
            "text": "left"
        }))
    });
    let right = thread::spawn(move || {
        post_status(json!({
            "op": "send",
            "operationId": "alert-right",
            "groupIdHex": group_right,
            "text": "right"
        }))
    });
    let left = left.join().expect("left request");
    let right = right.join().expect("right request");
    let winners = [left, right]
        .into_iter()
        .filter(|(status, body)| {
            if *status == 200 {
                true
            } else {
                assert_eq!(*status, 400, "{body}");
                assert!(!body.contains("payload"), "{body}");
                false
            }
        })
        .collect::<Vec<_>>();
    assert!(!winners.is_empty(), "both competing sends were rejected");
    for (_, body) in &winners {
        let value: Value = serde_json::from_str(body).expect(body);
        let text = native
            .ingest(serde_json::from_value(value["message"].clone()).unwrap())
            .await
            .expect("decrypt competing send");
        assert!(
            text == ["left".to_owned()] || text == ["right".to_owned()],
            "{text:?}"
        );
    }

    stop_child(&mut workerd);
    assert!(port_closed(standalone_port()));
    workerd = start_workerd(&worker_dir, &persist);
    workerd_guard.0 = workerd.id();
    let status = post(json!({"op": "status"}));
    assert_eq!(status["ready"], true, "{status}");
    assert_eq!(status["pubkey"], pubkey);
    assert!(status["groups"].as_u64().unwrap() >= 1, "{status}");
    assert!(status.get("sealed").is_none());
    let after = post(json!({
        "op": "send",
        "operationId": "alert-2",
        "groupIdHex": group_hex,
        "text": "after restart"
    }));
    assert_eq!(
        native
            .ingest(serde_json::from_value(after["message"].clone()).unwrap())
            .await
            .expect("decrypt restored"),
        vec!["after restart".to_owned()]
    );
    let same = post(json!({
        "op": "send",
        "operationId": "alert-2",
        "groupIdHex": group_hex,
        "text": "after restart"
    }));
    assert_eq!(same["message"], after["message"]);
    assert_eq!(same["messageAttempts"].as_u64().unwrap(), 1, "{same}");

    let group = group_from_hex(&group_hex);
    let baseline_capacity = capacity_sample(SENDER, "before-epoch-transitions");
    for update in 1..=3 {
        let operation = format!("rotate-{update}");
        let commit = post(json!({
            "op": "self_update",
            "operationId": operation,
            "groupIdHex": group_hex
        }));
        assert_eq!(commit["messagePhase"], "accepted_pending", "{commit}");
        let confirmed = post(json!({
            "op": "ack",
            "operationId": operation,
            "accepted": true
        }));
        assert_eq!(confirmed["messagePhase"], "relay_accepted", "{confirmed}");
        let commit_message: TransportMessage =
            serde_json::from_value(commit["message"].clone()).expect("commit");
        let recipient_before = native.epoch(&group).expect("recipient epoch");
        native
            .ingest(commit_message)
            .await
            .expect("accept remote commit");
        native.settle(&group).await.expect("apply remote commit");
        assert!(native.epoch(&group).expect("new epoch") > recipient_before);
    }
    let third = post(json!({
        "op": "send",
        "operationId": "alert-3",
        "groupIdHex": group_hex,
        "text": "new epoch"
    }));
    assert_eq!(
        native
            .ingest(serde_json::from_value(third["message"].clone()).unwrap())
            .await
            .expect("decrypt new epoch"),
        vec!["new epoch".to_owned()]
    );

    let via = native
        .send_chat(&group, "via-relay")
        .await
        .expect("relay reply");
    let event = nostr_event(&serde_json::to_value(&via).unwrap());
    let event_path = persist.join("reply.json");
    fs::write(&event_path, serde_json::to_vec(&event).unwrap()).unwrap();
    let published = Command::new("node")
        .arg(worker_dir.join("publish-event.mjs"))
        .arg(&relay_url)
        .arg(&event_path)
        .output()
        .expect("publish reply");
    assert!(
        published.status.success(),
        "{} {}",
        String::from_utf8_lossy(&published.stdout),
        String::from_utf8_lossy(&published.stderr)
    );
    let synced = post(json!({"op": "sync", "relays": [relay_url]}));
    let chats = synced["chats"].as_array().cloned().unwrap_or_default();
    assert!(
        chats.iter().any(|chat| chat == "via-relay"),
        "sync did not decrypt the relay reply: {synced}"
    );

    for index in 0..3 {
        let text = format!("capacity reply {index}");
        let reply = native
            .send_chat(&group, &text)
            .await
            .expect("recipient reply");
        publish_value(
            &worker_dir,
            &relay_url,
            &persist,
            &serde_json::to_value(reply).unwrap(),
        );
        let synced = post(json!({"op": "sync", "relays": [relay_url]}));
        assert!(synced["chats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|chat| chat == &text));
    }
    let after_epochs = capacity_sample(SENDER, "three-epochs-and-incoming-messages");
    assert!(
        after_epochs["messagesPerGroup"]["used"].as_u64().unwrap()
            > baseline_capacity["messagesPerGroup"]["used"]
                .as_u64()
                .unwrap()
    );

    let prepared = post(json!({
        "op": "send",
        "operationId": "alert-ambiguous",
        "groupIdHex": group_hex,
        "text": "ambiguous"
    }));
    let unknown = post(json!({
        "op": "send",
        "operationId": "alert-ambiguous",
        "groupIdHex": group_hex,
        "text": "ambiguous",
        "publish": true,
        "relays": ["ws://127.0.0.1:9"]
    }));
    assert_eq!(unknown["messagePhase"], "completion_unknown", "{unknown}");
    assert_eq!(unknown["message"], prepared["message"]);
    let accepted = post(json!({
        "op": "send",
        "operationId": "alert-ambiguous",
        "groupIdHex": group_hex,
        "text": "ambiguous",
        "publish": true,
        "relays": [relay_url]
    }));
    assert_eq!(accepted["messagePhase"], "relay_accepted", "{accepted}");
    assert_eq!(accepted["message"], prepared["message"]);
    let kept = post(json!({
        "op": "send",
        "operationId": "alert-ambiguous",
        "groupIdHex": group_hex,
        "text": "ambiguous",
        "publish": true,
        "relays": ["ws://127.0.0.1:9"]
    }));
    assert_eq!(kept["messagePhase"], "relay_accepted", "{kept}");
    assert_eq!(kept["message"], prepared["message"]);

    let mut unrelated = start_relay_with(&worker_dir, Some("unrelated-only"));
    let unrelated_guard = KillProcess(unrelated.child.id());
    let mismatched = post(json!({
        "op": "send",
        "operationId": "alert-unrelated-ok",
        "groupIdHex": group_hex,
        "text": "unrelated ok",
        "publish": true,
        "relays": [unrelated.url]
    }));
    assert_ne!(mismatched["messagePhase"], "relay_accepted", "{mismatched}");
    assert_eq!(
        mismatched["messagePhase"], "completion_unknown",
        "{mismatched}"
    );
    assert_eq!(mismatched["disposition"], "reconcile", "{mismatched}");
    stop_child(&mut unrelated.child);
    std::mem::forget(unrelated_guard);

    let mut delayed = start_relay_with(&worker_dir, Some("unrelated-then-ok"));
    let delayed_guard = KillProcess(delayed.child.id());
    let matched_later = post(json!({
        "op": "send",
        "operationId": "alert-delayed-ok",
        "groupIdHex": group_hex,
        "text": "delayed ok",
        "publish": true,
        "relays": [delayed.url]
    }));
    assert_eq!(
        matched_later["messagePhase"], "relay_accepted",
        "{matched_later}"
    );
    stop_child(&mut delayed.child);
    std::mem::forget(delayed_guard);

    let status = post(json!({"op": "status"}));
    eprintln!(
        "wasm_bytes={wasm_bytes} database_bytes={} send_ms={send_ms} revision={}",
        status["databaseBytes"], status["revision"]
    );

    stop_child(&mut workerd);
    stop_child(&mut relay.child);
    std::mem::forget(workerd_guard);
    std::mem::forget(relay_guard);
}

#[tokio::test]
#[ignore = "starts wrangler and discovers a real key package and token gossip"]
async fn autonomous_delivery_discovers_tokens_and_publishes_the_trigger() {
    let _standalone = choose_standalone_port();
    let worker_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../worker");
    let shim = worker_dir.join("build/worker/shim.mjs");
    assert!(
        shim.is_file(),
        "worker bundle is missing at {}",
        shim.display()
    );
    write_dev_vars(&worker_dir);
    let persist = worker_dir.join(".wrangler/autonomous");
    let _ = fs::remove_dir_all(&persist);
    fs::create_dir_all(&persist).expect("persist dir");
    let mut relay = start_relay(&worker_dir);
    let relay_url = relay.url.clone();
    let relay_guard = KillProcess(relay.child.id());
    let mut workerd = start_workerd(&worker_dir, &persist);
    let mut workerd_guard = KillProcess(workerd.id());
    let sender = "autonomous";

    let native = OfficialRecipient::generate().expect("recipient");
    let recipient = native.public_key_hex();
    let onboard = post_to(
        sender,
        json!({
            "op": "onboard",
            "generateTestIdentity": true,
            "projectId": sender,
            "operationId": "onboarding-operation-id",
            "recipient": recipient,
            "relays": [relay_url]
        }),
    );
    assert_eq!(onboard["ok"], true, "{onboard}");

    publish_key_package(&worker_dir, &relay_url, &persist, &native).await;

    let interrupted = post_to(
        sender,
        json!({
            "op": "establish",
            "operationId": "establish-1",
            "fault": "before_welcome_publish"
        }),
    );
    assert_eq!(interrupted["ok"], true, "{interrupted}");
    let group_hex = interrupted["groupIdHex"].as_str().unwrap().to_owned();
    let pending = post_to(sender, json!({"op": "readiness"}));
    assert_eq!(pending["onboarding"]["groupPersisted"], true, "{pending}");
    assert_eq!(pending["onboarding"]["welcomeAccepted"], false, "{pending}");
    assert_eq!(
        pending["onboarding"]["conversationReady"], false,
        "{pending}"
    );
    stop_child(&mut workerd);
    assert!(port_closed(standalone_port()));
    workerd = start_workerd(&worker_dir, &persist);
    workerd_guard.0 = workerd.id();
    let established = post_to(
        sender,
        json!({
            "op": "establish",
            "operationId": "establish-recovered"
        }),
    );
    assert_eq!(established["ok"], true, "{established}");
    assert_eq!(established["groupIdHex"], group_hex, "{established}");
    assert_eq!(established["operationId"], "establish-1", "{established}");
    let recovered = post_to(sender, json!({"op": "readiness"}));
    assert_eq!(
        recovered["onboarding"]["welcomeAccepted"], true,
        "{recovered}"
    );
    assert_eq!(
        recovered["onboarding"]["conversationReady"], false,
        "{recovered}"
    );
    assert_eq!(
        recovered["onboarding"]["recipientParticipationObserved"], false,
        "{recovered}"
    );
    let welcome: TransportMessage =
        serde_json::from_value(established["welcomes"][0].clone()).expect("welcome");
    native
        .join_welcome(welcome)
        .await
        .expect("join discovered welcome");
    let group = group_from_hex(&group_hex);
    let leaf = native.own_leaf(&group).expect("recipient leaf");

    let server_secret = SecretKey::from_slice(&[9u8; 32]).expect("server");
    let server_keys = Keys::new(server_secret.clone());
    let server_hex = hex::encode(server_keys.public_key().to_bytes());
    let encrypted =
        push::encrypt_token(Platform::Fcm, b"fcm-device-token", &server_hex).expect("encrypt");
    let mut forged = token_record(
        &group_hex,
        &recipient,
        leaf,
        &server_hex,
        &relay_url,
        b"forged",
        &encrypted,
    );
    forged.owner_sig = "11".repeat(64);
    publish_gossip(
        &worker_dir,
        &relay_url,
        &persist,
        &native,
        &group,
        447,
        &json!({
            "v": "marmot-push-v1",
            "tokens": [gossip_entry(&forged)]
        })
        .to_string(),
    )
    .await;
    let ignored = post_to(sender, json!({"op": "sync", "relays": [relay_url]}));
    assert_eq!(
        ignored["ok"].as_bool().unwrap_or(true) || ignored.get("chats").is_some(),
        true
    );
    let empty = post_to(sender, json!({"op": "readiness"}));
    assert_eq!(
        empty["recipientTokenCount"].as_u64().unwrap_or(99),
        0,
        "{empty}"
    );

    let mut record = token_record(
        &group_hex,
        &recipient,
        leaf,
        &server_hex,
        &relay_url,
        b"fcm-device-token",
        &encrypted,
    );
    record.owner_sig = push::sign_owner_proof(native.keys(), &record, false).expect("owner proof");
    publish_gossip(
        &worker_dir,
        &relay_url,
        &persist,
        &native,
        &group,
        447,
        &json!({
            "v": "marmot-push-v1",
            "tokens": [gossip_entry(&record)]
        })
        .to_string(),
    )
    .await;
    let _synced = post_to(sender, json!({"op": "sync", "relays": [relay_url]}));
    let ready = post_to(sender, json!({"op": "readiness"}));
    assert_eq!(ready["recipientTokenCount"].as_u64().unwrap(), 1, "{ready}");

    let delivered = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "alert-auto",
            "text": "wake",
            "publish": true
        }),
    );
    assert_eq!(delivered["messagePhase"], "relay_accepted", "{delivered}");
    assert_eq!(delivered["pushPhase"], "relay_accepted", "{delivered}");
    assert!(delivered.get("message").is_none(), "{delivered}");
    assert!(delivered.get("trigger").is_none(), "{delivered}");
    assert_eq!(
        delivered["messageAttempts"].as_u64().unwrap(),
        1,
        "{delivered}"
    );
    let trigger = gift_wraps(&worker_dir, &relay_url)
        .into_iter()
        .find(|event| {
            event["kind"] == 1059
                && UnwrappedGift::from_gift_wrap(
                    &server_keys,
                    &serde_json::from_value(event.clone()).unwrap(),
                )
                .is_ok()
        })
        .expect("official gift unwrap");
    let opened =
        UnwrappedGift::from_gift_wrap(&server_keys, &serde_json::from_value(trigger).unwrap())
            .expect("notification rumor");
    assert_eq!(opened.rumor.kind, Kind::Custom(446));
    assert!(opened
        .rumor
        .tags
        .iter()
        .any(|tag| tag.as_slice().get(1).map(String::as_str) == Some("marmot-push-v1")));

    // The Welcome and alert occupy two entries in the 64-entry active journal.
    // Fill the remaining slots with actual settled publications so the next
    // admission has to retire an operation in the same SQLite transaction.
    capacity_sample(sender, "before-settled-messages");
    let mut latencies_ms = Vec::with_capacity(62);
    for i in 0..62 {
        let started = Instant::now();
        let response = post_to(
            sender,
            json!({
                "op": "deliver", "operationId": format!("fill-{i}"), "text": format!(
                    "Fixture maintenance window {i:03}: service unavailable after synthetic checks. Visit the isolated status endpoint to inspect the deduplicated incident. Recorded probe failures: {}. This is a controlled qualification alert.", i + 2
                ), "publish": true
            }),
        );
        assert_eq!(response["disposition"], "settled", "{response}");
        latencies_ms.push(started.elapsed().as_millis());
    }
    assert_eq!(
        post_to(sender, json!({"op": "status"}))["historicalOperations"],
        0
    );
    latencies_ms.sort_unstable();
    let median = (latencies_ms[30] + latencies_ms[31]) / 2;
    let p95 = latencies_ms[58];
    let total: u128 = latencies_ms.iter().sum();
    eprintln!(
        "capacity sample: 62 settled sends took {total} ms, median {median} ms, p95 {p95} ms"
    );
    let full_journal = capacity_sample(sender, "at-journal-target");
    assert_eq!(full_journal["unresolvedJournal"]["used"], 0);
    assert_eq!(full_journal["targetJournal"]["used"], 64);
    assert!(full_journal["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item == "targetJournal"));

    let accepted_id = delivered["messageEventId"].clone();
    for fault in [
        "before_index_insert",
        "after_index_insert",
        "lose_history_cas",
    ] {
        let command = json!({
            "op": "deliver", "operationId": format!("fail-{fault}"),
            "text": "must remain unadmitted", "publish": true, "fault": fault,
        });
        let (status, response) = post_raw(
            standalone_port(),
            sender,
            &serde_json::to_vec(&command).unwrap(),
            true,
        );
        assert_eq!(status, 400, "{response}");
        assert_eq!(
            post_to(sender, json!({"op": "status"}))["historicalOperations"],
            0
        );
        assert_eq!(
            post_to(
                sender,
                json!({"op": "reconcile", "operationId": format!("fail-{fault}")})
            )["admission"],
            "absent",
        );
    }
    let revision = post_to(sender, json!({"op": "status"}))["revision"]
        .as_u64()
        .unwrap();
    post_to(sender, json!({"op": "sync"}));
    let later = post_to(sender, json!({"op": "status"}));
    assert!(later["revision"].as_u64().unwrap() > revision);
    assert_eq!(later["historicalOperations"], 0);
    let retired = post_to(
        sender,
        json!({
            "op": "deliver", "operationId": "retire-1", "text": "retire an older operation", "publish": true
        }),
    );
    assert_eq!(retired["disposition"], "settled", "{retired}");
    assert_eq!(
        post_to(sender, json!({"op": "status"}))["historicalOperations"],
        1
    );
    for index in 2..=8 {
        let response = post_to(
            sender,
            json!({
                "op": "deliver", "operationId": format!("retire-{index}"),
                "text": format!("Fixture alert after settlement {index}"), "publish": true
            }),
        );
        assert_eq!(response["disposition"], "settled", "{response}");
    }
    let after_retirement = capacity_sample(sender, "eight-operations-retired");
    assert_eq!(after_retirement["retiredOperations"], 8);

    let removal = {
        let mut tombstone = record.clone();
        tombstone.removed = true;
        tombstone.encrypted_token.clear();
        tombstone.owner_sig =
            push::sign_owner_proof(native.keys(), &tombstone, true).expect("removal proof");
        tombstone
    };
    publish_gossip(
        &worker_dir,
        &relay_url,
        &persist,
        &native,
        &group,
        449,
        &json!({
            "v": "marmot-push-v1",
            "removals": [gossip_entry(&removal)]
        })
        .to_string(),
    )
    .await;
    wait_for_recipient_tokens(sender, &relay_url, 0);
    let after_revoke = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "alert-revoked",
            "text": "revoked",
            "publish": true
        }),
    );
    assert_eq!(
        after_revoke["messagePhase"], "relay_accepted",
        "{after_revoke}"
    );
    assert_eq!(
        after_revoke["pushPhase"], "token_unavailable",
        "{after_revoke}"
    );

    let dead =
        push::encrypt_token(Platform::Fcm, b"other-device", &server_hex).expect("second token");
    let mut dead_record = token_record(
        &group_hex,
        &recipient,
        leaf,
        &server_hex,
        "ws://127.0.0.1:9",
        b"other-device",
        &dead,
    );
    dead_record.owner_ts += 1;
    dead_record.owner_sig =
        push::sign_owner_proof(native.keys(), &dead_record, false).expect("dead proof");
    publish_gossip(
        &worker_dir,
        &relay_url,
        &persist,
        &native,
        &group,
        447,
        &json!({
            "v": "marmot-push-v1",
            "tokens": [gossip_entry(&dead_record)]
        })
        .to_string(),
    )
    .await;
    wait_for_recipient_tokens(sender, &relay_url, 1);
    let failed = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "alert-fail",
            "text": "push down",
            "publish": true
        }),
    );
    assert_eq!(failed["messagePhase"], "relay_accepted", "{failed}");
    assert_eq!(failed["pushPhase"], "unobservable", "{failed}");
    let failed_event = failed["messageEventId"].clone();
    let stored = post_to(
        sender,
        json!({"op": "publication", "operationId": "alert-fail"}),
    );
    let stored_message = stored["message"].clone();

    stop_child(&mut workerd);
    assert!(port_closed(standalone_port()));
    workerd = start_workerd(&worker_dir, &persist);
    workerd_guard.0 = workerd.id();
    let reconciled = post_to(
        sender,
        json!({
            "op": "reconcile",
            "operationId": "alert-fail",
            "publish": true
        }),
    );
    assert_eq!(reconciled["messagePhase"], "relay_accepted", "{reconciled}");
    assert_eq!(reconciled["messageEventId"], failed_event, "{reconciled}");
    assert!(reconciled.get("message").is_none(), "{reconciled}");
    let again = post_to(
        sender,
        json!({"op": "publication", "operationId": "alert-fail"}),
    );
    assert_eq!(
        again["message"], stored_message,
        "reconcile minted a second ciphertext"
    );

    let recovered_history = post_to(
        sender,
        json!({"op": "reconcile", "operationId": "alert-auto", "publish": true}),
    );
    assert_eq!(recovered_history["retired"], true, "{recovered_history}");
    assert_eq!(recovered_history["messageEventId"], accepted_id);
    assert_eq!(recovered_history["disposition"], "settled");

    let fresh = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "alert-new",
            "text": "second",
            "publish": true
        }),
    );
    assert_eq!(fresh["messagePhase"], "relay_accepted", "{fresh}");
    assert_ne!(fresh["messageEventId"], failed_event);
    let restored = capacity_sample(sender, "retired-after-token-changes-and-restart");
    assert!(restored["retiredOperations"].as_u64().unwrap() >= 8);
    assert!(
        restored["historyRecordsPerBucket"]["used"]
            .as_u64()
            .unwrap()
            > 0
    );

    stop_child(&mut workerd);
    assert!(port_closed(standalone_port()));
    remove_historical_record(&persist, "alert-auto");
    workerd = start_workerd(&worker_dir, &persist);
    workerd_guard.0 = workerd.id();
    let reconcile = json!({"op": "reconcile", "operationId": "alert-auto", "publish": true});
    let failure = post_raw(
        standalone_port(),
        sender,
        &serde_json::to_vec(&reconcile).unwrap(),
        true,
    );
    assert_eq!(failure.0, 400, "{failure:?}");
    assert!(failure.1.contains("index is incomplete"), "{failure:?}");
    let new_alert = json!({"op": "deliver", "operationId": "after-integrity-failure", "text": "blocked", "publish": true});
    let blocked = post_raw(
        standalone_port(),
        sender,
        &serde_json::to_vec(&new_alert).unwrap(),
        true,
    );
    assert_eq!(blocked.0, 400, "{blocked:?}");
    assert!(blocked.1.contains("integrity check failed"), "{blocked:?}");

    stop_child(&mut workerd);
    stop_child(&mut relay.child);
    std::mem::forget(workerd_guard);
    std::mem::forget(relay_guard);
}

#[tokio::test]
#[ignore = "publishes a disposable sender and recipient through WhiteNoise relays"]
async fn public_network_marmot_exchange_survives_restart() {
    let _standalone = choose_standalone_port();
    let worker_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../worker");
    let shim = worker_dir.join("build/worker/shim.mjs");
    assert!(
        shim.is_file(),
        "worker bundle is missing at {}",
        shim.display()
    );
    write_dev_vars(&worker_dir);
    let persist = worker_dir.join(".wrangler/public-network");
    let _ = fs::remove_dir_all(&persist);
    fs::create_dir_all(&persist).expect("persist dir");
    let relays = [
        "wss://relay.eu.whitenoise.chat",
        "wss://relay.us.whitenoise.chat",
    ];
    let mut workerd = start_workerd(&worker_dir, &persist);
    let mut workerd_guard = KillProcess(workerd.id());
    let sender = "public-probe";
    let native = OfficialRecipient::generate().expect("recipient");
    let recipient = native.public_key_hex();

    let onboard = post_to(
        sender,
        json!({
            "op": "onboard",
            "generateTestIdentity": true,
            "projectId": sender,
            "operationId": "public-onboard",
            "recipient": recipient,
            "relays": relays
        }),
    );
    assert_eq!(onboard["ok"], true, "onboard failed: {onboard}");
    publish_key_package(&worker_dir, relays[0], &persist, &native).await;

    let established = post_to(
        sender,
        json!({
            "op": "establish",
            "operationId": "public-establish"
        }),
    );
    assert_eq!(established["ok"], true, "establish failed: {established}");
    assert!(
        established["onboarding"]["welcomeAccepted"] == true
            || established["messagePhase"] == "relay_accepted",
        "welcome publication failed: {established}"
    );
    let group_hex = established["groupIdHex"]
        .as_str()
        .expect("group")
        .to_owned();
    let welcome = retrieve_public_event(
        &worker_dir,
        &relays,
        json!({"kinds": [1059], "#p": [recipient]}),
    );
    let group = native
        .join_welcome(retrieved_transport(welcome))
        .await
        .expect("recipient join");
    assert_eq!(hex::encode(group.as_slice()), group_hex);
    let reply = native
        .send_chat(&group, "public-reply")
        .await
        .expect("recipient chat");
    publish_value(
        &worker_dir,
        relays[0],
        &persist,
        &serde_json::to_value(&reply).unwrap(),
    );
    let synced = post_to(sender, json!({"op": "sync"}));
    let chats = synced["chats"].as_array().cloned().unwrap_or_default();
    assert!(
        chats.iter().any(|chat| chat == "public-reply"),
        "sync did not receive the public reply: {synced}"
    );

    let leaf = native.own_leaf(&group).expect("leaf");
    let server_keys = Keys::generate();
    let server_hex = hex::encode(server_keys.public_key().to_bytes());
    let encrypted =
        push::encrypt_token(Platform::Fcm, b"public-probe-token", &server_hex).expect("encrypt");
    let mut record = token_record(
        &group_hex,
        &recipient,
        leaf,
        &server_hex,
        relays[0],
        b"public-probe-token",
        &encrypted,
    );
    record.owner_sig = push::sign_owner_proof(native.keys(), &record, false).expect("owner proof");
    publish_gossip(
        &worker_dir,
        relays[0],
        &persist,
        &native,
        &group,
        447,
        &json!({"v": "marmot-push-v1", "tokens": [gossip_entry(&record)]}).to_string(),
    )
    .await;
    let _gossip = post_to(sender, json!({"op": "sync"}));
    let delivered = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "public-alert",
            "text": "public-alert",
            "publish": true
        }),
    );
    assert_eq!(
        delivered["messagePhase"], "relay_accepted",
        "message publication failed: {delivered}"
    );
    assert_eq!(
        delivered["pushPhase"], "relay_accepted",
        "trigger publication failed: {delivered}"
    );
    assert_eq!(delivered["projectId"], sender, "{delivered}");
    let message_id = delivered["messageEventId"].clone();
    let event = retrieve_public_event(
        &worker_dir,
        &relays,
        json!({"kinds": [445], "ids": [message_id]}),
    );
    assert_eq!(
        native.ingest(retrieved_transport(event)).await.unwrap(),
        ["public-alert"]
    );
    let trigger = retrieve_public_event(
        &worker_dir,
        &relays,
        json!({"kinds": [1059], "ids": [delivered["pushEventId"]]}),
    );
    let trigger: nostr::prelude::Event = serde_json::from_value(trigger).unwrap();
    trigger.verify().unwrap();
    let opened = UnwrappedGift::from_gift_wrap(&server_keys, &trigger).unwrap();
    assert_eq!(opened.rumor.kind, Kind::Custom(446));

    stop_child(&mut workerd);
    assert!(port_closed(standalone_port()));
    workerd = start_workerd(&worker_dir, &persist);
    workerd_guard.0 = workerd.id();
    let reconciled = post_to(
        sender,
        json!({
            "op": "reconcile",
            "operationId": "public-alert",
            "publish": true
        }),
    );
    assert_eq!(
        reconciled["messageEventId"], message_id,
        "restart changed the message: {reconciled}"
    );
    assert_eq!(reconciled["messagePhase"], "relay_accepted", "{reconciled}");
    let second = post_to(
        sender,
        json!({
            "op": "deliver",
            "operationId": "public-alert-2",
            "text": "public-alert-2",
            "publish": true
        }),
    );
    assert_eq!(
        second["messagePhase"], "relay_accepted",
        "second message failed: {second}"
    );
    assert_ne!(second["messageEventId"], message_id, "{second}");
    let event = retrieve_public_event(
        &worker_dir,
        &relays,
        json!({"kinds": [445], "ids": [second["messageEventId"]]}),
    );
    assert_eq!(
        native.ingest(retrieved_transport(event)).await.unwrap(),
        ["public-alert-2"]
    );

    eprintln!(
        "public_relay={} message={} push={} second={}",
        relays[0], delivered["messageEventId"], delivered["pushEventId"], second["messageEventId"]
    );
    stop_child(&mut workerd);
    std::mem::forget(workerd_guard);
}

fn capacity_sample(sender: &str, stage: &str) -> Value {
    let started = Instant::now();
    let result = post_to(sender, json!({"op": "readiness"}));
    let capacity = result["storageCapacity"].clone();
    assert!(capacity["plainSnapshotBytes"]["used"].as_u64().unwrap() > 0);
    assert!(capacity["sealedSnapshotBytes"]["used"].as_u64().unwrap() > 0);
    eprintln!(
        "capacity sample: {stage} ({} ms) {capacity}",
        started.elapsed().as_millis()
    );
    capacity
}

fn wait_for_recipient_tokens(sender: &str, relay: &str, count: u64) {
    for _ in 0..12 {
        post_to(sender, json!({"op": "sync", "relays": [relay]}));
        if post_to(sender, json!({"op": "readiness"}))["recipientTokenCount"] == count {
            return;
        }
    }
    panic!("recipient token directory did not converge to {count}");
}

fn retrieve_public_event(worker_dir: &Path, relays: &[&str], filter: Value) -> Value {
    for _ in 0..4 {
        for relay in relays {
            if let Some(event) = query_relay(worker_dir, relay, &filter).into_iter().next() {
                return event;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("public relay retrieval returned no matching event");
}

fn post_to(sender: &str, body: Value) -> Value {
    let bytes = serde_json::to_vec(&body).unwrap();
    let (status, text) = post_raw(standalone_port(), sender, &bytes, true);
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("{text}"))
}

fn token_record(
    group_hex: &str,
    member: &str,
    leaf: u32,
    server: &str,
    relay_url: &str,
    plaintext: &[u8],
    encrypted: &[u8],
) -> TokenRecord {
    TokenRecord {
        group_id_hex: group_hex.to_owned(),
        member_id_hex: member.to_owned(),
        leaf_index: leaf,
        platform: Platform::Fcm,
        token_fingerprint: push::token_fingerprint(Platform::Fcm, plaintext),
        server_pubkey_hex: server.to_owned(),
        relay_hint: Some(relay_url.to_owned()),
        owner_ts: 1_700_000_000,
        encrypted_token: encrypted.to_vec(),
        owner_sig: String::new(),
        removed: false,
    }
}

fn gossip_entry(record: &TokenRecord) -> Value {
    json!({
        "member_id_hex": record.member_id_hex,
        "leaf_index": record.leaf_index,
        "platform": record.platform.name(),
        "token_fingerprint": record.token_fingerprint,
        "server_pubkey_hex": record.server_pubkey_hex,
        "relay_hint": record.relay_hint,
        "encrypted_token": base64::engine::general_purpose::STANDARD.encode(&record.encrypted_token),
        "owner_ts": record.owner_ts,
        "owner_sig": record.owner_sig
    })
}

async fn publish_gossip(
    worker_dir: &Path,
    relay_url: &str,
    persist: &Path,
    native: &OfficialRecipient,
    group: &cgka_traits::GroupId,
    kind: u64,
    content: &str,
) {
    let message = native.send_app(group, kind, content).await.expect("gossip");
    publish_value(
        worker_dir,
        relay_url,
        persist,
        &serde_json::to_value(&message).unwrap(),
    );
}

fn publish_value(worker_dir: &Path, relay_url: &str, persist: &Path, message: &Value) {
    let event = if message.get("payload").is_some() {
        nostr_event(message)
    } else {
        message.clone()
    };
    let path = persist.join(format!(
        "event-{}.json",
        event["id"].as_str().unwrap_or("event")
    ));
    fs::write(&path, serde_json::to_vec(&event).unwrap()).unwrap();
    let published = Command::new("node")
        .arg(worker_dir.join("publish-event.mjs"))
        .arg(relay_url)
        .arg(&path)
        .output()
        .expect("publish");
    assert!(
        published.status.success(),
        "{} {}",
        String::from_utf8_lossy(&published.stdout),
        String::from_utf8_lossy(&published.stderr)
    );
}

async fn publish_key_package(
    worker_dir: &Path,
    relay_url: &str,
    persist: &Path,
    native: &OfficialRecipient,
) {
    publish_device_key_package(worker_dir, relay_url, persist, native, "watchdog").await;
}

async fn publish_device_key_package(
    worker_dir: &Path,
    relay_url: &str,
    persist: &Path,
    native: &OfficialRecipient,
    slot: &str,
) -> String {
    let package = native.fresh_key_package().await.expect("key package");
    let digest = hex::encode(sha2::Sha256::digest(&package.bytes));
    let key_event = EventBuilder::new(
        Kind::Custom(30443),
        base64::engine::general_purpose::STANDARD.encode(&package.bytes),
    )
    .tags([
        Tag::custom("d", [slot.to_owned()]),
        Tag::custom("client", ["nostr-watchdog".to_owned()]),
        Tag::custom("mls_protocol_version", ["1.0".to_owned()]),
        Tag::custom("i", [digest]),
    ])
    .custom_created_at(Timestamp::now())
    .finalize(native.keys())
    .expect("sign key package");
    key_event.verify().expect("key package verifies");
    publish_value(
        worker_dir,
        relay_url,
        persist,
        &serde_json::to_value(&key_event).unwrap(),
    );
    key_event.id.to_hex()
}

fn gift_wraps(worker_dir: &Path, relay_url: &str) -> Vec<Value> {
    query_relay(
        worker_dir,
        relay_url,
        &json!({"kinds": [1059], "limit": 10}),
    )
}

fn query_relay(worker_dir: &Path, relay_url: &str, filter: &Value) -> Vec<Value> {
    let script = r#"
import { WebSocket } from "ws";
const ws = new WebSocket(process.argv[1]);
const timer = setTimeout(() => process.exit(1), 5000);
ws.on("open", () => ws.send(JSON.stringify(["REQ", "s", JSON.parse(process.argv[2])])));
ws.on("message", (data) => {
  const msg = JSON.parse(data.toString());
  if (msg[0] === "EVENT") console.log(JSON.stringify(msg[2]));
  if (msg[0] === "EOSE") {
    clearTimeout(timer);
    ws.close();
  }
});
"#;
    let output = Command::new("node")
        .current_dir(worker_dir)
        .args([
            "--input-type=module",
            "-e",
            script,
            relay_url,
            &filter.to_string(),
        ])
        .output()
        .expect("query relay");
    assert!(
        output.status.success(),
        "relay query failed: {:?}",
        output.status
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).expect("relay event"))
        .collect()
}

struct KillProcess(u32);

impl Drop for KillProcess {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", self.0)])
            .status();
    }
}

struct Relay {
    child: Child,
    url: String,
    http: String,
}

fn start_relay(worker_dir: &Path) -> Relay {
    start_relay_with(worker_dir, None)
}

fn start_relay_with(worker_dir: &Path, fault: Option<&str>) -> Relay {
    let mut command = Command::new("node");
    command
        .current_dir(worker_dir)
        .arg(worker_dir.join("relay-fixture.mjs"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(fault) = fault {
        command.env("RELAY_FAULT", fault);
    }
    let mut child = command.spawn().expect("fixture relay");
    let mut url = String::new();
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    std::io::BufRead::read_line(&mut reader, &mut url).expect("relay port");
    let url = url.trim().to_owned();
    let http = url.replacen("ws://", "http://", 1);
    Relay { child, url, http }
}

fn start_workerd(worker_dir: &Path, persist: &Path) -> Child {
    let log_path = persist.join("wrangler.log");
    let log = File::create(&log_path).expect("wrangler log");
    let mut command = Command::new(worker_dir.join("node_modules/.bin/wrangler"));
    command
        .current_dir(worker_dir)
        .args([
            "dev",
            "--config",
            "wrangler.toml",
            "--port",
            &standalone_port().to_string(),
            "--ip",
            "127.0.0.1",
            "--persist-to",
            &persist.display().to_string(),
            "--var",
            "MARMOT_ALLOW_LOOPBACK:1",
            "--show-interactive-dev-session",
            "false",
        ])
        .stdout(Stdio::from(log.try_clone().expect("log")))
        .stderr(Stdio::from(log))
        .process_group(0);
    let child = command.spawn().expect("wrangler");
    let started = Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(60) {
            panic!("{}", fs::read_to_string(&log_path).unwrap_or_default());
        }
        let text = fs::read_to_string(&log_path).unwrap_or_default();
        if text.contains("Ready on") {
            break;
        }
        if text.contains("Build failed") || text.contains("EADDRINUSE") {
            panic!("{text}");
        }
        thread::sleep(Duration::from_millis(200));
    }
    child
}

fn stop_child(child: &mut Child) {
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

fn choose_standalone_port() -> MutexGuard<'static, ()> {
    let guard = STANDALONE_FIXTURE
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    STANDALONE_PORT.store(socket.local_addr().unwrap().port(), Ordering::SeqCst);
    guard
}

fn standalone_port() -> u16 {
    STANDALONE_PORT.load(Ordering::SeqCst)
}

fn port_closed(port: u16) -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn write_dev_vars(worker_dir: &Path) {
    fs::write(
        worker_dir.join(".dev.vars"),
        "MARMOT_STORAGE_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\nMARMOT_OPERATOR_TOKEN=local-test-token\n",
    )
    .expect("dev vars");
}

fn endpoint() -> String {
    format!(
        "http://127.0.0.1:{}/marmot?sender={SENDER}",
        standalone_port()
    )
}

fn post(body: Value) -> Value {
    let (status, text) = post_status(body);
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("{text}"))
}

fn post_status(body: Value) -> (u16, String) {
    let bytes = serde_json::to_vec(&body).unwrap();
    post_raw(standalone_port(), SENDER, &bytes, true)
}

fn post_raw(port: u16, sender: &str, body: &[u8], authorized: bool) -> (u16, String) {
    static REQUESTS: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "marmot-request-{}-{}.json",
        std::process::id(),
        REQUESTS.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, body).unwrap();
    let mut command = Command::new("curl");
    command.args([
        "-sS",
        "-w",
        "\n%{http_code}",
        "--max-time",
        "180",
        "-X",
        "POST",
        &format!("http://127.0.0.1:{port}/marmot?sender={sender}"),
        "-H",
        "content-type: application/json",
        "--data-binary",
        &format!("@{}", path.display()),
    ]);
    if authorized {
        command
            .arg("-H")
            .arg(format!("authorization: Bearer {TOKEN}"));
    }
    let output = command.output().expect("curl");
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, status) = text.rsplit_once('\n').unwrap_or((&text, "0"));
    (status.trim().parse().unwrap_or(0), body.to_owned())
}

fn remove_historical_record(persist: &Path, operation: &str) {
    let script = r#"
import pathlib, sqlite3, sys
for path in pathlib.Path(sys.argv[1], 'v3', 'do').rglob('*.sqlite'):
    with sqlite3.connect(path) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'marmot_operation'").fetchone():
            deleted = db.execute('DELETE FROM marmot_operation WHERE alert_id = ?', (sys.argv[2],)).rowcount
            if deleted:
                break
else:
    raise RuntimeError('fixture historical record missing')
"#;
    assert!(Command::new("python3")
        .args(["-c", script, persist.to_str().unwrap(), operation])
        .status()
        .unwrap()
        .success());
}

fn relay_stats(http: &str) -> Value {
    let output = Command::new("curl")
        .args(["-sS", "--max-time", "5", &format!("{http}/stats")])
        .output()
        .expect("relay stats");
    serde_json::from_slice(&output.stdout).unwrap_or(json!({}))
}

fn group_from_hex(hex_id: &str) -> cgka_traits::GroupId {
    cgka_traits::GroupId::new(hex::decode(hex_id).expect("group hex"))
}

fn nostr_event(message: &Value) -> Value {
    let bytes: Vec<u8> = serde_json::from_value(message["payload"].clone()).expect("payload bytes");
    serde_json::from_slice(&bytes).expect("nostr event")
}
#[tokio::test]
#[ignore = "requires both worker bundles and the local Wrangler dependencies"]
async fn scheduled_incident_reaches_official_recipient_via_combined_worker() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let worker_dir = root.join("crates/watchdog-marmot-worker/worker");
    let wrangler = worker_dir.join("node_modules/.bin/wrangler");
    let scratch = TestDirectory::new();
    let persist = scratch.0.join("state");
    let operational = scratch.0.join("operational.toml");
    let recipient = OfficialRecipient::generate().unwrap();
    let second_device = recipient.second_device().unwrap();
    let other_recipient = OfficialRecipient::generate().unwrap();
    let sender = Keys::generate();
    let other_sender = Keys::generate();
    let server = Keys::generate();
    let interrupted_server = Keys::generate();
    let relay = start_relay(&worker_dir);
    let _relay_guard = KillProcess(relay.child.id());

    let mut catalog: Value =
        serde_json::from_str(include_str!("../../../../examples/orders/catalog.json")).unwrap();
    // This two-recipient fixture has its own readiness contract and a second sender.
    catalog["monitors"][0]["http"]["path"] = json!("/healthcheck");
    catalog["monitors"][0]["http"]["predicates"][0]["equals"] = json!("ok");
    catalog["projects"].as_array_mut().unwrap().push(json!({
        "id": "nostrmash", "name": "NostrMash", "senderSecret": "NOSTRMASH_BOT_NSEC",
    }));
    // A complete config for this test. `main` and `migrations_dir` are absolute
    // because the file is written to a scratch directory.
    let config = format!(
        r#"name = "nostr-watchdog-rust-local"
main = "{main}"
compatibility_date = "2026-11-22"
compatibility_flags = ["nodejs_compat", "disallow_importable_env"]

[limits]
cpu_ms = 30000

[[d1_databases]]
binding = "DB"
database_name = "nostr-watchdog-rust-local"
database_id = "00000000-0000-4000-8000-0000000000aa"
migrations_dir = "{migrations}"

[vars]
ENVIRONMENT = "test"
WATCHDOG_CATALOG = '{catalog}'
WATCHDOG_ENABLED = "true"
ALERTS_ENABLED = "true"
ENABLE_MARMOT = "true"
ENABLE_ORDERS_API = "true"
PRIVATE_NETWORK_PROFILE = "true"
ORDERS_READY_URL = "{fixture}/healthcheck"
CHECK_TIMEOUT_MS = "5000"
MARMOT_ALLOW_LOOPBACK = "1"
MARMOT_BOOTSTRAP_RELAYS = "{relay}"
ENABLE_NIP17 = "false"

[[durable_objects.bindings]]
name = "MARMOT_SENDER"
class_name = "MarmotSender"

[[migrations]]
tag = "test-v1"
new_sqlite_classes = ["MarmotSender"]
"#,
        main = root.join("crates/watchdog-worker/production.mjs").display(),
        migrations = root.join("migrations").display(),
        fixture = relay.http,
        relay = relay.url,
    );
    fs::write(operational.as_path(), config).unwrap();
    let recipients = json!({
        "orders": recipient.keys().public_key().to_bech32().unwrap(),
        "nostrmash": other_recipient.public_key_hex(),
    });
    let storage_key = Keys::generate().secret_key().to_secret_hex();
    fs::write(scratch.0.join(".dev.vars"), format!(
        "OPERATOR_TOKEN={TOKEN}\nMARMOT_OPERATOR_TOKEN={TOKEN}\nMARMOT_STORAGE_KEY={storage_key}\nORDERS_BOT_NSEC={}\nNOSTRMASH_BOT_NSEC={}\nPROJECT_RECIPIENTS='{}'\nTELEGRAM_CRITICAL_MODE=nostr_fallback\nTELEGRAM_BOT_TOKEN=local-fixture\nTELEGRAM_CHAT_IDS='{{\"orders\":\"1\"}}'\nWATCHDOG_TEST_TELEGRAM_ENDPOINT={}/telegram\n",
        sender.secret_key().to_bech32().unwrap(), other_sender.secret_key().to_secret_hex(), recipients, relay.http,
    )).unwrap();

    let state = persist.to_str().unwrap();
    let operational = operational.to_str().unwrap();
    let database = "nostr-watchdog-rust-local";
    assert!(
        Command::new(&wrangler)
            .args([
                "d1",
                "migrations",
                "apply",
                database,
                "--local",
                "--persist-to",
                state,
                "--config",
                operational
            ])
            .output()
            .unwrap()
            .status
            .success(),
        "apply isolated D1 migrations"
    );
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let worker_url = format!("http://127.0.0.1:{port}");
    let mut worker = start_watchdog_workerd(&wrangler, operational, state, port, &scratch.0);

    let request_onboard = |project, id| {
        worker_json(
            &format!("{worker_url}/v1/diagnostics/marmot/onboard"),
            Some(&json!({
                "projectId": project, "operationId": id,
            })),
        )
    };
    let invalid = worker_request(
        &format!("{worker_url}/v1/diagnostics/marmot/onboard"),
        Some(&json!({"projectId": "unknown-project", "operationId": "malformed-project"})),
    );
    assert!(!invalid.status.success(), "an unknown project was accepted");
    assert_eq!(
        serde_json::from_slice::<Value>(&invalid.stdout).unwrap()["error"],
        "bad_request"
    );
    let direct = worker_request(
        &format!("{worker_url}/marmot?sender=orders"),
        Some(&json!({"action": "diagnostics"})),
    );
    assert!(!direct.status.success());
    assert_eq!(
        direct.stdout, b"not_found",
        "direct Marmot requests stay private"
    );
    let diagnostics_url = format!("{worker_url}/v1/diagnostics/marmot?project=orders");
    let uninitialized = worker_json(&diagnostics_url, None);
    assert_eq!(
        uninitialized["authority"]["failure"]["code"],
        "account_uninitialized"
    );
    assert_eq!(
        uninitialized["authority"]["failure"]["stage"],
        "open_account"
    );
    assert_eq!(uninitialized["authority"]["failure"]["httpStatus"], 400);
    let onboard = |project, id| {
        let reply = request_onboard(project, id);
        assert_eq!(reply["connected"], true, "{reply}");
        assert_eq!(reply["engineStatus"], "account_initialized", "{reply}");
        reply
    };
    let orders = onboard("orders", "onboard-orders");
    assert_eq!(orders["accountPrefix"], &sender.public_key().to_hex()[..8]);
    let nm = onboard("nostrmash", "onboard-nm");
    assert_eq!(
        nm["accountPrefix"],
        &other_sender.public_key().to_hex()[..8]
    );
    let query = |sql: &str| {
        let output = Command::new(&wrangler)
            .args([
                "d1",
                "execute",
                database,
                "--local",
                "--persist-to",
                state,
                "--config",
                operational,
                "--json",
                "--command",
                sql,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "D1: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()[0]["results"].clone()
    };

    let first_package = publish_device_key_package(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &recipient,
        "first-device",
    )
    .await;
    let second_package = publish_device_key_package(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &second_device,
        "second-device",
    )
    .await;
    publish_key_package(&worker_dir, &relay.url, &scratch.0, &other_recipient).await;
    let tick = || {
        worker_json(&format!("{worker_url}/__scheduled?cron=*+*+*+*+*"), None);
    };
    tick();
    let retrieve_welcome = |recipient: &OfficialRecipient, package: Option<&str>| {
        let mut welcomes = query_relay(
            &worker_dir,
            &relay.url,
            &json!({"kinds": [1059], "#p": [recipient.public_key_hex()]}),
        );
        if let Some(package) = package {
            welcomes.retain(|wrap| {
                let event = serde_json::from_value(wrap.clone()).unwrap();
                UnwrappedGift::from_gift_wrap(recipient.keys(), &event)
                    .unwrap()
                    .rumor
                    .tags
                    .iter()
                    .any(|tag| {
                        tag.as_slice().first().is_some_and(|kind| kind == "e")
                            && tag.as_slice().get(1).is_some_and(|id| id == package)
                    })
            });
        }
        assert_eq!(
            welcomes.len(),
            1,
            "recipient did not independently retrieve its Welcome"
        );
        retrieved_transport(welcomes.pop().unwrap())
    };
    let group = recipient
        .join_welcome(retrieve_welcome(&recipient, Some(&first_package)))
        .await
        .unwrap();
    let sibling_group = second_device
        .join_welcome(retrieve_welcome(&second_device, Some(&second_package)))
        .await
        .unwrap();
    let other_group = other_recipient
        .join_welcome(retrieve_welcome(&other_recipient, None))
        .await
        .unwrap();
    assert_ne!(group, other_group, "projects share a group");
    assert_eq!(group, sibling_group);
    for (device, id) in [
        (&recipient, &group),
        (&second_device, &group),
        (&other_recipient, &other_group),
    ] {
        assert_eq!(
            device.project_chat(id).unwrap().conversation_kind,
            ChatConversationKind::Direct
        );
    }
    let plaintext = b"local-fcm-fixture";
    let server_hex = server.public_key().to_hex();
    let encrypted = push::encrypt_token(Platform::Fcm, plaintext, &server_hex).unwrap();
    let mut record = token_record(
        &hex::encode(group.as_slice()),
        &recipient.public_key_hex(),
        recipient.own_leaf(&group).unwrap(),
        &server_hex,
        &relay.url,
        plaintext,
        &encrypted,
    );
    record.owner_sig = push::sign_owner_proof(recipient.keys(), &record, false).unwrap();
    let mut other_record = token_record(
        &hex::encode(group.as_slice()),
        &recipient.public_key_hex(),
        recipient.own_leaf(&group).unwrap(),
        &interrupted_server.public_key().to_hex(),
        &relay.url,
        b"second-fcm-fixture",
        &push::encrypt_token(
            Platform::Fcm,
            b"second-fcm-fixture",
            &interrupted_server.public_key().to_hex(),
        )
        .unwrap(),
    );
    other_record.owner_sig =
        push::sign_owner_proof(recipient.keys(), &other_record, false).unwrap();
    let control = format!("{}/control", relay.http);
    worker_json(
        &control,
        Some(&json!({"interruptedRecipient": interrupted_server.public_key().to_hex()})),
    );
    publish_gossip(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &recipient,
        &group,
        447,
        &json!({
            "v": "marmot-push-v1", "tokens": [gossip_entry(&record), gossip_entry(&other_record)],
        })
        .to_string(),
    )
    .await;
    let other_token = b"nostrmash-local-fixture";
    let encrypted_other = push::encrypt_token(Platform::Fcm, other_token, &server_hex).unwrap();
    let mut nostrmash_record = token_record(
        &hex::encode(other_group.as_slice()),
        &other_recipient.public_key_hex(),
        other_recipient.own_leaf(&other_group).unwrap(),
        &server_hex,
        &relay.url,
        other_token,
        &encrypted_other,
    );
    nostrmash_record.owner_sig =
        push::sign_owner_proof(other_recipient.keys(), &nostrmash_record, false).unwrap();
    publish_gossip(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &other_recipient,
        &other_group,
        447,
        &json!({"v": "marmot-push-v1", "tokens": [gossip_entry(&nostrmash_record)]}).to_string(),
    )
    .await;
    // Advance the persisted synchronization interval without waiting a minute.
    query("UPDATE scheduler_leases SET lease_until = 0 WHERE job_name LIKE 'marmot-sync:%'");
    tick();
    for project in ["orders", "nostrmash"] {
        let diagnostics = worker_json(
            &format!("{worker_url}/v1/diagnostics/marmot?project={project}"),
            None,
        );
        for field in [
            "welcomeAccepted",
            "recipientParticipationObserved",
            "conversationReady",
            "recipientTokenReady",
        ] {
            assert_eq!(
                diagnostics["authority"][field], true,
                "{project}: {diagnostics}"
            );
        }
        assert_eq!(diagnostics["authority"]["activeConversationMode"], "direct");
        assert_eq!(
            diagnostics["authority"]["configuredConversationMode"],
            "direct"
        );
        assert_eq!(diagnostics["authority"]["recipientAccounts"], 1);
        assert_eq!(
            diagnostics["authority"]["recipientDevices"],
            if project == "orders" { 2 } else { 1 }
        );
        let capacity = &diagnostics["authority"]["storageCapacity"];
        assert!(capacity["sealedSnapshotBytes"]["used"].as_u64().unwrap() > 0);
        assert_eq!(capacity["groups"]["used"], 1);
    }
    query("UPDATE monitor_state SET last_check_at = 0");
    tick();
    let read_alerts = || {
        query(
        "SELECT a.id, a.payload_text, a.message_state, a.push_state, a.message_event_id, a.push_event_id,
                a.auth_message_submissions AS message_attempts, a.auth_push_publications, a.transport_disposition, a.evidence
         FROM alert_outbox a JOIN incidents i ON i.id = a.incident_id
         WHERE i.monitor_id = 'orders-api' AND a.destination = 'marmot'
         ORDER BY a.created_at, a.id"
    )
    };
    let fallback = || {
        query(
            "SELECT state FROM alert_outbox WHERE destination = 'telegram'
        AND logical_id LIKE 'fallback:%:open'",
        )
    };
    assert_eq!(fallback(), json!([{"state": "relay_accepted"}]));
    let first = read_alerts();
    let row = first
        .get(0)
        .expect("scheduled incident created a Marmot outbox row");
    assert_eq!(row["message_state"], "relay_accepted", "{first}");
    assert_eq!(row["push_state"], "unobservable", "{first}");
    assert_eq!(row["evidence"], "partial_push", "{first}");
    assert_eq!(row["auth_push_publications"], 2, "{first}");
    assert_eq!(row["message_attempts"], 1, "{first}");
    assert_eq!(row["transport_disposition"], "reconcile", "{first}");
    let message_id = row["message_event_id"].as_str().unwrap();
    let inspected = worker_json(
        &format!(
            "{worker_url}/v1/outbox/{}/authority",
            row["id"].as_str().unwrap()
        ),
        None,
    );
    assert_eq!(inspected["admission"], "admitted", "{inspected}");
    assert_eq!(inspected["messageEventId"], message_id, "{inspected}");
    assert_eq!(inspected["messageAttempts"], 1, "{inspected}");
    assert_eq!(
        inspected["conversationId"],
        hex::encode(group.as_slice()),
        "{inspected}"
    );
    assert!(!inspected
        .to_string()
        .contains(row["payload_text"].as_str().unwrap()));
    assert!(inspected.get("targets").is_none());
    let delivery = worker_json(
        &format!("{worker_url}/v1/outbox/{}", row["id"].as_str().unwrap()),
        None,
    );
    assert_eq!(
        delivery["transportFailure"]["code"],
        "notification_trigger_publication_failed"
    );
    assert_eq!(delivery["transportFailure"]["admission"], "admitted");
    assert_eq!(delivery["transportFailure"]["httpStatus"], 200);
    assert_eq!(delivery["messageState"], "relay_accepted");
    let events = query_relay(
        &worker_dir,
        &relay.url,
        &json!({"ids": [message_id], "kinds": [445]}),
    );
    assert_eq!(events.len(), 1);
    let chats = recipient
        .ingest(retrieved_transport(events[0].clone()))
        .await
        .unwrap();
    assert_eq!(chats, [row["payload_text"].as_str().unwrap()]);
    assert_eq!(
        second_device
            .ingest(retrieved_transport(events[0].clone()))
            .await
            .unwrap(),
        chats
    );
    let events = query_relay(
        &worker_dir,
        &relay.url,
        &json!({"#p": [server_hex], "kinds": [1059]}),
    );
    let trigger_id = events[0]["id"].as_str().unwrap();
    assert_eq!(events.len(), 1);
    let event: nostr::prelude::Event = serde_json::from_value(events[0].clone()).unwrap();
    event.verify().unwrap();
    let trigger = UnwrappedGift::from_gift_wrap(&server, &event).unwrap();
    assert_eq!(trigger.rumor.kind, Kind::Custom(446));
    let token_blob = base64::engine::general_purpose::STANDARD
        .decode(&trigger.rumor.content)
        .unwrap();
    assert!(token_blob
        .windows(encrypted.len())
        .any(|bytes| bytes == encrypted));

    stop_child(&mut worker.0);
    assert!(port_closed(port));
    worker_json(&control, Some(&json!({"interruptedRecipient": ""})));
    worker = start_watchdog_workerd(&wrangler, operational, state, port, &scratch.0);
    query("UPDATE alert_outbox SET next_attempt_at = 0 WHERE destination = 'marmot'");
    for _ in 0..2 {
        query("UPDATE monitor_state SET last_check_at = 0");
        tick();
    }
    assert_eq!(fallback(), json!([{"state": "relay_accepted"}]));
    let after = read_alerts();
    assert_eq!(
        after[0]["message_event_id"], first[0]["message_event_id"],
        "reconciliation changed the application message"
    );
    assert_eq!(after[0]["message_attempts"], 1);
    assert_eq!(after[0]["auth_push_publications"], 3);
    assert_eq!(after[0]["push_state"], "relay_accepted", "{after}");
    assert_eq!(after[0]["transport_disposition"], "settled", "{after}");
    assert_eq!(
        relay_stats(&relay.http)["attempts"][trigger_id],
        1,
        "an accepted trigger was retransmitted"
    );
    let later = after
        .get(1)
        .expect("a recovery alert uses the same conversation");
    assert_eq!(later["message_state"], "relay_accepted", "{after}");
    assert_ne!(later["message_event_id"], first[0]["message_event_id"]);
    let events = query_relay(
        &worker_dir,
        &relay.url,
        &json!({"ids": [later["message_event_id"]], "kinds": [445]}),
    );
    assert_eq!(events.len(), 1);
    assert_eq!(
        recipient
            .ingest(retrieved_transport(events[0].clone()))
            .await
            .unwrap(),
        [later["payload_text"].as_str().unwrap()]
    );
    let test_alert = worker_json(
        &format!("{worker_url}/v1/diagnostics/test-alert"),
        Some(&json!({
            "projectId": "nostrmash", "transport": "marmot", "dispatch": "scheduled"
        })),
    );
    assert_eq!(test_alert["queueStatus"], "queued", "{test_alert}");
    tick();
    let test_delivery = query(
        "SELECT id, message_state, push_state, auth_message_submissions FROM alert_outbox
         WHERE alert_class = 'test' AND project_id = 'nostrmash' AND destination = 'marmot'",
    );
    assert_eq!(test_delivery[0]["id"], test_alert["alertId"]);
    assert_eq!(
        test_delivery[0]["message_state"], "relay_accepted",
        "{test_delivery}"
    );
    assert_eq!(
        test_delivery[0]["push_state"], "relay_accepted",
        "{test_delivery}"
    );
    assert_eq!(test_delivery[0]["auth_message_submissions"], 1);
    let direct = hex::encode(other_group.as_slice());
    let original_config = fs::read_to_string(operational).unwrap();
    let restart = |worker: &mut WatchdogWorkerd| {
        stop_child(&mut worker.0);
        assert!(port_closed(port));
        *worker = start_watchdog_workerd(&wrangler, operational, state, port, &scratch.0);
    };
    fs::write(
        operational,
        original_config.replace(
            "MARMOT_BOOTSTRAP_RELAYS =",
            "MARMOT_NOSTRMASH_CONVERSATION_MODE = \"group\"
MARMOT_NOSTRMASH_GROUP_NAME = \"NostrMash Alerts\"
MARMOT_BOOTSTRAP_RELAYS =",
        ),
    )
    .unwrap();
    restart(&mut worker);
    let diagnostics = || {
        worker_json(
            &format!("{worker_url}/v1/diagnostics/marmot?project=nostrmash"),
            None,
        )["authority"]
            .clone()
    };
    assert_eq!(diagnostics()["activeConversationMode"], "direct");
    assert_eq!(diagnostics()["migrationRequired"], true);
    let migration = |id, step| {
        worker_json(
            &format!("{worker_url}/v1/diagnostics/marmot/onboard"),
            Some(&json!({"projectId": "nostrmash", "operationId": id, "migration": step})),
        )
    };
    let package = publish_device_key_package(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &other_recipient,
        "watchdog",
    )
    .await;
    worker_json(
        &control,
        Some(&json!({"interruptedRecipient": other_recipient.public_key_hex()})),
    );
    let prepared = migration("nm-named-v1", "prepare");
    assert_eq!(prepared["messageState"], "completion_unknown", "{prepared}");
    let named = prepared["groupIdHex"].as_str().unwrap();
    assert_ne!(named, direct);
    assert_eq!(diagnostics()["conversationId"], direct);
    assert_eq!(
        migration("nm-named-v1", "commit")["blockedBy"],
        "migration_target_not_ready"
    );
    restart(&mut worker);
    worker_json(&control, Some(&json!({"interruptedRecipient": ""})));
    let resumed = migration("nm-named-v1", "prepare");
    assert_eq!(resumed["groupIdHex"], named);
    assert_eq!(resumed["messageEventId"], prepared["messageEventId"]);
    assert_eq!(resumed["messageState"], "relay_accepted", "{resumed}");
    let named_group = other_recipient
        .join_welcome(retrieve_welcome(&other_recipient, Some(&package)))
        .await
        .unwrap();
    let named_chat = other_recipient.project_chat(&named_group).unwrap();
    assert_eq!(named_chat.conversation_kind, ChatConversationKind::Group);
    assert_eq!(named_chat.group_name, "NostrMash Alerts");
    let mut named_record = token_record(
        named,
        &other_recipient.public_key_hex(),
        other_recipient.own_leaf(&named_group).unwrap(),
        &server_hex,
        &relay.url,
        other_token,
        &encrypted_other,
    );
    named_record.owner_sig =
        push::sign_owner_proof(other_recipient.keys(), &named_record, false).unwrap();
    publish_gossip(
        &worker_dir,
        &relay.url,
        &scratch.0,
        &other_recipient,
        &named_group,
        447,
        &json!({"v": "marmot-push-v1", "tokens": [gossip_entry(&named_record)]}).to_string(),
    )
    .await;
    let sync = || {
        query("UPDATE scheduler_leases SET lease_until = 0 WHERE job_name LIKE 'marmot-sync:%'");
        tick();
    };
    sync();
    assert_eq!(
        diagnostics()["pendingMigration"]["testReady"],
        true,
        "{}",
        diagnostics()
    );
    assert_eq!(
        migration("nm-named-v1", "commit")["blockedBy"],
        "migration_test_pending"
    );
    let named_test = migration("nm-named-v1", "test");
    assert_eq!(named_test["messageState"], "relay_accepted", "{named_test}");
    assert_eq!(named_test["pushState"], "relay_accepted", "{named_test}");
    assert_eq!(
        migration("nm-named-v1", "test")["messageEventId"],
        named_test["messageEventId"]
    );
    assert_eq!(diagnostics()["conversationId"], direct);
    for _ in 0..2 {
        assert_eq!(
            migration("nm-named-v1", "commit")["migrationStatus"],
            "committed"
        );
    }
    assert_eq!(diagnostics()["conversationId"], named);
    assert_eq!(diagnostics()["activeConversationMode"], "group");
    assert_eq!(diagnostics()["migrationRequired"], false);
    let assert_delivered = |id: &Value| {
        let row = query(&format!("SELECT message_event_id, payload_text, message_state, push_state, auth_message_submissions FROM alert_outbox WHERE id = '{}' AND destination = 'marmot'", id.as_str().unwrap()));
        assert_eq!(row[0]["message_state"], "relay_accepted", "{row}");
        assert_eq!(row[0]["push_state"], "relay_accepted", "{row}");
        assert_eq!(row[0]["auth_message_submissions"], 1, "{row}");
        let mut events = query_relay(
            &worker_dir,
            &relay.url,
            &json!({"ids": [row[0]["message_event_id"]], "kinds": [445]}),
        );
        assert_eq!(events.len(), 1);
        (
            retrieved_transport(events.pop().unwrap()),
            row[0]["payload_text"].as_str().unwrap().to_owned(),
        )
    };
    let queue_test =
        || {
            worker_json(
        &format!("{worker_url}/v1/diagnostics/test-alert"),
        Some(&json!({"projectId": "nostrmash", "transport": "marmot", "dispatch": "scheduled"})),
    )["alertId"].clone()
        };
    let named_alert = queue_test();
    tick();
    let (ciphertext, text) = assert_delivered(&named_alert);
    let named_route = TransportEnvelope::GroupMessage {
        transport_group_id: other_recipient.group_route(&named_group).unwrap(),
    };
    assert_eq!(ciphertext.envelope, named_route);
    assert_eq!(other_recipient.ingest(ciphertext).await.unwrap(), [text]);

    fs::write(operational, &original_config).unwrap();
    restart(&mut worker);
    assert_eq!(diagnostics()["activeConversationMode"], "group");
    assert_eq!(diagnostics()["configuredConversationMode"], "direct");
    assert_eq!(diagnostics()["migrationRequired"], true);
    assert_eq!(migration("nm-direct-v2", "prepare")["groupIdHex"], direct);
    assert_eq!(
        migration("nm-direct-v2", "test")["blockedBy"],
        "migration_target_not_ready"
    );
    sync();
    let direct_test = migration("nm-direct-v2", "test");
    assert_eq!(direct_test["pushState"], "relay_accepted", "{direct_test}");
    assert_eq!(
        migration("nm-direct-v2", "commit")["migrationStatus"],
        "committed"
    );
    restart(&mut worker);
    assert_eq!(diagnostics()["conversationId"], direct);
    assert_eq!(diagnostics()["migrationRequired"], false);
    let direct_alert = queue_test();
    tick();
    let (ciphertext, text) = assert_delivered(&direct_alert);
    let direct_route = TransportEnvelope::GroupMessage {
        transport_group_id: other_recipient.group_route(&other_group).unwrap(),
    };
    assert_eq!(ciphertext.envelope, direct_route);
    assert_eq!(other_recipient.ingest(ciphertext).await.unwrap(), [text]);
    assert_eq!(assert_delivered(&named_alert).0.envelope, named_route);
    assert_eq!(
        assert_delivered(&test_alert["alertId"]).0.envelope,
        direct_route
    );

    let health = || worker_json(&format!("{worker_url}/v1/status/transports"), None);
    let health_tick = || {
        query("UPDATE scheduler_leases SET lease_until = 0 WHERE job_name = 'transport-health'");
        tick();
    };
    health_tick();
    assert_eq!(
        health()["projects"][0]["transports"]["nostr"]["health"],
        "disabled"
    );
    assert_eq!(
        health()["projects"][1]["transports"]["marmot"]["health"],
        "healthy"
    );
    query(
        "INSERT INTO alert_outbox (id, alert_class, monitor_id, project_id, dedupe_key,
        destination, severity, state, payload_text, next_attempt_at, created_at, updated_at)
        SELECT 'health-test-' || id, 'outage', 'orders-api', 'orders', 'health-test-' || id,
            'marmot', 'critical', 'failed', '', 0, 0, unixepoch() * 1000
        FROM (SELECT 1 AS id UNION ALL SELECT 2 UNION ALL SELECT 3)",
    );
    for _ in 0..5 {
        health_tick();
    }
    let health_rows = || {
        query(
            "SELECT destination, state, dedupe_key FROM alert_outbox
        WHERE alert_class = 'transport_health' AND monitor_id = 'transport-health-marmot'
        ORDER BY created_at",
        )
    };
    let opened = health_rows();
    assert_eq!(opened.as_array().unwrap().len(), 1, "{opened}");
    assert_eq!(opened[0]["destination"], "telegram", "{opened}");
    assert_eq!(opened[0]["state"], "relay_accepted", "{opened}");
    let transports = health()["projects"][0]["transports"].clone();
    assert_eq!(transports["marmot"]["health"], "degraded", "{transports}");
    assert_eq!(
        transports["marmot"]["independentChannel"], "Telegram",
        "{transports}"
    );
    assert_eq!(
        transports["marmot"]["consecutiveUnsuccessfulOperations"], 3,
        "{transports}"
    );
    let repair_test = worker_json(
        &format!("{worker_url}/v1/diagnostics/test-alert"),
        Some(&json!({"projectId": "orders", "transport": "marmot", "dispatch": "scheduled"})),
    );
    tick();
    assert_delivered(&repair_test["alertId"]);
    for _ in 0..4 {
        health_tick();
    }
    let recovered = health_rows();
    assert_eq!(recovered.as_array().unwrap().len(), 2, "{recovered}");
    assert_eq!(recovered[1]["destination"], "telegram", "{recovered}");
    assert_eq!(recovered[1]["state"], "relay_accepted", "{recovered}");
    let recovery_key = recovered[1]["dedupe_key"].as_str().unwrap();
    assert!(
        recovery_key.contains(":recovery:telegram:"),
        "{recovery_key}"
    );

    // At retention time the accepted rows can expire before older dead letters.
    // The last confirmed receipt still proves those earlier failures were cleared.
    query(
        "DELETE FROM alert_outbox WHERE project_id = 'orders'
        AND destination = 'marmot' AND state = 'relay_accepted'",
    );
    for _ in 0..4 {
        health_tick();
    }
    let quiet = health()["projects"][0]["transports"]["marmot"].clone();
    assert_eq!(quiet["health"], "healthy", "{quiet}");
    assert_eq!(quiet["consecutiveUnsuccessfulOperations"], 0, "{quiet}");
    assert_eq!(health_rows().as_array().unwrap().len(), 2);
    stop_child(&mut worker.0);
}

fn retrieved_transport(event: Value) -> TransportMessage {
    serde_json::from_value::<transport_nostr_peeler::NostrTransportEvent>(event)
        .unwrap()
        .to_transport_message()
        .unwrap()
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let output = Command::new("mktemp").arg("-d").output().unwrap();
        assert!(output.status.success());
        Self(PathBuf::from(
            String::from_utf8(output.stdout).unwrap().trim(),
        ))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("test files: {}", self.0.display());
        } else {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

struct WatchdogWorkerd(Child);

impl Drop for WatchdogWorkerd {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            stop_child(&mut self.0);
        }
    }
}

fn start_watchdog_workerd(
    wrangler: &Path,
    operational: &str,
    state: &str,
    port: u16,
    scratch: &Path,
) -> WatchdogWorkerd {
    let log_path = scratch.join("watchdog-wrangler.log");
    let log = File::create(&log_path).unwrap();
    let mut process = WatchdogWorkerd(
        Command::new(wrangler)
            .args([
                "dev",
                "--test-scheduled",
                "--config",
                operational,
                "--port",
                &port.to_string(),
                "--ip",
                "127.0.0.1",
                "--persist-to",
                state,
                "--show-interactive-dev-session",
                "false",
            ])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(45) && process.0.try_wait().unwrap().is_none() {
        if fs::read_to_string(&log_path).unwrap().contains("Ready on") {
            return process;
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("{}", fs::read_to_string(&log_path).unwrap());
}

fn worker_json(url: &str, body: Option<&Value>) -> Value {
    let reply = worker_request(url, body);
    assert!(
        reply.status.success(),
        "{}: {}",
        url,
        String::from_utf8_lossy(&reply.stdout)
    );
    serde_json::from_slice(&reply.stdout).unwrap_or(Value::Null)
}

fn worker_request(url: &str, body: Option<&Value>) -> std::process::Output {
    let mut curl = Command::new("curl");
    curl.args([
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        "30",
        url,
    ]);
    curl.args(["-H", &format!("Authorization: Bearer {TOKEN}")]);
    if let Some(body) = body {
        curl.args([
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &body.to_string(),
        ]);
    }
    curl.output().unwrap()
}
