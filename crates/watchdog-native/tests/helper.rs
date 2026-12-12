//! The Marmot helper client, driven against a fake helper on Unix sockets.
//!
//! The fake speaks the helper's wire format: one JSON request line, one JSON
//! response line, and a health socket that greets and closes. It holds no MDK
//! state, so these tests cover the client's decisions, not the protocol.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use watchdog_core::domain::{AlertClass, AlertDraft, Destination, Severity};
use watchdog_native::marmot;
use watchdog_notify::public_key_hex;
use watchdog_store::{ClaimKind, OutboxClaim, OutboxRow, SqliteStore};

const PROJECT: &str = "smartflowsocial";
const SENDER_SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const RECIPIENT_SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000002";
const GROUP: &str = "group-1";

fn now_ms() -> i64 {
    watchdog_native::now_ms()
}

/// What the fake helper answers for one request.
type Script = Arc<dyn Fn(&Value) -> Reply + Send + Sync>;

enum Reply {
    Json(Value),
    Raw(Vec<u8>),
}

struct Helper {
    root: PathBuf,
    requests: Arc<Mutex<Vec<Value>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Helper {
    /// Starts a fake helper in a fresh root directory. Socket paths must fit
    /// in 108 bytes, so the directory name is short.
    fn start(script: Script) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "wd-helper-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));

        let health = UnixListener::bind(root.join("health.sock")).unwrap();
        let health_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = health.accept().await {
                let _ = stream.write_all(b"{\"ok\":true,\"pong\":true}\n").await;
            }
        });

        let control = UnixListener::bind(root.join("watchdog.sock")).unwrap();
        let seen = requests.clone();
        let control_task = tokio::spawn(async move {
            while let Ok((stream, _)) = control.accept().await {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    // A bare connection is the client probing the socket.
                    continue;
                }
                let request: Value = serde_json::from_str(&line).unwrap();
                let reply = script(&request);
                seen.lock().unwrap().push(request);
                let bytes = match reply {
                    Reply::Json(value) => format!("{value}\n").into_bytes(),
                    Reply::Raw(bytes) => bytes,
                };
                let _ = stream.get_mut().write_all(&bytes).await;
            }
        });
        Self {
            root,
            requests,
            tasks: vec![health_task, control_task],
        }
    }

    fn vars(&self) -> HashMap<String, String> {
        let mut vars = vars_without_helper();
        vars.insert("MARMOT_ROOT".into(), self.root.display().to_string());
        vars
    }

    fn operations(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request["op"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    fn request(&self, op: &str) -> Value {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .find(|request| request["op"] == op)
            .cloned()
            .unwrap_or_else(|| panic!("no {op} request"))
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn sender() -> String {
    public_key_hex(SENDER_SECRET).unwrap()
}

fn recipient() -> String {
    public_key_hex(RECIPIENT_SECRET).unwrap()
}

fn vars_without_helper() -> HashMap<String, String> {
    HashMap::from([
        ("SFS_BOT_NSEC".to_string(), SENDER_SECRET.to_string()),
        ("ADMIN_NPUB".to_string(), recipient()),
    ])
}

/// A store holding one claimed Marmot alert.
fn claimed_alert() -> (SqliteStore, OutboxRow, String) {
    let store = SqliteStore::memory().unwrap();
    let now = now_ms();
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_helper".to_string(),
                alert_class: AlertClass::Test,
                incident_id: None,
                monitor_id: "acceptance".to_string(),
                project_id: PROJECT.to_string(),
                dedupe_key: "helper".to_string(),
                destination: Destination::Marmot,
                severity: Severity::Info,
                text: "The service is down.".to_string(),
            },
            now,
        )
        .unwrap();
    let mut rows = store
        .claim_outbox(&OutboxClaim {
            now,
            claim_until: now + 60_000,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    let row = rows.pop().expect("claimed row");
    let token = row.claim_token.clone().expect("claim token");
    (store, row, token)
}

fn onboarded(request: &Value) -> Value {
    json!({
        "ok": true,
        "operation_id": request["operation_id"],
        "account": sender(),
        "recipient": request["recipient"],
        "replace": request["replace"],
        "group": GROUP,
    })
}

fn delivered() -> Value {
    json!({
        "ok": true,
        "message_phase": "relay_accepted",
        "preserve_message": true,
        "hold": false,
        "push": "relay_accepted",
        "message_ids": ["msg-1"],
    })
}

/// A helper that onboards, confirms the cached identity, and answers a
/// delivery with `sent`.
fn helper_answering(sent: Value) -> Helper {
    Helper::start(Arc::new(move |request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true, "operation_id": request["operation_id"], "phase": "absent"
            }),
            "onboard" => onboarded(request),
            "identity" => json!({"ok": true, "step": "use_cached"}),
            "create_group" => json!({"ok": true, "group": GROUP}),
            "deliver" => sent.clone(),
            "sync" => json!({"ok": true}),
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }))
}

#[tokio::test]
async fn a_first_delivery_onboards_then_sends_and_records_the_binding() {
    let helper = helper_answering(delivered());
    let (store, row, token) = claimed_alert();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(outcome.accepted, "{:?}", outcome.error);
    assert_eq!(outcome.message_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(outcome.push_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(outcome.message_event_id.as_deref(), Some("msg-1"));
    assert_eq!(
        helper.operations(),
        ["onboard_status", "onboard", "deliver"]
    );
    let onboard = helper.request("onboard");
    assert_eq!(onboard["operation_id"], "initial:smartflowsocial");
    assert_eq!(onboard["recipient"], recipient());
    assert_eq!(onboard["replace"], false);
    let deliver = helper.request("deliver");
    assert_eq!(deliver["alert"], "alt_helper");
    assert_eq!(deliver["account"], sender());
    assert_eq!(deliver["group"], GROUP);
    assert_eq!(deliver["text"], "The service is down.");
    assert_eq!(deliver["allow"], json!([recipient()]));

    // The binding keeps both identities. The conversation id is cleared after
    // each send, and the next delivery asks the helper for it again.
    let saved = store.marmot_project(PROJECT).unwrap().expect("binding");
    assert_eq!(saved.pubkey.as_deref(), Some(sender().as_str()));
    assert_eq!(saved.peer_pubkey.as_deref(), Some(recipient().as_str()));
    assert_eq!(saved.group_id_hex, None);
    assert_eq!(saved.last_sync_error, None);
}

#[tokio::test]
async fn a_later_delivery_confirms_the_cached_identity_and_does_not_onboard_again() {
    // `create_group` is idempotent in the helper: it returns the conversation
    // that is already active for this sender and recipient.
    let helper = helper_answering(delivered());
    let (store, row, token) = claimed_alert();
    assert!(
        marmot::deliver(&store, &helper.vars(), &row, &token)
            .await
            .accepted
    );
    helper.requests.lock().unwrap().clear();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(outcome.accepted, "{:?}", outcome.error);
    assert_eq!(helper.operations(), ["identity", "create_group", "deliver"]);
    let identity = helper.request("identity");
    assert_eq!(identity["account"], sender());
    assert_eq!(identity["recipient"], recipient());
    let created = helper.request("create_group");
    assert_eq!(created["account"], sender());
    assert_eq!(created["members"], json!([recipient()]));
    assert_eq!(helper.request("deliver")["group"], GROUP);
}

#[tokio::test]
async fn an_established_onboarding_is_reused_without_a_second_onboard_call() {
    let helper = Helper::start(Arc::new(|request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true,
                "operation_id": request["operation_id"],
                "phase": "established",
                "recipient": recipient(),
                "replace": false,
                "account": sender(),
                "group": GROUP,
            }),
            "deliver" => delivered(),
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }));
    let (store, row, token) = claimed_alert();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(outcome.accepted, "{:?}", outcome.error);
    assert_eq!(helper.operations(), ["onboard_status", "deliver"]);
}

#[tokio::test]
async fn a_helper_that_reports_another_sender_ends_the_delivery() {
    let helper = Helper::start(Arc::new(|request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true, "operation_id": request["operation_id"], "phase": "absent"
            }),
            "onboard" => {
                let mut reply = onboarded(request);
                reply["account"] = json!(recipient());
                reply
            }
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }));
    let (store, row, token) = claimed_alert();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(!outcome.accepted && outcome.terminal);
    assert_eq!(
        outcome.error.as_deref(),
        Some("operation_identity_mismatch")
    );
    assert_eq!(helper.operations(), ["onboard_status", "onboard"]);
    assert!(store.marmot_project(PROJECT).unwrap().is_none());
}

#[tokio::test]
async fn a_cached_identity_the_helper_no_longer_recognizes_is_terminal() {
    let helper = Helper::start(Arc::new(|request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true, "operation_id": request["operation_id"], "phase": "absent"
            }),
            "onboard" => onboarded(request),
            "identity" => json!({"ok": true, "step": "mdk_storage_replaced"}),
            "deliver" => delivered(),
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }));
    let (store, row, token) = claimed_alert();
    assert!(
        marmot::deliver(&store, &helper.vars(), &row, &token)
            .await
            .accepted
    );
    helper.requests.lock().unwrap().clear();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(!outcome.accepted && outcome.terminal);
    assert_eq!(outcome.error.as_deref(), Some("mdk_storage_replaced"));
    assert_eq!(helper.operations(), ["identity"]);
}

#[tokio::test]
async fn a_send_error_is_terminal_only_for_membership_failures() {
    for (code, terminal) in [
        ("recipient_absent", true),
        ("membership_rejected", true),
        ("relay_unreachable", false),
    ] {
        let helper = helper_answering(json!({"ok": false, "error": code}));
        let (store, row, token) = claimed_alert();

        let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

        assert!(!outcome.accepted, "{code}");
        assert_eq!(outcome.terminal, terminal, "{code}");
        assert_eq!(outcome.error.as_deref(), Some(code));
        let saved = store.marmot_project(PROJECT).unwrap().expect("binding");
        assert_eq!(saved.last_sync_error.as_deref(), Some(code));
    }
}

#[tokio::test]
async fn an_accepted_message_with_an_unknown_push_holds_the_attempt() {
    let helper = helper_answering(json!({
        "ok": true,
        "message_phase": "relay_accepted",
        "preserve_message": true,
        "hold": true,
        "push": "token_unavailable",
        "message_ids": ["msg-1"],
    }));
    let (store, row, token) = claimed_alert();

    let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

    assert!(!outcome.accepted && !outcome.terminal && outcome.hold_attempt);
    assert_eq!(
        outcome.error.as_deref(),
        Some("recipient_push_token_unavailable")
    );
    assert_eq!(outcome.message_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(outcome.push_phase.as_deref(), Some("token_unavailable"));
}

#[tokio::test]
async fn an_unreadable_send_answer_leaves_completion_unknown() {
    for reply in [
        b"not json\n".to_vec(),
        Vec::new(),
        // A line longer than the client reads.
        format!("{{\"ok\":true,\"pad\":\"{}\"}}\n", "x".repeat(70_000)).into_bytes(),
    ] {
        let helper = Helper::start(Arc::new(move |request| {
            match request["op"].as_str().unwrap_or_default() {
                "onboard_status" => Reply::Json(json!({
                    "ok": true, "operation_id": request["operation_id"], "phase": "absent"
                })),
                "onboard" => Reply::Json(onboarded(request)),
                _ => Reply::Raw(reply.clone()),
            }
        }));
        let (store, row, token) = claimed_alert();

        let outcome = marmot::deliver(&store, &helper.vars(), &row, &token).await;

        assert!(!outcome.accepted && !outcome.terminal);
        assert_eq!(outcome.error.as_deref(), Some("marmot_response_invalid"));
        // The message may have been sent, so the row must be reconciled.
        assert_eq!(outcome.message_phase.as_deref(), Some("completion_unknown"));
    }
}

#[tokio::test]
async fn nothing_is_sent_without_the_claim_a_helper_or_a_valid_configuration() {
    let helper = helper_answering(delivered());
    let (store, row, token) = claimed_alert();

    let lost = marmot::deliver(&store, &helper.vars(), &row, "another-token").await;
    assert_eq!(lost.error.as_deref(), Some("claim_lost"));
    assert!(!lost.terminal);

    let unconfigured = marmot::deliver(&store, &vars_without_helper(), &row, &token).await;
    assert_eq!(
        unconfigured.error.as_deref(),
        Some("marmot_helper_unconfigured")
    );
    assert!(!unconfigured.terminal);

    let mut no_recipient = helper.vars();
    no_recipient.remove("ADMIN_NPUB");
    let missing = marmot::deliver(&store, &no_recipient, &row, &token).await;
    assert_eq!(missing.error.as_deref(), Some("recipient_missing"));
    assert!(missing.terminal);

    let mut bad_recipient = helper.vars();
    bad_recipient.insert("ADMIN_NPUB".into(), "npub1invalid".into());
    let invalid = marmot::deliver(&store, &bad_recipient, &row, &token).await;
    assert_eq!(invalid.error.as_deref(), Some("recipient_invalid"));
    assert!(invalid.terminal);

    let mut no_sender = helper.vars();
    no_sender.remove("SFS_BOT_NSEC");
    let keyless = marmot::deliver(&store, &no_sender, &row, &token).await;
    assert_eq!(keyless.error.as_deref(), Some("sender_key_missing"));
    assert!(keyless.terminal);

    let mut bad_mode = helper.vars();
    bad_mode.insert("MARMOT_CONVERSATION_MODE".into(), "broadcast".into());
    let mode = marmot::deliver(&store, &bad_mode, &row, &token).await;
    assert_eq!(
        mode.error.as_deref(),
        Some("invalid_marmot_conversation_mode")
    );
    assert!(mode.terminal);

    assert!(helper.operations().is_empty());
}

#[tokio::test]
async fn sync_reports_the_helper_s_answer() {
    let helper = helper_answering(delivered());
    assert_eq!(marmot::sync(&helper.vars()).await, Ok(()));
    assert_eq!(helper.operations(), ["sync"]);

    let failing = Helper::start(Arc::new(|_| {
        Reply::Json(json!({"ok": false, "error": "relay_unreachable"}))
    }));
    assert_eq!(
        marmot::sync(&failing.vars()).await,
        Err("relay_unreachable".to_string())
    );

    // No helper configured is not an error; a configured one that is gone is.
    assert_eq!(marmot::sync(&vars_without_helper()).await, Ok(()));
    let mut gone = vars_without_helper();
    gone.insert("MARMOT_SOCKET".into(), "/nonexistent/watchdog.sock".into());
    assert_eq!(
        marmot::sync(&gone).await,
        Err("marmot_helper_unavailable".to_string())
    );
}

#[tokio::test]
async fn operator_onboarding_returns_the_established_conversation() {
    let helper = helper_answering(delivered());

    let view = marmot::operator_onboard(
        &SqliteStore::memory().unwrap(),
        &helper.vars(),
        PROJECT,
        "op-1",
        true,
    )
    .await
    .unwrap();

    assert_eq!(view["phase"], "established");
    assert_eq!(view["operationId"], "op-1");
    assert_eq!(view["pubkey"], sender());
    assert_eq!(view["accountPrefix"], sender()[..8]);
    assert_eq!(view["group"], GROUP);
    assert_eq!(view["replace"], true);
    let onboard = helper.request("onboard");
    assert_eq!(onboard["operation_id"], "op-1");
    assert_eq!(onboard["replace"], true);

    assert_eq!(
        marmot::operator_onboard(
            &SqliteStore::memory().unwrap(),
            &helper.vars(),
            "unknown",
            "op-1",
            false
        )
        .await,
        Err("project_invalid".to_string())
    );
    assert_eq!(
        marmot::operator_onboard(
            &SqliteStore::memory().unwrap(),
            &vars_without_helper(),
            PROJECT,
            "op-1",
            false
        )
        .await,
        Err("marmot_helper_unconfigured".to_string())
    );
}

#[tokio::test]
async fn conversation_readiness_degrades_when_there_is_no_binding_or_no_helper() {
    let store = SqliteStore::memory().unwrap();
    let unbound = marmot::conversation_readiness(&store, &vars_without_helper(), PROJECT).await;
    assert_eq!(unbound["configuredConversationMode"], "direct");
    assert!(unbound.get("binding").is_none());

    let helper = Helper::start(Arc::new(|request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true, "operation_id": request["operation_id"], "phase": "absent"
            }),
            "onboard" => onboarded(request),
            "deliver" => delivered(),
            "conversation_readiness" => json!({
                "ready": true, "account": request["account"], "recipient": request["recipient"]
            }),
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }));
    let (store, row, token) = claimed_alert();
    assert!(
        marmot::deliver(&store, &helper.vars(), &row, &token)
            .await
            .accepted
    );

    let ready = marmot::conversation_readiness(&store, &helper.vars(), PROJECT).await;
    assert_eq!(
        ready,
        json!({"ready": true, "account": sender(), "recipient": recipient()})
    );

    let no_helper = marmot::conversation_readiness(&store, &vars_without_helper(), PROJECT).await;
    assert_eq!(no_helper["binding"], "helper_unconfigured");

    let mut gone = vars_without_helper();
    gone.insert("MARMOT_SOCKET".into(), "/nonexistent/watchdog.sock".into());
    let unavailable = marmot::conversation_readiness(&store, &gone, PROJECT).await;
    assert_eq!(unavailable["binding"], "helper_unavailable");
}

#[tokio::test]
async fn a_committed_migration_switches_the_stored_conversation() {
    let helper = Helper::start(Arc::new(|request| {
        Reply::Json(match request["op"].as_str().unwrap_or_default() {
            "onboard_status" => json!({
                "ok": true, "operation_id": request["operation_id"], "phase": "absent"
            }),
            "onboard" => onboarded(request),
            "deliver" => delivered(),
            "migrate" if request["action"] == "commit" => json!({
                "ok": true,
                "migrationStatus": "committed",
                "sourceConversationId": GROUP,
                "targetConversationId": "group-2",
                "activeConversationId": "group-2",
            }),
            "migrate" => json!({"ok": false, "error": "migration_test_pending"}),
            other => json!({"ok": false, "error": format!("unexpected_{other}")}),
        })
    }));
    let (store, row, token) = claimed_alert();

    // Without a stored binding there is nothing to migrate.
    assert_eq!(
        marmot::operator_migrate(&store, &helper.vars(), PROJECT, "mig-1", "prepare").await,
        Err("marmot_binding_unavailable".to_string())
    );
    assert!(
        marmot::deliver(&store, &helper.vars(), &row, &token)
            .await
            .accepted
    );

    assert_eq!(
        marmot::operator_migrate(&store, &helper.vars(), PROJECT, "mig-1", "test").await,
        Err("migration_test_pending".to_string())
    );
    let committed = marmot::operator_migrate(&store, &helper.vars(), PROJECT, "mig-1", "commit")
        .await
        .unwrap();
    assert_eq!(committed["migrationStatus"], "committed");
    let migrate = helper
        .requests
        .lock()
        .unwrap()
        .iter()
        .rfind(|request| request["op"] == "migrate")
        .cloned()
        .unwrap();
    assert_eq!(migrate["operation_id"], "mig-1");
    assert_eq!(migrate["account"], sender());
    let saved = store.marmot_project(PROJECT).unwrap().expect("binding");
    assert_eq!(saved.group_id_hex.as_deref(), Some("group-2"));
}
