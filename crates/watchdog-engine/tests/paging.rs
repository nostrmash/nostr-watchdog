use nostr::prelude::Keys;
use rusqlite::Connection;
use serde_json::json;
use watchdog_core::domain::{AlertClass, Destination};
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    handle, run_check_cycle, ApiRequest, ApiResponse, DeliveryOutcome, Engine, HttpClient,
    Notifier, ProbeRequest, ProbeResponse,
};
use watchdog_store::{ClaimKind, HeartbeatReport, OutboxClaim, OutboxRow, SqliteStore};

struct NoNetwork;

impl HttpClient for NoNetwork {
    async fn send(&self, _: ProbeRequest) -> Result<ProbeResponse, String> {
        panic!("heartbeat checks require no HTTP")
    }
}

impl Notifier for NoNetwork {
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
fn get(vars: Vars<'_>, key: &str) -> String {
    vars.iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or_default()
        .into()
}

async fn tick(store: &SqliteStore, vars: Vars<'_>, now: i64) {
    let get = |key: &str| get(vars, key);
    run_check_cycle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &NoNetwork,
            clock: &ManualClock::new(now),
        },
        &NoNetwork,
        now,
        now + 30_000,
    )
    .await
    .unwrap();
}

async fn request(store: &SqliteStore, vars: Vars<'_>, api: ApiRequest, now: i64) -> ApiResponse {
    let get = |key: &str| get(vars, key);
    handle(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: &NoNetwork,
            clock: &ManualClock::new(now),
        },
        api,
        now,
    )
    .await
}

#[tokio::test]
async fn accepts_the_client_signature_with_current_or_rotated_keys() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/signed-heartbeat.json"
    ))
    .unwrap();
    let monitor = v["path"]
        .as_str()
        .unwrap()
        .strip_prefix("/v1/heartbeats/")
        .unwrap();
    let key = json!({ (monitor): v["secret"] }).to_string();
    let rotated = json!({ (monitor): "public-heartbeat-rotation-test-key-0002" }).to_string();
    let now = v["timestamp"].as_str().unwrap().parse::<i64>().unwrap() * 1000;
    let signed = || ApiRequest::Heartbeat {
        monitor_id: monitor.into(),
        content_type: "application/json".into(),
        timestamp: v["timestamp"].as_str().unwrap().into(),
        nonce: v["nonce"].as_str().unwrap().into(),
        signature: v["signature"].as_str().unwrap().into(),
        body: v["body"].as_str().unwrap().as_bytes().to_vec(),
    };
    for (current, previous) in [(&key, ""), (&rotated, key.as_str())] {
        let store = SqliteStore::memory().unwrap();
        let vars: Vars = &[
            ("HEARTBEAT_KEYS", current),
            ("HEARTBEAT_KEYS_PREVIOUS", previous),
        ];
        assert_eq!(
            request(&store, vars, signed(), now + 3_600_000)
                .await
                .status,
            401
        );
        let mut tampered = signed();
        if let ApiRequest::Heartbeat { body, .. } = &mut tampered {
            *body = b"{}".to_vec();
        }
        assert_eq!(request(&store, vars, tampered, now).await.status, 401);
        assert_eq!(request(&store, vars, signed(), now).await.status, 200);
        let replay = request(&store, vars, signed(), now).await;
        assert_eq!(replay.status, 401);
        assert_eq!(replay.body["error"], "replay");
    }
}

#[tokio::test]
async fn warning_escalates_once_to_a_critical_only_destination_and_recovers() {
    let store = SqliteStore::memory().unwrap();
    let vars: Vars = &[
        ("ENABLE_SFS_WORKER", "true"),
        ("ENABLE_NIP17", "false"),
        ("HEARTBEAT_PROGRESS_SECONDS", "30"),
        ("HEARTBEAT_STALE_SECONDS", "180"),
        ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"1"}"#),
        ("TELEGRAM_BOT_TOKEN", "fixture"),
    ];
    let heartbeat = |at, nonce| {
        store
            .store_heartbeat(&HeartbeatReport {
                monitor_id: "sfs-worker",
                project_id: "smartflowsocial",
                now: at,
                reported_at: at,
                nonce,
                nonce_expires_at: at + 300_000,
                progress: Some("progress"),
                idle: true,
                loop_at: Some(at),
            })
            .unwrap()
    };
    store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-worker",
            project_id: "smartflowsocial",
            now: 1_000,
            reported_at: 1_000,
            nonce: "start",
            nonce_expires_at: 301_000,
            progress: Some("progress"),
            idle: false,
            loop_at: Some(1_000),
        })
        .unwrap();
    for at in [61_000, 121_000] {
        tick(&store, vars, at).await;
    }
    let warning = store
        .load_memory("sfs-worker")
        .unwrap()
        .memory
        .open_incident
        .unwrap();
    assert_eq!(warning.severity.as_str(), "warning");
    for at in [181_001, 241_001, 301_001] {
        tick(&store, vars, at).await;
    }
    let outage = store
        .load_memory("sfs-worker")
        .unwrap()
        .memory
        .open_incident
        .unwrap();
    assert_eq!(outage.id, warning.id);
    assert_eq!(outage.kind.as_str(), "outage");
    assert_eq!(outage.severity.as_str(), "critical");
    let rows = store
        .claim_outbox(&OutboxClaim {
            now: 301_001,
            claim_until: 421_001,
            destination: Some(Destination::Telegram),
            limit: 10,
            kind: ClaimKind::DeliveryCritical,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].alert_class, AlertClass::Escalation);
    assert_eq!(rows[0].payload_text, format!("🔴 Escalated to critical · SmartFlowSocial worker loop\nSmartFlowSocial\nIncident · {}", warning.id));
    let prefix = format!("incident:{}:escalate:telegram:", outage.id);
    assert!(
        rows[0].dedupe_key.starts_with(&prefix),
        "{}",
        rows[0].dedupe_key
    );
    assert_eq!(rows[0].dedupe_key.len(), prefix.len() + 64);
    heartbeat(361_001, "recovery");
    for at in [361_001, 421_001] {
        tick(&store, vars, at).await;
    }
    assert!(store
        .load_memory("sfs-worker")
        .unwrap()
        .memory
        .open_incident
        .is_none());
    let recovery = store
        .claim_outbox(&OutboxClaim {
            now: 421_001,
            claim_until: 541_001,
            destination: Some(Destination::Telegram),
            limit: 10,
            kind: ClaimKind::DeliveryCritical,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    assert!(recovery
        .iter()
        .any(|r| r.alert_class == AlertClass::Recovery
            && r.incident_id.as_deref() == Some(outage.id.as_str())));
}

#[tokio::test]
async fn signed_status_and_readiness_require_a_critical_route_for_each_enabled_project() {
    let store = SqliteStore::memory().unwrap();
    let mut vars = vec![
        ("OPERATOR_TOKEN", "fixture"),
        ("STATUS_SIGNING_SECRET", "signature-fixture"),
        ("ENABLE_SFS_WORKER", "true"),
        ("ENABLE_NOSTRMASH_WORKER", "true"),
        ("ENABLE_NIP17", "false"),
        ("TELEGRAM_BOT_TOKEN", "fixture"),
        (
            "TELEGRAM_CHAT_IDS",
            r#"{"smartflowsocial":"1","nostrmash":"2"}"#,
        ),
    ];
    let at = 1_000_000;
    tick(&store, &vars, at).await;
    for (mode, filter, missing) in [
        ("dual", "critical", json!([])),
        ("dual", "warning", json!(["nostrmash"])),
        (
            "nostr_fallback",
            "critical",
            json!(["smartflowsocial", "nostrmash"]),
        ),
    ] {
        vars.extend([
            ("TELEGRAM_CRITICAL_MODE", mode),
            ("NOTIFY_NOSTRMASH_TELEGRAM", filter),
        ]);
        let status = request(
            &store,
            &vars,
            ApiRequest::Status {
                authorization: Some("Bearer fixture".into()),
                marmot_supported: false,
            },
            at,
        )
        .await;
        let ready = request(
            &store,
            &vars,
            ApiRequest::Ready {
                marmot_supported: false,
                startup_grace: false,
            },
            at,
        )
        .await;
        let configured = missing == json!([]);
        assert_eq!(
            status.body["delivery"]["projectsWithoutCriticalRoute"],
            missing
        );
        assert_eq!(
            status.body["status"],
            if configured {
                "healthy"
            } else {
                "misconfigured"
            }
        );
        assert_eq!(ready.body["ready"], configured);
        assert_eq!(status.status, if configured { 200 } else { 503 });
        assert_eq!(ready.status, status.status);
        assert_eq!(
            status.signature.unwrap(),
            watchdog_core::crypto::hmac_sha256_hex(
                "signature-fixture",
                std::str::from_utf8(&status.body_bytes).unwrap()
            )
        );
        vars.truncate(vars.len() - 2);
    }
}

#[tokio::test]
async fn per_project_nostr_routes_require_valid_identity_and_runtime_configuration() {
    let store = SqliteStore::memory().unwrap();
    let sender = Keys::generate().secret_key().to_secret_hex();
    let recipient = Keys::generate().public_key().to_hex();
    let base = [
        ("OPERATOR_TOKEN", "fixture"),
        ("ENABLE_SFS_WORKER", "true"),
        ("ENABLE_NIP17", "false"),
        ("ENABLE_MARMOT", "false"),
        ("SFS_BOT_NSEC", sender.as_str()),
        ("ADMIN_NPUB", recipient.as_str()),
        ("BOOTSTRAP_RELAYS", "wss://relay.example"),
    ];
    let now = 1_000_000;
    tick(&store, &base, now).await;
    for (transport, supported, stopped, expected) in [
        ("NIP17", false, false, 200),
        ("NIP17", false, true, 503),
        ("MARMOT", true, false, 200),
        ("MARMOT", false, false, 503),
        ("MARMOT", true, true, 503),
    ] {
        let route = format!("NOTIFY_SMARTFLOWSOCIAL_{transport}");
        let stop = format!("EMERGENCY_DISABLE_{transport}");
        let mut vars = base.to_vec();
        vars.extend([
            (route.as_str(), "critical"),
            (stop.as_str(), if stopped { "true" } else { "false" }),
        ]);
        let api = ApiRequest::Status {
            authorization: Some("Bearer fixture".into()),
            marmot_supported: supported,
        };
        let status = request(&store, &vars, api.clone(), now).await;
        assert_eq!(
            status.status, expected,
            "{transport} supported={supported} stopped={stopped}"
        );
        vars.insert(0, ("ADMIN_NPUB", "invalid"));
        assert_eq!(request(&store, &vars, api, now).await.status, 503);
    }
}

#[tokio::test]
async fn storage_read_failures_are_reported_without_manufacturing_observations() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    let vars: Vars = &[
        ("OPERATOR_TOKEN", "fixture"),
        ("ENABLE_SFS_WORKER", "true"),
        ("ENABLE_NOSTRMASH_WORKER", "true"),
        ("FAILURE_THRESHOLD", "1"),
    ];
    store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-worker",
            project_id: "smartflowsocial",
            now: 100,
            reported_at: 100,
            nonce: "start",
            nonce_expires_at: 300_100,
            progress: None,
            idle: true,
            loop_at: None,
        })
        .unwrap();
    sql.execute(
        "UPDATE heartbeats SET progress_token = x'ff' WHERE monitor_id = 'sfs-worker'",
        [],
    )
    .unwrap();
    tick(&store, vars, 1_000).await;
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.open_incident_monitor_ids, ["nostrmash-worker"]);
    assert_eq!(store.load_memory("sfs-worker").unwrap().generation, 0);
    let run = snapshot
        .runs
        .iter()
        .find(|run| run.name == "checks")
        .unwrap();
    assert_eq!(run.error.as_deref(), Some("heartbeat_read_failed"));
    assert!(run.success_at.is_none());
    sql.execute("DROP TABLE alert_outbox", []).unwrap();
    let failed = request(
        &store,
        vars,
        ApiRequest::FailedOutbox {
            authorization: Some("Bearer fixture".into()),
        },
        1_000,
    )
    .await;
    assert_eq!(failed.status, 503);
    assert_eq!(failed.body, json!({"error":"outbox_unavailable"}));
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn test_alert_reports_only_the_observed_outbox_state() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    let send = || {
        request(
            &store,
            &[("OPERATOR_TOKEN", "fixture")],
            ApiRequest::TestAlert {
                authorization: Some("Bearer fixture".into()),
                body: serde_json::to_vec(&json!({
                    "projectId": "nostrmash", "transport": "marmot", "dispatch": "scheduled"
                }))
                .unwrap(),
                transport: None,
            },
            1_000,
        )
    };
    let queued = send().await;
    assert_eq!(queued.status, 202);
    assert_eq!(queued.body["delivery"], "queued");
    assert_eq!(queued.body["queued"], true);

    // Both triggers let the insert succeed. The subsequent read yields either
    // no row or a SQLite decoding error on the non-text state.
    for action in [
        "DELETE FROM alert_outbox WHERE id = NEW.id",
        "UPDATE alert_outbox SET state = x'ff' WHERE id = NEW.id",
    ] {
        sql.execute_batch(&format!(
            "CREATE TRIGGER alter_test_row AFTER INSERT ON alert_outbox BEGIN {action}; END;"
        ))
        .unwrap();
        let response = send().await;
        assert_eq!(response.status, 202);
        assert!(response.body["alertId"]
            .as_str()
            .unwrap()
            .starts_with("alt_"));
        for field in ["queueStatus", "delivery", "deliveryState"] {
            assert_eq!(response.body[field], "unknown");
        }
        assert_eq!(response.body.get("queued"), Some(&serde_json::Value::Null));
        assert!(response.body["note"]
            .as_str()
            .unwrap()
            .contains("could not be verified"));
        sql.execute_batch("DROP TRIGGER alter_test_row").unwrap();
    }
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn signed_status_detects_aged_critical_pages_and_recovers_on_settlement() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    let now = 1_000_000;
    let vars: Vars = &[
        ("OPERATOR_TOKEN", "fixture"),
        ("STATUS_SIGNING_SECRET", "signature-fixture"),
        ("ENABLE_SFS_WORKER", "true"),
        ("ENABLE_NIP17", "false"),
        ("TELEGRAM_BOT_TOKEN", "fixture"),
        ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"1"}"#),
        ("TRANSPORT_HEALTH_PENDING_SECONDS", "90"),
    ];
    tick(&store, vars, now).await;
    let status = |at| {
        request(
            &store,
            vars,
            ApiRequest::Status {
                authorization: Some("Bearer fixture".into()),
                marmot_supported: false,
            },
            at,
        )
    };
    let insert = |id, monitor, project, class, severity, state, created: i64| {
        sql.execute(
            "INSERT INTO alert_outbox
            (id, dedupe_key, monitor_id, project_id, alert_class, severity, state, created_at,
             destination, payload_text, next_attempt_at, updated_at)
            VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'telegram', 'fixture', ?7, ?7)",
            rusqlite::params![id, monitor, project, class, severity, state, created],
        )
        .unwrap();
    };
    for (id, monitor, project, class, severity, state) in [
        (
            "probe",
            "sfs-worker",
            "smartflowsocial",
            "test",
            "critical",
            "queued",
        ),
        (
            "disabled",
            "nostrmash-worker",
            "nostrmash",
            "outage",
            "critical",
            "queued",
        ),
        (
            "warning",
            "sfs-worker",
            "smartflowsocial",
            "outage",
            "warning",
            "queued",
        ),
        (
            "closed",
            "sfs-worker",
            "smartflowsocial",
            "outage",
            "critical",
            "relay_accepted",
        ),
        (
            "other-project",
            "transport-health-marmot",
            "nostrmash",
            "transport_health",
            "critical",
            "queued",
        ),
    ] {
        insert(id, monitor, project, class, severity, state, 0);
    }
    let empty = status(now).await;
    assert_eq!(empty.status, 200);
    assert!(empty.body["delivery"]["oldestCriticalPendingAgeMs"].is_null());

    insert(
        "page",
        "sfs-worker",
        "smartflowsocial",
        "outage",
        "critical",
        "queued",
        now - 89_999,
    );
    assert_eq!(status(now).await.status, 200);
    let overdue = status(now + 1).await;
    assert_eq!(overdue.status, 503);
    assert_eq!(overdue.body["status"], "degraded");
    assert_eq!(
        overdue.body["delivery"]["oldestCriticalPendingAgeMs"],
        90_000
    );
    assert_eq!(
        overdue.body["delivery"]["criticalPendingThresholdMs"],
        90_000
    );
    assert_eq!(overdue.body["delivery"]["criticalPendingOverdue"], true);
    assert_eq!(
        overdue.signature.unwrap(),
        watchdog_core::crypto::hmac_sha256_hex(
            "signature-fixture",
            std::str::from_utf8(&overdue.body_bytes).unwrap()
        )
    );

    sql.execute(
        "UPDATE alert_outbox SET state='retrying', operation_started_at=?1, updated_at=?1
        WHERE id='page'",
        [now],
    )
    .unwrap();
    assert_eq!(
        status(now + 2).await.body["delivery"]["oldestCriticalPendingAgeMs"],
        90_001
    );
    sql.execute(
        "UPDATE alert_outbox SET state='relay_accepted' WHERE id='page'",
        [],
    )
    .unwrap();
    assert_eq!(status(now + 3).await.status, 200);

    insert(
        "transport",
        "transport-health-marmot",
        "smartflowsocial",
        "transport_health",
        "critical",
        "queued",
        10,
    );
    assert_eq!(
        status(now).await.body["delivery"]["oldestCriticalPendingAgeMs"],
        now - 10
    );
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn signed_status_exposes_the_shared_vendor_and_delivery_fixture() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    sql.execute_batch(include_str!(
        "../../../tests/fixtures/status-observations.sql"
    ))
    .unwrap();
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/status-observations.json"
    ))
    .unwrap();
    let vars: Vars = &[
        ("ENABLE_SFS_ALBY", "true"),
        ("OPERATOR_TOKEN", "test"),
        ("STATUS_SIGNING_SECRET", "fixture"),
    ];
    let status = request(
        &store,
        vars,
        ApiRequest::Status {
            authorization: Some("Bearer test".into()),
            marmot_supported: false,
        },
        5000,
    )
    .await;
    assert!(status.signature.is_some());
    assert_eq!(status.body["securityChecks"], expected["securityChecks"]);
    assert_eq!(
        status.body["delivery"]["recentErrors"],
        expected["recentErrors"]
    );
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn incident_actions_confirm_storage_and_are_idempotent() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    sql.execute_batch("INSERT INTO incidents (id,monitor_id,project_id,status,kind,severity,opened_at,open_reason,updated_at)
        VALUES ('inc_fixture','sfs-web','smartflowsocial','open','outage','critical',1,'fixture',1);
        CREATE TRIGGER unavailable BEFORE UPDATE ON incidents BEGIN SELECT RAISE(FAIL,'fixture'); END;").unwrap();
    let api = |action: &str, body: &[u8]| {
        request(
            &store,
            &[("OPERATOR_TOKEN", "test")],
            ApiRequest::Incident {
                authorization: Some("Bearer test".into()),
                id: "inc_fixture".into(),
                action: action.to_owned(),
                body: body.to_vec(),
            },
            1000,
        )
    };
    for action in ["ack", "silence"] {
        assert_eq!(api(action, &[]).await.status, 503);
    }
    sql.execute_batch(
        "DROP TRIGGER unavailable;
        CREATE TRIGGER ignored BEFORE UPDATE ON incidents BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert_eq!(api("ack", &[]).await.status, 409);
    sql.execute_batch("DROP TRIGGER ignored").unwrap();
    for action in ["ack", "silence", "ack", "silence"] {
        assert_eq!(api(action, &[]).await.status, 200);
    }
    assert_eq!(api("silence", br#"{"minutes":5}"#).await.status, 200);
    let row: (i64, i64, i64) = sql
        .query_row(
            "SELECT acked_at, silenced_until, decision_generation FROM incidents",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, (1000, 3601000, 2));
    sql.execute_batch("UPDATE incidents SET status='closed'")
        .unwrap();
    for action in ["ack", "silence"] {
        assert_eq!(api(action, &[]).await.status, 404);
    }
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn readiness_reads_the_scheduler_and_retry_pressure_without_loading_status_history() {
    let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
    let file = dir.join("test.sqlite");
    let store = SqliteStore::open(&file).unwrap();
    let sql = Connection::open(&file).unwrap();
    // A malformed historical error cannot be decoded into a status snapshot.
    // Readiness only needs the indexed pressure counts and the scheduler row.
    sql.execute_batch(include_str!(
        "../../../tests/fixtures/status-observations.sql"
    ))
    .unwrap();
    sql.execute(
        "UPDATE alert_outbox SET last_error = x'ff' WHERE id = 's1'",
        [],
    )
    .unwrap();
    assert!(store.snapshot().is_err());
    let ready = || {
        request(
            &store,
            &[("ALERTS_ENABLED", "false")],
            ApiRequest::Ready {
                marmot_supported: false,
                startup_grace: false,
            },
            1000,
        )
    };
    assert_eq!(ready().await.body["scheduler"], "uninitialized");
    store
        .mark_run("checks", "fixture", Some(1), Some(900), None, Some(900))
        .unwrap();
    let response = ready().await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body["scheduler"], "fresh");
    assert_eq!(response.body["pendingRecovery"], 1);
    assert_eq!(response.body["recentRetrying"], 1);
    sql.execute("DROP TABLE scheduler_runs", []).unwrap();
    let unavailable = ready().await;
    assert_eq!(unavailable.status, 503);
    assert_eq!(unavailable.body["database"], "unavailable");
    drop(sql);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
