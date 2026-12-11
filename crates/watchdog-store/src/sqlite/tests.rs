use rusqlite::{params, Connection, OptionalExtension};
use watchdog_core::domain::{
    AlertClass, AlertDraft, DeliveryState, Destination, IncidentKind, MonitorStatus, NoticeEvent,
    Severity,
};

use crate::model::{ClaimOwnership, HeartbeatWrite, LoadedMemory, RetryMode, StoreError};
use crate::request::{
    CatalogFence, CheckCommit, Completion, DeliveryFinish, HeartbeatReport, OutboxClaim,
    TransportReport,
};

use super::*;
use crate::ClaimKind;
use watchdog_core::domain::{check_result, Notice};
use watchdog_core::transition::{transition, TransitionInput};

#[test]
fn an_unknown_ledger_id_is_refused_before_startup_writes_a_migration() {
    let store = SqliteStore::memory().unwrap();
    let version = crate::schema::SCHEMA_VERSION;
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "DELETE FROM schema_migrations WHERE id = ?1",
            params![version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (id, applied_at) VALUES ('0099_unknown', 0)",
            [],
        )
        .unwrap();
    }
    let error = store.migrate().unwrap_err();
    assert!(error.to_string().contains("schema_unsupported"), "{error}");
    let conn = store.lock().unwrap();
    let restored: bool = conn
        .query_row(
            "SELECT 1 FROM schema_migrations WHERE id = ?1",
            params![version],
            |_| Ok(true),
        )
        .optional()
        .unwrap()
        .unwrap_or(false);
    assert!(!restored);
}

#[test]
fn telegram_delivery_evidence_is_stored_per_project() {
    let store = SqliteStore::memory().unwrap();
    for (id, project, updated) in [("a", "shop", 10_i64), ("b", "other", 20)] {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO alert_outbox (
                    id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
                    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at
                ) VALUES (?1, 'incident', 'sfs-web', ?2, ?1, 'telegram', 'critical', 'sent', 'x', 0, ?3, ?3, ?3)",
                params![id, project, updated],
            )
            .unwrap();
    }
    let shop = store
        .latest_project_delivery("telegram", "shop")
        .unwrap()
        .unwrap();
    let other = store
        .latest_project_delivery("telegram", "other")
        .unwrap()
        .unwrap();
    assert_eq!(shop.2, 10);
    assert_eq!(other.2, 20);
    assert_eq!(
        store.latest_destination_at("telegram").unwrap().unwrap().2,
        20
    );
}

#[test]
fn opening_again_does_not_apply_a_second_copy() {
    let store = SqliteStore::memory().unwrap();
    let count = |store: &SqliteStore| -> i64 {
        store
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let before = count(&store);
    store.migrate().unwrap();
    assert_eq!(count(&store), before);
}

#[test]
fn two_failures_open_one_incident_and_a_lost_generation_does_not_duplicate_it() {
    let store = SqliteStore::memory().unwrap();
    let mut loaded = store.load_memory("sfs-web").unwrap();
    for now in [1_i64, 2] {
        let result = check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "down",
            Some(10),
            None,
        );
        let next = transition(TransitionInput {
            memory: &loaded.memory,
            result: &result,
            now,
            failure_threshold: 2,
            recovery_threshold: 2,
            severity: Severity::Critical,
            incident_on_degraded: false,
            unknown_threshold: 5,
            reminder_seconds: 0,
            secondary_page_seconds: 0,
            new_incident_id: "inc_one",
            new_integrity_incident_id: "inc_integrity",
        });
        let alerts = next
            .notices
            .iter()
            .map(|notice| AlertDraft {
                id: format!("alt_{now}"),
                alert_class: AlertClass::Outage,
                incident_id: Some(notice.incident_id.clone()),
                monitor_id: "sfs-web".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: format!("incident:{}:open:nostr", notice.incident_id),
                destination: Destination::Nostr,
                severity: notice.severity,
                text: "alert".to_string(),
            })
            .collect::<Vec<_>>();
        let outcome = store
            .commit_check(&CheckCommit {
                monitor_id: "sfs-web",
                project_id: "smartflowsocial",
                previous_generation: loaded.generation,
                memory: &next.memory,
                check: &result,
                now,
                notices: &next.notices,
                alerts: &alerts,
                record_history: true,
                catalog: CatalogFence::NONE,
            })
            .unwrap();
        assert!(outcome.committed);
        loaded = store.load_memory("sfs-web").unwrap();
    }
    assert_eq!(loaded.memory.open_incident.as_ref().unwrap().id, "inc_one");
    let stale = store
        .commit_check(&CheckCommit {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            previous_generation: 0,
            memory: &loaded.memory,
            check: &check_result(MonitorStatus::Down, Some("http_status"), "down", None, None),
            now: 3,
            notices: &[],
            alerts: &[],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap();
    assert!(!stale.committed);
    let again = store.load_memory("sfs-web").unwrap();
    assert_eq!(again.generation, loaded.generation);
}

#[test]
fn claim_fence_rejects_a_stale_token_and_heartbeat_nonce_replays() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_1".to_string(),
                alert_class: AlertClass::Test,
                incident_id: None,
                monitor_id: "test".to_string(),
                project_id: "nostrmash".to_string(),
                dedupe_key: "test:1".to_string(),
                destination: Destination::Nostr,
                severity: Severity::Info,
                text: "hello".to_string(),
            },
            10,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: None,
            limit: 4,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let token = claimed[0].claim_token.clone().unwrap();
    assert!(!store.extend_claim("alt_1", "other", 200, 10).unwrap());
    assert!(store.extend_claim("alt_1", &token, 200, 10).unwrap());
    assert!(!store.extend_claim("alt_1", &token, 400, 250).unwrap());
    assert!(store
        .finish_delivery(&DeliveryFinish {
            id: "alt_1",
            token: &token,
            state: DeliveryState::RelayAccepted,
            attempt_count: 1,
            next_attempt_at: 10,
            now: 20,
            report: TransportReport {
                accepted_relays: Some("[\"wss://relay.example\"]"),
                ..TransportReport::default()
            }
        })
        .unwrap());
    assert!(!store
        .finish_delivery(&DeliveryFinish {
            id: "alt_1",
            token: &token,
            state: DeliveryState::Failed,
            attempt_count: 2,
            next_attempt_at: 10,
            now: 30,
            report: TransportReport {
                error: Some("delivery_failed"),
                ..TransportReport::default()
            }
        })
        .unwrap());
    assert_eq!(
        store
            .store_heartbeat(&HeartbeatReport {
                monitor_id: "sfs-worker",
                project_id: "smartflowsocial",
                now: 50,
                reported_at: 50,
                nonce: "nonce-value-123456",
                nonce_expires_at: 80,
                progress: Some("cursor"),
                idle: false,
                loop_at: Some(50)
            })
            .unwrap(),
        HeartbeatWrite::Stored
    );
    assert_eq!(
        store
            .store_heartbeat(&HeartbeatReport {
                monitor_id: "sfs-worker",
                project_id: "smartflowsocial",
                now: 51,
                reported_at: 51,
                nonce: "nonce-value-123456",
                nonce_expires_at: 80,
                progress: Some("cursor"),
                idle: false,
                loop_at: Some(51)
            })
            .unwrap(),
        HeartbeatWrite::Replay
    );
}

fn migrated() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);",
    )
    .unwrap();
    for (id, sql) in crate::schema::MIGRATIONS {
        conn.execute_batch(sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)",
            params![id],
        )
        .unwrap();
    }
    conn
}

fn seed_generation(conn: &Connection, generation: i64) {
    conn.execute(
        "INSERT INTO monitor_state (
            monitor_id, project_id, status, generation, updated_at, commit_token,
            consecutive_successes, consecutive_failures, consecutive_unknowns
        ) VALUES ('sfs-web', 'smartflowsocial', 'healthy', ?1, 1, 'seed', 0, 0, 0)",
        params![generation],
    )
    .unwrap();
}

/// D1 runs every statement in a batch even when an earlier statement changes
/// zero rows. The commit token, not the generation number alone, has to stop
/// the loser. This uses SQLite's own engine, which is the engine inside D1.
#[test]
fn stale_writer_batch_cannot_close_an_incident_or_insert_an_alert() {
    let conn = migrated();
    seed_generation(&conn, 10);
    conn.execute(
        "INSERT INTO incidents (
            id, monitor_id, project_id, status, kind, severity, opened_at, open_reason, reminder_count, updated_at
        ) VALUES ('inc_open', 'sfs-web', 'smartflowsocial', 'open', 'outage', 'critical', 1, 'down', 0, 1)",
        [],
    )
    .unwrap();
    let winner = conn
        .execute(
            "UPDATE monitor_state SET generation = 11, status = 'down', commit_token = 'winner', updated_at = 2
             WHERE monitor_id = 'sfs-web' AND generation = 10",
            [],
        )
        .unwrap();
    assert_eq!(winner, 1);
    let loser_state = conn
        .execute(
            "UPDATE monitor_state SET generation = generation + 1, status = 'healthy', commit_token = 'loser', updated_at = 3
             WHERE monitor_id = 'sfs-web' AND generation = 10",
            [],
        )
        .unwrap();
    assert_eq!(loser_state, 0);
    let unfenced_alert = conn
        .execute(
            "INSERT INTO alert_outbox (
                id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
                state, payload_text, attempt_count, next_attempt_at, created_at, updated_at
            )
            SELECT 'alt_unfenced', 'recovery', 'sfs-web', 'smartflowsocial', 'unfenced', 'nostr', 'critical',
                'queued', 'recovered', 0, 3, 3, 3
            FROM monitor_state WHERE monitor_id = 'sfs-web' AND generation = 11",
            [],
        )
        .unwrap();
    assert_eq!(
        unfenced_alert, 1,
        "generation alone does not fence a later statement"
    );
    conn.execute("DELETE FROM alert_outbox WHERE id = 'alt_unfenced'", [])
        .unwrap();
    let fenced_close = conn
        .execute(
            "UPDATE incidents SET status = 'closed', closed_at = 3, close_reason = 'stale', updated_at = 3
             WHERE id = 'inc_open' AND status = 'open' AND EXISTS (
                SELECT 1 FROM monitor_state WHERE monitor_id = 'sfs-web' AND generation = 11 AND commit_token = 'loser'
             )",
            [],
        )
        .unwrap();
    let fenced_alert = conn
        .execute(
            "INSERT INTO alert_outbox (
                id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
                state, payload_text, attempt_count, next_attempt_at, created_at, updated_at
            )
            SELECT 'alt_loser', 'recovery', 'sfs-web', 'smartflowsocial', 'loser', 'nostr', 'critical',
                'queued', 'recovered', 0, 3, 3, 3
            FROM monitor_state WHERE monitor_id = 'sfs-web' AND generation = 11 AND commit_token = 'loser'",
            [],
        )
        .unwrap();
    assert_eq!(fenced_close, 0);
    assert_eq!(fenced_alert, 0);
    let status: String = conn
        .query_row(
            "SELECT status FROM incidents WHERE id = 'inc_open'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let alerts: i64 = conn
        .query_row("SELECT COUNT(*) FROM alert_outbox", [], |row| row.get(0))
        .unwrap();
    let token: String = conn
        .query_row(
            "SELECT commit_token FROM monitor_state WHERE monitor_id = 'sfs-web'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "open");
    assert_eq!(alerts, 0);
    assert_eq!(token, "winner");
}

#[test]
fn older_heartbeats_do_not_regress_progress_and_replays_stay_distinct() {
    let store = SqliteStore::memory().unwrap();
    let stored = store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            now: 2_000,
            reported_at: 1_500,
            nonce: "nonce-new",
            nonce_expires_at: 9_000,
            progress: Some("token-b"),
            idle: false,
            loop_at: None,
        })
        .unwrap();
    assert_eq!(stored, HeartbeatWrite::Stored);
    let older = store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            now: 2_100,
            reported_at: 1_000,
            nonce: "nonce-old",
            nonce_expires_at: 9_000,
            progress: Some("token-a"),
            idle: true,
            loop_at: None,
        })
        .unwrap();
    assert_eq!(older, HeartbeatWrite::Stale);
    let equal = store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            now: 2_200,
            reported_at: 1_500,
            nonce: "nonce-equal",
            nonce_expires_at: 9_000,
            progress: Some("token-c"),
            idle: false,
            loop_at: None,
        })
        .unwrap();
    assert_eq!(equal, HeartbeatWrite::Stale);
    let replay = store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            now: 2_300,
            reported_at: 1_800,
            nonce: "nonce-new",
            nonce_expires_at: 9_000,
            progress: Some("token-d"),
            idle: false,
            loop_at: None,
        })
        .unwrap();
    assert_eq!(replay, HeartbeatWrite::Replay);
    let token: String = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT progress_token FROM heartbeats WHERE monitor_id = 'sfs-web'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(token, "token-b");
}

#[test]
fn an_expired_claim_cannot_be_renewed_by_the_same_token() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_claim".to_string(),
                alert_class: AlertClass::Outage,
                incident_id: None,
                monitor_id: "sfs-web".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: "claim".to_string(),
                destination: Destination::Nostr,
                severity: Severity::Critical,
                text: "down".to_string(),
            },
            1_000,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 1_000,
            claim_until: 1_500,
            destination: Some(Destination::Nostr),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    assert!(!store
        .extend_claim("alt_claim", &token, 2_200, 2_000)
        .unwrap());
    assert!(matches!(
        store.claim_ownership("alt_claim", &token, 2_000).unwrap(),
        ClaimOwnership::Expired
    ));
}

fn draft(id: &str, destination: Destination, dedupe: &str) -> AlertDraft {
    AlertDraft {
        id: id.to_string(),
        alert_class: AlertClass::Outage,
        incident_id: Some("inc".to_string()),
        monitor_id: "sfs-web".to_string(),
        project_id: "smartflowsocial".to_string(),
        dedupe_key: dedupe.to_string(),
        destination,
        severity: Severity::Critical,
        text: "down".to_string(),
    }
}

#[test]
fn a_row_with_an_unknown_name_fails_alone_and_does_not_block_the_queue() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(&draft("bad", Destination::Telegram, "bad"), 10)
        .unwrap();
    store
        .insert_alert(&draft("good", Destination::Telegram, "good"), 11)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET severity = 'urgent' WHERE id = 'bad'",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.read_outbox_row("bad"),
        Err(StoreError::Invalid)
    ));

    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 20,
            claim_until: 1_000,
            destination: Some(Destination::Telegram),
            limit: 5,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, "good");
    assert_eq!(claimed[0].destination, Destination::Telegram);
    assert_eq!(claimed[0].severity, Severity::Critical);
    assert_eq!(claimed[0].alert_class, AlertClass::Outage);
    assert_eq!(claimed[0].state, DeliveryState::Retrying);

    let (state, error, token): (String, Option<String>, Option<String>) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state, last_error, claim_token FROM alert_outbox WHERE id = 'bad'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, "failed");
    assert_eq!(error.as_deref(), Some(crate::INVALID_ROW_ERROR));
    assert_eq!(token, None);
    assert!(store
        .claim_outbox(&OutboxClaim {
            now: 30,
            claim_until: 1_000,
            destination: Some(Destination::Telegram),
            limit: 5,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-b"
        })
        .unwrap()
        .is_empty());
}

#[test]
fn fallback_is_created_only_by_the_winning_claim_and_is_not_duplicated() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &draft("alt_m", Destination::Marmot, "incident:inc:open:marmot"),
            10,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    let fallback = draft(
        "alt_t",
        Destination::Telegram,
        "incident:inc:fallback:telegram",
    );
    assert!(!store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_m",
                token: "stale",
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: 10,
                now: 20,
                report: TransportReport {
                    error: Some("lost"),
                    message_phase: Some("rejected"),
                    push_phase: Some("unobservable"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical"),
                fallback: Some(&fallback),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    assert!(store.read_outbox_row("alt_t").unwrap().is_none());
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_m",
                token: &token,
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: 10,
                now: 20,
                report: TransportReport {
                    error: Some("rejected"),
                    message_phase: Some("rejected"),
                    push_phase: Some("unobservable"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical"),
                fallback: Some(&fallback),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    assert!(store.read_outbox_row("alt_t").unwrap().is_some());
    let again = draft("alt_t2", Destination::Telegram, "incident:inc:fallback");
    store
        .insert_alert(
            &draft("alt_m2", Destination::Marmot, "incident:inc:open:marmot:2"),
            30,
        )
        .unwrap();
    let second = store
        .claim_outbox(&OutboxClaim {
            now: 30,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_m2",
                token: &second[0].claim_token.clone().unwrap(),
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: 30,
                now: 40,
                report: TransportReport {
                    error: Some("rejected"),
                    message_phase: Some("rejected"),
                    push_phase: Some("unobservable"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical-2"),
                fallback: Some(&again),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let logical = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT logical_id FROM alert_outbox WHERE id = 'alt_t'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let count: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM alert_outbox WHERE destination = 'telegram' AND logical_id = ?1",
            params![logical],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    assert!(store.read_outbox_row("alt_t2").unwrap().is_none());
}

#[test]
fn a_repeated_phase_does_not_increment_and_unknown_is_not_rejected() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(&draft("alt_p", Destination::Marmot, "phase"), 10)
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 200,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_p",
                token: &token,
                state: DeliveryState::Retrying,
                attempt_count: 1,
                next_attempt_at: 10,
                now: 20,
                report: TransportReport {
                    message_phase: Some("relay_accepted"),
                    push_phase: Some("publication_attempted"),
                    message_event_id: Some("event-1"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: None,
                fallback: None,
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'retrying', claim_token = 'again', claim_until = 300, updated_at = 30 WHERE id = 'alt_p'",
            [],
        )
        .unwrap();
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_p",
                token: "again",
                state: DeliveryState::Retrying,
                attempt_count: 1,
                next_attempt_at: 30,
                now: 40,
                report: TransportReport {
                    message_phase: Some("relay_accepted"),
                    push_phase: Some("unobservable"),
                    message_event_id: Some("event-1"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: None,
                fallback: None,
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let row = store.read_outbox_row("alt_p").unwrap().unwrap();
    assert_eq!(row.message_state.as_deref(), Some("relay_accepted"));
    assert_eq!(row.push_state.as_deref(), Some("unobservable"));
    assert_eq!(row.message_attempts, 0);
    assert_eq!(row.auth_message_submissions, None);
    assert_eq!(row.push_publication_attempts, 0);
    assert_eq!(row.unobservable_attempts, 0);
    assert!(row.preserve_message);
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'retrying', claim_token = 'bad', claim_until = 500 WHERE id = 'alt_p'",
            [],
        )
        .unwrap();
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_p",
                token: "bad",
                state: DeliveryState::Failed,
                attempt_count: 2,
                next_attempt_at: 50,
                now: 60,
                report: TransportReport {
                    error: Some("unknown"),
                    message_phase: Some("not-a-message-state"),
                    push_phase: Some("not-a-push-state"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: None,
                fallback: None,
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let row = store.read_outbox_row("alt_p").unwrap().unwrap();
    assert_eq!(row.message_state.as_deref(), Some("relay_accepted"));
    assert_eq!(row.push_state.as_deref(), Some("unobservable"));
}

#[test]
fn retries_follow_the_transport_and_shutdown_releases_only_this_runtime() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(&draft("nip", Destination::Nostr, "nip"), 10)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'failed', envelope_json = '{\"id\":\"evt\"}', message_state = 'relay_accepted' WHERE id = 'nip'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.retry_dead_letter("nip", 20).unwrap(),
        RetryMode::SameOperation
    );
    let row = store.read_outbox_row("nip").unwrap().unwrap();
    assert_eq!(row.message_state.as_deref(), Some("relay_accepted"));
    assert_eq!(row.submission_generation, 0);
    store
        .insert_alert(&draft("marmot", Destination::Marmot, "marmot"), 10)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'failed', message_state = 'accepted_pending', operation_id = 'marmot' WHERE id = 'marmot'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.retry_dead_letter("marmot", 20).unwrap(),
        RetryMode::Reconcile
    );
    let row = store.read_outbox_row("marmot").unwrap().unwrap();
    assert_eq!(row.message_state.as_deref(), Some("accepted_pending"));
    store
        .insert_alert(&draft("bare", Destination::Nostr, "bare"), 10)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'failed' WHERE id = 'bare'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.retry_dead_letter("bare", 20).unwrap(),
        RetryMode::NewSubmission
    );
    assert_eq!(
        store
            .read_outbox_row("bare")
            .unwrap()
            .unwrap()
            .submission_generation,
        1
    );
    store
        .insert_alert(&draft("owned", Destination::Telegram, "owned"), 10)
        .unwrap();
    store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 1_000,
            destination: Some(Destination::Telegram),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    store
        .insert_alert(&draft("other", Destination::Telegram, "other"), 10)
        .unwrap();
    store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 1_000,
            destination: Some(Destination::Telegram),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-b",
        })
        .unwrap();
    assert_eq!(store.release_open_claims("runtime-a", 20).unwrap(), 1);
    let other = store.read_outbox_row("other").unwrap().unwrap();
    assert_eq!(other.claim_owner.as_deref(), Some("runtime-b"));
    assert!(other.claim_token.is_some());
    assert_eq!(store.release_open_claims("", 20).unwrap(), 0);
}

#[test]
fn an_acknowledged_incident_does_not_accept_a_stale_reminder() {
    let store = SqliteStore::memory().unwrap();
    let mut loaded = store.load_memory("sfs-web").unwrap();
    for now in [1_i64, 2] {
        let result = check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "down",
            Some(10),
            None,
        );
        let next = transition(TransitionInput {
            memory: &loaded.memory,
            result: &result,
            now,
            failure_threshold: 2,
            recovery_threshold: 2,
            severity: Severity::Critical,
            incident_on_degraded: false,
            unknown_threshold: 5,
            reminder_seconds: 0,
            secondary_page_seconds: 0,
            new_incident_id: "inc_one",
            new_integrity_incident_id: "inc_integrity",
        });
        let alerts = next
            .notices
            .iter()
            .map(|notice| AlertDraft {
                id: format!("open_{now}"),
                alert_class: AlertClass::Outage,
                incident_id: Some(notice.incident_id.clone()),
                monitor_id: "sfs-web".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: format!("incident:{}:open:nostr", notice.incident_id),
                destination: Destination::Nostr,
                severity: notice.severity,
                text: "down".to_string(),
            })
            .collect::<Vec<_>>();
        assert!(
            store
                .commit_check(&CheckCommit {
                    monitor_id: "sfs-web",
                    project_id: "smartflowsocial",
                    previous_generation: loaded.generation,
                    memory: &next.memory,
                    check: &result,
                    now,
                    notices: &next.notices,
                    alerts: &alerts,
                    record_history: true,
                    catalog: CatalogFence::NONE,
                })
                .unwrap()
                .committed
        );
        loaded = store.load_memory("sfs-web").unwrap();
    }
    let incident = loaded.memory.open_incident.clone().unwrap();
    let remind = Notice {
        opened_at: incident.opened_at,
        event: NoticeEvent::Remind,
        incident_id: incident.id.clone(),
        kind: IncidentKind::Outage,
        severity: Severity::Critical,
        reason: "still down".to_string(),
        occurred_at: 100,
        monitor_status: MonitorStatus::Down,
        decision_generation: incident.decision_generation,
        reminder_count: incident.reminder_count,
        secondary_paged: false,
    };
    let reminder = AlertDraft {
        id: "remind_1".to_string(),
        alert_class: AlertClass::Reminder,
        incident_id: Some(incident.id.clone()),
        monitor_id: "sfs-web".to_string(),
        project_id: "smartflowsocial".to_string(),
        dedupe_key: "incident:inc_one:reminder:1".to_string(),
        destination: Destination::Nostr,
        severity: Severity::Critical,
        text: "still down".to_string(),
    };
    let result = check_result(
        MonitorStatus::Down,
        Some("http_status"),
        "down",
        Some(10),
        None,
    );
    assert!(
        store
            .commit_check(&CheckCommit {
                monitor_id: "sfs-web",
                project_id: "smartflowsocial",
                previous_generation: loaded.generation,
                memory: &loaded.memory,
                check: &result,
                now: 100,
                notices: std::slice::from_ref(&remind),
                alerts: std::slice::from_ref(&reminder),
                record_history: true,
                catalog: CatalogFence::NONE,
            })
            .unwrap()
            .committed
    );
    assert!(store.read_outbox_row("remind_1").unwrap().is_some());
    loaded = store.load_memory("sfs-web").unwrap();
    assert!(store.ack_incident(&incident.id, 110).unwrap());
    let stale = reminder_after_ack(&store, &loaded, &incident.id);
    assert!(!stale);
    assert!(store.read_outbox_row("remind_stale").unwrap().is_none());
}

fn reminder_after_ack(store: &SqliteStore, loaded: &LoadedMemory, incident_id: &str) -> bool {
    let incident = loaded.memory.open_incident.clone().unwrap();
    let remind = Notice {
        opened_at: incident.opened_at,
        event: NoticeEvent::Remind,
        incident_id: incident_id.to_string(),
        kind: IncidentKind::Outage,
        severity: Severity::Critical,
        reason: "stale".to_string(),
        occurred_at: 120,
        monitor_status: MonitorStatus::Down,
        decision_generation: incident.decision_generation,
        reminder_count: incident.reminder_count,
        secondary_paged: false,
    };
    let reminder = AlertDraft {
        id: "remind_stale".to_string(),
        alert_class: AlertClass::Reminder,
        incident_id: Some(incident_id.to_string()),
        monitor_id: "sfs-web".to_string(),
        project_id: "smartflowsocial".to_string(),
        dedupe_key: "incident:inc_one:reminder:stale".to_string(),
        destination: Destination::Nostr,
        severity: Severity::Critical,
        text: "stale".to_string(),
    };
    let result = check_result(
        MonitorStatus::Down,
        Some("http_status"),
        "down",
        Some(10),
        None,
    );
    store
        .commit_check(&CheckCommit {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &result,
            now: 120,
            notices: &[remind],
            alerts: &[reminder],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap()
        .committed
        && store.read_outbox_row("remind_stale").unwrap().is_some()
}

#[test]
fn typescript_history_upgrades_without_inventing_acceptance() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);",
    )
    .unwrap();
    for (id, sql) in crate::schema::MIGRATIONS.iter().take(5) {
        conn.execute_batch(sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)",
            params![id],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO alert_outbox (
            id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
            state, payload_text, next_attempt_at, created_at, updated_at
         ) VALUES ('legacy', 'outage', 'sfs-web', 'smartflowsocial', 'legacy', 'marmot',
                   'critical', 'failed', 'down', 1, 1, 1)",
        [],
    )
    .unwrap();
    for (id, sql) in crate::schema::MIGRATIONS.iter().skip(5) {
        conn.execute_batch(sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)",
            params![id],
        )
        .unwrap();
    }
    let state: Option<String> = conn
        .query_row(
            "SELECT message_state FROM alert_outbox WHERE id = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, None);
    let push: Option<String> = conn
        .query_row(
            "SELECT push_state FROM alert_outbox WHERE id = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(push, None);
    let attempts: i64 = conn
        .query_row(
            "SELECT message_attempts FROM alert_outbox WHERE id = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0);
    let submissions: Option<i64> = conn
        .query_row(
            "SELECT auth_message_submissions FROM alert_outbox WHERE id = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(submissions, None);
    let started: Option<i64> = conn
        .query_row(
            "SELECT operation_started_at FROM alert_outbox WHERE id = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(started, None);
    assert!(validate_open_schema(&conn).is_ok());
}

#[test]
fn an_equal_timestamp_loser_cannot_insert_a_fallback_and_a_failed_insert_rolls_back() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &draft("alt_eq", Destination::Marmot, "incident:eq:open:marmot"),
            10,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    let fallback = draft(
        "alt_eq_tg",
        Destination::Telegram,
        "incident:eq:fallback:telegram",
    );
    let now = 50;
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_eq",
                token: &token,
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: now,
                now,
                report: TransportReport {
                    error: Some("rejected"),
                    message_phase: Some("rejected"),
                    push_phase: Some("unobservable"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical-eq"),
                fallback: Some(&fallback),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let winner_token: String = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT completion_token FROM alert_outbox WHERE id = 'alt_eq'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!winner_token.is_empty());
    let loser = draft(
        "alt_eq_loser",
        Destination::Telegram,
        "incident:eq:loser:telegram",
    );
    assert!(!store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_eq",
                token: "other-token",
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: now,
                now,
                report: TransportReport {
                    error: Some("rejected"),
                    message_phase: Some("rejected"),
                    push_phase: Some("unobservable"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical-eq"),
                fallback: Some(&loser),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let telegram: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM alert_outbox WHERE destination = 'telegram'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(telegram, 1);
    let still: String = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT completion_token FROM alert_outbox WHERE id = 'alt_eq'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(still, winner_token);

    store
        .insert_alert(
            &draft(
                "alt_block",
                Destination::Marmot,
                "incident:block:open:marmot",
            ),
            10,
        )
        .unwrap();
    store
        .insert_alert(
            &draft(
                "alt_block_taken",
                Destination::Nostr,
                "blocked:fallback:telegram",
            ),
            10,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    let blocked = draft(
        "alt_block_tg",
        Destination::Telegram,
        "blocked:fallback:telegram",
    );
    assert!(!store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_block",
                token: &token,
                state: DeliveryState::Failed,
                attempt_count: 1,
                next_attempt_at: 80,
                now: 80,
                report: TransportReport {
                    error: Some("rejected"),
                    message_phase: Some("rejected"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("logical-block"),
                fallback: Some(&blocked),
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: None
            }
        )
        .unwrap());
    let row = store.read_outbox_row("alt_block").unwrap().unwrap();
    assert_eq!(row.state, DeliveryState::Retrying);
    assert!(row.claim_token.is_some());
    assert!(store.read_outbox_row("alt_block_tg").unwrap().is_none());
}

#[test]
fn settlement_uses_the_original_age_and_creates_one_fallback() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &draft("alt_age", Destination::Marmot, "incident:age:open:marmot"),
            1_000,
        )
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox
             SET state = 'retrying', message_state = 'completion_unknown', updated_at = 900000
             WHERE id = 'alt_age'",
            [],
        )
        .unwrap();
    let now = 1_000 + 900_000 + 1;
    assert!(store.settlement_ids(now - 1).unwrap().is_empty());
    let ids = store.settlement_ids(now).unwrap();
    assert_eq!(ids, vec!["alt_age".to_string()]);
    let fallback = draft(
        "alt_age_tg",
        Destination::Telegram,
        "incident:age:fallback:telegram",
    );
    assert!(store.settle_one("alt_age", now, Some(&fallback)).unwrap());
    let row = store.read_outbox_row("alt_age").unwrap().unwrap();
    assert_eq!(row.state, DeliveryState::Failed);
    assert_eq!(row.message_state.as_deref(), Some("completion_unknown"));
    assert!(row.claim_token.is_none());
    assert!(row.settled_at.is_some());
    assert_eq!(row.operation_started_at, Some(1_000));
    assert!(store.read_outbox_row("alt_age_tg").unwrap().is_some());
    assert!(!store.settle_one("alt_age", now, Some(&fallback)).unwrap());
    let telegram: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM alert_outbox WHERE destination = 'telegram' AND logical_id = 'incident:age:fallback'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(telegram, 1);

    store
        .insert_alert(
            &draft(
                "alt_young",
                Destination::Marmot,
                "incident:young:open:marmot",
            ),
            now,
        )
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'retrying', updated_at = 1 WHERE id = 'alt_young'",
            [],
        )
        .unwrap();
    assert!(!store
        .settlement_ids(now)
        .unwrap()
        .contains(&"alt_young".to_string()));
}

#[test]
fn supplied_counters_are_monotonic_and_onboarding_history_is_append_only() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(&draft("alt_count", Destination::Marmot, "count"), 10)
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    let mut counters = watchdog_core::delivery::AuthoritativeCounters::unknown();
    counters.ambiguous_reconciles = Some(3);
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_count",
                token: &token,
                state: DeliveryState::Retrying,
                attempt_count: 0,
                next_attempt_at: 20,
                now: 20,
                report: TransportReport {
                    message_phase: Some("completion_unknown"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: None,
                fallback: None,
                counters: &counters,
                projection: None
            }
        )
        .unwrap());
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE alert_outbox SET state = 'retrying', claim_token = 'again', claim_until = 400 WHERE id = 'alt_count'",
            [],
        )
        .unwrap();
    counters.ambiguous_reconciles = Some(2);
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_count",
                token: "again",
                state: DeliveryState::Retrying,
                attempt_count: 0,
                next_attempt_at: 30,
                now: 30,
                report: TransportReport {
                    message_phase: Some("completion_unknown"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: None,
                fallback: None,
                counters: &counters,
                projection: None
            }
        )
        .unwrap());
    let row = store.read_outbox_row("alt_count").unwrap().unwrap();
    assert_eq!(row.auth_ambiguous_reconciles, Some(3));
    assert_eq!(row.message_attempts, 0);
    assert_eq!(row.operation_started_at, Some(10));

    let first = store
        .record_onboarding("smartflowsocial", "op-1", false, 10)
        .unwrap()
        .unwrap();
    assert_eq!(first.idempotency_key, "op-1");
    let second = store
        .record_onboarding("smartflowsocial", "op-2", true, 20)
        .unwrap()
        .unwrap();
    assert_eq!(second.idempotency_key, "op-2");
    let history: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM marmot_onboard_history WHERE project_id = 'smartflowsocial'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(history, 2);
    let original: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT requested_at FROM marmot_onboard_history WHERE operation_id = 'op-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(original, 10);
}

#[test]
fn accepted_message_evidence_survives_a_later_incomplete_response() {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &draft("alt_m", Destination::Marmot, "incident:keep:marmot"),
            10,
        )
        .unwrap();
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 10,
            claim_until: 100,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "runtime-a",
        })
        .unwrap();
    let token = claimed[0].claim_token.clone().unwrap();
    let projection = r#"{"pushEventId":"push-1","evidence":"relay_acknowledgement","disposition":"reconcile","startedAtMs":10,"updatedAtMs":20}"#;
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_m",
                token: &token,
                state: DeliveryState::Retrying,
                attempt_count: 0,
                next_attempt_at: 30,
                now: 20,
                report: TransportReport {
                    message_phase: Some("relay_accepted"),
                    push_phase: Some("unobservable"),
                    message_event_id: Some("event-1"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("incident:keep"),
                fallback: None,
                counters: &watchdog_core::delivery::AuthoritativeCounters {
                    message_submissions: Some(1),
                    message_publications: None,
                    message_reconciles: None,
                    ambiguous_reconciles: None,
                    token_waits: None,
                    push_publications: Some(5),
                    push_reconciles: Some(2),
                },
                projection: Some(projection)
            }
        )
        .unwrap());
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: 40,
            claim_until: 200,
            destination: Some(Destination::Marmot),
            limit: 1,
            kind: ClaimKind::Push,
            oldest: 0,
            runtime_id: "runtime-b",
        })
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let token = claimed[0].claim_token.clone().unwrap();
    let later = r#"{"startedAtMs":999,"updatedAtMs":50}"#;
    assert!(store
        .finish_with_fallback(
            &DeliveryFinish {
                id: "alt_m",
                token: &token,
                state: DeliveryState::Retrying,
                attempt_count: 0,
                next_attempt_at: 60,
                now: 50,
                report: TransportReport {
                    error: Some("marmot_timeout"),
                    message_phase: Some("accepted_pending"),
                    push_phase: Some("not_attempted"),
                    ..TransportReport::default()
                }
            },
            &Completion {
                logical_id: Some("incident:keep"),
                fallback: None,
                counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                projection: Some(later)
            }
        )
        .unwrap());
    let row = store.read_outbox_row("alt_m").unwrap().unwrap();
    assert_eq!(row.message_state.as_deref(), Some("relay_accepted"));
    assert_eq!(row.message_event_id.as_deref(), Some("event-1"));
    assert_eq!(row.push_event_id.as_deref(), Some("push-1"));
    assert_eq!(row.evidence.as_deref(), Some("relay_acknowledgement"));
    assert_eq!(row.operation_started_at, Some(10));
    assert_eq!(row.transport_updated_at, Some(50));
    assert_eq!(row.auth_message_submissions, Some(1));
    assert_eq!(row.auth_push_publications, Some(5));
    assert_eq!(row.auth_push_reconciles, Some(2));
}

#[test]
fn an_interrupted_migration_does_not_leave_the_new_columns() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);",
    )
    .unwrap();
    let (last_id, last_sql) = crate::schema::MIGRATIONS.last().copied().unwrap();
    for (id, sql) in crate::schema::MIGRATIONS
        .iter()
        .filter(|(id, _)| *id != last_id)
    {
        conn.execute_batch(sql).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)",
            params![id],
        )
        .unwrap();
    }
    let tx = conn.unchecked_transaction().unwrap();
    tx.execute_batch(last_sql).unwrap();
    tx.rollback().unwrap();
    assert!(conn
        .prepare("SELECT catalog_revision FROM check_history")
        .is_err());
    assert!(conn
        .prepare("SELECT catalog_revision FROM incidents")
        .is_err());
    assert!(conn.prepare("SELECT id FROM catalog_revisions").is_ok());
    let tx = conn.unchecked_transaction().unwrap();
    tx.execute_batch(last_sql).unwrap();
    tx.execute(
        "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, 0)",
        params![last_id],
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(validate_open_schema(&conn).is_ok());
}

#[test]
fn prune_keeps_what_is_still_needed() {
    let day = 86_400_000_i64;
    let now = 400 * day;
    let store = SqliteStore::memory().unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO upstream_cache (source_key, fetched_at, rate_limited_until)
             VALUES ('old', ?1, NULL), ('limited', ?1, ?2), ('recent', ?3, NULL)",
            params![now - 8 * day, now + 1, now - day],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO incidents (
                id, monitor_id, project_id, status, kind, severity, opened_at, closed_at,
                open_reason, updated_at
             ) VALUES
                ('closed_long_ago', 'm', 'p', 'closed', 'outage', 'critical', 0, ?1, 'r', ?1),
                ('closed_without_time', 'm', 'p', 'closed', 'outage', 'critical', 0, NULL, 'r', ?1),
                ('closed_recently', 'm', 'p', 'closed', 'outage', 'critical', 0, ?2, 'r', ?2),
                ('still_open', 'm', 'p', 'open', 'outage', 'critical', 0, NULL, 'r', ?1)",
            params![now - 91 * day, now - 89 * day],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO relay_list_cache (pubkey, relays_json, fetched_at, expires_at, negative)
             VALUES ('no_list', '[]', 0, ?1, 1), ('has_list', '[\"wss://r.example\"]', 0, ?1, 0)",
            params![now - 1],
        )
        .unwrap();
    }
    store.prune(now).unwrap();
    let ids = |sql: &str| -> Vec<String> {
        let conn = store.lock().unwrap();
        let mut stmt = conn.prepare(sql).unwrap();
        let rows = stmt.query_map([], |row| row.get(0)).unwrap();
        rows.collect::<Result<Vec<String>, _>>().unwrap()
    };
    // A feed that is still rate limited keeps its row, or the limit is forgotten.
    assert_eq!(
        ids("SELECT source_key FROM upstream_cache ORDER BY source_key"),
        ["limited", "recent"]
    );
    assert_eq!(
        ids("SELECT id FROM incidents ORDER BY id"),
        ["closed_recently", "still_open"]
    );
    // An expired relay list is still the last one known for the recipient.
    assert_eq!(ids("SELECT pubkey FROM relay_list_cache"), ["has_list"]);
}

#[test]
fn the_installed_version_is_the_one_the_check_reported() {
    let store = SqliteStore::memory().unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO monitor_state (monitor_id, project_id, status, observed_version, updated_at)
             VALUES ('sfs-btcpay', 'smartflowsocial', 'healthy', '2.1.0', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO observed_versions (monitor_id, installed_version, security_status, updated_at)
             VALUES ('sfs-btcpay', '1.0.0', 'unknown', 0)",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        store.installed_version("sfs-btcpay").unwrap().as_deref(),
        Some("2.1.0")
    );
}

#[test]
fn a_committed_migration_is_recorded_unless_the_row_names_another_conversation() {
    let store = SqliteStore::memory().unwrap();
    let bind = |group: Option<&str>| {
        store
            .upsert_marmot_project(
                &crate::MarmotProjectRow {
                    project_id: "smartflowsocial".to_string(),
                    pubkey: Some("sender".to_string()),
                    conversation_id: group.map(str::to_string),
                    group_id_hex: group.map(str::to_string),
                    peer_pubkey: Some("recipient".to_string()),
                    last_sync_at: None,
                    last_sync_error: None,
                    key_package_published_at: None,
                    engine_status: "mdk_helper".to_string(),
                },
                1,
            )
            .unwrap();
    };
    let switch = |account: &str, recipient: &str| {
        store
            .switch_marmot_conversation("smartflowsocial", account, recipient, "old", "new", 2)
            .unwrap()
    };
    let group = || {
        store
            .marmot_project("smartflowsocial")
            .unwrap()
            .unwrap()
            .group_id_hex
    };

    bind(Some("old"));
    assert!(!switch("someone-else", "recipient"));
    assert!(!switch("sender", "someone-else"));
    assert_eq!(group().as_deref(), Some("old"));
    assert!(switch("sender", "recipient"));
    assert_eq!(group().as_deref(), Some("new"));
    // A repeated commit is a no-op that still succeeds.
    assert!(switch("sender", "recipient"));

    bind(Some("unrelated"));
    assert!(!switch("sender", "recipient"));
    assert_eq!(group().as_deref(), Some("unrelated"));

    // A delivery clears the recorded conversation. The commit still lands.
    bind(None);
    assert!(switch("sender", "recipient"));
    assert_eq!(group().as_deref(), Some("new"));
}
