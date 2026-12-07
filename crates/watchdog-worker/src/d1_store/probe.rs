//! A diagnostic that exercises the completion fences against the live D1 binding.

use serde_json::Value;
use watchdog_core::domain::{AlertDraft, DeliveryState};
use watchdog_store::{Completion, DeliveryFinish, OperationalStore, StoreError, TransportReport};

use super::{as_i64, number, D1Store};

pub async fn probe_completion_fence(store: &D1Store<'_>, now: i64) -> Result<Value, StoreError> {
    store
        .run("DELETE FROM alert_outbox WHERE id LIKE 'alt_fence%'", &[])
        .await?;
    let source = fence_alert("alt_fence_src", "fence:src:marmot", "marmot");
    let winner_fallback = fence_alert("alt_fence_win", "fence:win:telegram", "telegram");
    let loser_fallback = fence_alert("alt_fence_lose", "fence:lose:telegram", "telegram");
    OperationalStore::insert_alert(store, &source, now).await?;
    store
        .run(
            "UPDATE alert_outbox
             SET state = 'retrying', claim_token = 'fence-winner', claim_owner = 'worker',
                 claim_until = ?1
             WHERE id = 'alt_fence_src'",
            &[number(now + 60_000)],
        )
        .await?;
    let unknown = watchdog_core::delivery::AuthoritativeCounters::unknown();
    let winner = OperationalStore::finish_with_fallback(
        store,
        &DeliveryFinish {
            id: "alt_fence_src",
            token: "fence-winner",
            state: DeliveryState::Failed,
            attempt_count: 1,
            next_attempt_at: now,
            now,
            report: TransportReport {
                error: Some("rejected"),
                message_phase: Some("rejected"),
                push_phase: Some("unobservable"),
                ..TransportReport::default()
            },
        },
        &Completion {
            logical_id: Some("fence:src"),
            fallback: Some(&winner_fallback),
            counters: &unknown,
            projection: None,
        },
    )
    .await?;
    let loser = OperationalStore::finish_with_fallback(
        store,
        &DeliveryFinish {
            id: "alt_fence_src",
            token: "fence-loser",
            state: DeliveryState::Failed,
            attempt_count: 1,
            next_attempt_at: now,
            now,
            report: TransportReport {
                error: Some("rejected"),
                message_phase: Some("rejected"),
                push_phase: Some("unobservable"),
                ..TransportReport::default()
            },
        },
        &Completion {
            logical_id: Some("fence:src"),
            fallback: Some(&loser_fallback),
            counters: &unknown,
            projection: None,
        },
    )
    .await?;
    let telegram = store
        .first(
            "SELECT COUNT(*) AS n FROM alert_outbox WHERE id LIKE 'alt_fence%' AND destination = 'telegram'",
            &[],
        )
        .await?
        .map(|row| as_i64(&row["n"]))
        .unwrap_or(0);

    let blocked = fence_alert("alt_fence_block", "fence:block:marmot", "marmot");
    let taken = fence_alert("alt_fence_taken", "fence:block:fallback:telegram", "nostr");
    let blocked_fallback = fence_alert(
        "alt_fence_blocked_tg",
        "fence:block:fallback:telegram",
        "telegram",
    );
    OperationalStore::insert_alert(store, &blocked, now).await?;
    OperationalStore::insert_alert(store, &taken, now).await?;
    store
        .run(
            "UPDATE alert_outbox
             SET state = 'retrying', claim_token = 'fence-block', claim_owner = 'worker',
                 claim_until = ?1
             WHERE id = 'alt_fence_block'",
            &[number(now + 60_000)],
        )
        .await?;
    let rolled_back = !OperationalStore::finish_with_fallback(
        store,
        &DeliveryFinish {
            id: "alt_fence_block",
            token: "fence-block",
            state: DeliveryState::Failed,
            attempt_count: 1,
            next_attempt_at: now,
            now,
            report: TransportReport {
                error: Some("rejected"),
                message_phase: Some("rejected"),
                ..TransportReport::default()
            },
        },
        &Completion {
            logical_id: Some("fence:block"),
            fallback: Some(&blocked_fallback),
            counters: &unknown,
            projection: None,
        },
    )
    .await?;
    let preserved = store
        .first(
            "SELECT claim_token, state FROM alert_outbox WHERE id = 'alt_fence_block'",
            &[],
        )
        .await?;
    let rollback_preserved = preserved.as_ref().is_some_and(|row| {
        row["claim_token"].as_str() == Some("fence-block")
            && row["state"].as_str() == Some("retrying")
    });

    let interrupted = fence_alert("alt_fence_retry", "fence:retry:marmot", "marmot");
    let retry_fallback = fence_alert(
        "alt_fence_retry_tg",
        "fence:retry:fallback:telegram",
        "telegram",
    );
    OperationalStore::insert_alert(store, &interrupted, now).await?;
    store
        .run(
            "UPDATE alert_outbox SET state = 'retrying', claim_token = 'fence-retry',
         claim_until = ?1, message_state = 'relay_accepted', message_phase = 'relay_accepted',
         message_event_id = 'accepted-event' WHERE id = 'alt_fence_retry'",
            &[number(now + 60_000)],
        )
        .await?;
    store.run(
        "CREATE TRIGGER fixture_abort_completion BEFORE UPDATE OF completion_token ON alert_outbox
         WHEN NEW.id = 'alt_fence_retry'
         BEGIN SELECT RAISE(ABORT, 'fixture completion constraint'); END",
        &[],
    ).await?;
    let retry_finish = DeliveryFinish {
        id: "alt_fence_retry",
        token: "fence-retry",
        state: DeliveryState::Retrying,
        attempt_count: 0,
        next_attempt_at: now + 15_000,
        now,
        report: TransportReport {
            error: Some("marmot_timeout"),
            message_phase: Some("accepted_pending"),
            push_phase: Some("unobservable"),
            message_event_id: Some("accepted-event"),
            ..TransportReport::default()
        },
    };
    let retry_completion = Completion {
        logical_id: Some("fence:retry"),
        fallback: Some(&retry_fallback),
        counters: &unknown,
        projection: None,
    };
    let complete_retry =
        || OperationalStore::finish_with_fallback(store, &retry_finish, &retry_completion);
    let update_interrupted = complete_retry().await;
    store
        .run("DROP TRIGGER fixture_abort_completion", &[])
        .await?;
    let update_interrupted = !update_interrupted?;
    let fallback_persisted = store.read_alert(&retry_fallback.id).await?.is_some();
    let retry_won = complete_retry().await?;
    let retry_row = store.read_alert("alt_fence_retry").await?;
    let retry_preserved = retry_row.is_some_and(|row| {
        row.message_state.as_deref() == Some("relay_accepted")
            && row.message_event_id.as_deref() == Some("accepted-event")
            && row.claim_token.is_none()
    });
    let retry_fallback_count = store
        .first(
            "SELECT COUNT(*) AS n FROM alert_outbox WHERE destination = 'telegram'
         AND logical_id = 'fence:retry:fallback'",
            &[],
        )
        .await?
        .map(|row| as_i64(&row["n"]))
        .unwrap_or(0);

    let aged = fence_alert("alt_fence_age", "fence:age:marmot", "marmot");
    let aged_fallback = fence_alert(
        "alt_fence_age_tg",
        "fence:age:fallback:telegram",
        "telegram",
    );
    let aged_again = fence_alert(
        "alt_fence_age_tg2",
        "fence:age:fallback:telegram",
        "telegram",
    );
    OperationalStore::insert_alert(store, &aged, now).await?;
    store
        .run(
            "UPDATE alert_outbox
             SET created_at = ?1, state = 'retrying', claim_token = NULL, claim_until = NULL,
                 claim_owner = NULL, message_state = 'completion_unknown'
             WHERE id = 'alt_fence_age'",
            &[number(now - 86_400_001)],
        )
        .await?;
    let settled =
        OperationalStore::settle_one(store, "alt_fence_age", now, Some(&aged_fallback)).await?;
    let settled_again =
        OperationalStore::settle_one(store, "alt_fence_age", now, Some(&aged_again)).await?;
    let settlement_telegram = store
        .first(
            "SELECT COUNT(*) AS n FROM alert_outbox
             WHERE destination = 'telegram' AND logical_id = 'fence:age:fallback'",
            &[],
        )
        .await?
        .map(|row| as_i64(&row["n"]))
        .unwrap_or(0);
    let settled_row = store
        .first(
            "SELECT state, settled_at, claim_token FROM alert_outbox WHERE id = 'alt_fence_age'",
            &[],
        )
        .await?;
    let settlement_preserved = settled_row.as_ref().is_some_and(|row| {
        row["state"].as_str() == Some("failed")
            && row["settled_at"].as_f64().is_some()
            && row["claim_token"].is_null()
    });

    let stuck = fence_alert("alt_fence_stuck", "fence:stuck:marmot", "marmot");
    let occupied = fence_alert(
        "alt_fence_occupied",
        "fence:stuck:fallback:telegram",
        "nostr",
    );
    let stuck_fallback = fence_alert(
        "alt_fence_stuck_tg",
        "fence:stuck:fallback:telegram",
        "telegram",
    );
    OperationalStore::insert_alert(store, &stuck, now).await?;
    OperationalStore::insert_alert(store, &occupied, now).await?;
    store
        .run(
            "UPDATE alert_outbox
             SET created_at = ?1, state = 'retrying', claim_token = NULL, claim_until = NULL,
                 claim_owner = NULL
             WHERE id = 'alt_fence_stuck'",
            &[number(now - 86_400_001)],
        )
        .await?;
    let settlement_blocked =
        !OperationalStore::settle_one(store, "alt_fence_stuck", now, Some(&stuck_fallback)).await?;
    let stuck_row = store
        .first(
            "SELECT state, settled_at FROM alert_outbox WHERE id = 'alt_fence_stuck'",
            &[],
        )
        .await?;
    let settlement_blocked_preserved = stuck_row.as_ref().is_some_and(|row| {
        row["state"].as_str() == Some("retrying") && row["settled_at"].is_null()
    });

    Ok(serde_json::json!({
        "winner": winner,
        "loser": loser,
        "telegramRows": telegram,
        "rolledBack": rolled_back,
        "rollbackPreserved": rollback_preserved,
        "updateInterrupted": update_interrupted,
        "fallbackPersisted": fallback_persisted,
        "retryWon": retry_won,
        "retryPreserved": retry_preserved,
        "retryFallbackCount": retry_fallback_count,
        "settled": settled,
        "settledAgain": settled_again,
        "settlementTelegram": settlement_telegram,
        "settlementPreserved": settlement_preserved,
        "settlementBlocked": settlement_blocked,
        "settlementBlockedPreserved": settlement_blocked_preserved,
    }))
}

fn fence_alert(id: &str, dedupe: &str, destination: &str) -> AlertDraft {
    AlertDraft {
        id: id.to_string(),
        alert_class: watchdog_core::domain::AlertClass::Outage,
        incident_id: None,
        monitor_id: "sfs-web".to_string(),
        project_id: "smartflowsocial".to_string(),
        dedupe_key: dedupe.to_string(),
        destination: watchdog_core::domain::Destination::parse(destination)
            .unwrap_or(watchdog_core::domain::Destination::Marmot),
        severity: watchdog_core::domain::Severity::Critical,
        text: "fence".to_string(),
    }
}
