//! The scheduled work: checks, delivery, transport health and Marmot upkeep.

use serde_json::Value;
use watchdog_core::clock::SystemClock;
use watchdog_core::domain::Destination;
use watchdog_core::settings::{marmot_enabled_for, Settings};
use watchdog_engine::{dispatch_transport, run_check_cycle_with, Dispatch, DispatchKind, Engine};
use worker::console_log;

use crate::d1_store::D1Store;
use crate::transport_health;

use super::http::WorkerHttp;
use super::locations::HintedLocations;
use super::marmot_client::{post_marmot, MarmotCall};
use super::notifier::WorkerNotifier;
use super::{now_ms, remaining_timeout};

pub(super) async fn observe_transport_health(
    store: &D1Store<'_>,
    notifier: &WorkerNotifier,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    started: i64,
) {
    let owner = uuid::Uuid::new_v4().to_string();
    let locked = store
        .acquire_lease("transport-health", &owner, started + 55_000, started)
        .await;
    if !matches!(locked, Ok(true)) {
        return;
    }
    futures_util::future::join_all(watchdog_core::catalog::projects().iter().map(|project| async {
        let subjects = transport_health::subjects(
            settings, get, project.id, notifier.marmot_identity(project.id).is_ok(),
        );
        let authority = if marmot_enabled_for(settings, get, project.id) {
            notifier.marmot_evidence(project.id).await
        } else {
            Value::Null
        };
        if transport_health::sample(store, settings, get, project, &subjects, &authority, started).await.is_err() {
            console_log!("{}", serde_json::json!({"event": "transport_health_sample_failed", "projectId": project.id, "observedAt": started}));
        }
    })).await;
}

pub(super) async fn run_operational_cycle(
    store: &D1Store<'_>,
    notifier: &WorkerNotifier,
    locations: &HintedLocations,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    started: i64,
) {
    let http = WorkerHttp;
    // A check with its own readiness timeout or a liveness fallback gets room
    // for both without shortening later checks.
    let health_budget_ms = crate::logic::health_budget_ms(
        watchdog_core::catalog::extra_probe_budget_ms(get, settings.timeout_ms),
    );
    let health_deadline = started + health_budget_ms;
    notifier.deadline_ms.set(health_deadline);
    let engine = Engine {
        store,
        settings,
        get,
        notifier,
        clock: &SystemClock,
    };
    if let Err(error) =
        run_check_cycle_with(&engine, &http, locations, started, health_deadline).await
    {
        console_log!("monitoring cycle failed: {error}");
    }
    let message_deadline = health_deadline + 5_000;
    notifier.deadline_ms.set(message_deadline);
    for (destination, critical, other) in [
        (Destination::Telegram, 2_usize, 1_usize),
        (Destination::Webhook, 2, 1),
        (Destination::SecondaryWebhook, 2, 1),
        (Destination::Nostr, 2, 1),
        (Destination::Marmot, 1, 1),
    ] {
        if message_deadline.saturating_sub(now_ms()) < 1_500 {
            break;
        }
        if let Err(error) = dispatch_transport(
            &engine,
            &Dispatch {
                destination,
                max_critical: critical,
                max_other: other,
                deadline_ms: message_deadline,
                kind: DispatchKind::Delivery,
                runtime_id: "worker",
            },
        )
        .await
        {
            console_log!("dispatch failed: {error}");
        }
    }
    let push_deadline = message_deadline + 3_000;
    notifier.deadline_ms.set(push_deadline);
    if let Err(error) = dispatch_transport(
        &engine,
        &Dispatch {
            destination: Destination::Telegram,
            max_critical: 1,
            max_other: 0,
            deadline_ms: push_deadline,
            kind: DispatchKind::Delivery,
            runtime_id: "worker",
        },
    )
    .await
    {
        console_log!("critical fallback dispatch failed: {error}");
    }
    if push_deadline.saturating_sub(now_ms()) >= 1_500 {
        if let Err(error) = dispatch_transport(
            &engine,
            &Dispatch {
                destination: Destination::Marmot,
                max_critical: 1,
                max_other: 0,
                deadline_ms: push_deadline,
                kind: DispatchKind::Push,
                runtime_id: "worker",
            },
        )
        .await
        {
            console_log!("push reconciliation failed: {error}");
        }
    }
}

pub(super) async fn drive_marmot_lifecycle(
    store: &D1Store<'_>,
    notifier: &WorkerNotifier,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    started: i64,
) {
    let (Some(namespace), Some(token)) = (&notifier.marmot, notifier.marmot_token()) else {
        return;
    };
    let deadline = started + 18_000;
    futures_util::future::join_all(watchdog_core::catalog::projects().iter().map(
        |project| async move {
            if !marmot_enabled_for(settings, get, project.id) {
                return;
            }
            let Ok(conversation) = notifier.conversation_config(project.id) else {
                return;
            };
            let Ok((_, sender, recipient)) = notifier.marmot_identity(project.id) else {
                return;
            };
            let Ok(Some(row)) = store.marmot_project(project.id).await else {
                return;
            };
            if row.pubkey.as_deref() != Some(sender.as_str())
                || row.peer_pubkey.as_deref() != Some(recipient.as_str())
            {
                return;
            }
            let Some(url) = watchdog_core::delivery::marmot_sender_url(project.id) else {
                return;
            };
            let owner = uuid::Uuid::new_v4().to_string();
            let now = now_ms();
            if !store
                .acquire_lease(
                    &format!("marmot-sync:{}", project.id),
                    &owner,
                    now + settings.sync_interval_seconds * 1_000,
                    now,
                )
                .await
                .unwrap_or(false)
            {
                return;
            }

            let call = |op, publish| {
                post_marmot(namespace, token, &url, serde_json::json!({
            "op": op, "projectId": project.id, "senderPubkey": sender, "recipient": recipient,
            "publish": publish, "conversation": conversation,
        }).to_string(), remaining_timeout(deadline, notifier.timeout_ms))
            };
            let _ = call("establish", false).await;
            let synced = call("sync", false).await;
            if let MarmotCall::Response(200, value) = synced {
                if value["ok"] == true && value["projectId"].as_str() == Some(project.id) {
                    let _ = store
                        .record_marmot_sync(project.id, &sender, &recipient, now_ms())
                        .await;
                }
            }
            let now = now_ms();
            if remaining_timeout(deadline, notifier.timeout_ms) >= 1_500
                && store
                    .acquire_lease(
                        &format!("marmot-maintain:{}", project.id),
                        &owner,
                        now + 6 * 3_600_000,
                        now,
                    )
                    .await
                    .unwrap_or(false)
            {
                let _ = call("maintain", true).await;
            }
        },
    ))
    .await;
}
