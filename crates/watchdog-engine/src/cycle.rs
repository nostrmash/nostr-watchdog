use std::collections::HashMap;

use futures_util::future::join_all;
use uuid::Uuid;
use watchdog_core::catalog::{monitor_by_id, project_by_id, telegram_chat};
use watchdog_core::clock::Clock;
use watchdog_core::delivery::MessageState;
use watchdog_core::domain::{
    AlertClass, AlertDraft, CheckResult, DeliveryState, Destination, MonitorDefinition, Notice,
    NoticeEvent,
};
use watchdog_core::format::{
    format_incident_message, format_telegram_fallback, format_telegram_incident, IncidentMessage,
};
use watchdog_core::settings::{
    emergency_disabled, fallback_required, logical_notification_key, queued_transport, route_for,
    Settings, TelegramMode, TransportAvailability,
};
use watchdog_core::transition::{transition, TransitionInput};
use watchdog_notify::marmot_blocker;
use watchdog_store::{
    CheckCommit, ClaimKind, Completion, DeliveryFinish, LoadedMemory, OperationalStore,
    OutboxClaim, OutboxRow, TransportReport,
};

use crate::probes::{probe_monitor, HttpClient, ProbeBudget, ProbeContext};

#[derive(Clone, Debug)]
pub struct DeliveryOutcome {
    pub accepted: bool,
    pub terminal: bool,
    /// Keep the current attempt count and try again later. Used when a Marmot
    /// message is already submitted and a later retry must reconcile it instead
    /// of burning the attempt budget or encrypting it again.
    pub hold_attempt: bool,
    pub error: Option<String>,
    pub accepted_relays: Vec<String>,
    pub failed_relays: Vec<String>,
    pub message_phase: Option<String>,
    pub push_phase: Option<String>,
    pub message_event_id: Option<String>,
    pub push_envelope: Option<String>,
    pub operation: Option<watchdog_core::delivery::OperationResult>,
}

pub trait Notifier {
    fn deliver_nostr(
        &self,
        row: &OutboxRow,
        claim: &str,
    ) -> impl std::future::Future<Output = DeliveryOutcome>;
    fn deliver_telegram(
        &self,
        row: &OutboxRow,
    ) -> impl std::future::Future<Output = DeliveryOutcome>;
    fn deliver_marmot(
        &self,
        row: &OutboxRow,
        claim: &str,
    ) -> impl std::future::Future<Output = DeliveryOutcome>;
}

/// What one engine pass borrows from its runtime. `get` reads one
/// configuration value and returns an empty string when it is unset.
pub struct Engine<'a, S, N, C, G> {
    pub store: &'a S,
    pub settings: &'a Settings,
    pub get: &'a G,
    pub notifier: &'a N,
    pub clock: &'a C,
}

impl<S, N, C, G> Clone for Engine<'_, S, N, C, G> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S, N, C, G> Copy for Engine<'_, S, N, C, G> {}

/// Which half of a notification a dispatch pass works on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchKind {
    /// Send messages that are not accepted yet.
    Delivery,
    /// Resolve the push of Marmot messages that are already accepted.
    Push,
}

/// One bounded dispatch pass for one transport.
#[derive(Clone, Copy, Debug)]
pub struct Dispatch<'a> {
    pub destination: Destination,
    /// Critical rows to claim.
    pub max_critical: usize,
    /// Other rows to claim after the critical ones. Ignored for a push pass.
    pub max_other: usize,
    pub deadline_ms: i64,
    pub kind: DispatchKind,
    /// Names the claim owner, so a restart can release its own claims.
    pub runtime_id: &'a str,
}

pub async fn run_check_cycle<S, H, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    http: &H,
    now: i64,
    deadline_ms: i64,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    H: HttpClient,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        notifier,
        clock,
    } = *engine;
    if !settings.enabled {
        let finished = clock.unix_ms();
        store
            .mark_run(
                "checks",
                "disabled",
                Some(now),
                Some(finished),
                Some("disabled"),
                None,
            )
            .await?;
        return Ok(());
    }
    let owner = Uuid::new_v4().to_string();
    let started = now;
    let monitor_count = watchdog_core::catalog::enabled_monitors(get).len() as i64;
    let width_for_lease = settings.concurrency.max(1);
    let waves = (monitor_count + width_for_lease - 1) / width_for_lease;
    let lease_ms =
        (settings.timeout_ms.saturating_mul(waves.max(1)) + 20_000).clamp(50_000, 180_000);
    if !store
        .acquire_lease("checks", &owner, started + lease_ms, started)
        .await?
    {
        return Ok(());
    }
    let mut cycle_error: Option<String> = None;
    let work = async {
        store
            .mark_run("checks", &owner, Some(started), None, None, None)
            .await?;
        let due = due_monitors(store, get, started).await?;
        let width = settings.concurrency.max(1) as usize;
        for chunk in due.chunks(width) {
            let renew_at = clock.unix_ms();
            if renew_at >= deadline_ms {
                cycle_error = Some("budget_exhausted".to_string());
                break;
            }
            let remaining = (deadline_ms - renew_at).clamp(1_000, settings.timeout_ms);
            if !store
                .renew_lease("checks", &owner, renew_at + lease_ms, renew_at)
                .await?
            {
                cycle_error = Some("lease_lost".to_string());
                break;
            }
            let probed = join_all(chunk.iter().map(|monitor| async move {
                let before = store
                    .load_memory(monitor.id)
                    .await
                    .map_err(|_| "monitor_load_failed")?;
                let heartbeat = if monitor.kind == watchdog_core::CheckKind::SignedHeartbeat {
                    store
                        .read_heartbeat(monitor.id)
                        .await
                        .map_err(|_| "heartbeat_read_failed")?
                } else {
                    None
                };
                let result = probe_monitor(
                    monitor,
                    get,
                    &ProbeContext {
                        private_network: settings.private_network,
                        budget: ProbeBudget {
                            default_timeout_ms: remaining,
                            cycle_remaining_ms: deadline_ms.saturating_sub(clock.unix_ms()),
                        },
                        now: started,
                        stale_seconds: settings.stale_seconds,
                        progress_seconds: settings.progress_seconds,
                        heartbeat: heartbeat.as_ref(),
                    },
                    http,
                )
                .await;
                Ok::<_, &'static str>((monitor, before, result))
            }))
            .await;
            for observation in probed {
                let (monitor, before, result) = match observation {
                    Ok(sample) => sample,
                    Err(code) => {
                        cycle_error = Some(String::from(code));
                        continue;
                    }
                };
                match apply_probe(store, settings, get, monitor, &before, &result, started).await {
                    Ok(outcome) => {
                        if !outcome.committed {
                            // A newer generation won. The stale observation is discarded.
                        }
                    }
                    Err(_) => cycle_error = Some("monitor_commit_failed".to_string()),
                }
            }
        }
        let _ = store.prune(clock.unix_ms()).await;
        Ok::<(), watchdog_store::StoreError>(())
    }
    .await;
    let finished = clock.unix_ms();
    let _ = store.release_lease("checks", &owner, finished).await;
    if work.is_err() {
        cycle_error = Some("check_cycle_failed".to_string());
    }
    store
        .mark_run(
            "checks",
            &owner,
            Some(started),
            Some(finished),
            cycle_error.as_deref(),
            cycle_error.is_none().then_some(finished),
        )
        .await?;
    let _ = notifier;
    work
}

pub async fn settle_due<S: OperationalStore, C: Clock>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    clock: &C,
) -> Result<(), watchdog_store::StoreError> {
    let now = clock.unix_ms();
    let ids = store.settlement_ids(now).await?;
    for id in ids {
        let row = match store.read_alert(&id).await {
            Ok(Some(row)) => row,
            Ok(None) => continue,
            // A row with an unknown name settles without a fallback, so it
            // cannot hold back the rows behind it.
            Err(watchdog_store::StoreError::Invalid) => {
                let _ = store.settle_one(&id, now, None).await?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let accepted = row.message_state.as_deref().and_then(MessageState::parse)
            == Some(MessageState::RelayAccepted);
        let wants_fallback = watchdog_core::settings::fallback_wanted(
            settings,
            get,
            &row.project_id,
            row.destination,
            row.severity,
            row.alert_class,
        ) && fallback_required(
            accepted,
            false,
            row.message_state.as_deref(),
            row.push_state.as_deref(),
            row.destination,
            row.severity,
        );
        let fallback = if wants_fallback {
            fallback_draft(settings, get, &row, now)
        } else {
            None
        };
        let _ = store.settle_one(&id, now, fallback.as_ref()).await?;
    }
    Ok(())
}

/// One pass over every transport, in the order a runtime without separate
/// loops needs: settle, Telegram, NIP-17, Marmot messages, Marmot push.
pub async fn dispatch_due<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    runtime_id: &str,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let deadline_ms = engine.clock.unix_ms() + 15_000;
    settle_due(engine.store, engine.settings, engine.get, engine.clock).await?;
    for (destination, max_critical, max_other, kind) in [
        (Destination::Telegram, 2, 1, DispatchKind::Delivery),
        (Destination::Nostr, 2, 1, DispatchKind::Delivery),
        (Destination::Marmot, 1, 1, DispatchKind::Delivery),
        (Destination::Marmot, 1, 0, DispatchKind::Push),
    ] {
        dispatch_transport(
            engine,
            &Dispatch {
                destination,
                max_critical,
                max_other,
                deadline_ms,
                kind,
                runtime_id,
            },
        )
        .await?;
    }
    Ok(())
}

pub async fn dispatch_transport<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    dispatch: &Dispatch<'_>,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        clock,
        ..
    } = *engine;
    let Dispatch {
        destination,
        max_critical,
        max_other,
        deadline_ms,
        kind,
        runtime_id,
    } = *dispatch;
    if !settings.alerts_enabled || deadline_ms.saturating_sub(clock.unix_ms()) < 1_500 {
        return Ok(());
    }
    settle_due(store, settings, get, clock).await?;
    if emergency_disabled(settings, destination) {
        let _ = store
            .expedite_destination(destination, clock.unix_ms())
            .await;
    }
    let claim_kind = match kind {
        DispatchKind::Push => ClaimKind::Push,
        DispatchKind::Delivery => ClaimKind::DeliveryCritical,
    };
    deliver_claimed(
        engine,
        destination,
        claim_kind,
        max_critical as i64,
        deadline_ms,
        runtime_id,
    )
    .await?;
    if kind == DispatchKind::Delivery && max_other > 0 && clock.unix_ms() < deadline_ms {
        deliver_claimed(
            engine,
            destination,
            ClaimKind::DeliveryOther,
            max_other as i64,
            deadline_ms,
            runtime_id,
        )
        .await?;
    }
    Ok(())
}

async fn deliver_claimed<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    destination: Destination,
    kind: ClaimKind,
    limit: i64,
    deadline_ms: i64,
    runtime_id: &str,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        notifier,
        clock,
    } = *engine;
    if limit <= 0 || clock.unix_ms() >= deadline_ms {
        return Ok(());
    }
    let claimed_at = clock.unix_ms();
    let rows = store
        .claim_outbox(&OutboxClaim {
            now: claimed_at,
            claim_until: claimed_at
                + settings
                    .delivery_claim_ms
                    .min(deadline_ms - claimed_at)
                    .max(1_000),
            destination: Some(destination),
            limit,
            kind,
            oldest: claimed_at - 7 * 86_400_000,
            runtime_id,
        })
        .await?;
    for row in rows {
        if clock.unix_ms() >= deadline_ms {
            release_unstarted(store, &row, clock.unix_ms()).await?;
            continue;
        }
        deliver_one(store, settings, get, notifier, clock, &row).await?;
    }
    Ok(())
}

async fn release_unstarted<S: OperationalStore>(
    store: &S,
    row: &OutboxRow,
    now: i64,
) -> Result<(), watchdog_store::StoreError> {
    let token = row.claim_token.clone().unwrap_or_default();
    let _ = store
        .finish_delivery(&DeliveryFinish {
            id: &row.id,
            token: &token,
            state: DeliveryState::Queued,
            attempt_count: row.attempt_count,
            next_attempt_at: now,
            now,
            report: TransportReport::default(),
        })
        .await;
    Ok(())
}

async fn deliver_one<S: OperationalStore, N: Notifier, C: Clock>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    notifier: &N,
    clock: &C,
    row: &OutboxRow,
) -> Result<(), watchdog_store::StoreError> {
    let token = row.claim_token.clone().unwrap_or_default();
    let now = clock.unix_ms();
    let severity = row.severity;
    let availability = availability_for(get, row.destination);
    let policy = queued_transport(
        settings,
        get,
        &row.project_id,
        row.destination,
        severity,
        row.alert_class,
        availability,
    );
    match policy {
        watchdog_core::settings::QueuedTransport::Suppress => {
            return finish_terminal(store, row, &token, "transport_disabled", now).await;
        }
        watchdog_core::settings::QueuedTransport::SuppressWithFallback => {
            let fallback = fallback_draft(settings, get, row, now);
            let _ = store
                .finish_with_fallback(
                    &DeliveryFinish {
                        id: &row.id,
                        token: &token,
                        state: terminal_delivery_state(row),
                        attempt_count: row.attempt_count,
                        next_attempt_at: now,
                        now,
                        report: TransportReport {
                            error: Some("transport_disabled"),
                            ..TransportReport::default()
                        },
                    },
                    &Completion {
                        logical_id: Some(logical_notification_key(&row.dedupe_key)),
                        fallback: fallback.as_ref(),
                        counters: &watchdog_core::delivery::AuthoritativeCounters::unknown(),
                        projection: None,
                    },
                )
                .await?;
            return Ok(());
        }
        watchdog_core::settings::QueuedTransport::Defer => {
            let _ = store
                .finish_delivery(&DeliveryFinish {
                    id: &row.id,
                    token: &token,
                    state: DeliveryState::Retrying,
                    attempt_count: row.attempt_count,
                    next_attempt_at: now + 60_000,
                    now,
                    report: TransportReport {
                        error: Some("transport_unavailable"),
                        ..TransportReport::default()
                    },
                })
                .await?;
            return Ok(());
        }
        watchdog_core::settings::QueuedTransport::Deliver => {}
    }
    if !store
        .extend_claim(&row.id, &token, now + settings.delivery_claim_ms, now)
        .await
        .unwrap_or(false)
    {
        return Ok(());
    }
    let mut outcome = match row.destination {
        Destination::Telegram => notifier.deliver_telegram(row).await,
        Destination::Marmot => notifier.deliver_marmot(row, &token).await,
        Destination::Nostr => notifier.deliver_nostr(row, &token).await,
    };
    if row.destination == Destination::Marmot {
        merge_marmot_observation(row, &mut outcome);
    }
    let finished = clock.unix_ms();
    let started_at = row
        .operation_started_at
        .unwrap_or(row.created_at)
        .min(row.created_at);
    let counters = outcome
        .operation
        .as_ref()
        .map(|operation| operation.counters)
        .unwrap_or_else(watchdog_core::delivery::AuthoritativeCounters::unknown);
    let message_phase = outcome.operation.as_ref().and_then(|operation| {
        operation
            .message
            .map(watchdog_core::delivery::MessageState::as_str)
    });
    let push_phase = outcome.operation.as_ref().and_then(|operation| {
        operation
            .push
            .map(watchdog_core::delivery::PushState::as_str)
    });
    let report = watchdog_core::delivery::interpret(watchdog_core::delivery::LifecycleInput {
        destination: row.destination,
        message_phase: message_phase.or(outcome.message_phase.as_deref()),
        push_phase: push_phase.or(outcome.push_phase.as_deref()),
        counters,
        age_ms: finished.saturating_sub(started_at),
        hold: outcome.hold_attempt,
        terminal: outcome.terminal,
        accepted: outcome.accepted,
        ordinary_attempts: row.attempt_count,
        disposition: outcome
            .operation
            .as_ref()
            .map(|operation| operation.disposition)
            .or_else(|| {
                if row.destination != Destination::Marmot || !outcome.accepted {
                    return None;
                }
                Some(if row.transport_disposition.as_deref() == Some("settled") {
                    watchdog_core::delivery::OperationDisposition::Settled
                } else {
                    watchdog_core::delivery::OperationDisposition::Reconcile
                })
            }),
        retry_after_ms: outcome
            .operation
            .as_ref()
            .and_then(|operation| operation.retry_after_ms),
        permanent_push_uncertainty: outcome
            .operation
            .as_ref()
            .is_some_and(|operation| operation.permanent_push_uncertainty),
    });
    let reconciling = matches!(
        report.decision,
        watchdog_core::delivery::LifecycleDecision::Reconcile { .. }
    );
    let attempt = if reconciling {
        row.attempt_count
    } else {
        row.attempt_count.saturating_add(1)
    };
    let state = match report.decision {
        watchdog_core::delivery::LifecycleDecision::Reconcile { .. }
        | watchdog_core::delivery::LifecycleDecision::Retry { .. } => DeliveryState::Retrying,
        watchdog_core::delivery::LifecycleDecision::Accept => DeliveryState::RelayAccepted,
        watchdog_core::delivery::LifecycleDecision::Fail => DeliveryState::Failed,
    };
    let error = if report.incompatible {
        Some("unknown_transport_state".to_string())
    } else if matches!(
        report.decision,
        watchdog_core::delivery::LifecycleDecision::Fail
    ) && outcome.error.is_none()
    {
        Some("reconciliation_window".to_string())
    } else {
        outcome.error.clone()
    };
    let next_attempt = match report.decision {
        watchdog_core::delivery::LifecycleDecision::Reconcile { retry_ms }
        | watchdog_core::delivery::LifecycleDecision::Retry { retry_ms } => finished + retry_ms,
        _ => finished,
    };
    let message_phase = if report.incompatible {
        None
    } else {
        report
            .message
            .map(watchdog_core::delivery::MessageState::as_str)
    };
    let push_phase = if report.incompatible {
        None
    } else {
        report.push.map(watchdog_core::delivery::PushState::as_str)
    };
    let needs_fallback = watchdog_core::settings::fallback_wanted(
        settings,
        get,
        &row.project_id,
        row.destination,
        severity,
        row.alert_class,
    ) && fallback_required(
        matches!(
            report.decision,
            watchdog_core::delivery::LifecycleDecision::Accept
        ),
        false,
        message_phase,
        push_phase,
        row.destination,
        severity,
    );
    let fallback = if needs_fallback {
        fallback_draft(settings, get, row, finished)
    } else {
        None
    };
    let projection = outcome
        .operation
        .as_ref()
        .map(watchdog_core::delivery::transport_projection);
    let _owned = store
        .finish_with_fallback(
            &DeliveryFinish {
                id: &row.id,
                token: &token,
                state,
                attempt_count: attempt,
                next_attempt_at: next_attempt,
                now: finished,
                report: TransportReport {
                    error: error.as_deref(),
                    accepted_relays: Some(
                        &serde_json::to_string(&outcome.accepted_relays)
                            .unwrap_or_else(|_| "[]".to_string()),
                    ),
                    failed_relays: Some(
                        &serde_json::to_string(&outcome.failed_relays)
                            .unwrap_or_else(|_| "[]".to_string()),
                    ),
                    message_phase,
                    push_phase,
                    message_event_id: outcome.message_event_id.as_deref(),
                    push_envelope: outcome.push_envelope.as_deref(),
                },
            },
            &Completion {
                logical_id: Some(logical_notification_key(&row.dedupe_key)),
                fallback: fallback.as_ref(),
                counters: &report.counters,
                projection: projection.as_deref(),
            },
        )
        .await?;
    Ok(())
}

fn merge_marmot_observation(row: &OutboxRow, outcome: &mut DeliveryOutcome) {
    let message = outcome
        .operation
        .as_ref()
        .and_then(|item| item.message)
        .or_else(|| {
            outcome
                .message_phase
                .as_deref()
                .and_then(MessageState::parse)
        });
    let incoming_id = outcome
        .operation
        .as_ref()
        .and_then(|op| op.message_event_id.as_deref())
        .or(outcome.message_event_id.as_deref());
    let conflicts = row
        .message_event_id
        .as_deref()
        .zip(incoming_id)
        .is_some_and(|(stored, incoming)| stored != incoming);
    let stale = outcome
        .operation
        .as_ref()
        .and_then(|op| op.updated_at_ms)
        .zip(row.transport_updated_at)
        .is_some_and(|(incoming, stored)| incoming < stored);
    let previously_accepted = row
        .message_state
        .as_deref()
        .or(row.message_phase.as_deref())
        .and_then(MessageState::parse)
        == Some(MessageState::RelayAccepted);
    if conflicts || stale || (previously_accepted && message != Some(MessageState::RelayAccepted)) {
        outcome.operation = None;
        outcome.message_phase = row
            .message_state
            .clone()
            .or_else(|| row.message_phase.clone());
        outcome.push_phase = row.push_state.clone().or_else(|| row.push_phase.clone());
        outcome.message_event_id = row.message_event_id.clone();
        outcome.accepted = previously_accepted;
        outcome.terminal = false;
        if conflicts {
            outcome.error = Some("message_event_identity_conflict".into());
        }
    }
}

fn availability_for(
    get: &impl Fn(&str) -> String,
    destination: Destination,
) -> TransportAvailability {
    if destination == Destination::Telegram && get("TELEGRAM_BOT_TOKEN").is_empty() {
        TransportAvailability::NotConfigured
    } else {
        TransportAvailability::Ready
    }
}

fn terminal_delivery_state(row: &OutboxRow) -> DeliveryState {
    if row
        .message_state
        .as_deref()
        .or(row.message_phase.as_deref())
        .and_then(MessageState::parse)
        == Some(MessageState::RelayAccepted)
    {
        DeliveryState::RelayAccepted
    } else {
        DeliveryState::Failed
    }
}

async fn finish_terminal<S: OperationalStore>(
    store: &S,
    row: &OutboxRow,
    token: &str,
    error: &str,
    now: i64,
) -> Result<(), watchdog_store::StoreError> {
    let _ = store
        .finish_delivery(&DeliveryFinish {
            id: &row.id,
            token,
            state: terminal_delivery_state(row),
            attempt_count: row.attempt_count,
            next_attempt_at: now,
            now,
            report: TransportReport {
                error: Some(error),
                ..TransportReport::default()
            },
        })
        .await?;
    Ok(())
}

async fn due_monitors<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    now: i64,
) -> Result<Vec<MonitorDefinition>, watchdog_store::StoreError> {
    let last: HashMap<_, _> = store.last_checks().await?.into_iter().collect();
    Ok(watchdog_core::catalog::enabled_monitors(get)
        .into_iter()
        .filter(|monitor| match last.get(monitor.id) {
            None | Some(None) => true,
            Some(Some(at)) => now - at >= monitor.interval_seconds * 1000,
        })
        .collect())
}

async fn apply_probe<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    before: &LoadedMemory,
    check: &CheckResult,
    now: i64,
) -> Result<watchdog_store::CommitOutcome, watchdog_store::StoreError> {
    let loaded = before;
    let incident_id = format!("inc_{}", Uuid::new_v4());
    let integrity_id = format!("inc_{}", Uuid::new_v4());
    let next = transition(TransitionInput {
        memory: &loaded.memory,
        result: check,
        now,
        failure_threshold: settings
            .failure_threshold
            .unwrap_or(monitor.failure_threshold),
        recovery_threshold: settings
            .recovery_threshold
            .unwrap_or(monitor.recovery_threshold),
        severity: monitor.severity,
        incident_on_degraded: monitor.incident_on_degraded,
        unknown_threshold: settings.unknown_threshold,
        reminder_seconds: settings.reminder_seconds,
        new_incident_id: &incident_id,
        new_integrity_incident_id: &integrity_id,
    });
    let alerts = next
        .notices
        .iter()
        .flat_map(|notice| {
            incident_alerts(
                settings,
                get,
                monitor,
                notice,
                check,
                next.memory.consecutive_successes,
                now,
            )
        })
        .collect::<Vec<_>>();
    let outcome = store
        .commit_check(&CheckCommit {
            monitor_id: monitor.id,
            project_id: monitor.project_id,
            previous_generation: loaded.generation,
            memory: &next.memory,
            check,
            now,
            notices: &next.notices,
            alerts: &alerts,
        })
        .await?;
    Ok(outcome)
}

fn incident_alerts(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    notice: &Notice,
    check: &CheckResult,
    healthy_checks: i64,
    now: i64,
) -> Vec<AlertDraft> {
    let Some(project) = project_by_id(monitor.project_id) else {
        return Vec::new();
    };
    let runbook = settings
        .runbook_base
        .as_ref()
        .map(|base| format!("{base}{}", monitor.runbook_path));
    let text = format_incident_message(IncidentMessage {
        project_name: project.display_name,
        display_name: monitor.display_name,
        severity: notice.severity,
        kind: notice.kind,
        event: notice.event,
        check_kind: monitor.kind,
        healthy_checks,
        opened_at: notice.opened_at,
        incident_id: &notice.incident_id,
        occurred_at: notice.occurred_at,
        reason: &notice.reason,
        observed_version: check.observed_version.as_deref(),
        runbook_url: runbook.as_deref(),
    });
    let bucket = if settings.reminder_seconds > 0 {
        now / (settings.reminder_seconds * 1000)
    } else {
        now
    };
    let suffix = match notice.event {
        NoticeEvent::Remind => format!("remind:{bucket}"),
        event => event.as_str().to_string(),
    };
    let route = route_for(settings, get, monitor.project_id, notice.severity);
    let mut drafts = Vec::new();
    if route.nip17 {
        drafts.push(draft(
            monitor,
            notice,
            Destination::Nostr,
            &format!("{suffix}:nostr"),
            &text,
        ));
    }
    if route.marmot {
        drafts.push(draft(
            monitor,
            notice,
            Destination::Marmot,
            &format!("{suffix}:marmot"),
            &text,
        ));
    }
    if route.telegram
        && settings.telegram_mode == TelegramMode::Dual
        && !settings.emergency_disable_telegram
        && telegram_chat(&get("TELEGRAM_CHAT_IDS"), monitor.project_id).is_some()
    {
        let compact = format_telegram_incident(project.display_name, monitor.display_name, notice);
        drafts.push(draft(
            monitor,
            notice,
            Destination::Telegram,
            &format!("{suffix}:telegram"),
            &compact,
        ));
    }
    let _ = marmot_blocker();

    drafts
}

fn draft(
    monitor: &MonitorDefinition,
    notice: &Notice,
    destination: Destination,
    suffix: &str,
    text: &str,
) -> AlertDraft {
    let class = match notice.event {
        NoticeEvent::Close => AlertClass::Recovery,
        NoticeEvent::Remind => AlertClass::Reminder,
        NoticeEvent::Open => AlertClass::Outage,
        NoticeEvent::Escalate => AlertClass::Escalation,
    };
    AlertDraft {
        id: format!("alt_{}", Uuid::new_v4()),
        alert_class: class,
        incident_id: Some(notice.incident_id.clone()),
        monitor_id: monitor.id.to_string(),
        project_id: monitor.project_id.to_string(),
        dedupe_key: format!("incident:{}:{suffix}", notice.incident_id),
        destination,
        severity: notice.severity,
        text: text.to_string(),
    }
}

fn fallback_draft(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    row: &OutboxRow,
    _now: i64,
) -> Option<AlertDraft> {
    let project = project_by_id(&row.project_id)?;
    if row.alert_class == AlertClass::Test {
        return None;
    }
    let severity = row.severity;
    if !route_for(settings, get, &row.project_id, severity).telegram {
        return None;
    }
    if telegram_chat(&get("TELEGRAM_CHAT_IDS"), &row.project_id).is_none()
        || get("TELEGRAM_BOT_TOKEN").is_empty()
    {
        return None;
    }
    let class = row.alert_class;
    let display = monitor_by_id(&row.monitor_id)
        .map(|m| m.display_name)
        .unwrap_or(&row.monitor_id);
    Some(AlertDraft {
        id: format!("alt_{}", Uuid::new_v4()),
        alert_class: class,
        incident_id: row.incident_id.clone(),
        monitor_id: row.monitor_id.clone(),
        project_id: row.project_id.clone(),
        dedupe_key: format!("fallback:{}", logical_notification_key(&row.dedupe_key)),
        destination: Destination::Telegram,
        severity,
        text: format_telegram_fallback(
            project.display_name,
            display,
            class,
            severity,
            row.incident_id.as_deref(),
            &row.id,
            &row.payload_text,
        ),
    })
}
