//! Delivery of queued alerts: claim, apply the route policy, send, and record the outcome.

use uuid::Uuid;
use watchdog_core::catalog::{monitor_by_id, project_by_id, telegram_chat};
use watchdog_core::clock::Clock;
use watchdog_core::delivery::{
    interpret, transport_projection, AuthoritativeCounters, LifecycleDecision, LifecycleInput,
    MessageState, OperationDisposition, PushState,
};
use watchdog_core::domain::{AlertClass, AlertDraft, DeliveryState, Destination};
use watchdog_core::format::format_telegram_fallback;
use watchdog_core::settings::{
    emergency_disabled, fallback_required, fallback_wanted, logical_notification_key,
    queued_transport, route_for, QueuedTransport, Settings, TransportAvailability,
};
use watchdog_core::webhook::{webhook_configured_for, WebhookRequest};
use watchdog_store::{
    ClaimKind, Completion, DeliveryFinish, OperationalStore, OutboxClaim, OutboxRow,
    TransportReport,
};

use crate::cycle::Engine;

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
    /// Posts one webhook request without following redirects and returns the
    /// response status. The engine builds the request and judges the answer.
    /// A runtime that cannot post reports every webhook attempt as failed.
    fn post_webhook(
        &self,
        request: WebhookRequest,
    ) -> impl std::future::Future<Output = Result<u16, String>> {
        let _ = request;
        async { Err("webhook_unsupported".to_string()) }
    }
}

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
/// loops needs: settle, Telegram, webhook, email, NIP-17, Marmot messages, Marmot push.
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
        (Destination::Webhook, 2, 1, DispatchKind::Delivery),
        (Destination::SecondaryWebhook, 2, 1, DispatchKind::Delivery),
        (Destination::Email, 2, 1, DispatchKind::Delivery),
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
        clock,
        ..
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
        deliver_one(engine, &row).await?;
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

/// Works one claimed row: apply the route policy, send, and record what happened.
async fn deliver_one<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    row: &OutboxRow,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let token = row.claim_token.clone().unwrap_or_default();
    let now = engine.clock.unix_ms();
    if !admit(engine, row, &token, now).await? {
        return Ok(());
    }
    let outcome = send(engine, row, &token).await;
    let plan = plan_finish(row, &outcome, engine.clock.unix_ms());
    record(engine, row, &token, &outcome, &plan).await
}

/// Applies the route policy to a claimed row and extends its claim for the
/// send. Returns `false` when the row was finished or deferred here, or when
/// the claim was lost, so the caller must not send it.
async fn admit<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    row: &OutboxRow,
    token: &str,
    now: i64,
) -> Result<bool, watchdog_store::StoreError>
where
    S: OperationalStore,
    G: Fn(&str) -> String,
{
    let policy = queued_transport(
        engine.settings,
        engine.get,
        &row.project_id,
        row.destination,
        row.severity,
        row.alert_class,
        availability_for(engine.get, row.destination, &row.project_id),
    );
    apply_policy(engine, row, token, now, policy).await
}

/// Carries out one route decision for a claimed row. Only `Deliver` returns
/// `true`, and only while the claim is still held.
async fn apply_policy<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    row: &OutboxRow,
    token: &str,
    now: i64,
    policy: QueuedTransport,
) -> Result<bool, watchdog_store::StoreError>
where
    S: OperationalStore,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        ..
    } = *engine;
    match policy {
        QueuedTransport::Suppress => {
            finish_terminal(store, row, token, "transport_disabled", now).await?;
            return Ok(false);
        }
        QueuedTransport::SuppressWithFallback => {
            let fallback = fallback_draft(settings, get, row, now);
            let _ = store
                .finish_with_fallback(
                    &DeliveryFinish {
                        id: &row.id,
                        token,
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
                        counters: &AuthoritativeCounters::unknown(),
                        projection: None,
                    },
                )
                .await?;
            return Ok(false);
        }
        QueuedTransport::Defer => {
            let _ = store
                .finish_delivery(&DeliveryFinish {
                    id: &row.id,
                    token,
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
            return Ok(false);
        }
        QueuedTransport::Deliver => {}
    }
    Ok(store
        .extend_claim(&row.id, token, now + settings.delivery_claim_ms, now)
        .await
        .unwrap_or(false))
}

/// Hands the row to its transport. A Marmot answer that conflicts with, or is
/// older than, what the row already records is replaced by the stored evidence.
async fn send<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    row: &OutboxRow,
    token: &str,
) -> DeliveryOutcome
where
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let notifier = engine.notifier;
    if row.destination == Destination::Telegram {
        let current = watchdog_core::settings::telegram_route_fingerprint(
            &(engine.get)("TELEGRAM_CHAT_IDS"),
            &row.project_id,
        );
        if let Err(reason) = watchdog_core::settings::route_target_status(
            watchdog_core::settings::route_binding(&row.dedupe_key, "telegram"),
            current.as_deref(),
        ) {
            return DeliveryOutcome {
                accepted: false,
                terminal: true,
                hold_attempt: false,
                error: Some(reason.to_string()),
                accepted_relays: Vec::new(),
                failed_relays: Vec::new(),
                message_phase: None,
                push_phase: None,
                message_event_id: None,
                push_envelope: None,
                operation: None,
            };
        }
    }
    let mut outcome = match row.destination {
        Destination::Telegram => notifier.deliver_telegram(row).await,
        Destination::Email => crate::email::deliver_email(notifier, engine.get, row).await,
        Destination::Webhook | Destination::SecondaryWebhook => {
            crate::webhook::deliver_webhook(
                notifier,
                engine.settings,
                engine.get,
                row,
                engine.clock.unix_ms(),
            )
            .await
        }
        Destination::Marmot => notifier.deliver_marmot(row, token).await,
        Destination::Nostr => notifier.deliver_nostr(row, token).await,
    };
    if row.destination == Destination::Marmot {
        merge_marmot_observation(row, &mut outcome);
    }
    outcome
}

/// What to write for one finished attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FinishPlan {
    state: DeliveryState,
    attempt_count: i64,
    next_attempt_at: i64,
    error: Option<String>,
    message_phase: Option<&'static str>,
    push_phase: Option<&'static str>,
    counters: AuthoritativeCounters,
    /// The lifecycle accepted the delivery as complete.
    accepted: bool,
    finished: i64,
}

/// Turns a transport outcome into the row's next state. This reads nothing
/// and writes nothing, so every branch can be tested without a store.
fn plan_finish(row: &OutboxRow, outcome: &DeliveryOutcome, finished: i64) -> FinishPlan {
    let operation = outcome.operation.as_ref();
    let started_at = row
        .operation_started_at
        .unwrap_or(row.created_at)
        .min(row.created_at);
    let report = interpret(LifecycleInput {
        destination: row.destination,
        message_phase: operation
            .and_then(|operation| operation.message.map(MessageState::as_str))
            .or(outcome.message_phase.as_deref()),
        push_phase: operation
            .and_then(|operation| operation.push.map(PushState::as_str))
            .or(outcome.push_phase.as_deref()),
        counters: operation
            .map(|operation| operation.counters)
            .unwrap_or_else(AuthoritativeCounters::unknown),
        age_ms: finished.saturating_sub(started_at),
        hold: outcome.hold_attempt,
        terminal: outcome.terminal,
        accepted: outcome.accepted,
        ordinary_attempts: row.attempt_count,
        disposition: operation
            .map(|operation| operation.disposition)
            .or_else(|| {
                if row.destination != Destination::Marmot || !outcome.accepted {
                    return None;
                }
                Some(if row.transport_disposition.as_deref() == Some("settled") {
                    OperationDisposition::Settled
                } else {
                    OperationDisposition::Reconcile
                })
            }),
        retry_after_ms: operation.and_then(|operation| operation.retry_after_ms),
        permanent_push_uncertainty: operation
            .is_some_and(|operation| operation.permanent_push_uncertainty),
    });
    let (state, attempt_count, next_attempt_at) = match report.decision {
        // A reconciliation polls a message that is already submitted. It does
        // not use one of the ordinary attempts.
        LifecycleDecision::Reconcile { retry_ms } => (
            DeliveryState::Retrying,
            row.attempt_count,
            finished + retry_ms,
        ),
        LifecycleDecision::Retry { retry_ms } => (
            DeliveryState::Retrying,
            row.attempt_count.saturating_add(1),
            finished + retry_ms,
        ),
        LifecycleDecision::Accept => (
            DeliveryState::RelayAccepted,
            row.attempt_count.saturating_add(1),
            finished,
        ),
        LifecycleDecision::Fail => (
            DeliveryState::Failed,
            row.attempt_count.saturating_add(1),
            finished,
        ),
    };
    let error = if report.incompatible {
        Some("unknown_transport_state".to_string())
    } else if report.decision == LifecycleDecision::Fail && outcome.error.is_none() {
        Some("reconciliation_window".to_string())
    } else {
        outcome.error.clone()
    };
    let (message_phase, push_phase) = if report.incompatible {
        (None, None)
    } else {
        (
            report.message.map(MessageState::as_str),
            report.push.map(PushState::as_str),
        )
    };
    FinishPlan {
        state,
        attempt_count,
        next_attempt_at,
        error,
        message_phase,
        push_phase,
        counters: report.counters,
        accepted: report.decision == LifecycleDecision::Accept,
        finished,
    }
}

/// Writes the plan. When the route asks for a fallback and delivery is not
/// known to be complete, the Telegram fallback is queued in the same write.
async fn record<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    row: &OutboxRow,
    token: &str,
    outcome: &DeliveryOutcome,
    plan: &FinishPlan,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        ..
    } = *engine;
    let needs_fallback = fallback_wanted(
        settings,
        get,
        &row.project_id,
        row.destination,
        row.severity,
        row.alert_class,
    ) && fallback_required(
        plan.accepted,
        false,
        plan.message_phase,
        plan.push_phase,
        row.destination,
        row.severity,
    );
    let fallback = if needs_fallback {
        fallback_draft(settings, get, row, plan.finished)
    } else {
        None
    };
    let projection = outcome.operation.as_ref().map(transport_projection);
    let accepted_relays =
        serde_json::to_string(&outcome.accepted_relays).unwrap_or_else(|_| "[]".to_string());
    let failed_relays =
        serde_json::to_string(&outcome.failed_relays).unwrap_or_else(|_| "[]".to_string());
    let _owned = store
        .finish_with_fallback(
            &DeliveryFinish {
                id: &row.id,
                token,
                state: plan.state,
                attempt_count: plan.attempt_count,
                next_attempt_at: plan.next_attempt_at,
                now: plan.finished,
                report: TransportReport {
                    error: plan.error.as_deref(),
                    accepted_relays: Some(&accepted_relays),
                    failed_relays: Some(&failed_relays),
                    message_phase: plan.message_phase,
                    push_phase: plan.push_phase,
                    message_event_id: outcome.message_event_id.as_deref(),
                    push_envelope: outcome.push_envelope.as_deref(),
                },
            },
            &Completion {
                logical_id: Some(logical_notification_key(&row.dedupe_key)),
                fallback: fallback.as_ref(),
                counters: &plan.counters,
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
    project_id: &str,
) -> TransportAvailability {
    let configured = match destination {
        Destination::Telegram => !get("TELEGRAM_BOT_TOKEN").is_empty(),
        Destination::Webhook | Destination::SecondaryWebhook => {
            webhook_configured_for(get, destination, project_id)
        }
        Destination::Email => watchdog_core::email::email_configured(get, project_id),
        Destination::Nostr | Destination::Marmot => true,
    };
    if configured {
        TransportAvailability::Ready
    } else {
        TransportAvailability::NotConfigured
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
    let found = monitor_by_id(&row.monitor_id);
    let display = found
        .as_ref()
        .map(|monitor| monitor.display_name.as_ref())
        .unwrap_or(row.monitor_id.as_str());
    Some(AlertDraft {
        id: format!("alt_{}", Uuid::new_v4()),
        alert_class: class,
        incident_id: row.incident_id.clone(),
        monitor_id: row.monitor_id.clone(),
        project_id: row.project_id.clone(),
        dedupe_key: {
            let Some(fingerprint) = watchdog_core::settings::telegram_route_fingerprint(
                &get("TELEGRAM_CHAT_IDS"),
                &row.project_id,
            ) else {
                return None;
            };
            format!(
                "fallback:{}:telegram:{fingerprint}",
                logical_notification_key(&row.dedupe_key)
            )
        },
        destination: Destination::Telegram,
        severity,
        text: format_telegram_fallback(
            &project.display_name,
            display,
            class,
            severity,
            row.incident_id.as_deref(),
            &row.id,
            &row.payload_text,
        ),
    })
}

#[cfg(test)]
mod tests;
