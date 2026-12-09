//! The check cycle: probe what is due, decide, and commit the result with its alerts.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures_util::future::join_all;
use uuid::Uuid;
use watchdog_core::catalog::{project_by_id, telegram_chat};
use watchdog_core::clock::Clock;
use watchdog_core::domain::{
    AlertClass, AlertDraft, CheckResult, Destination, MonitorDefinition, Notice, NoticeEvent,
};
use watchdog_core::format::{format_incident_message, format_telegram_incident, IncidentMessage};
use watchdog_core::settings::{route_for, Settings, TelegramMode};
use watchdog_core::transition::{transition, TransitionInput};
use watchdog_notify::marmot_blocker;
use watchdog_store::{CheckCommit, LoadedMemory, OperationalStore};

use crate::delivery::Notifier;
use crate::locations::{confirmed, NoLocations, ProbeLocations};
use crate::probes::{probe_monitor, HttpClient, ProbeBudget, ProbeContext, ProbeRequest};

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

/// One check cycle from this location alone.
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
    run_check_cycle_with(engine, http, &NoLocations, now, deadline_ms).await
}

/// One check cycle. A check that fails here is repeated from `locations`
/// before it counts, when there are any.
pub async fn run_check_cycle_with<S, H, L, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    http: &H,
    locations: &L,
    now: i64,
    deadline_ms: i64,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    H: HttpClient,
    L: ProbeLocations,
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
                    .load_memory(&monitor.id)
                    .await
                    .map_err(|_| "monitor_load_failed")?;
                let heartbeat = if monitor.kind == watchdog_core::CheckKind::SignedHeartbeat {
                    store
                        .read_heartbeat(&monitor.id)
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
                        dns_resolver: &settings.dns_resolver,
                    },
                    http,
                )
                .await;
                let prior = watchdog_core::locations::prior_location(
                    before.memory.status,
                    before.memory.consecutive_unknowns,
                    before.memory.last_unknown_reason.as_deref(),
                );
                let result = confirmed(
                    locations,
                    settings,
                    monitor,
                    result,
                    deadline_ms.saturating_sub(clock.unix_ms()),
                    prior,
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
    if watchdog_core::settings::deadman_due(cycle_error.is_none(), &settings.deadman_url) {
        let _ = http
            .send(ProbeRequest {
                method: "GET",
                url: settings.deadman_url.clone(),
                headers: HashMap::new(),
                timeout: Duration::from_secs(5),
                max_bytes: 256,
                allow_private: false,
            })
            .await;
    }
    let _ = notifier;
    work
}

async fn due_monitors<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    now: i64,
) -> Result<Vec<MonitorDefinition>, watchdog_store::StoreError> {
    let last: HashMap<_, _> = store.last_checks().await?.into_iter().collect();
    // A monitor inside a maintenance window is not checked at all, so nothing
    // is recorded for it and no incident opens or reminds.
    let paused: HashSet<String> = store
        .monitors_in_maintenance(now)
        .await?
        .into_iter()
        .collect();
    Ok(watchdog_core::catalog::enabled_monitors(get)
        .into_iter()
        .filter(|monitor| !paused.contains(monitor.id.as_ref()))
        .filter(|monitor| match last.get(monitor.id.as_ref()) {
            None | Some(None) => true,
            Some(Some(at)) => now - at >= due_after_ms(monitor.interval_seconds),
        })
        .collect())
}

/// How long after its last check a monitor is due again. A scheduler that
/// fires once per interval never fires exactly one interval apart, so a cycle
/// that starts slightly early must still count. The allowance is a tenth of
/// the interval, between half a second and five seconds.
fn due_after_ms(interval_seconds: i64) -> i64 {
    let interval_ms = interval_seconds.saturating_mul(1_000);
    interval_ms - (interval_ms / 10).clamp(500, 5_000)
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
        secondary_page_seconds: if crate::webhook::secondary_wanted(
            settings,
            get,
            &monitor.project_id,
        ) {
            settings.secondary_page_seconds
        } else {
            0
        },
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
            monitor_id: &monitor.id,
            project_id: &monitor.project_id,
            previous_generation: loaded.generation,
            memory: &next.memory,
            check,
            now,
            notices: &next.notices,
            alerts: &alerts,
            record_history: settings.check_history,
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
    let Some(project) = project_by_id(&monitor.project_id) else {
        return Vec::new();
    };
    let runbook = settings
        .runbook_base
        .as_ref()
        .map(|base| format!("{base}{}", monitor.runbook_path));
    let text = format_incident_message(IncidentMessage {
        project_name: &project.display_name,
        display_name: &monitor.display_name,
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
    let secondary = || {
        draft(
            monitor,
            notice,
            Destination::SecondaryWebhook,
            &format!("{suffix}:secondary_webhook"),
            &text,
        )
    };
    // Only the secondary route hears that nobody acknowledged the incident.
    // The first route was paged when it opened and is reminded on its own schedule.
    if notice.event == NoticeEvent::Unacknowledged {
        return vec![secondary()];
    }
    let route = route_for(settings, get, &monitor.project_id, notice.severity);
    let mut drafts = Vec::new();
    // A route that was paged is told when the incident closes. A PagerDuty
    // incident opened there would otherwise stay open.
    if notice.event == NoticeEvent::Close
        && notice.secondary_paged
        && crate::webhook::secondary_wanted(settings, get, &monitor.project_id)
    {
        drafts.push(secondary());
    }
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
        && telegram_chat(&get("TELEGRAM_CHAT_IDS"), &monitor.project_id).is_some()
    {
        let compact =
            format_telegram_incident(&project.display_name, &monitor.display_name, notice);
        drafts.push(draft(
            monitor,
            notice,
            Destination::Telegram,
            &format!("{suffix}:telegram"),
            &compact,
        ));
    }
    if crate::webhook::webhook_wanted(settings, get, &monitor.project_id, notice.severity) {
        drafts.push(draft(
            monitor,
            notice,
            Destination::Webhook,
            &format!("{suffix}:webhook"),
            &text,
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
        NoticeEvent::Unacknowledged => AlertClass::Unacknowledged,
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
