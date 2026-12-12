//! The check cycle: probe what is due, decide, and commit the result with its alerts.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures_util::future::{join, join_all};
use uuid::Uuid;
use watchdog_core::ack_link::link_for;
use watchdog_core::catalog::{project_by_id, telegram_chat};
use watchdog_core::clock::Clock;
use watchdog_core::domain::{
    AlertClass, AlertDraft, CheckResult, Destination, MonitorDefinition, Notice, NoticeEvent,
};
use watchdog_core::format::{format_incident_message, format_telegram_incident, IncidentMessage};
use watchdog_core::settings::{
    bound_route_suffix, email_route_fingerprint, route_for, telegram_route_fingerprint,
    webhook_route_fingerprint, Settings, TelegramMode,
};
use watchdog_core::transition::{transition, TransitionInput};
use watchdog_notify::marmot_blocker;
use watchdog_store::{CatalogFence, CheckCommit, LoadedMemory, OperationalStore};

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

/// One check cycle bound to a catalog head captured with the configuration
/// this process is evaluating. A later publication fails the commit.
pub async fn run_check_cycle_fenced<S, H, L, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    http: &H,
    locations: &L,
    now: i64,
    deadline_ms: i64,
    catalog: CatalogFence,
) -> Result<(), watchdog_store::StoreError>
where
    S: OperationalStore,
    H: HttpClient,
    L: ProbeLocations,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    run_check_cycle_under(engine, http, locations, now, deadline_ms, catalog).await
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
    let catalog = engine.store.catalog_fence().await?;
    run_check_cycle_under(engine, http, locations, now, deadline_ms, catalog).await
}

async fn run_check_cycle_under<S, H, L, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    http: &H,
    locations: &L,
    now: i64,
    deadline_ms: i64,
    catalog: CatalogFence,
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
        let _ = store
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
    // The caller captured `catalog` with the configuration now installed.
    // Copy the monitors before the first await so a later reload cannot
    // change which definitions this cycle evaluates.
    let monitors = watchdog_core::catalog::enabled_monitors(get);
    let catalog_epoch = watchdog_core::catalog::epoch();
    let owner = Uuid::new_v4().to_string();
    let stamped = scheduler_owner(&owner, &settings.build_id);
    let started = now;
    let monitor_count = monitors.len() as i64;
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
        let _ = store
            .mark_run("checks", &stamped, Some(started), None, None, None)
            .await?;
        // `catalog` is the head from when these monitors were loaded. A
        // publication after that read matches zero rows in the commit.
        let due = due_monitors(store, &monitors, started).await?;
        let width = settings.concurrency.max(1) as usize;
        // The Primal socket needs several seconds. Run it beside the short
        // probes so it does not stretch their wave or their request timeout.
        let (primal_due, rest): (Vec<_>, Vec<_>) = due
            .into_iter()
            .partition(|monitor| monitor.kind == watchdog_core::CheckKind::PrimalWs);
        let observation = Observation {
            store,
            settings,
            get,
            http,
            locations,
            started,
            deadline_ms,
            catalog,
            catalog_epoch,
        };
        let primal_work = async {
            let mut error = None;
            for monitor in &primal_due {
                let now = clock.unix_ms();
                if now >= deadline_ms {
                    error.get_or_insert("budget_exhausted");
                    break;
                }
                if let Err(code) = observe(&observation, monitor, now, settings.timeout_ms).await {
                    error.get_or_insert(code);
                }
            }
            error
        };
        let rest_work = async {
            let mut error = None;
            for chunk in rest.chunks(width) {
                let renew_at = clock.unix_ms();
                if renew_at >= deadline_ms {
                    error.get_or_insert("budget_exhausted");
                    break;
                }
                let remaining = (deadline_ms - renew_at).clamp(1_000, settings.timeout_ms);
                if !store
                    .renew_lease("checks", &owner, renew_at + lease_ms, renew_at)
                    .await?
                {
                    error.get_or_insert("lease_lost");
                    break;
                }
                let probed = join_all(
                    chunk
                        .iter()
                        .map(|monitor| observe(&observation, monitor, renew_at, remaining)),
                )
                .await;
                for observation in probed {
                    if let Err(code) = observation {
                        error.get_or_insert(code);
                    }
                }
            }
            Ok::<_, watchdog_store::StoreError>(error)
        };
        let (primal_error, rest_error) = join(primal_work, rest_work).await;
        if let Some(code) = primal_error.or(rest_error?) {
            cycle_error = Some(code.to_string());
        }
        let _ = store.prune(clock.unix_ms()).await;
        Ok::<(), watchdog_store::StoreError>(())
    }
    .await;
    let finished = clock.unix_ms();
    if work.is_err() {
        cycle_error = Some("check_cycle_failed".to_string());
    }
    // The lease stays held until the success row and the dead-man attempt are
    // both finished. Releasing it first would let a newer owner run while this
    // one still recorded success or refreshed the external checker.
    let owned = store
        .renew_lease("checks", &owner, finished + lease_ms, finished)
        .await
        .unwrap_or(false);
    if !owned {
        cycle_error.get_or_insert_with(|| "lease_lost".to_string());
    }
    let want_success = owned && cycle_error.is_none();
    let wrote = store
        .mark_run(
            "checks",
            &stamped,
            Some(started),
            Some(finished),
            cycle_error.as_deref(),
            want_success.then_some(finished),
        )
        .await?;
    let recorded_success = want_success && wrote;
    let monitors_fresh = monitors_are_fresh(store, &monitors, settings, finished)
        .await
        .unwrap_or(false);
    let url_configured = watchdog_core::settings::deadman_due(true, &settings.deadman_url);
    match deadman_plan(recorded_success, monitors_fresh, url_configured) {
        Deadman::Unconfigured => {}
        Deadman::Skip(reason) => {
            // A lost lease, a rejected commit, or a stalled cycle is recorded
            // and does not refresh external liveness.
            let _ = store
                .mark_run(
                    "deadman",
                    &stamped,
                    Some(finished),
                    Some(finished),
                    Some(reason),
                    None,
                )
                .await;
        }
        Deadman::Attempt => {
            let result = http
                .send(ProbeRequest {
                    method: "GET",
                    url: settings.deadman_url.clone(),
                    headers: HashMap::new(),
                    timeout: Duration::from_secs(5),
                    max_bytes: 256,
                    allow_private: false,
                })
                .await;
            // The transport error can contain the URL. Classify it and drop it.
            let acceptance = match &result {
                Ok(response) if (200..300).contains(&response.status) => "accepted",
                Err(error)
                    if error.to_ascii_lowercase().contains("timeout")
                        || error.to_ascii_lowercase().contains("timed out") =>
                {
                    "deadman_timeout"
                }
                _ => "deadman_rejected",
            };
            let accepted = acceptance == "accepted";
            let attempted_at = clock.unix_ms();
            let _ = store
                .mark_run(
                    "deadman",
                    &stamped,
                    Some(finished),
                    Some(attempted_at),
                    if accepted { None } else { Some(acceptance) },
                    accepted.then_some(attempted_at),
                )
                .await;
        }
    }
    let _ = store.release_lease("checks", &owner, clock.unix_ms()).await;
    let _ = notifier;
    work
}

pub(crate) fn scheduler_owner(lease: &str, build_id: &str) -> String {
    if build_id.is_empty() {
        lease.to_string()
    } else {
        format!("{lease}:{build_id}")
    }
}

enum Deadman {
    Unconfigured,
    Skip(&'static str),
    Attempt,
}

/// Idle (every monitor still fresh, success committed, lease still ours) is
/// the only plan that contacts the checker. Stalled, uncommitted, and
/// unconfigured cycles do not.
fn deadman_plan(recorded_success: bool, monitors_fresh: bool, url_configured: bool) -> Deadman {
    if !url_configured {
        return Deadman::Unconfigured;
    }
    if !recorded_success {
        return Deadman::Skip("not_committed");
    }
    if !monitors_fresh {
        return Deadman::Skip("stalled");
    }
    Deadman::Attempt
}

struct Observation<'a, S, H, L, G> {
    store: &'a S,
    settings: &'a Settings,
    get: &'a G,
    http: &'a H,
    locations: &'a L,
    started: i64,
    deadline_ms: i64,
    catalog: CatalogFence,
    catalog_epoch: u64,
}

async fn observe<S, H, L, G>(
    observation: &Observation<'_, S, H, L, G>,
    monitor: &MonitorDefinition,
    now_ms: i64,
    request_timeout_ms: i64,
) -> Result<(), &'static str>
where
    S: OperationalStore,
    H: HttpClient,
    L: ProbeLocations,
    G: Fn(&str) -> String,
{
    let before = observation
        .store
        .load_memory(&monitor.id)
        .await
        .map_err(|_| "monitor_load_failed")?;
    let heartbeat = if monitor.kind == watchdog_core::CheckKind::SignedHeartbeat {
        observation
            .store
            .read_heartbeat(&monitor.id)
            .await
            .map_err(|_| "heartbeat_read_failed")?
    } else {
        None
    };
    let result = probe_monitor(
        monitor,
        observation.get,
        &ProbeContext {
            private_network: observation.settings.private_network,
            budget: ProbeBudget {
                default_timeout_ms: request_timeout_ms,
                cycle_remaining_ms: observation.deadline_ms.saturating_sub(now_ms),
            },
            now: observation.started,
            stale_seconds: observation.settings.stale_seconds,
            progress_seconds: observation.settings.progress_seconds,
            heartbeat: heartbeat.as_ref(),
            dns_resolver: &observation.settings.dns_resolver,
            pins_dns: (observation.get)("WATCHDOG_RUNTIME") != "cloudflare",
        },
        observation.http,
    )
    .await;
    let prior = watchdog_core::locations::prior_location(
        before.memory.status,
        before.memory.consecutive_unknowns,
        before.memory.last_unknown_reason.as_deref(),
    );
    let result = confirmed(
        observation.locations,
        observation.settings,
        monitor,
        result,
        observation.deadline_ms.saturating_sub(now_ms),
        prior,
    )
    .await;
    apply_probe(observation, monitor, &before, &result)
        .await
        .map(|_| ())
        .map_err(|_| "monitor_commit_failed")
}

/// An idle cycle still counts when every enabled monitor was checked inside
/// its freshness window. A missed monitor does not refresh the external checker.
async fn monitors_are_fresh<S: OperationalStore>(
    store: &S,
    monitors: &[MonitorDefinition],
    settings: &Settings,
    now: i64,
) -> Result<bool, watchdog_store::StoreError> {
    let last: HashMap<_, _> = store.last_checks().await?.into_iter().collect();
    for monitor in monitors {
        let Some(Some(at)) = last.get(monitor.id.as_ref()).copied() else {
            return Ok(false);
        };
        let window = if monitor.kind == watchdog_core::CheckKind::SignedHeartbeat {
            settings.stale_seconds.saturating_mul(1_000)
        } else {
            monitor
                .interval_seconds
                .saturating_mul(2_000)
                .saturating_add(60_000)
        };
        if now.saturating_sub(at) > window {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn due_monitors<S: OperationalStore>(
    store: &S,
    monitors: &[MonitorDefinition],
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
    Ok(monitors
        .iter()
        .filter(|monitor| !paused.contains(monitor.id.as_ref()))
        .filter(|monitor| match last.get(monitor.id.as_ref()) {
            None | Some(None) => true,
            Some(Some(at)) => now - at >= due_after_ms(monitor.interval_seconds),
        })
        .cloned()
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

async fn apply_probe<S, H, L, G>(
    observation: &Observation<'_, S, H, L, G>,
    monitor: &MonitorDefinition,
    before: &LoadedMemory,
    check: &CheckResult,
) -> Result<watchdog_store::CommitOutcome, watchdog_store::StoreError>
where
    S: OperationalStore,
    G: Fn(&str) -> String,
{
    let store = observation.store;
    let settings = observation.settings;
    let get = observation.get;
    let now = observation.started;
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
    // A file or built-in reload in this process, or a removed monitor, is
    // dropped before the write. A stored publish from another isolate is
    // dropped by the catalog generation inside the commit statement.
    if watchdog_core::catalog::epoch() != observation.catalog_epoch
        || !catalog_still_matches(get, monitor)
    {
        return Ok(watchdog_store::CommitOutcome { committed: false });
    }
    // A pause that began after this cycle listed the monitor must not close
    // the incident or page a reminder. The captured catalog fence, not a later
    // read of the head, is what the commit statement attributes.
    let paused = observation.store.monitors_in_maintenance(now).await?;
    if paused.iter().any(|id| id == monitor.id.as_ref()) {
        return Ok(watchdog_store::CommitOutcome { committed: false });
    }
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
            catalog: observation.catalog,
        })
        .await?;
    Ok(outcome)
}

pub(crate) fn catalog_still_matches(
    get: &impl Fn(&str) -> String,
    started: &MonitorDefinition,
) -> bool {
    watchdog_core::catalog::enabled_monitors(get)
        .into_iter()
        .find(|monitor| monitor.id == started.id)
        .is_some_and(|current| current == *started)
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
    let ack = link_for(
        settings.ack_link_base.as_deref(),
        &get("ACK_LINK_SECRET"),
        &notice.incident_id,
        notice.event,
        now,
    );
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
        ack_url: ack.as_deref(),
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
        let tail = bound_route_suffix(
            "secondary_webhook",
            webhook_route_fingerprint(&get("SECONDARY_WEBHOOKS"), &monitor.project_id).as_deref(),
        )?;
        Some(draft(
            monitor,
            notice,
            Destination::SecondaryWebhook,
            &format!("{suffix}:{tail}"),
            &text,
        ))
    };
    // Only the secondary route hears that nobody acknowledged the incident.
    // The first route was paged when it opened and is reminded on its own schedule.
    if notice.event == NoticeEvent::Unacknowledged {
        return secondary().into_iter().collect();
    }
    let route = route_for(settings, get, &monitor.project_id, notice.severity);
    let mut drafts = Vec::new();
    // A route that was paged is told when the incident closes. A PagerDuty
    // incident opened there would otherwise stay open.
    if notice.event == NoticeEvent::Close
        && notice.secondary_paged
        && crate::webhook::secondary_wanted(settings, get, &monitor.project_id)
    {
        if let Some(alert) = secondary() {
            drafts.push(alert);
        }
    }
    if route.nip17 {
        crate::nip17::append_nostr_alerts(get, &monitor.project_id, |tail| {
            drafts.push(draft(
                monitor,
                notice,
                Destination::Nostr,
                &format!("{suffix}:{tail}"),
                &text,
            ));
        });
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
        let mut compact =
            format_telegram_incident(&project.display_name, &monitor.display_name, notice);
        if let Some(url) = ack
            .as_deref()
            .and_then(watchdog_core::ack_link::display_url)
        {
            compact.push('\n');
            compact.push_str(&format!("Acknowledge · {url}"));
        }
        if let Some(tail) = bound_route_suffix(
            "telegram",
            telegram_route_fingerprint(&get("TELEGRAM_CHAT_IDS"), &monitor.project_id).as_deref(),
        ) {
            drafts.push(draft(
                monitor,
                notice,
                Destination::Telegram,
                &format!("{suffix}:{tail}"),
                &compact,
            ));
        }
    }
    if crate::email::email_wanted(settings, get, &monitor.project_id, notice.severity) {
        if let Some(tail) = bound_route_suffix(
            "email",
            email_route_fingerprint(
                &get("EMAIL_RECIPIENTS"),
                &get("EMAIL_SUBMIT_URL"),
                &monitor.project_id,
                settings.private_network,
            )
            .as_deref(),
        ) {
            drafts.push(draft(
                monitor,
                notice,
                Destination::Email,
                &format!("{suffix}:{tail}"),
                &text,
            ));
        }
    }
    if crate::webhook::webhook_wanted(settings, get, &monitor.project_id, notice.severity) {
        if let Some(tail) = bound_route_suffix(
            "webhook",
            webhook_route_fingerprint(&get("WEBHOOKS"), &monitor.project_id).as_deref(),
        ) {
            drafts.push(draft(
                monitor,
                notice,
                Destination::Webhook,
                &format!("{suffix}:{tail}"),
                &text,
            ));
        }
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

#[cfg(test)]
mod tests {
    use super::{deadman_plan, scheduler_owner, Deadman};

    #[test]
    fn a_successful_run_records_its_own_build_identity() {
        let sha = "a".repeat(40);
        assert_eq!(scheduler_owner("lease-1", &sha), format!("lease-1:{sha}"));
        assert_eq!(scheduler_owner("lease-1", ""), "lease-1");
    }

    #[test]
    fn deadman_progress_requires_a_committed_idle_cycle() {
        assert!(matches!(deadman_plan(true, true, true), Deadman::Attempt));
        assert!(matches!(
            deadman_plan(false, true, true),
            Deadman::Skip("not_committed")
        ));
        assert!(matches!(
            deadman_plan(true, false, true),
            Deadman::Skip("stalled")
        ));
        assert!(matches!(
            deadman_plan(true, true, false),
            Deadman::Unconfigured
        ));
    }
}
