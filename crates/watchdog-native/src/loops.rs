//! The background loops: checks, vendor updates, delivery per transport, push and sync.

use std::sync::Arc;
use std::time::Duration;

use tracing::info;
use watchdog_core::clock::SystemClock;
use watchdog_core::domain::Destination;
use watchdog_core::settings::load_settings;
use watchdog_engine::{run_update_cycle, Dispatch, DispatchKind, Engine, PeerLocations};

use crate::notifier::native_notifier;
use crate::{marmot, now_ms, AppState};

/// Starts every background loop. Each one stops after `stop` is set.
pub fn spawn_all(
    state: &Arc<AppState>,
    stop: &Arc<std::sync::atomic::AtomicBool>,
    runtime_id: &Arc<String>,
) -> tokio::task::JoinSet<()> {
    let mut jobs = tokio::task::JoinSet::new();
    jobs.spawn(check_loop(state.clone(), stop.clone()));
    jobs.spawn(vendor_loop(state.clone(), stop.clone()));
    for (destination, critical) in [
        (Destination::Telegram, 2),
        (Destination::Webhook, 2),
        (Destination::SecondaryWebhook, 2),
        (Destination::Email, 2),
        (Destination::Nostr, 2),
        (Destination::Marmot, 1),
    ] {
        jobs.spawn(transport_loop(
            state.clone(),
            stop.clone(),
            runtime_id.clone(),
            destination,
            15,
            critical,
            1,
        ));
    }
    jobs.spawn(push_loop(state.clone(), stop.clone(), runtime_id.clone()));
    jobs.spawn(sync_loop(state.clone(), stop.clone()));
    jobs.spawn(reload_loop(state.clone(), stop.clone()));
    jobs
}

/// How often the check loop wakes: every ten seconds when an enabled monitor
/// asks for an interval under a minute, and once a minute otherwise. A cycle
/// probes only the monitors that are due, so the shorter period costs a
/// catalog with no such monitor nothing, and this spares it the bookkeeping.
pub fn check_period(intervals_seconds: impl IntoIterator<Item = i64>) -> Duration {
    if intervals_seconds.into_iter().any(|seconds| seconds < 60) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(60)
    }
}

pub async fn check_loop(state: Arc<AppState>, stop: Arc<std::sync::atomic::AtomicBool>) {
    let period_for = |state: &AppState| {
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let enabled = watchdog_core::catalog::enabled_monitors(|key: &str| {
            crate::operator::resolve(&state.vars, &secrets, key)
        });
        check_period(enabled.iter().map(|monitor| monitor.interval_seconds))
    };
    let mut period = period_for(&state);
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        ticker.tick().await;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let settings = load_settings(|key| crate::operator::resolve(&state.vars, &secrets, key));
        let get = |key: &str| crate::operator::resolve(&state.vars, &secrets, key);
        let notifier = native_notifier(&state, settings.timeout_ms);
        let peers = PeerLocations::from_config(&state.http, &settings, &get);
        let (fence, document) = match state.store.catalog_snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::error!(%error, "catalog snapshot failed");
                continue;
            }
        };
        if let Err(error) = crate::config::reload_preferred(&state.vars, document.as_deref()) {
            tracing::error!(%error, "catalog snapshot rejected");
            continue;
        }
        if let Err(error) = watchdog_engine::run_check_cycle_fenced(
            &Engine {
                store: &state.store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            &state.http,
            &peers,
            now_ms(),
            now_ms() + 55_000,
            fence,
        )
        .await
        {
            tracing::error!(%error, "check cycle failed");
        }
        // A reloaded catalog can add or remove a sub-minute monitor. The next
        // tick uses the new period; reset so creating the ticker does not also
        // fire one immediately.
        let next = period_for(&state);
        if next != period {
            period = next;
            ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.reset();
        }
    }
}

pub async fn vendor_loop(state: Arc<AppState>, stop: Arc<std::sync::atomic::AtomicBool>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(3600));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        ticker.tick().await;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let settings = load_settings(|key| crate::operator::resolve(&state.vars, &secrets, key));
        let get = |key: &str| crate::operator::resolve(&state.vars, &secrets, key);
        let notifier = native_notifier(&state, settings.timeout_ms);
        if let Err(error) = run_update_cycle(
            &Engine {
                store: &state.store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            &state.http,
            now_ms(),
            now_ms() + 180_000,
        )
        .await
        {
            tracing::error!(%error, "vendor cycle failed");
        }
    }
}

pub async fn transport_loop(
    state: Arc<AppState>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    runtime_id: Arc<String>,
    destination: Destination,
    every_seconds: u64,
    critical: usize,
    other: usize,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(every_seconds));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        ticker.tick().await;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let settings = load_settings(|key| crate::operator::resolve(&state.vars, &secrets, key));
        let get = |key: &str| crate::operator::resolve(&state.vars, &secrets, key);
        let deadline = now_ms() + 10_000;
        let mut notifier = native_notifier(&state, settings.timeout_ms);
        notifier.deadline_ms = Some(deadline);
        if let Err(error) = watchdog_engine::dispatch_transport(
            &Engine {
                store: &state.store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            &Dispatch {
                destination,
                max_critical: critical,
                max_other: other,
                deadline_ms: deadline,
                kind: DispatchKind::Delivery,
                runtime_id: &runtime_id,
            },
        )
        .await
        {
            tracing::error!(%error, destination = destination.as_str(), "dispatch failed");
        }
    }
}

pub async fn push_loop(
    state: Arc<AppState>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    runtime_id: Arc<String>,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        ticker.tick().await;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let settings = load_settings(|key| crate::operator::resolve(&state.vars, &secrets, key));
        let get = |key: &str| crate::operator::resolve(&state.vars, &secrets, key);
        let deadline = now_ms() + 8_000;
        let mut notifier = native_notifier(&state, settings.timeout_ms);
        notifier.deadline_ms = Some(deadline);
        if let Err(error) = watchdog_engine::dispatch_transport(
            &Engine {
                store: &state.store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            &Dispatch {
                destination: Destination::Marmot,
                max_critical: 1,
                max_other: 0,
                deadline_ms: deadline,
                kind: DispatchKind::Push,
                runtime_id: &runtime_id,
            },
        )
        .await
        {
            tracing::error!(%error, "push reconciliation failed");
        }
    }
}

pub async fn sync_loop(state: Arc<AppState>, stop: Arc<std::sync::atomic::AtomicBool>) {
    let settings = load_settings(|key| state.vars.get(key).cloned().unwrap_or_default());
    let mut ticker = tokio::time::interval(Duration::from_secs(
        settings.sync_interval_seconds.max(1) as u64,
    ));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let secrets = crate::operator::opened_secrets(&state.store, &state.vars);
        let get = |key: &str| crate::operator::resolve(&state.vars, &secrets, key);
        let settings = load_settings(get);
        if !watchdog_core::catalog::projects().iter().any(|project| {
            watchdog_core::settings::marmot_enabled_for(&settings, &get, &project.id)
        }) {
            continue;
        }
        if let Err(error) = marmot::sync(&state.vars).await {
            tracing::warn!(%error, "marmot sync failed");
        }
    }
}

/// `SIGHUP` re-reads the catalog file. The loop ends when the process is
/// stopping. Other systems have no hangup signal; the catalog stays as it
/// was loaded.
pub async fn reload_loop(state: Arc<AppState>, stop: Arc<std::sync::atomic::AtomicBool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(hangup) => hangup,
            Err(error) => {
                tracing::warn!(%error, "catalog reload is unavailable");
                return;
            }
        };
        loop {
            tokio::select! {
                _ = hangup.recv() => {}
                _ = stopped(&stop) => break,
            }
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let stored = match state.store.active_catalog_document() {
                Ok(document) => document,
                Err(error) => {
                    tracing::warn!(%error, "catalog head cannot be read; the running catalog stays");
                    continue;
                }
            };
            match crate::config::reload_preferred(&state.vars, stored.as_deref()) {
                Ok(true) => info!("catalog reloaded"),
                Ok(false) => info!("catalog unchanged"),
                Err(error) => {
                    tracing::warn!(%error, "catalog reload rejected; the running catalog stays")
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        stopped(&stop).await;
    }
}

/// Wakes a loop that otherwise waits on a signal, so shutdown is noticed
/// without a hangup.
async fn stopped(stop: &std::sync::atomic::AtomicBool) {
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub async fn shutdown(stop: Arc<std::sync::atomic::AtomicBool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("sigterm handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    info!("shutting down");
}
