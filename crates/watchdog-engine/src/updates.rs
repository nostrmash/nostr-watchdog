//! Hourly vendor release and advisory checks.
//!
//! One vendor failure does not stop the others. Cached feeds are kept when
//! GitHub is unavailable. An empty advisory list is not treated as "secure".

use std::time::Duration;

use regex::Regex;
use serde_json::Value;
use uuid::Uuid;
use watchdog_core::catalog::{project_by_id, telegram_chat};
use watchdog_core::clock::Clock;
use watchdog_core::domain::{
    AlertClass, AlertDraft, Destination, MonitorDefinition, Severity, VendorId,
};
use watchdog_core::format::{
    format_compact_notice, format_integrity_message, format_security_message,
    format_version_message, security_label, SecurityMessage,
};
use watchdog_core::redact::contains_credential;
use watchdog_core::security_feed::{
    assess_security, official_github_url, AdvisoryRef, SecurityStatus,
};
use watchdog_core::semver::{latest_stable, update_available, ReleaseRef};
use watchdog_core::settings::{
    bound_route_suffix, email_route_fingerprint, route_for, telegram_route_fingerprint,
    webhook_route_fingerprint, Settings, TelegramMode,
};
use watchdog_core::status::VendorView;
use watchdog_store::{CatalogFence, OperationalStore, UpstreamRow, VendorCommit, VersionRow};

use crate::cycle::Engine;
use crate::delivery::Notifier;
use crate::probes::{HttpClient, ProbeRequest, ProbeResponse};

struct Feed<T> {
    value: Option<T>,
    fresh: bool,
    error_code: Option<&'static str>,
    fetched_at: Option<i64>,
}

pub async fn run_update_cycle<S, H, N, C, G>(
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
        clock,
        ..
    } = *engine;
    if !settings.enabled {
        return Ok(());
    }
    let owner = Uuid::new_v4().to_string();
    let stamped = crate::cycle::scheduler_owner(&owner, &settings.build_id);
    // The fence is the head at the start of the cycle. A later publication
    // makes the vendor commit match zero rows instead of attributing this
    // result to the new revision.
    let catalog = store.catalog_fence().await?;
    if !store
        .acquire_lease("updates", &owner, now + 600_000, now)
        .await?
    {
        return Ok(());
    }
    let work = async {
        let _ = store
            .mark_run("updates", &stamped, Some(now), None, None, None)
            .await?;
        check_enabled_vendors(
            store,
            settings,
            get,
            http,
            clock,
            VendorCycle {
                owner: &owner,
                deadline_ms,
                catalog,
            },
        )
        .await
    }
    .await;
    let finished = clock.unix_ms();
    let error = match &work {
        Ok(error) => *error,
        Err(_) => Some("vendor_cycle_failed"),
    };
    // The lease is released only after the commit is attempted. A rejected
    // commit leaves the previous success in place and is not this revision.
    let wrote = store
        .mark_run(
            "updates",
            &stamped,
            Some(now),
            Some(finished),
            error,
            error.is_none().then_some(finished),
        )
        .await?;
    let release = store.release_lease("updates", &owner, finished).await;
    work?;
    if error.is_none() && !wrote {
        return Ok(());
    }
    release
}

struct VendorCycle<'a> {
    owner: &'a str,
    deadline_ms: i64,
    catalog: CatalogFence,
}

async fn check_enabled_vendors<S: OperationalStore, H: HttpClient, C: Clock>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    http: &H,
    clock: &C,
    cycle: VendorCycle<'_>,
) -> Result<Option<&'static str>, watchdog_store::StoreError> {
    let mut vendors = Vec::new();
    for monitor in watchdog_core::catalog::enabled_monitors(get) {
        if let Some(vendor) = monitor.version_vendor {
            let previous = store.read_vendor(&monitor.id).await?;
            vendors.push((monitor, vendor, previous));
        }
    }
    // Never-attempted vendors sort first. A short cycle leaves skipped vendors
    // at the front for the next lease owner, including after a restart.
    vendors.sort_by_key(|(_, _, previous)| previous.as_ref().and_then(|row| row.attempted_at));
    let mut failed = 0;
    let mut incomplete = 0;
    let mut rate_limited = 0;
    let mut partial = 0;
    for (monitor, vendor, previous) in vendors {
        let now = clock.unix_ms();
        if cycle.deadline_ms.saturating_sub(now) < settings.timeout_ms {
            return Ok(Some("budget_exhausted"));
        }
        if !store
            .renew_lease("updates", cycle.owner, now + 600_000, now)
            .await?
        {
            return Ok(Some("lease_lost"));
        }
        let outcome = match check_vendor(store, settings, get, http, &monitor, vendor, now).await {
            Ok(outcome) => outcome,
            Err(_) => Outcome {
                monitor_id: monitor.id.to_string(),
                vendor: vendor.as_str().to_string(),
                succeeded: false,
                releases_state: "unavailable",
                advisories_state: "unavailable",
                coverage: "unavailable",
                error_code: Some("vendor_check_failed"),
                releases_rate_limited: false,
                advisories_rate_limited: false,
                checked_at: now,
                alerts: Vec::new(),
                version: None,
                version_generation: 0,
            },
        };
        match outcome.coverage {
            "complete" => {}
            "incomplete" => incomplete += 1,
            "unavailable" => {
                if outcome.error_code == Some("rate_limited") {
                    rate_limited += 1;
                } else {
                    failed += 1;
                }
            }
            _ => {
                if outcome.error_code == Some("rate_limited") {
                    rate_limited += 1;
                } else {
                    partial += 1;
                }
            }
        }
        let paused = store.monitors_in_maintenance(now).await?;
        if paused.iter().any(|id| id == monitor.id.as_ref())
            || !crate::cycle::catalog_still_matches(get, &monitor)
        {
            // Edited, paused, or removed: keep the previous vendor row and
            // do not enqueue a reminder or a recovery for this result.
            continue;
        }
        if !record_vendor(
            store,
            settings,
            get,
            &monitor,
            previous,
            &outcome,
            cycle.catalog,
        )
        .await?
        {
            return Ok(Some("commit_conflict"));
        }
    }
    let error = if failed > 0 {
        Some("vendor_checks_failed")
    } else if rate_limited > 0 {
        Some("rate_limited")
    } else if incomplete > 0 {
        Some("coverage_incomplete")
    } else if partial > 0 {
        Some("coverage_partial")
    } else {
        None
    };
    Ok(error)
}

struct Outcome {
    monitor_id: String,
    vendor: String,
    succeeded: bool,
    releases_state: &'static str,
    advisories_state: &'static str,
    coverage: &'static str,
    error_code: Option<&'static str>,
    releases_rate_limited: bool,
    advisories_rate_limited: bool,
    checked_at: i64,
    alerts: Vec<AlertDraft>,
    version: Option<VersionRow>,
    version_generation: i64,
}

async fn check_vendor<S: OperationalStore, H: HttpClient>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    http: &H,
    monitor: &MonitorDefinition,
    vendor: VendorId,
    now: i64,
) -> Result<Outcome, watchdog_store::StoreError> {
    let (owner, repo) = vendor.github();
    let installed = store.installed_version(&monitor.id).await?;
    let token = get("GITHUB_TOKEN");
    let releases = load_feed(
        store,
        http,
        settings,
        &FeedSource {
            key: &format!("releases:{}", vendor.as_str()),
            owner,
            repo,
            query: "releases?per_page=20",
            token: &token,
        },
        now,
        parse_releases,
    )
    .await?;
    let advisories = load_feed(
        store,
        http,
        settings,
        &FeedSource {
            key: &format!("advisories:{}", vendor.as_str()),
            owner,
            repo,
            query: "security-advisories?per_page=30&state=published",
            token: &token,
        },
        now,
        parse_advisories,
    )
    .await?;
    let previous = store.read_version(&monitor.id).await?;
    let release_state = source_state(&releases);
    let advisory_state = source_state(&advisories);
    let release_fresh = feed_current(&releases, now);
    let advisory_fresh = feed_current(&advisories, now);
    let latest = if release_fresh {
        releases
            .value
            .as_deref()
            .and_then(|items| latest_stable(items, false))
    } else {
        None
    };
    let comparison = installed
        .as_deref()
        .zip(latest)
        .and_then(|(installed, latest)| update_available(installed, &latest.tag));
    let assessment = assess_security(
        vendor,
        installed.as_deref(),
        if advisory_fresh {
            advisories.value.as_deref()
        } else {
            None
        },
        if release_fresh {
            releases.value.as_deref()
        } else {
            None
        },
    );
    let mut status = assessment.status;
    let mut fingerprint = assessment.fingerprint;
    let mut summary = assessment.summary;
    let mut advisory_url = assessment.advisory_url;
    if installed.is_none() {
        status = if release_fresh || advisory_fresh {
            SecurityStatus::VersionUnavailable
        } else {
            SecurityStatus::Unknown
        };
        fingerprint = "version-unavailable".to_string();
        summary = "No installed version has been observed, so update and security coverage is incomplete. The server was not marked safe or vulnerable.".to_string();
        advisory_url = None;
    } else if status == SecurityStatus::Unknown {
        if let Some(previous) = previous.as_ref() {
            if matches!(
                previous.security_status.as_str(),
                "affected" | "review_recommended"
            ) {
                status = SecurityStatus::parse(&previous.security_status).unwrap_or(status);
                fingerprint = previous.advisory_fingerprint.clone().unwrap_or(fingerprint);
                summary = "A previously confirmed security finding was kept because a newer feed was unavailable.".to_string();
                advisory_url = previous.latest_url.clone();
            }
        }
    }
    let coverage = coverage_for(installed.is_some(), release_fresh, advisory_fresh, status);
    let mut notice = previous
        .as_ref()
        .and_then(|row| row.notice_fingerprint.clone());
    let mut alerts = Vec::new();
    if release_fresh && comparison == Some(true) {
        if let Some(latest) = latest {
            let changed = previous.as_ref().and_then(|row| row.latest.as_deref())
                != Some(latest.tag.as_str());
            if changed {
                alerts.extend(version_alerts(
                    settings,
                    get,
                    monitor,
                    installed.as_deref().unwrap_or(""),
                    &latest.tag,
                    &latest.url,
                    now,
                ));
                notice = Some(format!("update:{}", latest.tag));
            }
        }
    }
    let can_alert = status == SecurityStatus::Affected
        || ((status == SecurityStatus::ReviewRecommended
            || status == SecurityStatus::VersionUnavailable)
            && (release_fresh || advisory_fresh));
    let mut reminded = previous.as_ref().and_then(|row| row.security_reminded_at);
    let initial = can_alert
        && previous
            .as_ref()
            .and_then(|row| row.advisory_fingerprint.as_deref())
            != Some(fingerprint.as_str());
    let remind = !initial
        && status == SecurityStatus::Affected
        && previous
            .as_ref()
            .and_then(|row| row.advisory_fingerprint.as_deref())
            == Some(fingerprint.as_str())
        && settings.reminder_seconds > 0
        && reminded.is_some_and(|at| now - at >= settings.reminder_seconds * 1000);
    let finding = SecurityFinding {
        status,
        fingerprint: &fingerprint,
        installed: installed.as_deref(),
        summary: &summary,
        url: advisory_url.as_deref(),
    };
    if initial {
        reminded = Some(now);
        alerts.extend(security_alerts(
            settings,
            get,
            monitor,
            &finding,
            now,
            "",
            AlertClass::Security,
        ));
    } else if remind {
        reminded = Some(now);
        alerts.extend(security_alerts(
            settings,
            get,
            monitor,
            &finding,
            now,
            &format!("remind:{now}:"),
            AlertClass::Reminder,
        ));
    }
    if status != SecurityStatus::Affected {
        reminded = None;
    }
    let latest_kept = latest
        .map(|item| item.tag.clone())
        .or_else(|| previous.as_ref().and_then(|row| row.latest.clone()));
    let latest_url = latest
        .map(|item| item.url.clone())
        .or_else(|| previous.as_ref().and_then(|row| row.latest_url.clone()));
    let version_generation = previous.as_ref().map(|row| row.generation).unwrap_or(0);
    let version = VersionRow {
        installed: installed.clone(),
        latest: latest_kept,
        latest_url,
        security_status: status.as_str().to_string(),
        advisory_fingerprint: Some(if status == SecurityStatus::Unknown {
            previous
                .and_then(|row| row.advisory_fingerprint)
                .unwrap_or(fingerprint.clone())
        } else {
            fingerprint.clone()
        }),
        notice_fingerprint: notice,
        security_reminded_at: reminded,
        generation: version_generation,
    };
    let error_code = vendor_error(
        coverage,
        release_state,
        advisory_state,
        &releases,
        &advisories,
    );
    Ok(Outcome {
        monitor_id: monitor.id.to_string(),
        vendor: vendor.as_str().to_string(),
        succeeded: coverage == "complete",
        releases_state: release_state,
        advisories_state: advisory_state,
        coverage,
        error_code,
        releases_rate_limited: releases.error_code == Some("rate_limited"),
        advisories_rate_limited: advisories.error_code == Some("rate_limited"),
        checked_at: now,
        alerts,
        version: Some(version),
        version_generation,
    })
}

async fn record_vendor<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    previous: Option<VendorView>,
    outcome: &Outcome,
    catalog: CatalogFence,
) -> Result<bool, watchdog_store::StoreError> {
    let rate_limited = outcome.error_code == Some("rate_limited");
    let hard_failure = outcome.coverage == "unavailable" && !rate_limited;
    let consecutive = if outcome.succeeded {
        0
    } else if hard_failure {
        previous
            .as_ref()
            .map(|row| row.consecutive_failures)
            .unwrap_or(0)
            + 1
    } else {
        previous
            .as_ref()
            .map(|row| row.consecutive_failures)
            .unwrap_or(0)
    };
    let releases_failures = source_failures(
        outcome.releases_state,
        outcome.releases_rate_limited,
        previous
            .as_ref()
            .map(|row| row.releases_failures)
            .unwrap_or(0),
    );
    let advisories_failures = source_failures(
        outcome.advisories_state,
        outcome.advisories_rate_limited,
        previous
            .as_ref()
            .map(|row| row.advisories_failures)
            .unwrap_or(0),
    );
    let partial = outcome.coverage == "partial" || outcome.coverage == "policy_only";
    let mut alerts = outcome.alerts.clone();
    if hard_failure && consecutive >= 3 {
        let previous_success = previous
            .as_ref()
            .and_then(|row| row.succeeded_at)
            .unwrap_or(0);
        alerts.extend(integrity_alerts(
            settings,
            get,
            monitor,
            previous_success,
            consecutive,
            outcome,
        ));
    }
    let vendor_generation = previous.as_ref().map(|row| row.generation).unwrap_or(0);
    let committed = store
        .commit_vendor_cycle(&VendorCommit {
            monitor_id: &outcome.monitor_id,
            version_generation: outcome.version.as_ref().map(|_| outcome.version_generation),
            version: outcome.version.as_ref(),
            vendor_generation,
            vendor: &VendorView {
                monitor_id: outcome.monitor_id.clone(),
                vendor: outcome.vendor.clone(),
                attempted_at: Some(outcome.checked_at),
                succeeded_at: outcome.succeeded.then_some(outcome.checked_at),
                partial_succeeded_at: partial.then_some(outcome.checked_at),
                releases_checked_at: (outcome.releases_state == "fresh")
                    .then_some(outcome.checked_at),
                advisories_checked_at: (outcome.advisories_state == "fresh")
                    .then_some(outcome.checked_at),
                releases_stale: outcome.releases_state != "fresh",
                advisories_stale: outcome.advisories_state != "fresh",
                releases_state: outcome.releases_state.to_string(),
                advisories_state: outcome.advisories_state.to_string(),
                coverage: outcome.coverage.to_string(),
                error_code: outcome.error_code.map(str::to_string),
                consecutive_failures: consecutive,
                releases_failures,
                advisories_failures,
                generation: vendor_generation,
            },
            alerts: &alerts,
            now: outcome.checked_at,
            catalog,
        })
        .await?;
    Ok(committed.committed)
}

fn source_failures(state: &str, rate_limited: bool, previous: i64) -> i64 {
    if state == "fresh" {
        0
    } else if rate_limited {
        previous
    } else {
        previous + 1
    }
}

const FEED_FRESH_MS: i64 = 2 * 3_600_000;

fn feed_current<T>(feed: &Feed<T>, now: i64) -> bool {
    source_state(feed) == "fresh"
        && feed
            .fetched_at
            .is_some_and(|at| now.saturating_sub(at) <= FEED_FRESH_MS)
}

fn source_state<T>(feed: &Feed<T>) -> &'static str {
    if feed.fresh && feed.value.is_some() {
        "fresh"
    } else if feed.error_code == Some("rate_limited") {
        if feed.value.is_some() {
            "stale"
        } else {
            "unavailable"
        }
    } else if feed.value.is_some() {
        "cached"
    } else {
        "unavailable"
    }
}

fn coverage_for(
    installed: bool,
    release_fresh: bool,
    advisory_fresh: bool,
    status: SecurityStatus,
) -> &'static str {
    if !installed {
        return if release_fresh || advisory_fresh {
            "incomplete"
        } else {
            "unavailable"
        };
    }
    if release_fresh && advisory_fresh {
        "complete"
    } else if release_fresh || advisory_fresh {
        "partial"
    } else if status == SecurityStatus::Affected {
        "policy_only"
    } else {
        "unavailable"
    }
}

fn vendor_error<T, U>(
    coverage: &str,
    releases: &str,
    advisories: &str,
    release_feed: &Feed<T>,
    advisory_feed: &Feed<U>,
) -> Option<&'static str> {
    if coverage == "incomplete" {
        return Some("coverage_incomplete");
    }
    if coverage == "complete" {
        return None;
    }
    for code in [release_feed.error_code, advisory_feed.error_code]
        .into_iter()
        .flatten()
    {
        if matches!(
            code,
            "rate_limited" | "permission_denied" | "timeout" | "response_too_large"
        ) {
            return Some(code);
        }
    }
    if coverage == "policy_only" || coverage == "unavailable" {
        return Some(
            if releases == "unavailable" && advisories == "unavailable" {
                "feeds_unavailable"
            } else {
                "feeds_not_fresh"
            },
        );
    }
    if releases != "fresh" {
        return Some(release_feed.error_code.unwrap_or("releases_cached"));
    }
    if advisories != "fresh" {
        return Some(advisory_feed.error_code.unwrap_or("advisories_cached"));
    }
    None
}

/// One GitHub list endpoint and the cache key its result is stored under.
#[derive(Clone, Copy)]
struct FeedSource<'a> {
    key: &'a str,
    owner: &'a str,
    repo: &'a str,
    /// Path and query after `/repos/<owner>/<repo>/`.
    query: &'a str,
    /// Optional GitHub token. Empty sends the request without one.
    token: &'a str,
}

/// What the version check concluded for one monitor.
#[derive(Clone, Copy)]
struct SecurityFinding<'a> {
    status: SecurityStatus,
    /// Identifies the advisory set, so one finding alerts once.
    fingerprint: &'a str,
    installed: Option<&'a str>,
    summary: &'a str,
    url: Option<&'a str>,
}

async fn load_feed<T, S: OperationalStore, H: HttpClient>(
    store: &S,
    http: &H,
    settings: &Settings,
    source: &FeedSource<'_>,
    now: i64,
    parse: fn(&Value) -> Option<T>,
) -> Result<Feed<T>, watchdog_store::StoreError>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let FeedSource {
        key,
        owner,
        repo,
        query,
        token,
    } = *source;
    let cache = store.read_upstream(key).await?;
    if cache
        .as_ref()
        .and_then(|row| row.rate_limited_until)
        .is_some_and(|until| until > now)
    {
        return Ok(Feed {
            value: cache
                .as_ref()
                .and_then(|row| decode(row.payload_json.as_deref())),
            fresh: false,
            error_code: Some("rate_limited"),
            fetched_at: cache.as_ref().map(|row| row.fetched_at),
        });
    }
    let path = format!("/repos/{owner}/{repo}/{query}");
    let page = page_size(&path);
    let auth = auth_label(token);
    let conditional = cache.as_ref().and_then(|row| {
        row.etag
            .as_deref()
            .and_then(|stored| matching_etag(stored, auth, &page))
            .map(str::to_string)
    });
    let fetched = request_github(
        &settings.github_api,
        &path,
        token,
        conditional.as_deref(),
        settings.timeout_ms,
        http,
    )
    .await;
    match fetched.result {
        Github::NotModified => {
            let value = cache
                .as_ref()
                .and_then(|row| decode(row.payload_json.as_deref()));
            // A 304 is fresh only for the representation this request conditioned on.
            let fresh = value.is_some() && conditional.is_some();
            if fresh {
                store
                    .write_upstream(
                        key,
                        &UpstreamRow {
                            etag: cache.as_ref().and_then(|row| row.etag.clone()),
                            payload_json: cache.as_ref().and_then(|row| row.payload_json.clone()),
                            fetched_at: now,
                            rate_limited_until: None,
                        },
                    )
                    .await?;
            }
            Ok(Feed {
                value,
                fresh,
                error_code: if fresh { None } else { Some("unavailable") },
                fetched_at: if fresh {
                    Some(now)
                } else {
                    cache.as_ref().map(|row| row.fetched_at)
                },
            })
        }
        Github::RateLimited(hold) => {
            let existing = cache.as_ref().and_then(|row| row.rate_limited_until);
            let retry_at = match hold {
                RateHold::Absolute(Some(at)) if at > now => Some(at),
                RateHold::After(seconds) if seconds >= 0 => {
                    Some(now.saturating_add(seconds.saturating_mul(1_000)))
                }
                _ => existing.filter(|until| *until > now),
            };
            store
                .write_upstream(
                    key,
                    &UpstreamRow {
                        etag: cache.as_ref().and_then(|row| row.etag.clone()),
                        payload_json: cache.as_ref().and_then(|row| row.payload_json.clone()),
                        fetched_at: cache.as_ref().map(|row| row.fetched_at).unwrap_or(now),
                        rate_limited_until: retry_at,
                    },
                )
                .await?;
            Ok(Feed {
                value: cache
                    .as_ref()
                    .and_then(|row| decode(row.payload_json.as_deref())),
                fresh: false,
                error_code: Some("rate_limited"),
                fetched_at: cache.as_ref().map(|row| row.fetched_at),
            })
        }
        Github::PermissionDenied => Ok(kept_cache(&cache, "permission_denied")),
        Github::TooLarge => Ok(kept_cache(&cache, "response_too_large")),
        Github::Timeout => Ok(kept_cache(&cache, "timeout")),
        Github::Unavailable => Ok(kept_cache(&cache, "unavailable")),
        Github::Ok { etag, body } => {
            let Some(parsed) = parse(&body) else {
                return Ok(Feed {
                    value: cache
                        .as_ref()
                        .and_then(|row| decode(row.payload_json.as_deref())),
                    fresh: false,
                    error_code: Some("unavailable"),
                    fetched_at: cache.as_ref().map(|row| row.fetched_at),
                });
            };
            let payload_json = serde_json::to_string(&parsed).ok();
            // A parsed tag or advisory id can still carry a credential. Keep
            // the previous cache instead of writing that document.
            if payload_json.as_deref().is_some_and(contains_credential) {
                return Ok(kept_cache(&cache, "unavailable"));
            }
            let etag = etag
                .filter(|value| !contains_credential(value) && !value.contains(['\t', '\n']))
                .map(|raw| bind_etag(fetched.auth, &fetched.page, &raw));
            // A rejected token may still leave the public document in the cache.
            // That document is not credential health and is not complete coverage.
            // A smaller page is a truncated sample, not the full release list.
            let fresh = !fetched.credential_rejected && !fetched.truncated;
            let error_code = if fetched.credential_rejected {
                Some("permission_denied")
            } else if fetched.truncated {
                Some("page_truncated")
            } else {
                None
            };
            store
                .write_upstream(
                    key,
                    &UpstreamRow {
                        etag,
                        payload_json,
                        fetched_at: now,
                        rate_limited_until: None,
                    },
                )
                .await?;
            Ok(Feed {
                value: Some(parsed),
                fresh,
                error_code,
                fetched_at: Some(now),
            })
        }
    }
}

fn kept_cache<T: serde::de::DeserializeOwned>(
    cache: &Option<UpstreamRow>,
    error_code: &'static str,
) -> Feed<T> {
    Feed {
        value: cache
            .as_ref()
            .and_then(|row| decode(row.payload_json.as_deref())),
        fresh: false,
        error_code: Some(error_code),
        fetched_at: cache.as_ref().map(|row| row.fetched_at),
    }
}

enum Github {
    Ok { etag: Option<String>, body: Value },
    NotModified,
    RateLimited(RateHold),
    PermissionDenied,
    TooLarge,
    Timeout,
    Unavailable,
}

fn smaller_page(path: &str) -> Option<String> {
    for (from, to) in [("per_page=20", "per_page=5"), ("per_page=5", "per_page=1")] {
        if path.contains(from) {
            return Some(path.replace(from, to));
        }
    }
    None
}

struct GithubFetch {
    result: Github,
    /// The configured token was rejected. Public data may still be in `result`.
    credential_rejected: bool,
    /// The body came from a smaller page and is not complete coverage.
    truncated: bool,
    /// Auth context of the representation in `result`: `token` or `anon`.
    auth: &'static str,
    page: String,
}

fn page_size(path: &str) -> String {
    path.split('?')
        .nth(1)
        .and_then(|query| {
            query
                .split('&')
                .find_map(|part| part.strip_prefix("per_page="))
        })
        .unwrap_or("0")
        .to_string()
}

fn auth_label(token: &str) -> &'static str {
    if token.is_empty() {
        "anon"
    } else {
        "token"
    }
}

fn bind_etag(auth: &str, page: &str, raw: &str) -> String {
    format!("b1\t{auth}\t{page}\t{raw}")
}

fn matching_etag<'a>(stored: &'a str, auth: &str, page: &str) -> Option<&'a str> {
    let mut parts = stored.splitn(4, '\t');
    if parts.next()? != "b1" {
        return None;
    }
    if parts.next()? != auth {
        return None;
    }
    if parts.next()? != page {
        return None;
    }
    let raw = parts.next()?;
    if raw.is_empty() {
        None
    } else {
        Some(raw)
    }
}

async fn request_github<H: HttpClient>(
    api_base: &str,
    path: &str,
    token: &str,
    etag: Option<&str>,
    timeout_ms: i64,
    http: &H,
) -> GithubFetch {
    let mut path = path.to_string();
    let mut result = request_github_once(api_base, &path, token, etag, timeout_ms, http).await;
    // A rate limit is not retried anonymously or with a smaller page.
    if matches!(result, Github::RateLimited(_)) {
        return GithubFetch {
            result,
            credential_rejected: false,
            truncated: false,
            auth: auth_label(token),
            page: page_size(&path),
        };
    }
    let mut credential_rejected = false;
    let mut auth = auth_label(token);
    if matches!(result, Github::PermissionDenied) && !token.is_empty() {
        credential_rejected = true;
        auth = "anon";
        // The public list is a different representation. Do not send the
        // authenticated etag, and do not treat the public success as the token.
        result = request_github_once(api_base, &path, "", None, timeout_ms, http).await;
        if matches!(result, Github::RateLimited(_)) {
            return GithubFetch {
                result,
                credential_rejected,
                truncated: false,
                auth,
                page: page_size(&path),
            };
        }
    }
    let mut truncated = false;
    while matches!(result, Github::TooLarge) {
        let Some(next) = smaller_page(&path) else {
            break;
        };
        path = next;
        truncated = true;
        let caller = if credential_rejected { "" } else { token };
        result = request_github_once(api_base, &path, caller, None, timeout_ms, http).await;
        if matches!(result, Github::RateLimited(_)) {
            break;
        }
        if matches!(result, Github::PermissionDenied) && !token.is_empty() && !credential_rejected {
            credential_rejected = true;
            auth = "anon";
            result = request_github_once(api_base, &path, "", None, timeout_ms, http).await;
        }
    }
    GithubFetch {
        result,
        credential_rejected,
        truncated,
        auth,
        page: page_size(&path),
    }
}

async fn request_github_once<H: HttpClient>(
    api_base: &str,
    path: &str,
    token: &str,
    etag: Option<&str>,
    timeout_ms: i64,
    http: &H,
) -> Github {
    let base = if api_base.ends_with('/') {
        api_base.to_string()
    } else {
        format!("{api_base}/")
    };
    let Ok(url) = url::Url::parse(&base).and_then(|base| base.join(path.trim_start_matches('/')))
    else {
        return Github::Unavailable;
    };
    let host = url.host_str().unwrap_or("");
    if url.scheme() != "https" || (host != "api.github.com" && !host.ends_with(".github.com")) {
        return Github::Unavailable;
    }
    let mut headers = std::collections::HashMap::from([
        (
            "accept".to_string(),
            "application/vnd.github+json".to_string(),
        ),
        ("user-agent".to_string(), "nostr-watchdog".to_string()),
        ("x-github-api-version".to_string(), "2022-11-28".to_string()),
    ]);
    if let Some(etag) = etag {
        headers.insert("if-none-match".to_string(), etag.to_string());
    }
    if !token.is_empty() {
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
    }
    let response = match http
        .send(ProbeRequest {
            method: "GET",
            url: url.to_string(),
            headers,
            timeout: Duration::from_millis(timeout_ms as u64),
            max_bytes: 262_144,
            allow_private: false,
        })
        .await
    {
        Ok(response) => response,
        Err(error) => return transport_class(&error),
    };
    let class = classify_github(response);
    // A 304 without a matching cached representation is not fresh coverage.
    if matches!(class, Github::NotModified) && etag.is_none() {
        return Github::Unavailable;
    }
    class
}

fn transport_class(error: &str) -> Github {
    let lower = error.to_ascii_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline") {
        Github::Timeout
    } else {
        Github::Unavailable
    }
}

/// When a rate-limit reply says the caller may try again.
///
/// `x-ratelimit-reset` is a Unix second and wins when both headers are
/// present. `retry-after` is a number of seconds from the check.
enum RateHold {
    Absolute(Option<i64>),
    After(i64),
}

fn rate_hold(response: &ProbeResponse) -> RateHold {
    if let Some(reset) = response
        .headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.parse::<i64>().ok())
    {
        return RateHold::Absolute(Some(reset.saturating_mul(1_000)));
    }
    if let Some(after) = response
        .headers
        .get("retry-after")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|seconds| *seconds >= 0)
    {
        return RateHold::After(after);
    }
    RateHold::Absolute(None)
}

fn github_limited(response: &ProbeResponse) -> bool {
    response.status == 429
        || (response.status == 403
            && (response.headers.contains_key("retry-after")
                || response
                    .headers
                    .get("x-ratelimit-remaining")
                    .is_some_and(|value| value.trim() == "0")))
}

fn classify_github(response: ProbeResponse) -> Github {
    if response.too_large {
        return Github::TooLarge;
    }
    if response.status == 304 {
        return Github::NotModified;
    }
    if (300..400).contains(&response.status) {
        return Github::Unavailable;
    }
    if github_limited(&response) {
        return Github::RateLimited(rate_hold(&response));
    }
    if response.status == 401 || response.status == 403 {
        return Github::PermissionDenied;
    }
    if !(200..300).contains(&response.status) {
        return Github::Unavailable;
    }
    match serde_json::from_slice::<Value>(&response.body) {
        Ok(body) => Github::Ok {
            etag: response.headers.get("etag").cloned(),
            body,
        },
        Err(_) => Github::Unavailable,
    }
}

fn parse_releases(body: &Value) -> Option<Vec<ReleaseRef>> {
    let items = body.as_array()?;
    let mut releases = Vec::new();
    for item in items {
        let tag = item.get("tag_name")?.as_str()?;
        let Some(url) = official_github_url(item.get("html_url")?.as_str()?) else {
            // An untrusted link must not suppress other valid release notices.
            continue;
        };
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        let text = item.get("body").and_then(Value::as_str).unwrap_or("");
        releases.push(ReleaseRef {
            tag: tag.to_string(),
            url,
            prerelease: item
                .get("prerelease")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            draft: item.get("draft").and_then(Value::as_bool).unwrap_or(false),
            security_related: security_hint(&format!(
                "{name}\n{}",
                text.chars().take(8_000).collect::<String>()
            )),
        });
    }
    if !items.is_empty() && releases.is_empty() {
        return None;
    }
    Some(releases)
}

fn parse_advisories(body: &Value) -> Option<Vec<AdvisoryRef>> {
    let items = body.as_array()?;
    let mut advisories = Vec::new();
    for item in items {
        let id = item.get("ghsa_id")?.as_str()?;
        if item
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|state| state != "published")
        {
            continue;
        }
        let url = official_github_url(item.get("html_url").and_then(Value::as_str).unwrap_or(""))?;
        let mut ranges = Vec::new();
        if let Some(vulnerabilities) = item.get("vulnerabilities").and_then(Value::as_array) {
            for vulnerability in vulnerabilities {
                if let Some(range) = vulnerability
                    .get("vulnerable_version_range")
                    .and_then(Value::as_str)
                {
                    if !range.trim().is_empty() {
                        ranges.push(range.trim().to_string());
                    }
                }
            }
        }
        advisories.push(AdvisoryRef {
            id: id.to_string(),
            url,
            severity: item
                .get("severity")
                .and_then(Value::as_str)
                .map(str::to_string),
            ranges,
        });
    }
    Some(advisories)
}

fn security_hint(text: &str) -> bool {
    Regex::new(r"(?i)\b(security|vulnerabilit(?:y|ies)|cve-\d{4}-\d+|ghsa-[0-9a-z-]+|advisory)\b")
        .is_ok_and(|pattern| pattern.is_match(text))
}

fn decode<T: serde::de::DeserializeOwned>(payload: Option<&str>) -> Option<T> {
    serde_json::from_str(payload?).ok()
}

fn version_alerts(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    installed: &str,
    latest: &str,
    url: &str,
    now: i64,
) -> Vec<AlertDraft> {
    let project = project_by_id(&monitor.project_id)
        .map(|item| item.display_name.to_string())
        .unwrap_or_else(|| monitor.project_id.to_string());
    routed_drafts(
        settings,
        get,
        monitor,
        Severity::Info,
        AlertClass::Update,
        &format!("update:{}:{latest}", monitor.id),
        |destination, id| {
            if destination == Destination::Telegram {
                format_compact_notice("ℹ️ Update available", &monitor.display_name, &project, id)
            } else {
                format_version_message(
                    &project,
                    &monitor.display_name,
                    installed,
                    latest,
                    url,
                    now,
                    id,
                )
            }
        },
    )
}

fn integrity_alerts(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    previous_success: i64,
    consecutive: i64,
    outcome: &Outcome,
) -> Vec<AlertDraft> {
    let project = project_by_id(&monitor.project_id)
        .map(|item| item.display_name.to_string())
        .unwrap_or_else(|| monitor.project_id.to_string());
    let code = outcome.error_code.unwrap_or("unavailable");
    routed_drafts(
        settings,
        get,
        monitor,
        Severity::Warning,
        AlertClass::Integrity,
        &format!("integrity:{}:vendor:{previous_success}", monitor.id),
        |destination, id| {
            if destination == Destination::Telegram {
                format_compact_notice(
                    "⚠️ Advisory checks failing",
                    &monitor.display_name,
                    &project,
                    id,
                )
            } else {
                format_integrity_message(
                    &project,
                    &monitor.display_name,
                    consecutive,
                    code,
                    outcome.checked_at,
                    id,
                )
            }
        },
    )
}

fn routed_drafts(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    severity: Severity,
    class: AlertClass,
    logical_key: &str,
    text_for: impl Fn(Destination, &str) -> String,
) -> Vec<AlertDraft> {
    let route = route_for(settings, get, &monitor.project_id, severity);
    let mut drafts = Vec::new();
    if route.nip17 {
        crate::nip17::append_nostr_alerts(get, &monitor.project_id, |tail| {
            let id = format!("alt_{}", Uuid::new_v4());
            drafts.push(AlertDraft {
                id: id.clone(),
                alert_class: class,
                incident_id: None,
                monitor_id: monitor.id.to_string(),
                project_id: monitor.project_id.to_string(),
                dedupe_key: format!("{logical_key}:{tail}"),
                destination: Destination::Nostr,
                severity,
                text: text_for(Destination::Nostr, &id),
            });
        });
    }
    let mut push = |destination: Destination, suffix: String| {
        let id = format!("alt_{}", Uuid::new_v4());
        drafts.push(AlertDraft {
            id: id.clone(),
            alert_class: class,
            incident_id: None,
            monitor_id: monitor.id.to_string(),
            project_id: monitor.project_id.to_string(),
            dedupe_key: format!("{logical_key}:{suffix}"),
            destination,
            severity,
            text: text_for(destination, &id),
        });
    };
    if route.marmot {
        push(Destination::Marmot, "marmot".to_string());
    }
    if route.telegram
        && settings.telegram_mode == TelegramMode::Dual
        && telegram_chat(&get("TELEGRAM_CHAT_IDS"), &monitor.project_id).is_some()
    {
        if let Some(suffix) = bound_route_suffix(
            "telegram",
            telegram_route_fingerprint(&get("TELEGRAM_CHAT_IDS"), &monitor.project_id).as_deref(),
        ) {
            push(Destination::Telegram, suffix);
        }
    }
    if crate::email::email_wanted(settings, get, &monitor.project_id, severity) {
        if let Some(suffix) = bound_route_suffix(
            "email",
            email_route_fingerprint(
                &get("EMAIL_RECIPIENTS"),
                &get("EMAIL_SUBMIT_URL"),
                &monitor.project_id,
                settings.private_network,
            )
            .as_deref(),
        ) {
            push(Destination::Email, suffix);
        }
    }
    if crate::webhook::webhook_wanted(settings, get, &monitor.project_id, severity) {
        if let Some(suffix) = bound_route_suffix(
            "webhook",
            webhook_route_fingerprint(&get("WEBHOOKS"), &monitor.project_id).as_deref(),
        ) {
            push(Destination::Webhook, suffix);
        }
    }
    drafts
}

fn security_alerts(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    monitor: &MonitorDefinition,
    finding: &SecurityFinding<'_>,
    now: i64,
    suffix: &str,
    class: AlertClass,
) -> Vec<AlertDraft> {
    let SecurityFinding {
        status,
        fingerprint,
        installed,
        summary,
        url,
    } = *finding;
    let project = project_by_id(&monitor.project_id)
        .map(|item| item.display_name.to_string())
        .unwrap_or_else(|| monitor.project_id.to_string());
    let severity = if status == SecurityStatus::Affected {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let reminder = class == AlertClass::Reminder;
    let label = security_label(status, reminder);
    let route = route_for(settings, get, &monitor.project_id, severity);
    let mut drafts = Vec::new();
    if route.nip17 {
        crate::nip17::append_nostr_alerts(get, &monitor.project_id, |tail| {
            let id = format!("alt_{}", Uuid::new_v4());
            let text = format_security_message(&SecurityMessage {
                project_name: &project,
                display_name: &monitor.display_name,
                status,
                installed,
                summary,
                url,
                occurred_at: now,
                reminder,
                alert_id: &id,
            });
            drafts.push(AlertDraft {
                id,
                alert_class: class,
                incident_id: None,
                monitor_id: monitor.id.to_string(),
                project_id: monitor.project_id.to_string(),
                dedupe_key: format!("security:{}:{fingerprint}:{suffix}{tail}", monitor.id),
                destination: Destination::Nostr,
                severity,
                text,
            });
        });
    }
    let mut push = |destination: Destination| {
        let id = format!("alt_{}", Uuid::new_v4());
        let text = if destination == Destination::Telegram {
            format_compact_notice(label, &monitor.display_name, &project, &id)
        } else {
            format_security_message(&SecurityMessage {
                project_name: &project,
                display_name: &monitor.display_name,
                status,
                installed,
                summary,
                url,
                occurred_at: now,
                reminder,
                alert_id: &id,
            })
        };
        drafts.push(AlertDraft {
            id,
            alert_class: class,
            incident_id: None,
            monitor_id: monitor.id.to_string(),
            project_id: monitor.project_id.to_string(),
            dedupe_key: format!(
                "security:{}:{fingerprint}:{suffix}{}",
                monitor.id,
                destination.as_str()
            ),
            destination,
            severity,
            text,
        });
    };
    if route.marmot {
        push(Destination::Marmot);
    }
    if route.telegram
        && settings.telegram_mode == TelegramMode::Dual
        && telegram_chat(&get("TELEGRAM_CHAT_IDS"), &monitor.project_id).is_some()
    {
        push(Destination::Telegram);
    }
    if crate::email::email_wanted(settings, get, &monitor.project_id, severity) {
        push(Destination::Email);
    }
    if crate::webhook::webhook_wanted(settings, get, &monitor.project_id, severity) {
        push(Destination::Webhook);
    }
    drafts
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    #[test]
    fn github_replies_keep_their_status_class() {
        let reply = |status, headers: &[(&str, &str)], body: &str| ProbeResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
            too_large: false,
        };
        assert!(matches!(
            classify_github(reply(200, &[], "[]")),
            Github::Ok { .. }
        ));
        assert!(matches!(
            classify_github(reply(304, &[], "")),
            Github::NotModified
        ));
        assert!(matches!(
            classify_github(reply(401, &[], "Bearer secret-token")),
            Github::PermissionDenied
        ));
        assert!(matches!(
            classify_github(reply(
                403,
                &[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "100"),],
                "slow",
            )),
            Github::RateLimited(RateHold::Absolute(Some(100_000)))
        ));
        assert!(matches!(
            classify_github(reply(403, &[], "forbidden")),
            Github::PermissionDenied
        ));
        assert!(matches!(
            classify_github(reply(429, &[("retry-after", "30")], "")),
            Github::RateLimited(RateHold::After(30))
        ));
        assert!(matches!(
            transport_class("deadline exceeded"),
            Github::Timeout
        ));
        let stale = Feed::<Value> {
            value: Some(Value::Array(Vec::new())),
            fresh: false,
            error_code: Some("rate_limited"),
            fetched_at: Some(1),
        };
        assert_ne!(source_state(&stale), "fresh");
        assert_eq!(
            coverage_for(true, false, false, SecurityStatus::Unknown),
            "unavailable"
        );
        let mut huge = reply(200, &[], "[]");
        huge.too_large = true;
        assert!(matches!(classify_github(huge), Github::TooLarge));
        assert_eq!(
            smaller_page("/repos/getAlby/hub/releases?per_page=20").as_deref(),
            Some("/repos/getAlby/hub/releases?per_page=5")
        );
    }

    struct FallbackHttp {
        calls: std::cell::RefCell<Vec<(String, bool)>>,
    }

    impl HttpClient for FallbackHttp {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            let authed = request.headers.contains_key("authorization");
            self.calls.borrow_mut().push((request.url.clone(), authed));
            if request.url.contains("per_page=20") {
                return Ok(ProbeResponse {
                    status: 200,
                    headers: std::collections::HashMap::new(),
                    body: Vec::new(),
                    too_large: true,
                });
            }
            if authed {
                return Ok(ProbeResponse {
                    status: 401,
                    headers: std::collections::HashMap::new(),
                    body: b"token-must-not-be-stored".to_vec(),
                    too_large: false,
                });
            }
            Ok(ProbeResponse {
                status: 200,
                headers: std::collections::HashMap::new(),
                body: b"[]".to_vec(),
                too_large: false,
            })
        }
    }

    #[tokio::test]
    async fn a_rejected_token_and_an_oversized_list_fall_back_to_a_public_page() {
        let http = FallbackHttp {
            calls: std::cell::RefCell::new(Vec::new()),
        };
        let result = request_github(
            "https://api.github.com",
            "/repos/getAlby/hub/releases?per_page=20",
            "super-secret-token",
            None,
            1_000,
            &http,
        )
        .await;
        assert!(
            result.credential_rejected,
            "anonymous success must not clear a rejected token"
        );
        assert!(result.truncated, "a smaller page is not complete coverage");
        assert!(matches!(result.result, Github::Ok { .. }));
        assert_eq!(result.auth, "anon");
        let calls = http.calls.borrow().clone();
        assert!(calls
            .iter()
            .any(|(url, authed)| url.contains("per_page=5") && !authed));
        let text = format!("{calls:?}");
        assert!(!text.contains("super-secret-token"));
    }

    use watchdog_core::settings::load_settings;
    use watchdog_store::{
        CatalogFence, CheckCommit, ClaimKind, OutboxClaim, OutboxRow, SqliteStore, UpstreamRow,
    };

    use super::*;
    use crate::delivery::DeliveryOutcome;
    use crate::probes::{HttpClient, ProbeRequest, ProbeResponse};

    struct Scripted;

    impl HttpClient for Scripted {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            let body = if request.url.contains("security-advisories") {
                b"[]".to_vec()
            } else if request.url.contains("releases") {
                br#"[{"tag_name":"v2.4.2","html_url":"https://github.com/btcpayserver/btcpayserver/releases/tag/v2.4.2","prerelease":false,"draft":false,"name":"2.4.2","body":""}]"#.to_vec()
            } else {
                return Err("unexpected url".to_string());
            };
            Ok(ProbeResponse {
                status: 200,
                headers: HashMap::new(),
                body,
                too_large: false,
            })
        }
    }

    struct Silent;

    fn pending() -> DeliveryOutcome {
        DeliveryOutcome {
            accepted: false,
            terminal: false,
            hold_attempt: false,
            error: Some("delivery_deferred".to_string()),
            accepted_relays: Vec::new(),
            failed_relays: Vec::new(),
            message_phase: None,
            push_phase: None,
            message_event_id: None,
            push_envelope: None,
            operation: None,
        }
    }

    impl Notifier for Silent {
        async fn deliver_nostr(&self, _row: &OutboxRow, _claim: &str) -> DeliveryOutcome {
            pending()
        }
        async fn deliver_telegram(&self, _row: &OutboxRow) -> DeliveryOutcome {
            pending()
        }
        async fn deliver_marmot(&self, _row: &OutboxRow, _claim: &str) -> DeliveryOutcome {
            pending()
        }
    }

    #[tokio::test]
    async fn partial_feeds_retain_confirmed_findings_and_respect_rate_limit_and_etag() {
        use std::cell::RefCell;
        use watchdog_core::{check_result, MonitorMemory, MonitorStatus};

        struct FeedResponses {
            release: u16,
            advisory: u16,
            requests: RefCell<Vec<ProbeRequest>>,
        }
        impl HttpClient for FeedResponses {
            async fn send(&self, req: ProbeRequest) -> Result<ProbeResponse, String> {
                let (status, body) = if req.url.contains("security-advisories") {
                    (
                        self.advisory,
                        r#"[{"ghsa_id":"GHSA-fixture","html_url":"https://github.com/advisories/GHSA-fixture","vulnerabilities":[{"vulnerable_version_range":"< 2.0.0"}]}]"#,
                    )
                } else {
                    (
                        self.release,
                        r#"[{"tag_name":"v3.0.0","html_url":"https://invalid.example/release"},{"tag_name":"v2.0.0","html_url":"https://github.com/getAlby/hub/releases/tag/v2.0.0"}]"#,
                    )
                };
                self.requests.borrow_mut().push(req);
                Ok(ProbeResponse {
                    status,
                    body: body.as_bytes().to_vec(),
                    too_large: false,
                    headers: HashMap::from([
                        ("etag".into(), "fixture-tag".into()),
                        ("x-ratelimit-reset".into(), "100".into()),
                    ]),
                })
            }
        }
        let store = SqliteStore::memory().unwrap();
        let monitor = watchdog_core::catalog::monitor_by_id("sfs-alby-hub").unwrap();
        let installed = check_result(
            MonitorStatus::Healthy,
            None,
            "ready",
            None,
            Some("1.2.0".into()),
        );
        store
            .commit_check(&CheckCommit {
                monitor_id: &monitor.id,
                project_id: &monitor.project_id,
                previous_generation: 0,
                memory: &MonitorMemory {
                    observed_version: installed.observed_version.clone(),
                    ..MonitorMemory::empty()
                },
                check: &installed,
                now: 1,
                notices: &[],
                alerts: &[],
                record_history: false,
                catalog: CatalogFence::NONE,
            })
            .unwrap();
        let get = |key: &str| {
            if key == "CRITICAL_REMINDER_SECONDS" {
                "10".into()
            } else {
                String::new()
            }
        };
        let settings = load_settings(get);
        // Release and advisory coverage can recover independently. Only a fresh
        // source may open a new finding; an existing finding survives feed loss.
        for (now, release, advisory, expected_calls, coverage, security) in [
            (1000, 200, 429, 2, "partial", "unknown"),
            (2000, 304, 200, 1, "partial", "unknown"),
            (101000, 503, 200, 2, "partial", "affected"),
            (102000, 503, 503, 2, "policy_only", "affected"),
            (103000, 304, 304, 2, "complete", "affected"),
            (111000, 304, 304, 2, "complete", "affected"),
            (112000, 304, 304, 2, "complete", "affected"),
        ] {
            let http = FeedResponses {
                release,
                advisory,
                requests: RefCell::default(),
            };
            let outcome = check_vendor(
                &store,
                &settings,
                &get,
                &http,
                &monitor,
                VendorId::AlbyHub,
                now,
            )
            .await
            .unwrap();
            let requests = http.requests.into_inner();
            assert_eq!(requests.len(), expected_calls);
            if release == 304 {
                assert_eq!(requests[0].headers["if-none-match"], "fixture-tag");
            }
            assert_eq!(outcome.coverage, coverage, "at {now}");
            let version = outcome.version.as_ref().unwrap();
            assert_eq!(version.security_status, security, "at {now}");
            assert_eq!(version.latest.as_deref(), Some("v2.0.0"));
            assert_eq!(
                outcome
                    .alerts
                    .iter()
                    .filter(|a| a.alert_class == AlertClass::Security)
                    .count(),
                usize::from(now == 101000)
            );
            assert_eq!(
                outcome
                    .alerts
                    .iter()
                    .filter(|a| a.alert_class == AlertClass::Update)
                    .count(),
                usize::from(now == 1000)
            );
            assert_eq!(
                outcome
                    .alerts
                    .iter()
                    .filter(|a| a.alert_class == AlertClass::Reminder)
                    .count(),
                usize::from(now == 111000)
            );
            let previous = store.read_vendor(&monitor.id).unwrap();
            assert!(record_vendor(
                &store,
                &settings,
                &get,
                &monitor,
                previous,
                &outcome,
                CatalogFence::NONE,
            )
            .await
            .unwrap());
        }
    }

    struct TimedFeeds<'a>(&'a watchdog_core::clock::ManualClock);

    impl HttpClient for TimedFeeds<'_> {
        async fn send(&self, req: ProbeRequest) -> Result<ProbeResponse, String> {
            self.0.advance(500);
            Scripted.send(req).await
        }
    }

    #[tokio::test]
    async fn interrupted_vendor_cycles_preserve_success_and_prioritize_skipped_vendors() {
        let store = SqliteStore::memory().unwrap();
        let get = |key: &str| match key {
            "ENABLE_SFS_ALBY" | "ENABLE_SFS_BTCPAY" => "true".into(),
            "CHECK_TIMEOUT_MS" => "1000".into(),
            _ => String::new(),
        };
        let settings = load_settings(get);
        store
            .mark_run("updates", "previous", Some(1), Some(2), None, Some(2))
            .unwrap();
        // Expired budget, expired lease, and two cycles with only time for one vendor each.
        for (start, clock_at, budget, expected_error, alby, btcpay) in [
            (1000, 1000, 100, "budget_exhausted", None, None),
            (2000, 602001, 1500, "lease_lost", None, None),
            (700000, 700000, 1500, "budget_exhausted", Some(700000), None),
            (
                800000,
                800000,
                1500,
                "budget_exhausted",
                Some(700000),
                Some(800000),
            ),
        ] {
            let clock = watchdog_core::clock::ManualClock::new(clock_at);
            run_update_cycle(
                &Engine {
                    store: &store,
                    settings: &settings,
                    get: &get,
                    notifier: &Silent,
                    clock: &clock,
                },
                &TimedFeeds(&clock),
                start,
                clock_at + budget,
            )
            .await
            .unwrap();
            let snapshot = store.snapshot().unwrap();
            let run = snapshot
                .runs
                .iter()
                .find(|row| row.name == "updates")
                .unwrap();
            assert_eq!(run.error.as_deref(), Some(expected_error));
            assert_eq!(run.success_at, Some(2));
            assert_eq!(
                store
                    .read_vendor("sfs-alby-hub")
                    .unwrap()
                    .and_then(|row| row.attempted_at),
                alby
            );
            assert_eq!(
                store
                    .read_vendor("sfs-btcpay")
                    .unwrap()
                    .and_then(|row| row.attempted_at),
                btcpay
            );
        }
    }

    #[tokio::test]
    async fn missing_installed_version_is_not_reported_as_secure() {
        let store = SqliteStore::memory().unwrap();
        let get = |key: &str| match key {
            "ENABLE_SFS_BTCPAY" => "true".to_string(),
            "WATCHDOG_ENABLED" => "true".to_string(),
            _ => String::new(),
        };
        let settings = load_settings(get);
        run_update_cycle(
            &Engine {
                store: &store,
                settings: &settings,
                get: &get,
                notifier: &Silent,
                clock: &watchdog_core::clock::ManualClock::new(1_000),
            },
            &Scripted,
            1_000,
            1_000 + 600_000,
        )
        .await
        .unwrap();
        let version = store.read_version("sfs-btcpay").unwrap().unwrap();
        assert_eq!(version.security_status, "version_unavailable");
        assert_eq!(version.latest.as_deref(), Some("v2.4.2"));
        let vendor = store.read_vendor("sfs-btcpay").unwrap().unwrap();
        assert_eq!(vendor.coverage, "incomplete");
        assert_ne!(vendor.error_code.as_deref(), Some("secure"));
    }

    const VENDOR_TOKEN: &str = "ghp_WatchdogVendorTokenMustNotLeak";
    const VENDOR_NSEC: &str =
        "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    #[derive(Clone, Copy)]
    enum FeedMode {
        Deny,
        Publish,
        Poison,
    }

    struct SecretFeeds {
        mode: std::cell::Cell<FeedMode>,
        requests: std::cell::RefCell<Vec<ProbeRequest>>,
    }

    impl HttpClient for SecretFeeds {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            self.requests.borrow_mut().push(request.clone());
            let secret = format!("Authorization: Bearer {VENDOR_TOKEN} {VENDOR_NSEC}");
            if request.url.contains("security-advisories") {
                return match self.mode.get() {
                    FeedMode::Publish => Ok(ProbeResponse {
                        status: 200,
                        headers: HashMap::from([("etag".into(), r#"W/"advisories""#.into())]),
                        body: b"[]".to_vec(),
                        too_large: false,
                    }),
                    FeedMode::Deny | FeedMode::Poison => {
                        Err(format!("dial failed {secret} token={VENDOR_TOKEN}"))
                    }
                };
            }
            let (status, etag, body) = match self.mode.get() {
                FeedMode::Deny => (401, format!("Bearer {VENDOR_TOKEN}"), secret),
                FeedMode::Publish => (
                    200,
                    format!("Bearer {VENDOR_TOKEN}"),
                    format!(
                        r#"[{{"tag_name":"v9.9.9","html_url":"https://github.com/getAlby/hub/releases/tag/v9.9.9","prerelease":false,"draft":false,"name":"{secret}","body":"token={VENDOR_TOKEN}"}}]"#
                    ),
                ),
                FeedMode::Poison => (
                    200,
                    format!("Bearer {VENDOR_TOKEN}"),
                    format!(
                        r#"[{{"tag_name":"{VENDOR_NSEC}","html_url":"https://github.com/getAlby/hub/releases/tag/v9.9.9","prerelease":false,"draft":false,"name":"notes","body":""}}]"#
                    ),
                ),
            };
            Ok(ProbeResponse {
                status,
                headers: HashMap::from([("etag".into(), etag)]),
                body: body.into_bytes(),
                too_large: false,
            })
        }
    }

    fn persisted(store: &SqliteStore, monitor_id: &str) -> String {
        let mut parts = Vec::new();
        for key in ["releases:getAlby/hub", "advisories:getAlby/hub"] {
            if let Some(row) = store.read_upstream(key).unwrap() {
                parts.push(format!(
                    "{key} etag={:?} payload={:?}",
                    row.etag, row.payload_json
                ));
            }
        }
        if let Some(row) = store.read_vendor(monitor_id).unwrap() {
            parts.push(format!("vendor {:?}", row.error_code));
        }
        if let Some(row) = store.read_version(monitor_id).unwrap() {
            parts.push(format!(
                "version {:?} {:?} {:?}",
                row.latest, row.advisory_fingerprint, row.notice_fingerprint
            ));
        }
        parts.join("\n")
    }

    #[tokio::test]
    async fn a_vendor_failure_does_not_store_a_token_nsec_or_authorization_header() {
        use watchdog_core::{check_result, MonitorMemory, MonitorStatus};

        let store = SqliteStore::memory().unwrap();
        let monitor = watchdog_core::catalog::monitor_by_id("sfs-alby-hub").unwrap();
        let installed = check_result(
            MonitorStatus::Healthy,
            None,
            "ready",
            None,
            Some("1.2.0".into()),
        );
        store
            .commit_check(&CheckCommit {
                monitor_id: &monitor.id,
                project_id: &monitor.project_id,
                previous_generation: 0,
                memory: &MonitorMemory {
                    observed_version: installed.observed_version.clone(),
                    ..MonitorMemory::empty()
                },
                check: &installed,
                now: 1,
                notices: &[],
                alerts: &[],
                record_history: false,
                catalog: CatalogFence::NONE,
            })
            .unwrap();
        let get = |key: &str| {
            if key == "GITHUB_TOKEN" {
                VENDOR_TOKEN.to_string()
            } else {
                String::new()
            }
        };
        let settings = load_settings(get);
        let http = SecretFeeds {
            mode: std::cell::Cell::new(FeedMode::Deny),
            requests: std::cell::RefCell::default(),
        };
        let mut previous = None;
        for now in [1_000_i64, 2_000, 3_000] {
            let outcome = check_vendor(
                &store,
                &settings,
                &get,
                &http,
                &monitor,
                VendorId::AlbyHub,
                now,
            )
            .await
            .unwrap();
            assert_eq!(outcome.error_code, Some("permission_denied"));
            for alert in &outcome.alerts {
                assert!(!alert.text.contains(VENDOR_TOKEN), "{}", alert.text);
                assert!(!alert.text.contains("nsec1"), "{}", alert.text);
                assert!(!alert.text.contains("Authorization"), "{}", alert.text);
            }
            assert!(record_vendor(
                &store,
                &settings,
                &get,
                &monitor,
                previous,
                &outcome,
                CatalogFence::NONE,
            )
            .await
            .unwrap());
            previous = store.read_vendor(&monitor.id).unwrap();
            let stored = persisted(&store, &monitor.id);
            assert!(!stored.contains(VENDOR_TOKEN), "{stored}");
            assert!(!stored.contains("nsec1"), "{stored}");
            assert!(!stored.contains("Authorization"), "{stored}");
        }
        assert_eq!(previous.unwrap().consecutive_failures, 3);
        assert!(http.requests.borrow().iter().any(|request| {
            request.headers.get("authorization").map(String::as_str)
                == Some(&format!("Bearer {VENDOR_TOKEN}"))
        }));
        let queued = store
            .claim_outbox(&OutboxClaim {
                now: 10_000_000,
                claim_until: 10_000_001,
                destination: None,
                limit: 20,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "redact-test",
            })
            .unwrap();
        assert!(!queued.is_empty());
        for row in &queued {
            assert!(
                !row.payload_text.contains(VENDOR_TOKEN),
                "{}",
                row.payload_text
            );
            assert!(!row.payload_text.contains("nsec1"), "{}", row.payload_text);
            assert!(
                !row.payload_text.contains("Authorization"),
                "{}",
                row.payload_text
            );
        }

        http.mode.set(FeedMode::Publish);
        let published = check_vendor(
            &store,
            &settings,
            &get,
            &http,
            &monitor,
            VendorId::AlbyHub,
            4_000,
        )
        .await
        .unwrap();
        assert_eq!(
            published
                .version
                .as_ref()
                .and_then(|row| row.latest.as_deref()),
            Some("v9.9.9")
        );
        assert!(record_vendor(
            &store,
            &settings,
            &get,
            &monitor,
            store.read_vendor(&monitor.id).unwrap(),
            &published,
            CatalogFence::NONE,
        )
        .await
        .unwrap());
        let stored = persisted(&store, &monitor.id);
        assert!(stored.contains("v9.9.9"), "{stored}");
        let advisories = store
            .read_upstream("advisories:getAlby/hub")
            .unwrap()
            .unwrap();
        assert_eq!(
            advisories.etag.as_deref(),
            Some("b1\ttoken\t30\tW/\"advisories\"")
        );
        assert!(!stored.contains(VENDOR_TOKEN), "{stored}");
        assert!(!stored.contains("nsec1"), "{stored}");
        assert!(!stored.contains("Authorization"), "{stored}");
        let releases = store
            .read_upstream("releases:getAlby/hub")
            .unwrap()
            .unwrap();
        assert_eq!(releases.etag, None);

        http.mode.set(FeedMode::Poison);
        let poisoned = check_vendor(
            &store,
            &settings,
            &get,
            &http,
            &monitor,
            VendorId::AlbyHub,
            5_000,
        )
        .await
        .unwrap();
        assert_eq!(poisoned.releases_state, "cached");
        let kept = store
            .read_upstream("releases:getAlby/hub")
            .unwrap()
            .unwrap();
        assert_eq!(kept.payload_json, releases.payload_json);
        assert_eq!(kept.etag, None);
        let stored = persisted(&store, &monitor.id);
        assert!(!stored.contains(VENDOR_TOKEN), "{stored}");
        assert!(!stored.contains("nsec1"), "{stored}");
        assert!(!http.requests.borrow().iter().any(|request| {
            request
                .headers
                .get("if-none-match")
                .is_some_and(|etag| etag.contains(VENDOR_TOKEN) || etag.contains("nsec1"))
        }));
    }

    const CACHED_RELEASE: &str = r#"[{"tag":"v1.0.0","url":"https://github.com/getAlby/hub/releases/tag/v1.0.0","prerelease":false,"draft":false,"security_related":false}]"#;
    const STATUS_LEAK: &str = "ghp_StatusClassMustNotLeak";

    struct FixedReply {
        status: u16,
        headers: HashMap<String, String>,
        body: &'static [u8],
        fail: Option<&'static str>,
        calls: std::cell::Cell<u32>,
    }

    impl HttpClient for FixedReply {
        async fn send(&self, _request: ProbeRequest) -> Result<ProbeResponse, String> {
            self.calls.set(self.calls.get() + 1);
            if let Some(fail) = self.fail {
                return Err(fail.to_string());
            }
            Ok(ProbeResponse {
                status: self.status,
                headers: self.headers.clone(),
                body: self.body.to_vec(),
                too_large: false,
            })
        }
    }

    struct VendorStored {
        error: Option<String>,
        coverage: String,
        security: String,
        fetched_at: i64,
        until: Option<i64>,
        payload: String,
        calls: u32,
    }

    async fn store_vendor_class(
        reply: FixedReply,
        now: i64,
        hold_until: Option<i64>,
    ) -> VendorStored {
        use watchdog_core::{check_result, MonitorMemory, MonitorStatus};

        let store = SqliteStore::memory().unwrap();
        let monitor = watchdog_core::catalog::monitor_by_id("sfs-alby-hub").unwrap();
        let installed = check_result(
            MonitorStatus::Healthy,
            None,
            "ready",
            None,
            Some("1.2.0".into()),
        );
        store
            .commit_check(&CheckCommit {
                monitor_id: &monitor.id,
                project_id: &monitor.project_id,
                previous_generation: 0,
                memory: &MonitorMemory {
                    status: MonitorStatus::Healthy,
                    observed_version: installed.observed_version.clone(),
                    ..MonitorMemory::empty()
                },
                check: &installed,
                now,
                notices: &[],
                alerts: &[],
                record_history: false,
                catalog: CatalogFence::NONE,
            })
            .unwrap();
        for (key, payload) in [
            ("releases:getAlby/hub", CACHED_RELEASE),
            ("advisories:getAlby/hub", "[]"),
        ] {
            store
                .write_upstream(
                    key,
                    &UpstreamRow {
                        etag: Some(if key.starts_with("releases") {
                            bind_etag("anon", "20", "old-etag")
                        } else {
                            bind_etag("anon", "30", "old-etag")
                        }),
                        payload_json: Some(payload.into()),
                        fetched_at: 1_000,
                        rate_limited_until: hold_until,
                    },
                )
                .unwrap();
        }
        let get = |key: &str| match key {
            "OPERATOR_TOKEN" => "operator-token".to_string(),
            "ENABLE_SFS_ALBY" => "true".to_string(),
            "WATCHDOG_ENABLED" => "true".to_string(),
            _ => String::new(),
        };
        let settings = load_settings(get);
        let calls = reply.calls.get();
        let outcome = check_vendor(
            &store,
            &settings,
            &get,
            &reply,
            &monitor,
            VendorId::AlbyHub,
            now,
        )
        .await
        .unwrap();
        assert!(record_vendor(
            &store,
            &settings,
            &get,
            &monitor,
            store.read_vendor(&monitor.id).unwrap(),
            &outcome,
            CatalogFence::NONE,
        )
        .await
        .unwrap());
        let vendor = store.read_vendor(&monitor.id).unwrap().unwrap();
        let release = store
            .read_upstream("releases:getAlby/hub")
            .unwrap()
            .unwrap();
        let text = format!("{:?} {:?}", release.payload_json, vendor.error_code);
        assert!(!text.contains(STATUS_LEAK), "{text}");
        if vendor.error_code.as_deref() == Some("feeds_not_fresh") {
            let view = crate::ui::overview(
                &store,
                &settings,
                &get,
                Some("Bearer operator-token"),
                "",
                now,
            )
            .await;
            assert_eq!(view.status, 200, "{}", view.body);
            let row = view.body["monitors"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == "sfs-alby-hub")
                .unwrap();
            // The service is up. The advisory feed is not, so the dashboard
            // must not treat this row as a healthy shield.
            assert_eq!(row["status"], "healthy");
            assert_ne!(row["security"]["coverage"], "complete");
            assert_eq!(row["security"]["errorCode"], "feeds_not_fresh");
            assert_eq!(row["security"]["advisoriesStale"], true);
        }
        VendorStored {
            error: vendor.error_code,
            coverage: vendor.coverage,
            security: store
                .read_version(&monitor.id)
                .unwrap()
                .unwrap()
                .security_status,
            fetched_at: release.fetched_at,
            until: release.rate_limited_until,
            payload: release.payload_json.unwrap_or_default(),
            calls: reply.calls.get() - calls,
        }
    }

    #[tokio::test]
    async fn vendor_status_classes_stay_distinct_in_the_store() {
        let now = 5_000_000;
        let leak: &[u8] = b"Bearer ghp_StatusClassMustNotLeak";
        let fresh = store_vendor_class(
            FixedReply {
                status: 200,
                headers: HashMap::new(),
                body: b"[]",
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(fresh.error, None);
        assert_eq!(fresh.coverage, "complete");
        assert_eq!(fresh.security, "no_published_advisories");
        assert_eq!(fresh.fetched_at, now);
        assert_eq!(fresh.until, None);
        assert_eq!(fresh.payload, "[]");

        let unchanged = store_vendor_class(
            FixedReply {
                status: 304,
                headers: HashMap::new(),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(unchanged.error, None);
        assert_eq!(unchanged.coverage, "complete");
        assert_eq!(unchanged.payload, CACHED_RELEASE);
        assert_eq!(unchanged.fetched_at, now);
        assert_eq!(unchanged.until, None);

        let denied = store_vendor_class(
            FixedReply {
                status: 401,
                headers: HashMap::new(),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(denied.error.as_deref(), Some("permission_denied"));
        assert_eq!(denied.coverage, "unavailable");
        assert_eq!(denied.security, "unknown");
        assert_eq!(denied.fetched_at, 1_000);
        assert_eq!(denied.until, None);
        assert_eq!(denied.payload, CACHED_RELEASE);

        let forbidden = store_vendor_class(
            FixedReply {
                status: 403,
                headers: HashMap::new(),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(forbidden.error.as_deref(), Some("permission_denied"));
        assert_eq!(forbidden.until, None);
        assert_eq!(forbidden.payload, CACHED_RELEASE);
        assert_eq!(forbidden.security, "unknown");

        let limited = store_vendor_class(
            FixedReply {
                status: 403,
                headers: HashMap::from([
                    ("x-ratelimit-remaining".into(), "0".into()),
                    ("x-ratelimit-reset".into(), "2000000000".into()),
                ]),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(limited.error.as_deref(), Some("rate_limited"));
        assert_eq!(limited.until, Some(2_000_000_000_000));
        assert_eq!(limited.fetched_at, 1_000);
        assert_eq!(limited.payload, CACHED_RELEASE);
        assert_ne!(limited.coverage, "complete");

        let retry = store_vendor_class(
            FixedReply {
                status: 429,
                headers: HashMap::from([("retry-after".into(), "30".into())]),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(retry.error.as_deref(), Some("rate_limited"));
        assert_eq!(retry.until, Some(now + 30_000));
        assert_ne!(retry.until, limited.until);
        assert_eq!(retry.payload, CACHED_RELEASE);

        let timed_out = store_vendor_class(
            FixedReply {
                status: 200,
                headers: HashMap::new(),
                body: leak,
                fail: Some("timed out"),
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(timed_out.error.as_deref(), Some("timeout"));
        assert_eq!(timed_out.fetched_at, 1_000);
        assert_eq!(timed_out.until, None);
        assert_eq!(timed_out.payload, CACHED_RELEASE);
        assert_eq!(timed_out.security, "unknown");

        let stale = store_vendor_class(
            FixedReply {
                status: 503,
                headers: HashMap::new(),
                body: leak,
                fail: None,
                calls: std::cell::Cell::new(0),
            },
            now,
            None,
        )
        .await;
        assert_eq!(stale.error.as_deref(), Some("feeds_not_fresh"));
        assert_eq!(stale.coverage, "unavailable");
        assert_eq!(stale.security, "unknown");
        assert_eq!(stale.fetched_at, 1_000);
        assert_eq!(stale.payload, CACHED_RELEASE);
        assert_ne!(stale.security, "no_published_advisories");

        let held = store_vendor_class(
            FixedReply {
                status: 200,
                headers: HashMap::new(),
                body: b"[]",
                fail: Some("called during a rate-limit hold"),
                calls: std::cell::Cell::new(0),
            },
            now,
            Some(now + 60_000),
        )
        .await;
        assert_eq!(held.calls, 0);
        assert_eq!(held.error.as_deref(), Some("rate_limited"));
        assert_eq!(held.fetched_at, 1_000);
        assert_eq!(held.payload, CACHED_RELEASE);
    }
}
