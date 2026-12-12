use serde_json::{json, Value};
use watchdog_core::catalog::projects;
use watchdog_core::settings::load_settings;

use super::*;

const NOW: i64 = 1_700_000_000_000;
const MINUTE: i64 = 60_000;

type Vars<'a> = &'a [(&'a str, &'a str)];

/// Telegram is fully configured for the project.
const TELEGRAM: [(&str, &str); 2] = [
    ("TELEGRAM_BOT_TOKEN", "fixture"),
    ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"-1001"}"#),
];

fn reader<'a>(vars: Vars<'a>) -> impl Fn(&str) -> String + 'a {
    move |key: &str| {
        vars.iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_string())
            .unwrap_or_default()
    }
}

fn project() -> ProjectDefinition {
    projects()
        .into_iter()
        .find(|project| project.id == "smartflowsocial")
        .expect("the bundled project")
}

fn subject_for(vars: Vars<'_>, destination: Destination, identity: bool) -> (bool, bool) {
    let get = reader(vars);
    let subject = subjects(&load_settings(&get), &get, "smartflowsocial", identity)
        .into_iter()
        .find(|subject| subject.destination == destination)
        .unwrap();
    (subject.enabled, subject.configuration_valid)
}

#[test]
fn a_transport_is_a_subject_only_when_a_route_can_reach_it() {
    // NIP-17 is on by default. Marmot is opt-in.
    assert_eq!(subject_for(&[], Destination::Nostr, true), (true, true));
    assert_eq!(subject_for(&[], Destination::Marmot, true), (false, true));
    assert_eq!(
        subject_for(&[("ENABLE_MARMOT", "true")], Destination::Marmot, true),
        (true, true)
    );
    // A missing or invalid sender identity is a configuration error.
    assert_eq!(subject_for(&[], Destination::Nostr, false), (true, false));

    for off in [
        ("EMERGENCY_DISABLE_NIP17", "true"),
        ("ENABLE_NIP17", "false"),
        ("NOTIFY_SMARTFLOWSOCIAL_NIP17", "off"),
    ] {
        assert!(!subject_for(&[off], Destination::Nostr, true).0, "{off:?}");
    }
}

#[test]
fn telegram_is_a_subject_only_when_the_project_means_to_use_it() {
    // Telegram's default route exists for every project. Without a chat or a
    // route override nobody asked for it, so it is not watched.
    assert_eq!(
        subject_for(&[], Destination::Telegram, true),
        (false, false)
    );
    assert_eq!(
        subject_for(
            &[("TELEGRAM_BOT_TOKEN", "fixture")],
            Destination::Telegram,
            true
        ),
        (false, false)
    );
    assert_eq!(
        subject_for(&TELEGRAM, Destination::Telegram, true),
        (true, true)
    );
    // A declared chat without a token, or a chat id that is not a number.
    assert_eq!(
        subject_for(&TELEGRAM[1..], Destination::Telegram, true),
        (true, false)
    );
    assert_eq!(
        subject_for(
            &[
                ("TELEGRAM_BOT_TOKEN", "fixture"),
                ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"@channel"}"#),
            ],
            Destination::Telegram,
            true
        ),
        (true, false)
    );
    // A route override states the intent even before a chat is configured.
    assert_eq!(
        subject_for(
            &[("NOTIFY_SMARTFLOWSOCIAL_TELEGRAM", "critical")],
            Destination::Telegram,
            true
        ),
        (true, false)
    );
    // Another project's chat does not count.
    assert_eq!(
        subject_for(
            &[
                ("TELEGRAM_BOT_TOKEN", "fixture"),
                ("TELEGRAM_CHAT_IDS", r#"{"nostrmash":"-1002"}"#),
            ],
            Destination::Telegram,
            true
        ),
        (false, false)
    );
}

fn subject(destination: Destination) -> Subject {
    Subject {
        destination,
        enabled: true,
        configuration_valid: true,
    }
}

/// A channel with one confirmed delivery, a recent sync and nothing pending.
fn quiet() -> ChannelEvidence {
    ChannelEvidence {
        last_sync: Some(NOW - MINUTE),
        sync_max_age: 15 * MINUTE,
        now: NOW,
        failures: 0,
        threshold: 3,
        confirmed: Some(NOW - MINUTE),
        oldest_pending: None,
        pending_after: 10 * MINUTE,
    }
}

fn ready() -> Value {
    json!({
        "binding": "authenticated",
        "storageIntegrity": true,
        "conversationReady": true,
        "recipientTokenReady": true,
    })
}

fn judged(
    subject: &Subject,
    authority: &Value,
    evidence: ChannelEvidence,
) -> (Health, &'static str) {
    let observation = classify_channel(subject, authority, &evidence);
    (observation.health, observation.reason)
}

#[test]
fn a_channel_is_healthy_only_on_evidence_of_a_confirmed_delivery() {
    let nostr = subject(Destination::Nostr);

    assert_eq!(
        judged(&nostr, &Value::Null, quiet()),
        (Health::Healthy, "authoritative_delivery")
    );
    // Silence is not evidence: with nothing confirmed the channel is unverified.
    assert_eq!(
        judged(
            &nostr,
            &Value::Null,
            ChannelEvidence {
                confirmed: None,
                ..quiet()
            }
        ),
        (Health::Unverified, "delivery_unverified")
    );
    // A failure below the threshold is not yet a degradation, and not health.
    assert_eq!(
        judged(
            &nostr,
            &Value::Null,
            ChannelEvidence {
                failures: 2,
                ..quiet()
            }
        ),
        (Health::Unverified, "delivery_unverified")
    );
    assert_eq!(
        judged(
            &nostr,
            &Value::Null,
            ChannelEvidence {
                failures: 3,
                ..quiet()
            }
        ),
        (Health::Degraded, "consecutive_unsuccessful_operations")
    );
    assert_eq!(
        judged(
            &nostr,
            &Value::Null,
            ChannelEvidence {
                oldest_pending: Some(10 * MINUTE),
                ..quiet()
            }
        ),
        (Health::Degraded, "reconciliation_backlog")
    );
    assert_eq!(
        judged(
            &nostr,
            &Value::Null,
            ChannelEvidence {
                oldest_pending: Some(10 * MINUTE - 1),
                ..quiet()
            }
        )
        .0,
        Health::Healthy
    );
}

#[test]
fn a_disabled_or_misconfigured_channel_is_named_before_any_evidence_is_read() {
    let failing = ChannelEvidence {
        failures: 9,
        ..quiet()
    };
    let off = Subject {
        enabled: false,
        ..subject(Destination::Nostr)
    };
    assert_eq!(
        judged(&off, &Value::Null, failing),
        (Health::Disabled, "route_disabled")
    );
    let invalid = Subject {
        configuration_valid: false,
        ..subject(Destination::Telegram)
    };
    assert_eq!(
        judged(&invalid, &Value::Null, failing),
        (
            Health::ConfigurationError,
            "transport_identity_or_destination_missing"
        )
    );
}

#[test]
fn marmot_is_judged_on_its_authority_before_its_deliveries() {
    let marmot = subject(Destination::Marmot);
    let with = |field: &str, value: Value| {
        let mut authority = ready();
        authority[field] = value;
        authority
    };

    assert_eq!(
        judged(&marmot, &ready(), quiet()),
        (Health::Healthy, "authoritative_delivery")
    );
    for binding in [
        "identity_mismatch",
        "identity_invalid",
        "configuration_invalid",
        "unauthorized",
    ] {
        assert_eq!(
            judged(&marmot, &with("binding", json!(binding)), quiet()),
            (Health::ConfigurationError, "authority_configuration"),
            "{binding}"
        );
    }
    // No answer, or one the Worker does not know, is unavailability.
    for authority in [Value::Null, with("binding", json!("timeout"))] {
        assert_eq!(
            judged(&marmot, &authority, quiet()),
            (Health::Unavailable, "authority_unavailable")
        );
    }
    for (field, health, reason) in [
        (
            "storageIntegrity",
            Health::Unavailable,
            "storage_integrity_unverified",
        ),
        (
            "conversationReady",
            Health::Degraded,
            "conversation_incomplete",
        ),
        (
            "recipientTokenReady",
            Health::Degraded,
            "recipient_token_unavailable",
        ),
    ] {
        assert_eq!(
            judged(&marmot, &with(field, json!(false)), quiet()),
            (health, reason)
        );
        // Only an explicit `true` counts.
        assert_eq!(
            judged(&marmot, &with(field, Value::Null), quiet()).1,
            reason
        );
    }

    assert_eq!(
        judged(
            &marmot,
            &ready(),
            ChannelEvidence {
                last_sync: Some(NOW - 15 * MINUTE - 1),
                ..quiet()
            }
        ),
        (Health::Degraded, "synchronization_stale")
    );
    // A conversation that has never synchronized is not yet verified.
    assert_eq!(
        judged(
            &marmot,
            &ready(),
            ChannelEvidence {
                last_sync: None,
                ..quiet()
            }
        ),
        (Health::Unverified, "delivery_unverified")
    );
}

#[test]
fn storage_capacity_reports_each_reading_that_crosses_a_threshold() {
    let authority = json!({"storageCapacity": {
        "groups": {"used": 79, "limit": 100},
        "mlsEntries": {"used": 80, "limit": 100},
        "activeJournal": {"used": 95, "limit": 100},
        "messagesPerGroup": {"used": 5, "limit": 0},
        "somethingNew": {"used": 100, "limit": 100},
        "warnings": ["stale"],
    }});

    let view = capacity_view(&authority, true, 80, 95);

    assert_eq!(view["health"], "degraded");
    assert_eq!(
        view["warnings"],
        json!([
            {"type": "activeJournal", "used": 95, "limit": 100, "percentage": 95.0, "level": "critical"},
            {"type": "mlsEntries", "used": 80, "limit": 100, "percentage": 80.0, "level": "warning"},
        ])
    );
    assert_eq!(view["warningThresholdPercent"], 80);
    assert_eq!(view["criticalThresholdPercent"], 95);
    // The sender's own warning list is not copied through.
    assert!(view["readings"].get("warnings").is_none());
    assert_eq!(view["readings"]["groups"]["used"], 79);

    let healthy = capacity_view(
        &json!({"storageCapacity": {"groups": {"used": 1, "limit": 100}}}),
        true,
        80,
        95,
    );
    assert_eq!(healthy["health"], "healthy");
    assert_eq!(healthy["warnings"], json!([]));
    // No readings: the capacity is unknown, which is not the same as fine.
    assert_eq!(
        capacity_view(&Value::Null, true, 80, 95)["health"],
        "unverified"
    );
    assert_eq!(
        capacity_view(&authority, false, 80, 95)["health"],
        "disabled"
    );
}

#[test]
fn a_stored_view_is_current_for_three_minutes() {
    let view = json!({"projectId": "smartflowsocial", "observedAt": NOW});

    assert_eq!(
        view_at(view.clone(), "smartflowsocial", NOW + 180_000)["sampleStatus"],
        "current"
    );
    let stale = view_at(view, "smartflowsocial", NOW + 180_001);
    assert_eq!(stale["sampleStatus"], "stale");
    assert_eq!(stale["observedAt"], NOW);
    assert_eq!(
        view_at(Value::Null, "smartflowsocial", NOW),
        json!({"projectId": "smartflowsocial", "sampleStatus": "unverified"})
    );
}

/// Samples one project repeatedly, feeding each result into the next sample
/// the way the Worker's cache does.
struct Sampler<'a> {
    vars: Vars<'a>,
    previous: Value,
    now: i64,
    issued: usize,
}

impl<'a> Sampler<'a> {
    fn new(vars: Vars<'a>) -> Self {
        Self {
            vars,
            previous: Value::Null,
            now: NOW,
            issued: 0,
        }
    }

    /// One sample a minute after the last. Returns the notices it queued.
    fn sample(&mut self, observations: &Value, authority: &Value) -> Vec<Value> {
        self.now += MINUTE;
        let get = reader(self.vars);
        let settings = load_settings(&get);
        let subjects = subjects(&settings, &get, "smartflowsocial", true);
        let issued = &mut self.issued;
        let project = project();
        let assessment = assess(
            &settings,
            &get,
            &project,
            &subjects,
            &Evidence {
                observations,
                previous: &self.previous,
                last_sync: Some(self.now - MINUTE),
                authority,
                now: self.now,
            },
            || {
                *issued += 1;
                format!("alt_{issued}")
            },
        );
        self.previous = assessment.payload;
        assessment.notices
    }

    fn transport(&self, key: &str) -> &Value {
        &self.previous["view"]["transports"][key]
    }
}

/// Outbox evidence: `failed` NIP-17 rows after one confirmed Telegram page.
fn nostr_failing(failed: usize, at: i64) -> Value {
    let mut recent = vec![json!({
        "destination": "telegram", "state": "relay_accepted",
        "observedAt": NOW, "lastConfirmed": NOW,
    })];
    for index in 0..failed {
        recent.push(json!({
            "destination": "nostr", "state": "failed",
            "observedAt": at - index as i64, "lastConfirmed": null,
        }));
    }
    json!({"recent": recent, "pending": {}, "notices": []})
}

fn nostr_confirmed(at: i64) -> Value {
    json!({
        "recent": [
            {"destination": "telegram", "state": "relay_accepted", "observedAt": NOW, "lastConfirmed": NOW},
            {"destination": "nostr", "state": "relay_accepted", "observedAt": at, "lastConfirmed": at},
        ],
        "pending": {},
        "notices": [],
    })
}

#[test]
fn a_first_sample_without_traffic_reports_every_channel_and_pages_nobody() {
    let mut sampler = Sampler::new(&TELEGRAM);

    let notices = sampler.sample(
        &json!({"recent": [], "pending": {}, "notices": []}),
        &Value::Null,
    );

    assert!(notices.is_empty());
    let view = &sampler.previous["view"];
    assert_eq!(view["projectId"], "smartflowsocial");
    assert_eq!(view["observedAt"], NOW + MINUTE);
    assert_eq!(view["transports"]["nostr"]["health"], "unverified");
    assert_eq!(view["transports"]["telegram"]["health"], "unverified");
    assert_eq!(view["transports"]["marmot"]["health"], "disabled");
    assert_eq!(view["transports"]["nostr"]["pendingCount"], 0);
    assert_eq!(view["transports"]["nostr"]["incidentOpen"], false);
    assert_eq!(view["capacity"]["health"], "disabled");
    for key in ["nostr", "marmot", "telegram", "capacity"] {
        assert_eq!(sampler.previous["episodes"][key]["opened"], false, "{key}");
    }
}

#[test]
fn a_failing_transport_pages_once_through_a_healthy_one_and_then_reports_recovery() {
    let mut sampler = Sampler::new(&TELEGRAM);
    let authority = Value::Null;

    // Three failed deliveries are a degradation. It has to last three samples.
    for _ in 0..2 {
        let notices = sampler.sample(&nostr_failing(3, NOW + 10), &authority);
        assert!(notices.is_empty());
        assert_eq!(sampler.transport("nostr")["health"], "degraded");
        assert_eq!(sampler.transport("nostr")["incidentOpen"], false);
    }
    let opened = sampler.sample(&nostr_failing(3, NOW + 10), &authority);

    assert_eq!(opened.len(), 1, "{opened:?}");
    let notice = &opened[0];
    assert_eq!(notice["id"], "alt_1");
    assert_eq!(notice["monitorId"], "transport-health-nostr");
    assert_eq!(notice["projectId"], "smartflowsocial");
    assert_eq!(notice["destination"], "telegram");
    assert_eq!(notice["severity"], "critical");
    // The episode began with the first failing sample.
    let chat = watchdog_core::settings::telegram_route_fingerprint(
        r#"{"smartflowsocial":"-1001"}"#,
        "smartflowsocial",
    )
    .unwrap();
    assert_eq!(
        notice["dedupeKey"],
        format!(
            "transport-health:smartflowsocial:nostr:{}:open:telegram:{chat}",
            NOW + MINUTE
        )
    );
    let text = notice["text"].as_str().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "🔴 Delivery failing · NIP-17");
    assert!(lines[1].starts_with("SmartFlowSocial · "), "{text}");
    assert_eq!(
        lines[2],
        "3 consecutive unsuccessful or uncertain deliveries."
    );
    assert_eq!(lines[3], "No confirmed delivery yet.");
    assert_eq!(lines[4], "Sent via Telegram.");
    assert_eq!(lines[6], "Check transport diagnostics for this project.");
    assert_eq!(lines[7], "Alert · alt_1");
    assert_eq!(sampler.transport("nostr")["incidentOpen"], true);
    assert_eq!(sampler.transport("nostr")["independentChannel"], "Telegram");
    assert_eq!(
        sampler.transport("nostr")["consecutiveUnsuccessfulOperations"],
        3
    );

    // The open episode does not page again while it lasts.
    assert!(sampler
        .sample(&nostr_failing(3, NOW + 10), &authority)
        .is_empty());

    // One healthy sample is not a recovery. Two are.
    let confirmed = nostr_confirmed(sampler.now + 30_000);
    assert!(sampler.sample(&confirmed, &authority).is_empty());
    assert_eq!(sampler.transport("nostr")["health"], "healthy");
    assert_eq!(sampler.transport("nostr")["incidentOpen"], true);
    let recovered = sampler.sample(&confirmed, &authority);

    assert_eq!(recovered.len(), 1, "{recovered:?}");
    assert_eq!(recovered[0]["id"], "alt_2");
    assert_eq!(
        recovered[0]["dedupeKey"],
        format!(
            "transport-health:smartflowsocial:nostr:{}:recovery:telegram:{chat}",
            NOW + MINUTE
        )
    );
    let text = recovered[0]["text"].as_str().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "✅ Recovered · NIP-17");
    assert_eq!(lines[2], "Transport checks passed.");
    assert_eq!(lines[3], "2 consecutive healthy checks.");
    assert_eq!(lines[4], "Open for 5 minutes.");
    assert_eq!(lines[5], "Sent via Telegram.");
    assert_eq!(lines[6], "Alert · alt_2");
    assert_eq!(sampler.transport("nostr")["incidentOpen"], false);
    assert_eq!(
        sampler.previous["episodes"]["nostr"]["startedAt"],
        Value::Null
    );
}

#[test]
fn a_failure_older_than_the_last_confirmed_delivery_is_not_counted() {
    let mut sampler = Sampler::new(&TELEGRAM);
    let observations = json!({
        "recent": [
            {"destination": "nostr", "state": "failed", "observedAt": NOW - 1, "lastConfirmed": NOW},
            {"destination": "nostr", "state": "failed", "observedAt": NOW - 2, "lastConfirmed": NOW},
            {"destination": "nostr", "state": "failed", "observedAt": NOW - 3, "lastConfirmed": NOW},
        ],
        "pending": {"nostr": {"oldest": NOW, "count": 2}},
        "notices": [],
    });

    sampler.sample(&observations, &Value::Null);

    let nostr = sampler.transport("nostr");
    assert_eq!(nostr["consecutiveUnsuccessfulOperations"], 0);
    assert_eq!(nostr["health"], "healthy");
    assert_eq!(nostr["lastConfirmedAt"], NOW);
    assert_eq!(nostr["pendingCount"], 2);
    assert_eq!(nostr["oldestPendingAgeMs"], MINUTE);
}

#[test]
fn the_last_confirmed_delivery_is_remembered_after_its_outbox_row_expires() {
    let mut sampler = Sampler::new(&TELEGRAM);
    sampler.sample(&nostr_confirmed(NOW + 10), &Value::Null);

    // The accepted row has been pruned. Only later failures remain.
    sampler.sample(&nostr_failing(2, NOW + 2 * MINUTE), &Value::Null);

    let nostr = sampler.transport("nostr");
    assert_eq!(nostr["lastConfirmedAt"], NOW + 10);
    assert_eq!(nostr["consecutiveUnsuccessfulOperations"], 2);
    assert_eq!(nostr["health"], "unverified");
}

#[test]
fn a_failing_transport_with_no_healthy_alternative_is_reported_and_not_paged() {
    // Telegram is not configured, so nothing independent can carry the notice.
    let mut sampler = Sampler::new(&[]);
    let mut observations = nostr_failing(3, NOW + 10);
    observations["recent"].as_array_mut().unwrap().remove(0);

    for _ in 0..4 {
        assert!(sampler.sample(&observations, &Value::Null).is_empty());
    }

    let nostr = sampler.transport("nostr");
    assert_eq!(nostr["health"], "degraded");
    assert_eq!(nostr["independentChannel"], Value::Null);
    assert_eq!(nostr["noIndependentHealthyChannel"], true);
    assert_eq!(nostr["incidentOpen"], true);
    // The notice is still owed: the episode is not marked as opened.
    assert_eq!(sampler.previous["episodes"]["nostr"]["opened"], false);
    assert_eq!(sampler.previous["episodes"]["nostr"]["failingSamples"], 4);
}

#[test]
fn a_notice_is_held_back_while_an_earlier_one_is_still_queued_or_alerts_are_off() {
    let mut pending = nostr_failing(3, NOW + 10);
    pending["notices"] = json!(["transport-health-nostr"]);
    let mut sampler = Sampler::new(&TELEGRAM);
    for _ in 0..4 {
        assert!(sampler.sample(&pending, &Value::Null).is_empty());
    }
    // Once the queue has drained the notice goes out.
    assert_eq!(
        sampler
            .sample(&nostr_failing(3, NOW + 10), &Value::Null)
            .len(),
        1
    );

    let mut vars = TELEGRAM.to_vec();
    vars.push(("ALERTS_ENABLED", "false"));
    let mut silent = Sampler::new(&vars);
    for _ in 0..4 {
        assert!(silent
            .sample(&nostr_failing(3, NOW + 10), &Value::Null)
            .is_empty());
    }
    assert_eq!(silent.transport("nostr")["health"], "degraded");
}

#[test]
fn full_marmot_storage_warns_first_and_turns_critical_on_its_own_threshold() {
    let vars = [
        ("ENABLE_MARMOT", "true"),
        ("TRANSPORT_HEALTH_FAILURE_THRESHOLD", "1"),
    ];
    let mut sampler = Sampler::new(&vars);
    let authority = |used: u64| {
        let mut authority = ready();
        authority["storageCapacity"] = json!({"groups": {"used": used, "limit": 100}});
        authority
    };
    // NIP-17 is healthy and carries warnings as well as critical pages.
    let observations = nostr_confirmed(NOW + 10);

    assert!(sampler.sample(&observations, &authority(79)).is_empty());
    assert_eq!(sampler.previous["view"]["capacity"]["health"], "healthy");

    let warned = sampler.sample(&observations, &authority(80));
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert_eq!(warned[0]["monitorId"], "transport-health-capacity");
    assert_eq!(warned[0]["severity"], "warning");
    assert_eq!(warned[0]["destination"], "nostr");
    let text = warned[0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("⚠️ Storage warning · Marmot storage\n"),
        "{text}"
    );
    assert!(text.contains("Marmot storage is above the warning threshold."));
    assert!(text.contains("Sent via NIP-17."));
    assert!(text.contains("follow the storage capacity runbook"));

    let critical = sampler.sample(&observations, &authority(95));
    assert_eq!(critical.len(), 1, "{critical:?}");
    assert_eq!(critical[0]["severity"], "critical");
    assert!(critical[0]["dedupeKey"]
        .as_str()
        .unwrap()
        .ends_with(":critical"));
    assert!(critical[0]["text"]
        .as_str()
        .unwrap()
        .starts_with("🔴 Storage critical · Marmot storage\n"));
    // The critical notice is sent once.
    assert!(sampler.sample(&observations, &authority(96)).is_empty());

    assert!(sampler.sample(&observations, &authority(10)).is_empty());
    let recovered = sampler.sample(&observations, &authority(10));
    assert_eq!(recovered.len(), 1, "{recovered:?}");
    assert!(recovered[0]["text"]
        .as_str()
        .unwrap()
        .contains("Storage checks passed."));
}

#[test]
fn the_marmot_view_carries_the_authority_evidence_it_was_judged_on() {
    let mut sampler = Sampler::new(&[("ENABLE_MARMOT", "true")]);
    let mut authority = ready();
    authority["recipientTokenReady"] = json!(false);
    authority["accountInitialized"] = json!(true);
    authority["failure"] = json!({"code": "recipient_token_unavailable"});

    sampler.sample(
        &json!({"recent": [], "pending": {}, "notices": []}),
        &authority,
    );

    let marmot = sampler.transport("marmot");
    assert_eq!(marmot["health"], "degraded");
    assert_eq!(marmot["reason"], "recipient_token_unavailable");
    assert_eq!(
        marmot["authority"],
        json!({
            "binding": "authenticated",
            "lastSuccessfulSynchronizationAt": sampler.now - MINUTE,
            "accountInitialized": true,
            "conversationReady": true,
            "recipientTokenReady": false,
            "storageIntegrity": true,
            "failure": {"code": "recipient_token_unavailable"},
        })
    );
}

#[test]
fn the_failure_threshold_is_read_within_its_bounds() {
    for (raw, expected) in [("", 3), ("5", 5), ("0", 1), ("99", 10), ("many", 3)] {
        let vars = [("TRANSPORT_HEALTH_FAILURE_THRESHOLD", raw)];
        assert_eq!(failure_threshold(&reader(&vars)), expected, "{raw:?}");
    }
    assert_eq!(
        cache_key("smartflowsocial"),
        "transport-health/v1/smartflowsocial"
    );
}
