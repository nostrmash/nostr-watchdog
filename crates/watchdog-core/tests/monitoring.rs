use serde_json::json;
use watchdog_core::catalog::{
    monitor_by_id, project_recipient, project_recipient_values, telegram_chat, RecipientListError,
    NIP17_RECIPIENT_LIMIT,
};
use watchdog_core::heartbeat::{evaluate_heartbeat, HeartbeatRow};
use watchdog_core::json_pointer::read_pointer;
use watchdog_core::redact::{safe_version, sanitize_text};
use watchdog_core::security_feed::{assess_security, AdvisoryRef, SecurityStatus};
use watchdog_core::semver::{
    latest_stable, parse_semver, satisfies_range, update_available, ReleaseRef,
};
use watchdog_core::settings::load_settings;
use watchdog_core::status::{
    derive_operational_status, DestinationFlags, OutboxCount, RunView, StateView, StatusSnapshot,
};
use watchdog_core::{MonitorStatus, VendorId};

#[test]
fn configured_destinations_and_runbooks_fail_closed() {
    assert_eq!(
        project_recipient("{}", "fallback", "nostrmash").as_deref(),
        Some("fallback")
    );
    let map = r#"{"nostrmash":"recipient"}"#;
    assert_eq!(
        project_recipient(map, "fallback", "nostrmash").as_deref(),
        Some("recipient")
    );
    assert_eq!(project_recipient(map, "fallback", "smartflowsocial"), None);
    assert_eq!(project_recipient("{", "fallback", "nostrmash"), None);
    assert_eq!(
        project_recipient_values("{}", "fallback", "nostrmash").unwrap(),
        vec!["fallback".to_string()]
    );
    assert_eq!(
        project_recipient_values(r#"{"nostrmash":["one","two"]}"#, "fallback", "nostrmash")
            .unwrap(),
        vec!["one".to_string(), "two".to_string()]
    );
    assert_eq!(
        project_recipient_values(
            &format!(
                r#"{{"nostrmash":[{}]}}"#,
                (0..=NIP17_RECIPIENT_LIMIT)
                    .map(|index| format!("\"r{index}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            "fallback",
            "nostrmash"
        ),
        Err(RecipientListError::Limit)
    );
    assert_eq!(
        project_recipient(r#"{"nostrmash":["one"]}"#, "fallback", "nostrmash"),
        None
    );
    assert_eq!(
        telegram_chat(r#"{"nostrmash":"123"}"#, "nostrmash").as_deref(),
        Some("123")
    );
    assert!(telegram_chat(r#"{"nostrmash":"invalid"}"#, "nostrmash").is_none());
    for (url, expected) in [
        (
            "https://docs.example/runbook/",
            Some("https://docs.example/runbook"),
        ),
        ("https://user:pass@docs.example", None),
        ("bad url", None),
    ] {
        let settings = load_settings(|key| {
            if key == "RUNBOOK_BASE_URL" {
                url.into()
            } else {
                String::new()
            }
        });
        assert_eq!(settings.runbook_base.as_deref(), expected);
    }
}

#[test]
fn readiness_fields_and_alert_text_are_handled_at_the_boundary() {
    let body = json!({"list":[{"a/b":1}],"~n":2});
    assert_eq!(read_pointer(&body, "/list/0/a~1b"), Some(&json!(1)));
    assert_eq!(read_pointer(&body, "/~0n"), Some(&json!(2)));
    assert_eq!(read_pointer(&body, "list"), None);
    let text = sanitize_text(
        "bearer abc.def token=fixture nsec1fixture https://user:pass@example.org/path",
        256,
    );
    for sensitive in ["abc.def", "token=fixture", "nsec1", "user:pass"] {
        assert!(!text.contains(sensitive));
    }
    assert_eq!(
        safe_version(Some("v1.2.3-rc.1")).as_deref(),
        Some("v1.2.3-rc.1")
    );
    assert_eq!(safe_version(Some("not a version")), None);
}

#[test]
fn heartbeat_distinguishes_idle_stalled_and_missing_work() {
    let mut row = HeartbeatRow {
        received_at: 100_000,
        loop_at: Some(100_000),
        progress_changed_at: 1_000,
        progress_token: Some("generation:1".into()),
        idle: true,
    };
    assert_eq!(
        evaluate_heartbeat(Some(&row), 100_000, 60, 30).status,
        MonitorStatus::Healthy
    );
    row.idle = false;
    assert_eq!(
        evaluate_heartbeat(Some(&row), 100_000, 60, 30).status,
        MonitorStatus::Degraded
    );
    assert_eq!(
        evaluate_heartbeat(Some(&row), 161_000, 60, 30).status,
        MonitorStatus::Down
    );
    assert_eq!(
        evaluate_heartbeat(None, 100_000, 60, 30).status,
        MonitorStatus::Down
    );
}

#[test]
fn only_comparable_stable_versions_generate_release_updates() {
    for version in ["01.2.3", "1.2", "custom-build", ""] {
        assert!(parse_semver(version).is_none());
    }
    let installed = parse_semver("v1.2.3+build.7").unwrap();
    assert_eq!(satisfies_range(&installed, ">= 1.0.0, < 2.0.0"), Some(true));
    assert_eq!(satisfies_range(&installed, "< 1.0.0 || > 2.0.0"), None);
    assert_eq!(update_available("1.2.3", "2.0.0-rc.1"), None);
    let releases = [
        ("v1.9.0", false, false),
        ("v3.0.0", true, false),
        ("v2.0.0-rc.1", false, true),
        ("nightly", false, false),
    ]
    .map(|(tag, draft, prerelease)| ReleaseRef {
        tag: tag.into(),
        url: String::new(),
        prerelease,
        draft,
        security_related: false,
    });
    assert_eq!(latest_stable(&releases, false).unwrap().tag, "v1.9.0");
}

#[test]
fn published_ranges_empty_and_unavailable_feeds_remain_distinct() {
    let advisory = |range: &str| AdvisoryRef {
        id: "GHSA-fixture".into(),
        url: "https://github.com/advisories/GHSA-fixture".into(),
        severity: None,
        ranges: vec![range.into()],
    };
    let assess = |advisories: Option<&[AdvisoryRef]>| {
        assess_security(VendorId::AlbyHub, Some("1.2.0"), advisories, None).status
    };
    assert_eq!(
        assess(Some(&[advisory("< 2.0.0")])),
        SecurityStatus::Affected
    );
    assert_eq!(
        assess(Some(&[advisory("< 1.0.0")])),
        SecurityStatus::OutsidePublishedRanges
    );
    assert_eq!(
        assess(Some(&[advisory("unknown")])),
        SecurityStatus::ReviewRecommended
    );
    assert_eq!(assess(Some(&[])), SecurityStatus::NoPublishedAdvisories);
    assert_eq!(assess(None), SecurityStatus::Unknown);
}

#[test]
fn status_separates_monitor_incidents_and_disabled_history_from_watchdog_failures() {
    let settings = load_settings(|_| String::new());
    let enabled = [monitor_by_id("sfs-web").unwrap()];
    let status = |snapshot: &StatusSnapshot| {
        derive_operational_status(
            &settings,
            200_000,
            snapshot,
            &enabled,
            DestinationFlags {
                nostr_ready: true,
                ..Default::default()
            },
        )
    };
    let mut snapshot = StatusSnapshot::default();
    assert_eq!(
        derive_operational_status(
            &settings,
            200_000,
            &snapshot,
            &[],
            DestinationFlags::default()
        )
        .status,
        "not_configured"
    );
    assert_eq!(status(&snapshot).status, "unhealthy");
    snapshot.runs.push(RunView {
        name: "checks".into(),
        started_at: Some(199_000),
        finished_at: Some(200_000),
        success_at: Some(200_000),
        error: None,
    });
    snapshot.states.push(StateView {
        monitor_id: "sfs-web".into(),
        status: "down".into(),
        last_check_at: Some(200_000),
    });
    snapshot.open_incident_monitor_ids = vec!["sfs-web".into(), "sfs-btcpay".into()];
    snapshot.outbox_by_monitor.push(OutboxCount {
        monitor_id: "sfs-btcpay".into(),
        state: "failed".into(),
        count: 2,
        transport_project: None,
        oldest_critical_pending_at: None,
    });
    let result = status(&snapshot);
    assert_eq!(result.status, "healthy");
    assert_eq!(result.body["inactiveDeadLetters"], 2);
    assert_eq!(result.body["openIncidents"], 1);
    snapshot.outbox_by_monitor[0].monitor_id = "sfs-web".into();
    assert_eq!(status(&snapshot).status, "degraded");
}
