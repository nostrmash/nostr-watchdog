//! The Prometheus text page. It is written by hand: the format is a few lines
//! per metric, and a client library would be a dependency on both runtimes.

use std::fmt::{Display, Write};

use watchdog_core::domain::{MonitorDefinition, MonitorStatus};
use watchdog_store::{MetricsSnapshot, SCHEMA_VERSION};

/// The content type Prometheus expects for the text format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const STATUSES: [MonitorStatus; 5] = [
    MonitorStatus::Healthy,
    MonitorStatus::Degraded,
    MonitorStatus::Down,
    MonitorStatus::Unknown,
    MonitorStatus::Misconfigured,
];

/// What the page is rendered from.
pub struct MetricsView<'a> {
    pub snapshot: &'a MetricsSnapshot,
    /// The monitors that are switched on. A stored row for any other monitor
    /// is left out: nothing checks it, so its last result only goes stale.
    pub monitors: &'a [MonitorDefinition],
    /// The monitors inside a maintenance window.
    pub in_maintenance: &'a [String],
    pub checks_enabled: bool,
    pub alerts_enabled: bool,
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn family(out: &mut String, name: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
}

fn sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: impl Display) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (index, (label, text)) in labels.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{label}=\"{}\"", escape(text));
        }
        out.push('}');
    }
    let _ = writeln!(out, " {value}");
}

fn seconds(milliseconds: i64) -> f64 {
    milliseconds as f64 / 1000.0
}

/// Renders the page. Every metric is a gauge read from stored state, so two
/// scrapes of an unchanged store give the same page.
pub fn render(view: &MetricsView<'_>) -> String {
    let MetricsView {
        snapshot,
        monitors,
        in_maintenance,
        checks_enabled,
        alerts_enabled,
    } = *view;
    let mut out = String::new();

    family(&mut out, "watchdog_build_info", "The running build.");
    sample(
        &mut out,
        "watchdog_build_info",
        &[
            ("version", env!("CARGO_PKG_VERSION")),
            ("schema", SCHEMA_VERSION),
        ],
        1,
    );
    family(
        &mut out,
        "watchdog_checks_enabled",
        "1 when checks run, 0 when WATCHDOG_ENABLED is false.",
    );
    sample(
        &mut out,
        "watchdog_checks_enabled",
        &[],
        i32::from(checks_enabled),
    );
    family(
        &mut out,
        "watchdog_alerts_enabled",
        "1 when alerts are sent, 0 when ALERTS_ENABLED is false.",
    );
    sample(
        &mut out,
        "watchdog_alerts_enabled",
        &[],
        i32::from(alerts_enabled),
    );

    let stored = |monitor: &MonitorDefinition| {
        snapshot
            .monitors
            .iter()
            .find(|row| row.monitor_id == monitor.id)
    };

    family(
        &mut out,
        "watchdog_monitor_status",
        "1 for the current status of a monitor, 0 for every other status. A monitor that has not been checked is unknown.",
    );
    for monitor in monitors {
        let current = stored(monitor)
            .and_then(|row| MonitorStatus::parse(&row.status))
            .unwrap_or(MonitorStatus::Unknown);
        for status in STATUSES {
            sample(
                &mut out,
                "watchdog_monitor_status",
                &[
                    ("project", &monitor.project_id),
                    ("monitor", &monitor.id),
                    ("status", status.as_str()),
                ],
                i32::from(status == current),
            );
        }
    }

    family(
        &mut out,
        "watchdog_monitor_maintenance",
        "1 while the monitor is inside a maintenance window and is not checked, 0 otherwise.",
    );
    for monitor in monitors {
        sample(
            &mut out,
            "watchdog_monitor_maintenance",
            &[("project", &monitor.project_id), ("monitor", &monitor.id)],
            i32::from(in_maintenance.iter().any(|id| id == monitor.id)),
        );
    }

    let mut per_monitor =
        |name: &str,
         help: &str,
         value: &dyn Fn(&watchdog_store::MonitorGauge) -> Option<String>| {
            family(&mut out, name, help);
            for monitor in monitors {
                if let Some(value) = stored(monitor).and_then(value) {
                    sample(
                        &mut out,
                        name,
                        &[("project", &monitor.project_id), ("monitor", &monitor.id)],
                        value,
                    );
                }
            }
        };
    per_monitor(
        "watchdog_monitor_last_check_timestamp_seconds",
        "When the monitor was last checked, as Unix time.",
        &|row| row.last_check_at.map(|at| seconds(at).to_string()),
    );
    per_monitor(
        "watchdog_monitor_last_success_timestamp_seconds",
        "When a check of the monitor last passed, as Unix time.",
        &|row| row.last_success_at.map(|at| seconds(at).to_string()),
    );
    per_monitor(
        "watchdog_monitor_latency_seconds",
        "How long the last check took, when it measured a response.",
        &|row| row.last_latency_ms.map(|ms| seconds(ms).to_string()),
    );
    per_monitor(
        "watchdog_monitor_consecutive_failures",
        "Failed checks in a row.",
        &|row| Some(row.consecutive_failures.to_string()),
    );

    family(
        &mut out,
        "watchdog_incidents_open",
        "Open incidents per project and severity.",
    );
    for row in &snapshot.open_incidents {
        sample(
            &mut out,
            "watchdog_incidents_open",
            &[("project", &row.first), ("severity", &row.second)],
            row.count,
        );
    }

    family(
        &mut out,
        "watchdog_outbox_alerts",
        "Stored alerts per destination and delivery state.",
    );
    for row in &snapshot.outbox {
        sample(
            &mut out,
            "watchdog_outbox_alerts",
            &[("destination", &row.first), ("state", &row.second)],
            row.count,
        );
    }

    family(
        &mut out,
        "watchdog_job_last_start_timestamp_seconds",
        "When a scheduled job last started, as Unix time.",
    );
    for run in &snapshot.runs {
        if let Some(at) = run.started_at {
            sample(
                &mut out,
                "watchdog_job_last_start_timestamp_seconds",
                &[("job", &run.name)],
                seconds(at),
            );
        }
    }
    family(
        &mut out,
        "watchdog_job_last_success_timestamp_seconds",
        "When a scheduled job last finished without an error, as Unix time.",
    );
    for run in &snapshot.runs {
        if let Some(at) = run.success_at {
            sample(
                &mut out,
                "watchdog_job_last_success_timestamp_seconds",
                &[("job", &run.name)],
                seconds(at),
            );
        }
    }
    family(
        &mut out,
        "watchdog_job_last_run_failed",
        "1 when the last run of a scheduled job ended with an error.",
    );
    for run in &snapshot.runs {
        sample(
            &mut out,
            "watchdog_job_last_run_failed",
            &[("job", &run.name)],
            i32::from(run.error.is_some()),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use watchdog_core::status::RunView;
    use watchdog_store::{LabelledCount, MonitorGauge};

    use super::*;

    fn monitors() -> Vec<MonitorDefinition> {
        watchdog_core::catalog::monitors()
            .into_iter()
            .take(2)
            .collect()
    }

    fn page(snapshot: &MetricsSnapshot, monitors: &[MonitorDefinition]) -> String {
        render(&MetricsView {
            snapshot,
            monitors,
            in_maintenance: &[],
            checks_enabled: true,
            alerts_enabled: false,
        })
    }

    #[test]
    fn every_monitor_says_whether_it_is_in_maintenance() {
        let monitors = monitors();
        let text = render(&MetricsView {
            snapshot: &MetricsSnapshot::default(),
            monitors: &monitors,
            in_maintenance: &[monitors[1].id.to_string()],
            checks_enabled: true,
            alerts_enabled: true,
        });
        for (monitor, value) in [(&monitors[0], 0), (&monitors[1], 1)] {
            assert!(text.contains(&format!(
                "watchdog_monitor_maintenance{{project=\"{}\",monitor=\"{}\"}} {value}\n",
                monitor.project_id, monitor.id
            )));
        }
    }

    #[test]
    fn a_monitor_has_one_series_per_status_and_exactly_one_is_set() {
        let monitors = monitors();
        let first = &monitors[0];
        let snapshot = MetricsSnapshot {
            monitors: vec![MonitorGauge {
                monitor_id: first.id.to_string(),
                project_id: first.project_id.to_string(),
                status: "down".to_string(),
                last_check_at: Some(1_780_000_123_456),
                last_success_at: None,
                last_latency_ms: Some(250),
                last_error_class: None,
                consecutive_failures: 3,
            }],
            ..MetricsSnapshot::default()
        };
        let text = page(&snapshot, &monitors);
        let labels = format!("project=\"{}\",monitor=\"{}\"", first.project_id, first.id);
        assert!(text.contains(&format!(
            "watchdog_monitor_status{{{labels},status=\"down\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "watchdog_monitor_status{{{labels},status=\"healthy\"}} 0\n"
        )));
        let set = text
            .lines()
            .filter(|line| {
                line.starts_with("watchdog_monitor_status{")
                    && line.contains(&labels)
                    && line.ends_with(" 1")
            })
            .count();
        assert_eq!(set, 1);
        assert!(text.contains(&format!(
            "watchdog_monitor_last_check_timestamp_seconds{{{labels}}} 1780000123.456\n"
        )));
        assert!(text.contains(&format!(
            "watchdog_monitor_latency_seconds{{{labels}}} 0.25\n"
        )));
        assert!(text.contains(&format!(
            "watchdog_monitor_consecutive_failures{{{labels}}} 3\n"
        )));
        // A check has never passed, so there is no success time to report.
        assert!(!text.contains(&format!(
            "watchdog_monitor_last_success_timestamp_seconds{{{labels}}}"
        )));
    }

    #[test]
    fn a_monitor_that_was_never_checked_is_unknown() {
        let monitors = monitors();
        let second = &monitors[1];
        let text = page(&MetricsSnapshot::default(), &monitors);
        assert!(text.contains(&format!(
            "watchdog_monitor_status{{project=\"{}\",monitor=\"{}\",status=\"unknown\"}} 1\n",
            second.project_id, second.id
        )));
        assert!(!text.contains("watchdog_monitor_last_check_timestamp_seconds{"));
    }

    #[test]
    fn a_stored_row_for_a_monitor_that_is_switched_off_is_left_out() {
        let snapshot = MetricsSnapshot {
            monitors: vec![MonitorGauge {
                monitor_id: "retired".to_string(),
                project_id: "shop".to_string(),
                status: "down".to_string(),
                last_check_at: Some(1),
                last_success_at: None,
                last_latency_ms: None,
                last_error_class: None,
                consecutive_failures: 9,
            }],
            ..MetricsSnapshot::default()
        };
        assert!(!page(&snapshot, &monitors()).contains("retired"));
    }

    #[test]
    fn incidents_outbox_and_jobs_are_reported() {
        let snapshot = MetricsSnapshot {
            open_incidents: vec![LabelledCount {
                first: "shop".to_string(),
                second: "critical".to_string(),
                count: 2,
            }],
            outbox: vec![LabelledCount {
                first: "telegram".to_string(),
                second: "failed".to_string(),
                count: 4,
            }],
            runs: vec![
                RunView {
                    name: "checks".to_string(),
                    started_at: Some(2_000),
                    finished_at: Some(3_000),
                    success_at: Some(3_000),
                    error: None,
                },
                RunView {
                    name: "updates".to_string(),
                    started_at: Some(5_000),
                    finished_at: Some(6_000),
                    success_at: None,
                    error: Some("update_cycle_failed".to_string()),
                },
            ],
            ..MetricsSnapshot::default()
        };
        let text = page(&snapshot, &[]);
        assert!(
            text.contains("watchdog_incidents_open{project=\"shop\",severity=\"critical\"} 2\n")
        );
        assert!(
            text.contains("watchdog_outbox_alerts{destination=\"telegram\",state=\"failed\"} 4\n")
        );
        assert!(text.contains("watchdog_job_last_success_timestamp_seconds{job=\"checks\"} 3\n"));
        assert!(!text.contains("watchdog_job_last_success_timestamp_seconds{job=\"updates\"}"));
        assert!(text.contains("watchdog_job_last_run_failed{job=\"checks\"} 0\n"));
        assert!(text.contains("watchdog_job_last_run_failed{job=\"updates\"} 1\n"));
        assert!(text.contains("watchdog_checks_enabled 1\n"));
        assert!(text.contains("watchdog_alerts_enabled 0\n"));
        assert!(text.contains(&format!(
            "watchdog_build_info{{version=\"{}\",schema=\"{SCHEMA_VERSION}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        )));
    }

    #[test]
    fn every_line_is_a_comment_or_a_sample_and_every_metric_is_declared_once() {
        let monitors = monitors();
        let snapshot = MetricsSnapshot {
            monitors: vec![MonitorGauge {
                monitor_id: monitors[0].id.to_string(),
                project_id: monitors[0].project_id.to_string(),
                status: "healthy".to_string(),
                last_check_at: Some(1_000),
                last_success_at: Some(1_000),
                last_latency_ms: Some(12),
                last_error_class: None,
                consecutive_failures: 0,
            }],
            ..MetricsSnapshot::default()
        };
        let text = page(&snapshot, &monitors);
        assert!(text.ends_with('\n'));
        let mut declared = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let name = rest.split(' ').next().unwrap();
                assert!(!declared.contains(&name), "{name} is declared twice");
                declared.push(name);
                assert!(rest.ends_with(" gauge"));
            } else if !line.starts_with("# HELP ") {
                let name = line.split(['{', ' ']).next().unwrap();
                assert_eq!(declared.last(), Some(&name), "{line}");
                let value = line.rsplit(' ').next().unwrap();
                assert!(value.parse::<f64>().is_ok(), "{line}");
            }
        }
        assert!(declared.len() >= 10);
    }

    #[test]
    fn a_label_value_cannot_break_out_of_its_quotes() {
        let snapshot = MetricsSnapshot {
            runs: vec![RunView {
                name: "a\"b\\c\nd".to_string(),
                started_at: None,
                finished_at: None,
                success_at: None,
                error: None,
            }],
            ..MetricsSnapshot::default()
        };
        let text = page(&snapshot, &[]);
        assert!(text.contains("watchdog_job_last_run_failed{job=\"a\\\"b\\\\c\\nd\"} 0\n"));
    }
}
