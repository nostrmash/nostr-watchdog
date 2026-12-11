//! Check results and the incidents a check opens, closes or reminds.

use serde_json::Value;
use watchdog_core::domain::{
    IncidentKind, MonitorMemory, MonitorStatus, NoticeEvent, OpenIncident, Severity,
};
use watchdog_store::sql;
use watchdog_store::{CheckCommit, CommitOutcome, LoadedMemory, StoreError};

use super::{as_i64, as_opt_i64, as_text, number, optional_number, optional_text, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn load_memory(&self, monitor_id: &str) -> Result<LoadedMemory, StoreError> {
        let Some(row) = self
            .first(sql::monitor::LOAD_STATE, &[text(monitor_id)])
            .await?
        else {
            return Ok(LoadedMemory {
                memory: MonitorMemory::empty(),
                generation: 0,
            });
        };
        let mut memory = MonitorMemory::empty();
        memory.status =
            MonitorStatus::parse(&as_text(&row["status"])).ok_or(StoreError::Invalid)?;
        memory.consecutive_successes = as_i64(&row["consecutive_successes"]);
        memory.consecutive_failures = as_i64(&row["consecutive_failures"]);
        memory.failure_kind = row["failure_kind"].as_str().and_then(MonitorStatus::parse);
        memory.observed_version = row["observed_version"].as_str().map(str::to_string);
        memory.consecutive_unknowns = as_i64(&row["consecutive_unknowns"]);
        memory.unknown_since = as_opt_i64(&row["unknown_since"]);
        memory.last_unknown_reason = row["last_unknown_reason"].as_str().map(str::to_string);
        let incidents = self
            .all(sql::incident::LOAD_OPEN, &[text(monitor_id)])
            .await?;
        for incident in incidents {
            let open = OpenIncident {
                id: as_text(&incident["id"]),
                kind: IncidentKind::parse(&as_text(&incident["kind"]))
                    .unwrap_or(IncidentKind::Outage),
                severity: Severity::parse(&as_text(&incident["severity"]))
                    .unwrap_or(Severity::Warning),
                opened_at: as_i64(&incident["opened_at"]),
                reminder_count: as_i64(&incident["reminder_count"]),
                last_reminder_at: as_opt_i64(&incident["last_reminder_at"]),
                silenced_until: as_opt_i64(&incident["silenced_until"]),
                acked_at: as_opt_i64(&incident["acked_at"]),
                decision_generation: as_i64(&incident["decision_generation"]),
                critical_at: as_opt_i64(&incident["critical_at"]),
                secondary_paged_at: as_opt_i64(&incident["secondary_paged_at"]),
            };
            if open.kind == IncidentKind::Inconclusive {
                memory.integrity_incident = Some(open);
            } else {
                memory.open_incident = Some(open);
            }
        }
        Ok(LoadedMemory {
            memory,
            generation: as_i64(&row["generation"]),
        })
    }

    pub(crate) async fn commit_check(
        &self,
        commit: &CheckCommit<'_>,
    ) -> Result<CommitOutcome, StoreError> {
        let CheckCommit {
            monitor_id,
            project_id,
            previous_generation,
            memory,
            check,
            now,
            notices,
            alerts,
            record_history,
            catalog,
        } = *commit;
        let next_generation = previous_generation + 1;
        let commit_token = uuid::Uuid::new_v4().to_string();
        let success_at = (check.status == MonitorStatus::Healthy).then_some(now);
        let failure_at = matches!(
            check.status,
            MonitorStatus::Down | MonitorStatus::Degraded | MonitorStatus::Misconfigured
        )
        .then_some(now);
        let state = self.prepare(
            sql::monitor::COMMIT_STATE,
            &[
                text(monitor_id),
                text(project_id),
                text(memory.status.as_str()),
                number(memory.consecutive_successes),
                number(memory.consecutive_failures),
                optional_text(memory.failure_kind.map(MonitorStatus::as_str)),
                number(now),
                optional_number(success_at),
                optional_number(failure_at),
                optional_text(check.error_class.as_deref()),
                optional_number(check.latency_ms),
                text(&check.summary),
                optional_text(memory.observed_version.as_deref()),
                number(next_generation),
                number(now),
                number(memory.consecutive_unknowns),
                optional_number(memory.unknown_since),
                optional_text(memory.last_unknown_reason.as_deref()),
                text(&commit_token),
                number(previous_generation),
                number(catalog.generation),
                number(catalog.revision_id),
            ],
        )?;
        let mut statements = vec![state];
        if record_history {
            let status = check.status.as_str();
            statements.push(self.prepare(
                sql::history::RECORD_ROLLUP,
                &[
                    text(monitor_id),
                    number(sql::history::day_of(now)),
                    text(status),
                    optional_number(check.latency_ms),
                    number(next_generation),
                    text(&commit_token),
                    number(now),
                ],
            )?);
            statements.push(self.prepare(
                sql::history::RECORD_CHECK,
                &[
                    text(monitor_id),
                    number(now),
                    text(status),
                    optional_number(check.latency_ms),
                    optional_text(check.error_class.as_deref()),
                    number(next_generation),
                    text(&commit_token),
                    number(catalog.revision_id),
                ],
            )?);
        }
        for item in notices {
            let statement = match item.event {
                NoticeEvent::Open => self.prepare(
                    sql::incident::OPEN,
                    &[
                        text(&item.incident_id),
                        text(monitor_id),
                        text(project_id),
                        text(item.kind.as_str()),
                        text(item.severity.as_str()),
                        number(item.occurred_at),
                        text(&item.reason),
                        number(now),
                        number(next_generation),
                        text(&commit_token),
                        number(catalog.revision_id),
                    ],
                )?,
                NoticeEvent::Escalate => self.prepare(
                    sql::incident::ESCALATE,
                    &[
                        number(now),
                        text(&item.incident_id),
                        text(monitor_id),
                        number(next_generation),
                        text(&commit_token),
                    ],
                )?,
                NoticeEvent::Close => self.prepare(
                    sql::incident::CLOSE,
                    &[
                        number(now),
                        text(&item.reason),
                        text(&item.incident_id),
                        text(monitor_id),
                        number(next_generation),
                        text(&commit_token),
                    ],
                )?,
                NoticeEvent::Remind => self.prepare(
                    sql::incident::REMIND,
                    &[
                        number(now),
                        text(&item.incident_id),
                        number(item.decision_generation),
                        number(item.reminder_count),
                        text(monitor_id),
                        number(next_generation),
                        text(&commit_token),
                    ],
                )?,
                NoticeEvent::Unacknowledged => self.prepare(
                    sql::incident::PAGE_SECONDARY,
                    &[
                        number(now),
                        text(&item.incident_id),
                        number(item.decision_generation),
                        text(monitor_id),
                        number(next_generation),
                        text(&commit_token),
                    ],
                )?,
            };
            statements.push(statement);
        }
        for alert in alerts {
            let guard = commit.enqueue_guard(alert);
            statements.push(self.prepare(
                sql::incident::ENQUEUE,
                &[
                    text(&alert.id),
                    text(alert.alert_class.as_str()),
                    optional_text(alert.incident_id.as_deref()),
                    text(&alert.monitor_id),
                    text(&alert.project_id),
                    text(&alert.dedupe_key),
                    text(alert.destination.as_str()),
                    text(alert.severity.as_str()),
                    text(&alert.text),
                    number(now),
                    text(watchdog_core::settings::logical_notification_key(
                        &alert.dedupe_key,
                    )),
                    number(next_generation),
                    text(&commit_token),
                    number(guard.kind),
                    text(guard.incident_id),
                    number(guard.decision_generation),
                    number(guard.reminder_count_after),
                ],
            )?);
        }
        let results = self
            .db
            .batch(statements)
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        let changed = results
            .first()
            .and_then(|result| result.meta().ok().flatten())
            .and_then(|meta| meta.changes)
            .unwrap_or(0);
        Ok(CommitOutcome {
            committed: changed > 0,
        })
    }

    pub(crate) async fn last_checks(&self) -> Result<Vec<(String, Option<i64>)>, StoreError> {
        let rows = self.all(sql::monitor::LAST_CHECKS, &[]).await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    as_text(&row["monitor_id"]),
                    as_opt_i64(&row["last_check_at"]),
                )
            })
            .collect())
    }

    pub(crate) async fn monitor_observations(&self) -> Result<Vec<Value>, StoreError> {
        self.all(sql::status::MONITOR_OBSERVATIONS, &[]).await
    }
}
