//! Check results and the incidents a check opens, closes or reminds.

use rusqlite::{params, OptionalExtension};
use watchdog_core::domain::{
    IncidentKind, MonitorMemory, MonitorStatus, NoticeEvent, OpenIncident, Severity,
};

use crate::model::{CommitOutcome, LoadedMemory, StoreError};
use crate::request::CheckCommit;
use crate::sql;

use super::{logical_notification_id, SqliteStore};

impl SqliteStore {
    pub fn monitor_observations(&self) -> Result<Vec<serde_json::Value>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::status::MONITOR_OBSERVATIONS)?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({
            "monitor_id": r.get::<_, String>(0)?, "status": r.get::<_, Option<String>>(1)?,
            "last_check_at": r.get::<_, Option<i64>>(2)?, "last_error_class": r.get::<_, Option<String>>(3)?,
            "received_at": r.get::<_, Option<i64>>(4)?, "reported_at": r.get::<_, Option<i64>>(5)?,
            "loop_at": r.get::<_, Option<i64>>(6)?, "progress_changed_at": r.get::<_, Option<i64>>(7)?,
            "idle": r.get::<_, Option<i64>>(8)?,
        })))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn load_memory(&self, monitor_id: &str) -> Result<LoadedMemory, StoreError> {
        let conn = self.lock()?;
        let state = conn
            .query_row(sql::monitor::LOAD_STATE, params![monitor_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            })
            .optional()?;
        let Some((
            status,
            successes,
            failures,
            failure_kind,
            version,
            generation,
            unknowns,
            unknown_since,
            unknown_reason,
        )) = state
        else {
            return Ok(LoadedMemory {
                memory: MonitorMemory::empty(),
                generation: 0,
            });
        };
        let mut memory = MonitorMemory::empty();
        memory.status = MonitorStatus::parse(&status).ok_or(StoreError::Invalid)?;
        memory.consecutive_successes = successes;
        memory.consecutive_failures = failures;
        memory.failure_kind = failure_kind.as_deref().and_then(MonitorStatus::parse);
        memory.observed_version = version;
        memory.consecutive_unknowns = unknowns;
        memory.unknown_since = unknown_since;
        memory.last_unknown_reason = unknown_reason;
        let mut stmt = conn.prepare(sql::incident::LOAD_OPEN)?;
        let rows = stmt.query_map(params![monitor_id], |row| {
            Ok(OpenIncident {
                id: row.get(0)?,
                kind: IncidentKind::parse(&row.get::<_, String>(1)?)
                    .unwrap_or(IncidentKind::Outage),
                severity: Severity::parse(&row.get::<_, String>(2)?).unwrap_or(Severity::Warning),
                opened_at: row.get(3)?,
                reminder_count: row.get(4)?,
                last_reminder_at: row.get(5)?,
                silenced_until: row.get(6)?,
                acked_at: row.get(7)?,
                decision_generation: row.get(8)?,
                critical_at: row.get(9)?,
                secondary_paged_at: row.get(10)?,
            })
        })?;
        for incident in rows {
            let incident = incident?;
            if incident.kind == IncidentKind::Inconclusive {
                memory.integrity_incident = Some(incident);
            } else {
                memory.open_incident = Some(incident);
            }
        }
        Ok(LoadedMemory { memory, generation })
    }

    pub fn commit_check(&self, commit: &CheckCommit<'_>) -> Result<CommitOutcome, StoreError> {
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
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let next_generation = previous_generation + 1;
        let commit_token = uuid::Uuid::new_v4().to_string();
        let success_at = (check.status == MonitorStatus::Healthy).then_some(now);
        let failure_at = matches!(
            check.status,
            MonitorStatus::Down | MonitorStatus::Degraded | MonitorStatus::Misconfigured
        )
        .then_some(now);
        let changed = tx.execute(
            sql::monitor::COMMIT_STATE,
            params![
                monitor_id,
                project_id,
                memory.status.as_str(),
                memory.consecutive_successes,
                memory.consecutive_failures,
                memory.failure_kind.map(MonitorStatus::as_str),
                now,
                success_at,
                failure_at,
                check.error_class,
                check.latency_ms,
                check.summary,
                memory.observed_version,
                next_generation,
                now,
                memory.consecutive_unknowns,
                memory.unknown_since,
                memory.last_unknown_reason,
                commit_token,
                previous_generation,
                catalog.generation,
                catalog.revision_id,
            ],
        )?;
        if changed == 0 {
            tx.rollback()?;
            return Ok(CommitOutcome { committed: false });
        }
        if record_history {
            let status = check.status.as_str();
            tx.execute(
                sql::history::RECORD_ROLLUP,
                params![
                    monitor_id,
                    sql::history::day_of(now),
                    status,
                    check.latency_ms,
                    next_generation,
                    commit_token,
                    now,
                ],
            )?;
            tx.execute(
                sql::history::RECORD_CHECK,
                params![
                    monitor_id,
                    now,
                    status,
                    check.latency_ms,
                    check.error_class,
                    next_generation,
                    commit_token,
                    catalog.revision_id,
                ],
            )?;
        }
        for item in notices {
            match item.event {
                NoticeEvent::Open => {
                    tx.execute(
                        sql::incident::OPEN,
                        params![
                            item.incident_id,
                            monitor_id,
                            project_id,
                            item.kind.as_str(),
                            item.severity.as_str(),
                            item.occurred_at,
                            item.reason,
                            now,
                            next_generation,
                            commit_token,
                            catalog.revision_id,
                        ],
                    )?;
                }
                NoticeEvent::Escalate => {
                    tx.execute(
                        sql::incident::ESCALATE,
                        params![
                            now,
                            item.incident_id,
                            monitor_id,
                            next_generation,
                            commit_token
                        ],
                    )?;
                }
                NoticeEvent::Close => {
                    tx.execute(
                        sql::incident::CLOSE,
                        params![
                            now,
                            item.reason,
                            item.incident_id,
                            monitor_id,
                            next_generation,
                            commit_token
                        ],
                    )?;
                }
                NoticeEvent::Remind => {
                    tx.execute(
                        sql::incident::REMIND,
                        params![
                            now,
                            item.incident_id,
                            item.decision_generation,
                            item.reminder_count,
                            monitor_id,
                            next_generation,
                            commit_token,
                        ],
                    )?;
                }
                NoticeEvent::Unacknowledged => {
                    tx.execute(
                        sql::incident::PAGE_SECONDARY,
                        params![
                            now,
                            item.incident_id,
                            item.decision_generation,
                            monitor_id,
                            next_generation,
                            commit_token,
                        ],
                    )?;
                }
            }
        }
        for alert in alerts {
            let guard = commit.enqueue_guard(alert);
            tx.execute(
                sql::incident::ENQUEUE,
                params![
                    alert.id,
                    alert.alert_class.as_str(),
                    alert.incident_id,
                    alert.monitor_id,
                    alert.project_id,
                    alert.dedupe_key,
                    alert.destination.as_str(),
                    alert.severity.as_str(),
                    alert.text,
                    now,
                    logical_notification_id(&alert.dedupe_key),
                    next_generation,
                    commit_token,
                    guard.kind,
                    guard.incident_id,
                    guard.decision_generation,
                    guard.reminder_count_after,
                ],
            )?;
        }
        tx.commit()?;
        Ok(CommitOutcome { committed: true })
    }

    pub fn last_checks(&self) -> Result<Vec<(String, Option<i64>)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::monitor::LAST_CHECKS)?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
