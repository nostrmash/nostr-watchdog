//! The alert outbox: queueing, claims, envelopes, finishing and settlement.

use rusqlite::{params, Connection, OptionalExtension};
use watchdog_core::domain::{AlertDraft, DeliveryState, Destination};

use crate::model::{
    ClaimOwnership, DeadLetterExport, FailedAlert, OutboxLabels, OutboxRow, RetryMode, StoreError,
};
use crate::request::{Completion, DeliveryFinish, OutboxClaim, TransportReport};
use crate::sql;

use super::{logical_notification_id, SqliteStore};

impl SqliteStore {
    pub fn transport_evidence(&self) -> Result<serde_json::Value, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT project_id, destination, id, state, message_state, push_state, updated_at
             FROM (SELECT project_id, destination, id, state, message_state, push_state, updated_at, row_number() OVER (
                 PARTITION BY project_id, destination ORDER BY updated_at DESC, id DESC
             ) AS position FROM alert_outbox WHERE alert_class <> 'transport_health')
             WHERE position = 1 ORDER BY project_id, destination",
        )?;
        let mut latest = std::collections::BTreeMap::<String, Vec<serde_json::Value>>::new();
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            latest
                .entry(r.get(0)?)
                .or_default()
                .push(serde_json::json!({
                    "destination": r.get::<_, String>(1)?, "alertId": r.get::<_, String>(2)?,
                    "state": r.get::<_, String>(3)?, "messageState": r.get::<_, Option<String>>(4)?,
                    "pushState": r.get::<_, Option<String>>(5)?, "updatedAt": r.get::<_, i64>(6)?,
                }));
        }
        let projects = watchdog_core::catalog::projects()
            .iter()
            .map(|p| {
                serde_json::json!({
                    "projectId": p.id, "latestDeliveries": latest.remove(p.id.as_ref()).unwrap_or_default(),
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::json!({"contract": "watchdog-transport-evidence-v1", "projects": projects}))
    }

    pub fn insert_alert(&self, alert: &AlertDraft, now: i64) -> Result<(), StoreError> {
        self.lock()?.execute(
            sql::outbox::INSERT,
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
            ],
        )?;
        Ok(())
    }

    pub fn insert_alert_if_allowed(
        &self,
        alert: &AlertDraft,
        now: i64,
        prefix: &str,
        since: i64,
        limit: i64,
    ) -> Result<bool, StoreError> {
        let pattern = format!("{prefix}%");
        let conn = self.lock()?;
        let changed = conn.execute(
            sql::outbox::INSERT_IF_ALLOWED,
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
                pattern,
                since,
                limit,
                logical_notification_id(&alert.dedupe_key),
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn count_recent(&self, prefix: &str, since: i64) -> Result<i64, StoreError> {
        let pattern = format!("{prefix}%");
        let count =
            self.lock()?
                .query_row(sql::outbox::COUNT_RECENT, params![pattern, since], |row| {
                    row.get(0)
                })?;
        Ok(count)
    }

    pub fn claim_outbox(&self, claim: &OutboxClaim<'_>) -> Result<Vec<OutboxRow>, StoreError> {
        let OutboxClaim {
            now,
            claim_until,
            destination,
            limit,
            kind,
            oldest,
            runtime_id,
        } = *claim;
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::outbox::CLAIM_CANDIDATES)?;
        let ids: Vec<String> = stmt
            .query_map(
                params![
                    now,
                    destination.map(Destination::as_str),
                    kind.as_str(),
                    oldest,
                    limit
                ],
                |row| row.get(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut claimed = Vec::new();
        for id in ids {
            let token = uuid::Uuid::new_v4().to_string();
            let changed = conn.execute(
                sql::outbox::CLAIM,
                params![claim_until, token, runtime_id, now, id],
            )?;
            if changed > 0 {
                match read_outbox(&conn, &id) {
                    Ok(Some(mut row)) => {
                        row.claim_token = Some(token);
                        row.claim_until = Some(claim_until);
                        row.state = DeliveryState::Retrying;
                        claimed.push(row);
                    }
                    Ok(None) => {}
                    Err(StoreError::Invalid) => {
                        conn.execute(sql::outbox::FAIL_INVALID_ROW, params![now, id, token])?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(claimed)
    }

    pub fn claim_row(
        &self,
        id: &str,
        now: i64,
        claim_until: i64,
    ) -> Result<Option<String>, StoreError> {
        let token = uuid::Uuid::new_v4().to_string();
        let changed = self.lock()?.execute(
            "UPDATE alert_outbox SET claim_until = ?1, claim_token = ?2, state = 'retrying', updated_at = ?3
             WHERE id = ?4 AND state IN ('queued', 'retrying') AND (claim_until IS NULL OR claim_until < ?3)",
            params![claim_until, token, now, id],
        )?;
        Ok(if changed > 0 { Some(token) } else { None })
    }

    pub fn extend_claim(
        &self,
        id: &str,
        token: &str,
        claim_until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let changed = self.lock()?.execute(
            sql::outbox::EXTEND_CLAIM,
            params![claim_until, id, token, now],
        )?;
        Ok(changed > 0)
    }

    pub fn outbox_state(&self, id: &str) -> Result<Option<String>, StoreError> {
        self.lock()?
            .query_row(sql::outbox::STATE, params![id], |row| row.get(0))
            .optional()
            .map_err(StoreError::from)
    }

    pub fn save_envelope(
        &self,
        id: &str,
        token: &str,
        envelope: &str,
        now: i64,
    ) -> Result<&'static str, StoreError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            sql::outbox::SAVE_ENVELOPE,
            params![envelope, now, id, token],
        )?;
        if changed > 0 {
            return Ok("saved");
        }
        let existing: Option<Option<String>> = conn
            .query_row(sql::outbox::READ_ENVELOPE, params![id], |row| row.get(0))
            .optional()?;
        Ok(if existing.flatten().is_some() {
            "exists"
        } else {
            "lost"
        })
    }

    pub fn read_envelope(&self, id: &str) -> Result<Option<String>, StoreError> {
        self.lock()?
            .query_row(sql::outbox::READ_ENVELOPE, params![id], |row| row.get(0))
            .optional()
            .map(|value| value.flatten())
            .map_err(StoreError::from)
    }

    pub fn finish_delivery(&self, finish: &DeliveryFinish<'_>) -> Result<bool, StoreError> {
        let DeliveryFinish {
            id,
            token,
            state,
            attempt_count,
            next_attempt_at,
            now,
            report:
                TransportReport {
                    error,
                    accepted_relays,
                    failed_relays,
                    message_phase,
                    push_phase,
                    message_event_id,
                    push_envelope,
                },
        } = *finish;
        let changed = self.lock()?.execute(
            sql::outbox::FINISH_DELIVERY,
            params![
                state.as_str(),
                attempt_count,
                next_attempt_at,
                error,
                accepted_relays,
                failed_relays,
                message_phase,
                push_phase,
                message_event_id,
                push_envelope,
                now,
                id,
                token,
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn retry_dead_letter(&self, id: &str, now: i64) -> Result<RetryMode, StoreError> {
        let conn = self.lock()?;
        let existing: Option<(String, Option<String>)> = conn
            .query_row(sql::outbox::DEAD_LETTER, params![id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let Some((destination, envelope)) = existing else {
            return Ok(RetryMode::Missing);
        };
        let mode = RetryMode::for_failed(Destination::parse(&destination), envelope.is_some());
        conn.execute(sql::outbox::REQUEUE_DEAD_LETTER, params![now, id])?;
        Ok(mode)
    }

    pub fn latest_outbox_state(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                sql::outbox::LATEST_DESTINATION,
                params![destination],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn latest_destination_at(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                sql::outbox::LATEST_DESTINATION_AT,
                params![destination],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn latest_project_delivery(
        &self,
        destination: &str,
        project_id: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                sql::outbox::LATEST_PROJECT,
                params![destination, project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn export_dead_letters(&self) -> Result<Vec<DeadLetterExport>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::outbox::EXPORT_FAILED)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DeadLetterExport {
                    destination: row.get(0)?,
                    state: row.get(1)?,
                    message_state: row.get(2)?,
                    attempt_count: row.get(3)?,
                    message_attempts: row.get(4)?,
                    push_attempts: row.get(5)?,
                    updated_at: row.get(6)?,
                    last_error: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_delivery_evidence(&self) -> Result<Vec<crate::DeliveryEvidence>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::outbox::LIST_EVIDENCE)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(crate::DeliveryEvidence {
                    id: row.get(0)?,
                    incident_id: row.get(1)?,
                    monitor_id: row.get(2)?,
                    destination: row.get(3)?,
                    state: row.get(4)?,
                    message_state: row.get(5)?,
                    push_state: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_failed(&self) -> Result<Vec<FailedAlert>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::outbox::LIST_FAILED)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(FailedAlert {
                    id: row.get(0)?,
                    monitor_id: row.get(1)?,
                    destination: row.get(2)?,
                    last_error: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn read_outbox_row(&self, id: &str) -> Result<Option<OutboxRow>, StoreError> {
        let conn = self.lock()?;
        read_outbox(&conn, id)
    }

    pub fn finish_with_fallback(
        &self,
        finish: &DeliveryFinish<'_>,
        completion: &Completion<'_>,
    ) -> Result<bool, StoreError> {
        let DeliveryFinish {
            id,
            token,
            state,
            attempt_count,
            next_attempt_at,
            now,
            report:
                TransportReport {
                    error,
                    accepted_relays,
                    failed_relays,
                    message_phase,
                    push_phase,
                    message_event_id,
                    push_envelope,
                },
        } = *finish;
        let Completion {
            logical_id,
            fallback,
            counters,
            projection,
        } = *completion;
        let completion = uuid::Uuid::new_v4().to_string();
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(
            sql::outbox::FINISH,
            params![
                state.as_str(),
                attempt_count,
                next_attempt_at,
                error,
                accepted_relays,
                failed_relays,
                message_phase,
                push_phase,
                message_event_id,
                push_envelope,
                now,
                logical_id,
                id,
                token,
                completion,
                counters.message_submissions,
                counters.message_publications,
                counters.message_reconciles,
                counters.ambiguous_reconciles,
                counters.token_waits,
                counters.push_publications,
                counters.push_reconciles,
                // The fallback gate is off: this transaction rolls back when the
                // fallback cannot be inserted.
                0,
                Option::<&str>::None,
                projection,
            ],
        )?;
        if changed == 0 {
            tx.rollback()?;
            return Ok(false);
        }
        if let Some(alert) = fallback {
            let logical = logical_notification_id(&alert.dedupe_key);
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO alert_outbox (
                    id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
                    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
                 FROM alert_outbox AS finished
                 WHERE finished.id = ?12 AND finished.completion_token = ?13
                   AND NOT EXISTS (
                     SELECT 1 FROM alert_outbox
                     WHERE destination = 'telegram' AND logical_id = ?11 AND id != ?1
                   )",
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
                    logical,
                    id,
                    completion,
                ],
            )?;
            if inserted == 0 {
                let existing: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE destination = 'telegram' AND logical_id = ?1",
                    params![logical],
                    |row| row.get(0),
                )?;
                if existing == 0 {
                    tx.rollback()?;
                    return Ok(false);
                }
            }
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn claim_ownership(
        &self,
        id: &str,
        token: &str,
        now: i64,
    ) -> Result<ClaimOwnership, StoreError> {
        let row = self
            .lock()?
            .query_row(sql::outbox::CLAIM_OWNERSHIP, params![id], |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                ))
            });
        match row {
            Ok((Some(stored), Some(until))) if stored == token && until >= now => {
                Ok(ClaimOwnership::Active { until })
            }
            Ok((Some(stored), _)) if stored == token => Ok(ClaimOwnership::Expired),
            Ok((None, _)) => Ok(ClaimOwnership::Lost),
            Ok(_) => Ok(ClaimOwnership::Lost),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(ClaimOwnership::Missing),
            Err(error) => Err(error.into()),
        }
    }

    pub fn release_open_claims(&self, runtime_id: &str, now: i64) -> Result<usize, StoreError> {
        if runtime_id.is_empty() {
            return Ok(0);
        }
        Ok(self
            .lock()?
            .execute(sql::outbox::RELEASE_OPEN_CLAIMS, params![now, runtime_id])?)
    }

    pub fn settle_expired(&self, now: i64) -> Result<usize, StoreError> {
        let ids = self.settlement_ids(now)?;
        let mut settled = 0;
        for id in ids {
            if self.settle_one(&id, now, None)? {
                settled += 1;
            }
        }
        Ok(settled)
    }

    pub fn settlement_ids(&self, now: i64) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::outbox::SETTLEMENT_IDS)?;
        let rows = stmt.query_map(params![now], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn settle_one(
        &self,
        id: &str,
        now: i64,
        fallback: Option<&AlertDraft>,
    ) -> Result<bool, StoreError> {
        let completion = uuid::Uuid::new_v4().to_string();
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(sql::outbox::SETTLE, params![now, id, completion])?;
        if changed == 0 {
            tx.rollback()?;
            return Ok(false);
        }
        if let Some(alert) = fallback {
            let logical = logical_notification_id(&alert.dedupe_key);
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO alert_outbox (
                    id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
                    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
                 FROM alert_outbox AS finished
                 WHERE finished.id = ?12 AND finished.completion_token = ?13
                   AND NOT EXISTS (
                     SELECT 1 FROM alert_outbox
                     WHERE destination = 'telegram' AND logical_id = ?11 AND id != ?1
                   )",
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
                    logical,
                    id,
                    completion,
                ],
            )?;
            if inserted == 0 {
                let existing: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM alert_outbox WHERE destination = 'telegram' AND logical_id = ?1",
                    params![logical],
                    |row| row.get(0),
                )?;
                if existing == 0 {
                    tx.rollback()?;
                    return Ok(false);
                }
            }
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn expedite_destination(
        &self,
        destination: Destination,
        now: i64,
    ) -> Result<usize, StoreError> {
        Ok(self
            .lock()?
            .execute(sql::outbox::EXPEDITE, params![now, destination.as_str()])?)
    }

    pub fn acknowledge_alert(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        Ok(self
            .lock()?
            .execute(sql::outbox::ACKNOWLEDGE, params![now, id])?
            > 0)
    }

    pub fn count_delivery_pressure(&self, now: i64) -> Result<(i64, i64), StoreError> {
        let pending =
            self.lock()?
                .query_row(sql::outbox::COUNT_RETRY_DUE, params![now], |row| row.get(0))?;
        let recent = self.lock()?.query_row(
            sql::outbox::COUNT_RETRYING_SINCE,
            params![now - 86_400_000],
            |row| row.get(0),
        )?;
        Ok((pending, recent))
    }
}

fn read_outbox(conn: &Connection, id: &str) -> Result<Option<OutboxRow>, StoreError> {
    conn.query_row(sql::outbox::READ, params![id], |row| {
        let Some(labels) = OutboxLabels::parse(
            &row.get::<_, String>(1)?,
            &row.get::<_, String>(6)?,
            &row.get::<_, String>(7)?,
            &row.get::<_, String>(8)?,
        ) else {
            return Ok(None);
        };
        Ok(Some(OutboxRow {
            id: row.get(0)?,
            alert_class: labels.alert_class,
            incident_id: row.get(2)?,
            monitor_id: row.get(3)?,
            project_id: row.get(4)?,
            dedupe_key: row.get(5)?,
            destination: labels.destination,
            severity: labels.severity,
            state: labels.state,
            payload_text: row.get(9)?,
            envelope_json: row.get(10)?,
            attempt_count: row.get(11)?,
            next_attempt_at: row.get(12)?,
            claim_until: row.get(13)?,
            claim_token: row.get(14)?,
            accepted_relays: row.get(15)?,
            failed_relays: row.get(16)?,
            last_error: row.get(17)?,
            created_at: row.get(18)?,
            updated_at: row.get(19)?,
            message_phase: row.get(20)?,
            push_phase: row.get(21)?,
            push_envelope_json: row.get(22)?,
            message_event_id: row.get(23)?,
            message_state: row.get(24)?,
            push_state: row.get(25)?,
            message_attempts: row.get(26)?,
            push_attempts: row.get(27)?,
            message_updated_at: row.get(28)?,
            push_updated_at: row.get(29)?,
            terminal_reason: row.get(30)?,
            operator_ack_at: row.get(31)?,
            logical_id: row.get(32)?,
            submission_generation: row.get(33)?,
            message_reconcile_attempts: row.get(34)?,
            unknown_attempts: row.get(35)?,
            token_wait_attempts: row.get(36)?,
            push_publication_attempts: row.get(37)?,
            unobservable_attempts: row.get(38)?,
            started_at_ms: row.get(39)?,
            preserve_message: row.get::<_, i64>(40)? == 1,
            settled_at: row.get(41)?,
            operation_id: row.get(42)?,
            claim_owner: row.get(43)?,
            operation_started_at: row.get(44)?,
            message_phase_started_at: row.get(45)?,
            push_phase_started_at: row.get(46)?,
            auth_message_submissions: row.get(47)?,
            auth_message_publications: row.get(48)?,
            auth_message_reconciles: row.get(49)?,
            auth_ambiguous_reconciles: row.get(50)?,
            auth_token_waits: row.get(51)?,
            auth_push_publications: row.get(52)?,
            auth_push_reconciles: row.get(53)?,
            push_event_id: row.get(54)?,
            evidence: row.get(55)?,
            transport_disposition: row.get(56)?,
            transport_updated_at: row.get(57)?,
        }))
    })
    .optional()?
    .map(|row| row.ok_or(StoreError::Invalid))
    .transpose()
}
