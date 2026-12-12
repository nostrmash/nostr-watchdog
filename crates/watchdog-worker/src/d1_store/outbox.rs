//! The alert outbox: queueing, claims, envelopes, finishing and settlement.
//!
//! D1 has no interactive transaction. A write that must be atomic is one
//! batch, and each statement in it carries the condition it depends on.

use serde_json::Value;
use watchdog_core::domain::{AlertDraft, DeliveryState, Destination};
use watchdog_store::sql;
use watchdog_store::{
    Completion, DeadLetterExport, DeliveryFinish, FailedAlert, OutboxClaim, OutboxRow, StoreError,
    TransportReport,
};

use super::{
    as_i64, as_opt_i64, as_text, finish_statement_error, number, optional_number, optional_text,
    text, D1Store,
};

impl D1Store<'_> {
    pub(crate) async fn insert_alert(
        &self,
        alert: &AlertDraft,
        now: i64,
    ) -> Result<(), StoreError> {
        self.run(
            sql::outbox::INSERT,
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
            ],
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn insert_alert_if_allowed(
        &self,
        alert: &AlertDraft,
        now: i64,
        prefix: &str,
        since: i64,
        limit: i64,
    ) -> Result<bool, StoreError> {
        let pattern = format!("{prefix}%");
        let changed = self
            .run(
                sql::outbox::INSERT_IF_ALLOWED,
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
                    text(&pattern),
                    number(since),
                    number(limit),
                    text(watchdog_core::settings::logical_notification_key(
                        &alert.dedupe_key,
                    )),
                ],
            )
            .await?;
        Ok(changed > 0)
    }

    pub(crate) async fn count_recent(&self, prefix: &str, since: i64) -> Result<i64, StoreError> {
        let pattern = format!("{prefix}%");
        Ok(self
            .first(sql::outbox::COUNT_RECENT, &[text(&pattern), number(since)])
            .await?
            .map(|row| as_i64(&row["n"]))
            .unwrap_or(0))
    }

    pub(crate) async fn claim_outbox(
        &self,
        claim: &OutboxClaim<'_>,
    ) -> Result<Vec<OutboxRow>, StoreError> {
        let OutboxClaim {
            now,
            claim_until,
            destination,
            limit,
            kind,
            oldest,
            runtime_id,
        } = *claim;
        let ids = self
            .all(
                sql::outbox::CLAIM_CANDIDATES,
                &[
                    number(now),
                    optional_text(destination.map(Destination::as_str)),
                    text(kind.as_str()),
                    number(oldest),
                    number(limit),
                ],
            )
            .await?;
        let mut claimed = Vec::new();
        for id in ids {
            let id = as_text(&id["id"]);
            let token = uuid::Uuid::new_v4().to_string();
            let changed = self
                .run(
                    sql::outbox::CLAIM,
                    &[
                        number(claim_until),
                        text(&token),
                        text(runtime_id),
                        number(now),
                        text(&id),
                    ],
                )
                .await?;
            if changed > 0 {
                match self.read_outbox(&id).await {
                    Ok(Some(mut row)) => {
                        row.claim_token = Some(token);
                        row.claim_until = Some(claim_until);
                        row.state = DeliveryState::Retrying;
                        claimed.push(row);
                    }
                    Ok(None) => {}
                    Err(StoreError::Invalid) => {
                        self.run(
                            sql::outbox::FAIL_INVALID_ROW,
                            &[number(now), text(&id), text(&token)],
                        )
                        .await?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(claimed)
    }

    pub(crate) async fn extend_claim(
        &self,
        id: &str,
        token: &str,
        claim_until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .run(
                sql::outbox::EXTEND_CLAIM,
                &[number(claim_until), text(id), text(token), number(now)],
            )
            .await?
            > 0)
    }

    pub(crate) async fn outbox_state(&self, id: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .first(sql::outbox::STATE, &[text(id)])
            .await?
            .map(|row| as_text(&row["state"])))
    }

    pub(crate) async fn save_envelope(
        &self,
        id: &str,
        token: &str,
        envelope: &str,
        now: i64,
    ) -> Result<&'static str, StoreError> {
        let changed = self
            .run(
                sql::outbox::SAVE_ENVELOPE,
                &[text(envelope), number(now), text(id), text(token)],
            )
            .await?;
        if changed > 0 {
            return Ok("saved");
        }
        if self.read_envelope(id).await?.is_some() {
            Ok("exists")
        } else {
            Ok("lost")
        }
    }

    pub(crate) async fn read_envelope(&self, id: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .first(sql::outbox::READ_ENVELOPE, &[text(id)])
            .await?
            .and_then(|row| row["envelope_json"].as_str().map(str::to_string)))
    }

    pub(crate) async fn finish_delivery(
        &self,
        finish: &DeliveryFinish<'_>,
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
        Ok(self
            .run(
                sql::outbox::FINISH_DELIVERY,
                &[
                    text(state.as_str()),
                    number(attempt_count),
                    number(next_attempt_at),
                    optional_text(error),
                    optional_text(accepted_relays),
                    optional_text(failed_relays),
                    optional_text(message_phase),
                    optional_text(push_phase),
                    optional_text(message_event_id),
                    optional_text(push_envelope),
                    number(now),
                    text(id),
                    text(token),
                ],
            )
            .await?
            > 0)
    }

    pub(crate) async fn retry_dead_letter(
        &self,
        id: &str,
        now: i64,
    ) -> Result<watchdog_store::RetryMode, StoreError> {
        let existing = self.first(sql::outbox::DEAD_LETTER, &[text(id)]).await?;
        let Some(row) = existing else {
            return Ok(watchdog_store::RetryMode::Missing);
        };
        let mode = watchdog_store::RetryMode::for_failed(
            row["destination"].as_str().and_then(Destination::parse),
            row["envelope_json"].as_str().is_some(),
        );
        self.run(sql::outbox::REQUEUE_DEAD_LETTER, &[number(now), text(id)])
            .await?;
        Ok(mode)
    }

    pub(crate) async fn latest_outbox_state(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        let Some(row) = self
            .first(sql::outbox::LATEST_DESTINATION, &[text(destination)])
            .await?
        else {
            return Ok(None);
        };
        Ok(Some((
            as_text(&row["state"]),
            row["last_error"].as_str().map(str::to_string),
        )))
    }

    fn delivery_tuple(row: &serde_json::Value) -> (String, Option<String>, i64) {
        (
            as_text(&row["state"]),
            row["last_error"].as_str().map(str::to_string),
            row["updated_at"].as_i64().unwrap_or(0),
        )
    }

    pub(crate) async fn latest_destination_at(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        Ok(self
            .first(sql::outbox::LATEST_DESTINATION_AT, &[text(destination)])
            .await?
            .as_ref()
            .map(Self::delivery_tuple))
    }

    pub(crate) async fn latest_project_delivery(
        &self,
        destination: &str,
        project_id: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        Ok(self
            .first(
                sql::outbox::LATEST_PROJECT,
                &[text(destination), text(project_id)],
            )
            .await?
            .as_ref()
            .map(Self::delivery_tuple))
    }

    pub(crate) async fn export_dead_letters(&self) -> Result<Vec<DeadLetterExport>, StoreError> {
        let rows = self.all(sql::outbox::EXPORT_FAILED, &[]).await?;
        Ok(rows
            .into_iter()
            .map(|row| DeadLetterExport {
                destination: as_text(&row["destination"]),
                state: as_text(&row["state"]),
                message_state: row["message_state"].as_str().map(str::to_string),
                attempt_count: as_i64(&row["attempt_count"]),
                message_attempts: as_i64(&row["message_attempts"]),
                push_attempts: as_i64(&row["push_attempts"]),
                updated_at: as_i64(&row["updated_at"]),
                last_error: row["last_error"].as_str().map(str::to_string),
            })
            .collect())
    }

    pub(crate) async fn list_delivery_evidence(
        &self,
    ) -> Result<Vec<watchdog_store::DeliveryEvidence>, StoreError> {
        let rows = self.all(sql::outbox::LIST_EVIDENCE, &[]).await?;
        Ok(rows
            .into_iter()
            .map(|row| watchdog_store::DeliveryEvidence {
                id: as_text(&row["id"]),
                incident_id: row["incident_id"].as_str().map(str::to_string),
                monitor_id: as_text(&row["monitor_id"]),
                destination: as_text(&row["destination"]),
                state: as_text(&row["state"]),
                message_state: row["message_state"].as_str().map(str::to_string),
                push_state: row["push_state"].as_str().map(str::to_string),
                updated_at: as_i64(&row["updated_at"]),
            })
            .collect())
    }

    pub(crate) async fn list_failed(&self) -> Result<Vec<FailedAlert>, StoreError> {
        let rows = self.all(sql::outbox::LIST_FAILED, &[]).await?;
        Ok(rows
            .into_iter()
            .map(|row| FailedAlert {
                id: as_text(&row["id"]),
                monitor_id: as_text(&row["monitor_id"]),
                destination: as_text(&row["destination"]),
                last_error: row["last_error"].as_str().map(str::to_string),
            })
            .collect())
    }

    pub(crate) async fn claim_ownership(
        &self,
        id: &str,
        token: &str,
        now: i64,
    ) -> Result<watchdog_store::ClaimOwnership, StoreError> {
        let Some(row) = self
            .first(sql::outbox::CLAIM_OWNERSHIP, &[text(id)])
            .await?
        else {
            return Ok(watchdog_store::ClaimOwnership::Missing);
        };
        match (row["claim_token"].as_str(), as_opt_i64(&row["claim_until"])) {
            (Some(stored), Some(until)) if stored == token && until >= now => {
                Ok(watchdog_store::ClaimOwnership::Active { until })
            }
            (Some(stored), _) if stored == token => Ok(watchdog_store::ClaimOwnership::Expired),
            _ => Ok(watchdog_store::ClaimOwnership::Lost),
        }
    }

    pub(crate) async fn finish_with_fallback(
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
        let require_fallback = i64::from(fallback.is_some());
        let fallback_logical = fallback
            .as_ref()
            .map(|alert| {
                watchdog_core::settings::logical_notification_key(&alert.dedupe_key).to_string()
            })
            .unwrap_or_default();
        let update = self.prepare(
            sql::outbox::FINISH,
            &[
                text(state.as_str()),
                number(attempt_count),
                number(next_attempt_at),
                optional_text(error),
                optional_text(accepted_relays),
                optional_text(failed_relays),
                optional_text(message_phase),
                optional_text(push_phase),
                optional_text(message_event_id),
                optional_text(push_envelope),
                number(now),
                optional_text(logical_id),
                text(id),
                text(token),
                text(&completion),
                optional_number(counters.message_submissions),
                optional_number(counters.message_publications),
                optional_number(counters.message_reconciles),
                optional_number(counters.ambiguous_reconciles),
                optional_number(counters.token_waits),
                optional_number(counters.push_publications),
                optional_number(counters.push_reconciles),
                number(require_fallback),
                text(&fallback_logical),
                optional_text(projection),
            ],
        )?;
        if let Some(alert) = fallback {
            let logical =
                watchdog_core::settings::logical_notification_key(&alert.dedupe_key).to_string();
            let insert = self.prepare(
                "INSERT INTO alert_outbox (
                    id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
                    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
                 FROM alert_outbox AS live
                 WHERE live.id = ?12 AND live.claim_token = ?13
                   AND live.claim_until IS NOT NULL AND live.claim_until >= ?10
                   AND (?14 IS NULL OR live.message_event_id IS NULL OR live.message_event_id = ?14)
                   AND NOT EXISTS (
                     SELECT 1 FROM alert_outbox AS existing
                     WHERE existing.destination = 'telegram' AND existing.logical_id = ?11
                   )",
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
                    text(&logical),
                    text(id),
                    text(token),
                    optional_text(message_event_id),
                ],
            )?;
            // Durable fallback first. A later fenced update can safely resume
            // against the same logical Telegram row after interruption.
            if let Err(error) = insert.run().await {
                return finish_statement_error(error);
            }
        }
        if let Err(error) = update.run().await {
            return finish_statement_error(error);
        }
        let won = self
            .first(
                "SELECT 1 AS n FROM alert_outbox WHERE id = ?1 AND completion_token = ?2",
                &[text(id), text(&completion)],
            )
            .await?
            .is_some();
        Ok(won)
    }

    pub(crate) async fn read_alert(&self, id: &str) -> Result<Option<OutboxRow>, StoreError> {
        self.read_outbox(id).await
    }

    pub(crate) async fn acknowledge_alert(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        Ok(self
            .run(sql::outbox::ACKNOWLEDGE, &[number(now), text(id)])
            .await?
            > 0)
    }

    pub(crate) async fn release_open_claims(
        &self,
        runtime_id: &str,
        now: i64,
    ) -> Result<usize, StoreError> {
        if runtime_id.is_empty() {
            return Ok(0);
        }
        self.run(
            sql::outbox::RELEASE_OPEN_CLAIMS,
            &[number(now), text(runtime_id)],
        )
        .await
    }

    pub(crate) async fn settle_expired(&self, now: i64) -> Result<usize, StoreError> {
        let ids = self.settlement_ids(now).await?;
        let mut settled = 0;
        for id in ids {
            if self.settle_one(&id, now, None).await? {
                settled += 1;
            }
        }
        Ok(settled)
    }

    pub(crate) async fn settlement_ids(&self, now: i64) -> Result<Vec<String>, StoreError> {
        let rows = self
            .all(sql::outbox::SETTLEMENT_IDS, &[number(now)])
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| as_text(&row["id"]))
            .filter(|id| !id.is_empty())
            .collect())
    }

    pub(crate) async fn settle_one(
        &self,
        id: &str,
        now: i64,
        fallback: Option<&AlertDraft>,
    ) -> Result<bool, StoreError> {
        let completion = uuid::Uuid::new_v4().to_string();
        let predicate = watchdog_store::SETTLEMENT_PREDICATE;
        let mut statements = Vec::new();
        let fallback_logical = fallback
            .as_ref()
            .map(|alert| {
                watchdog_core::settings::logical_notification_key(&alert.dedupe_key).to_string()
            })
            .unwrap_or_default();
        if let Some(alert) = fallback {
            let live_predicate = predicate.replace("?1", "?13");
            statements.push(self.prepare(
                &format!(
                    "INSERT INTO alert_outbox (
                        id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
                        state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
                     )
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11
                     FROM alert_outbox AS live
                     WHERE live.id = ?12 AND {live_predicate}
                       AND NOT EXISTS (
                         SELECT 1 FROM alert_outbox AS existing
                         WHERE existing.destination = 'telegram' AND existing.logical_id = ?11
                       )"
                ),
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
                    text(&fallback_logical),
                    text(id),
                    number(now),
                ],
            )?);
        }
        let update_sql = if fallback.is_some() {
            sql::outbox::SETTLE_WITH_FALLBACK
        } else {
            sql::outbox::SETTLE
        };
        let mut binds = vec![number(now), text(id), text(&completion)];
        if fallback.is_some() {
            binds.push(text(&fallback_logical));
        }
        statements.push(self.prepare(update_sql, &binds)?);
        if let Err(error) = self.db.batch(statements).await {
            let message = error.to_string();
            if message.contains("NULL")
                || message.contains("constraint")
                || message.contains("Constraint")
                || message.contains("UNIQUE")
            {
                return Ok(false);
            }
            return Err(StoreError::Database(message));
        }
        let won = self
            .first(
                "SELECT 1 AS n FROM alert_outbox WHERE id = ?1 AND completion_token = ?2",
                &[text(id), text(&completion)],
            )
            .await?
            .is_some();
        Ok(won)
    }

    pub(crate) async fn expedite_destination(
        &self,
        destination: Destination,
        now: i64,
    ) -> Result<usize, StoreError> {
        self.run(
            sql::outbox::EXPEDITE,
            &[number(now), text(destination.as_str())],
        )
        .await
    }

    pub(crate) async fn count_delivery_pressure(&self, now: i64) -> Result<(i64, i64), StoreError> {
        let pending = self
            .first(sql::outbox::COUNT_RETRY_DUE, &[number(now)])
            .await?
            .map(|row| as_i64(&row["n"]))
            .unwrap_or(0);
        let recent = self
            .first(
                sql::outbox::COUNT_RETRYING_SINCE,
                &[number(now - 86_400_000)],
            )
            .await?
            .map(|row| as_i64(&row["n"]))
            .unwrap_or(0);
        Ok((pending, recent))
    }

    pub(crate) async fn read_outbox(&self, id: &str) -> Result<Option<OutboxRow>, StoreError> {
        self.first(sql::outbox::READ, &[text(id)])
            .await?
            .map(outbox_row)
            .transpose()
    }
}

fn outbox_row(row: Value) -> Result<OutboxRow, StoreError> {
    let labels = watchdog_store::OutboxLabels::parse(
        row["alert_class"].as_str().unwrap_or_default(),
        row["destination"].as_str().unwrap_or_default(),
        row["severity"].as_str().unwrap_or_default(),
        row["state"].as_str().unwrap_or_default(),
    )
    .ok_or(StoreError::Invalid)?;
    Ok(OutboxRow {
        id: as_text(&row["id"]),
        alert_class: labels.alert_class,
        incident_id: row["incident_id"].as_str().map(str::to_string),
        monitor_id: as_text(&row["monitor_id"]),
        project_id: as_text(&row["project_id"]),
        dedupe_key: as_text(&row["dedupe_key"]),
        destination: labels.destination,
        severity: labels.severity,
        state: labels.state,
        payload_text: as_text(&row["payload_text"]),
        attempt_count: as_i64(&row["attempt_count"]),
        next_attempt_at: as_i64(&row["next_attempt_at"]),
        claim_until: as_opt_i64(&row["claim_until"]),
        claim_token: row["claim_token"].as_str().map(str::to_string),
        last_error: row["last_error"].as_str().map(str::to_string),
        envelope_json: row["envelope_json"].as_str().map(str::to_string),
        accepted_relays: row["accepted_relays"].as_str().map(str::to_string),
        failed_relays: row["failed_relays"].as_str().map(str::to_string),
        created_at: as_i64(&row["created_at"]),
        updated_at: as_i64(&row["updated_at"]),
        message_phase: row["message_phase"].as_str().map(str::to_string),
        push_phase: row["push_phase"].as_str().map(str::to_string),
        push_envelope_json: row["push_envelope_json"].as_str().map(str::to_string),
        message_event_id: row["message_event_id"].as_str().map(str::to_string),
        message_state: row["message_state"].as_str().map(str::to_string),
        push_state: row["push_state"].as_str().map(str::to_string),
        message_attempts: as_i64(&row["message_attempts"]),
        push_attempts: as_i64(&row["push_attempts"]),
        message_updated_at: as_opt_i64(&row["message_updated_at"]),
        push_updated_at: as_opt_i64(&row["push_updated_at"]),
        terminal_reason: row["terminal_reason"].as_str().map(str::to_string),
        operator_ack_at: as_opt_i64(&row["operator_ack_at"]),
        logical_id: row["logical_id"].as_str().map(str::to_string),
        submission_generation: as_i64(&row["submission_generation"]),
        message_reconcile_attempts: as_i64(&row["message_reconcile_attempts"]),
        unknown_attempts: as_i64(&row["unknown_attempts"]),
        token_wait_attempts: as_i64(&row["token_wait_attempts"]),
        push_publication_attempts: as_i64(&row["push_publication_attempts"]),
        unobservable_attempts: as_i64(&row["unobservable_attempts"]),
        started_at_ms: as_opt_i64(&row["started_at_ms"]),
        preserve_message: as_i64(&row["preserve_message"]) == 1,
        settled_at: as_opt_i64(&row["settled_at"]),
        operation_id: row["operation_id"].as_str().map(str::to_string),
        claim_owner: row["claim_owner"].as_str().map(str::to_string),
        operation_started_at: as_opt_i64(&row["operation_started_at"]),
        message_phase_started_at: as_opt_i64(&row["message_phase_started_at"]),
        push_phase_started_at: as_opt_i64(&row["push_phase_started_at"]),
        auth_message_submissions: as_opt_i64(&row["auth_message_submissions"]),
        auth_message_publications: as_opt_i64(&row["auth_message_publications"]),
        auth_message_reconciles: as_opt_i64(&row["auth_message_reconciles"]),
        auth_ambiguous_reconciles: as_opt_i64(&row["auth_ambiguous_reconciles"]),
        auth_token_waits: as_opt_i64(&row["auth_token_waits"]),
        auth_push_publications: as_opt_i64(&row["auth_push_publications"]),
        auth_push_reconciles: as_opt_i64(&row["auth_push_reconciles"]),
        push_event_id: row["push_event_id"].as_str().map(str::to_string),
        evidence: row["evidence"].as_str().map(str::to_string),
        transport_disposition: row["transport_disposition"].as_str().map(str::to_string),
        transport_updated_at: as_opt_i64(&row["transport_updated_at"]),
    })
}
