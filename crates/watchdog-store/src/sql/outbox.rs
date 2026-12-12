//! The alert outbox: claims, envelopes, dead letters, retention and settlement.

macro_rules! settlement_predicate {
    () => {
        "\
state IN ('queued', 'retrying')
 AND settled_at IS NULL
 AND (claim_until IS NULL OR claim_until < ?1)
 AND (
   COALESCE(operation_started_at, created_at) < ?1 - 86400000
   OR (
     COALESCE(message_state, '') = 'completion_unknown'
     AND (
       (auth_ambiguous_reconciles IS NOT NULL AND auth_ambiguous_reconciles >= 4)
       OR COALESCE(operation_started_at, created_at) < ?1 - 900000
     )
   )
   OR (
     COALESCE(message_state, '') IN ('accepted_pending', 'prepared')
     AND (
       (auth_message_reconciles IS NOT NULL AND auth_message_reconciles >= 8)
       OR COALESCE(operation_started_at, created_at) < ?1 - 900000
     )
   )
   OR (
     COALESCE(message_state, '') IN ('relay_accepted', 'accepted')
     AND (
       transport_disposition = 'reconcile'
       OR COALESCE(push_state, '') IN (
         'unknown', '', 'not_attempted', 'token_unavailable', 'unobservable',
         'publication_attempted', 'prepared', 'pending'
       )
     )
     AND COALESCE(operation_started_at, created_at) < ?1 - 900000
   )
   OR (COALESCE(transport_disposition, '') != 'reconcile'
       AND COALESCE(push_state, '') IN ('rejected', 'terminal_failure', 'expired'))
 )"
    };
}

macro_rules! settle_update {
    () => {
        "UPDATE alert_outbox
SET state = CASE
      WHEN COALESCE(message_state, '') IN ('relay_accepted', 'accepted') THEN 'relay_accepted'
      ELSE 'failed' END,
    settled_at = ?1,
    terminal_reason = COALESCE(terminal_reason, 'reconciliation_window'),
    push_state = CASE
      WHEN COALESCE(push_state, '') IN ('publication_attempted', 'prepared', 'pending', 'unknown', 'not_attempted')
        THEN 'unobservable'
      ELSE push_state END,
    claim_token = NULL,
    claim_until = NULL,
    claim_owner = NULL,
    completion_token = ?3,
    operation_started_at = COALESCE(operation_started_at, created_at),
    updated_at = ?1
WHERE id = ?2 AND "
    };
}

/// A row is due for terminal settlement when its immutable start is old enough
/// or a transport-supplied counter has reached its own budget. `updated_at`
/// is not an age. A null counter is not zero.
pub const SETTLEMENT_PREDICATE: &str = settlement_predicate!();

statements! {
    /// Rows of one claim kind (`?3`) that are due and unclaimed, critical first and then oldest
    /// first.
    CLAIM_CANDIDATES = "SELECT id FROM alert_outbox
WHERE state IN ('queued', 'retrying') AND next_attempt_at <= ?1
  AND settled_at IS NULL
  AND (claim_until IS NULL OR claim_until < ?1)
  AND (?2 IS NULL OR destination = ?2)
  AND (
    ((?3 = 'delivery' OR ?3 = 'delivery-critical' OR ?3 = 'delivery-other')
       AND NOT (
         destination = 'marmot'
         AND COALESCE(message_state, '') IN ('relay_accepted', 'accepted', 'accepted_pending')
         AND (transport_disposition = 'reconcile' OR (transport_disposition IS NULL AND COALESCE(push_state, 'unknown') IN ('unknown', 'pending', 'unobservable', 'not_attempted', 'token_unavailable', 'prepared', 'publication_attempted', '')))
       )
       AND (?3 != 'delivery-critical' OR severity = 'critical')
       AND (?3 != 'delivery-other' OR severity != 'critical'))
    OR (?3 = 'push'
       AND destination = 'marmot'
       AND COALESCE(message_state, '') IN ('relay_accepted', 'accepted', 'accepted_pending')
       AND (transport_disposition = 'reconcile' OR (transport_disposition IS NULL AND COALESCE(push_state, 'unknown') IN ('unknown', 'pending', 'unobservable', 'not_attempted', 'token_unavailable', 'prepared', 'publication_attempted', '')))
       AND COALESCE(operation_started_at, created_at) >= ?4)
  )
ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, created_at
LIMIT ?5";

    /// Claims one row for a sender. No row changes when another sender claimed it first.
    CLAIM = "UPDATE alert_outbox SET claim_until = ?1, claim_token = ?2, claim_owner = ?3, state = 'retrying', updated_at = ?4
WHERE id = ?5 AND state IN ('queued', 'retrying') AND settled_at IS NULL
  AND (claim_until IS NULL OR claim_until < ?4)";

    /// Extends a claim the sender still holds, by no more than five minutes from `?4`.
    EXTEND_CLAIM = "UPDATE alert_outbox SET claim_until = ?1
WHERE id = ?2 AND claim_token = ?3 AND state = 'retrying'
  AND claim_until IS NOT NULL AND claim_until >= ?4
  AND ?1 > ?4 AND ?1 <= ?4 + 300000";

    /// The delivery state of one row.
    STATE = "SELECT state FROM alert_outbox WHERE id = ?1";

    /// Stores the signed envelope once, so a retry sends the same event.
    SAVE_ENVELOPE = "UPDATE alert_outbox SET envelope_json = ?1, updated_at = ?2
WHERE id = ?3 AND claim_token = ?4 AND envelope_json IS NULL
  AND claim_until IS NOT NULL AND claim_until >= ?2";

    /// The stored envelope of one row.
    READ_ENVELOPE = "SELECT envelope_json FROM alert_outbox WHERE id = ?1";

    /// The destination and envelope of one failed row.
    DEAD_LETTER = "SELECT destination, envelope_json FROM alert_outbox WHERE id = ?1 AND state = 'failed'";

    /// Returns a failed row to the queue. A Nostr row with no stored envelope starts a new
    /// submission and counts attempts from zero.
    REQUEUE_DEAD_LETTER = "UPDATE alert_outbox
SET state = 'queued', next_attempt_at = ?1, claim_until = NULL, claim_token = NULL,
    claim_owner = NULL, settled_at = NULL, updated_at = ?1,
    attempt_count = CASE
      WHEN destination = 'nostr' AND envelope_json IS NULL THEN 0
      ELSE attempt_count END,
    submission_generation = CASE
      WHEN destination = 'nostr' AND envelope_json IS NULL THEN submission_generation + 1
      ELSE submission_generation END
WHERE id = ?2 AND state = 'failed'";

    /// The most recent failed rows.
    LIST_FAILED = "SELECT id, monitor_id, destination, last_error FROM alert_outbox WHERE state = 'failed' ORDER BY updated_at DESC LIMIT 50";

    /// Recent delivery rows without payload text, newest first.
    LIST_EVIDENCE = "SELECT id, incident_id, monitor_id, destination, state, message_state, push_state, updated_at
FROM alert_outbox ORDER BY updated_at DESC LIMIT 40";

    /// The newest row for one destination. The error text is classified by the
    /// caller and is not returned to an operator export.
    LATEST_DESTINATION = "SELECT state, last_error FROM alert_outbox WHERE destination = ?1 ORDER BY updated_at DESC LIMIT 1";
    LATEST_DESTINATION_AT = "SELECT state, last_error, updated_at FROM alert_outbox WHERE destination = ?1 ORDER BY updated_at DESC LIMIT 1";
    LATEST_PROJECT = "SELECT state, last_error, updated_at FROM alert_outbox WHERE destination = ?1 AND project_id = ?2 ORDER BY updated_at DESC LIMIT 1";

    /// Failed rows without alert text, envelopes, tokens, or keys.
    EXPORT_FAILED = "SELECT destination, state, message_state, attempt_count, message_attempts, push_attempts, updated_at, last_error FROM alert_outbox WHERE state = 'failed' ORDER BY updated_at DESC LIMIT 200";

    /// Removes delivered rows older than the cutoff.
    PRUNE_ACCEPTED = "DELETE FROM alert_outbox WHERE state = 'relay_accepted' AND updated_at < ?1";

    /// Removes failed rows older than the cutoff.
    PRUNE_FAILED = "DELETE FROM alert_outbox WHERE state = 'failed' AND updated_at < ?1";

    /// The claim token and expiry of one row.
    CLAIM_OWNERSHIP = "SELECT claim_token, claim_until FROM alert_outbox WHERE id = ?1";

    /// Releases every claim one runtime holds, so another sender can take the rows.
    RELEASE_OPEN_CLAIMS = "UPDATE alert_outbox
SET claim_until = NULL, claim_token = NULL, claim_owner = NULL, state = 'retrying', updated_at = ?1
WHERE state = 'retrying' AND claim_owner = ?2";

    /// Makes waiting, unclaimed rows for one destination due now.
    EXPEDITE = "UPDATE alert_outbox SET next_attempt_at = ?1, updated_at = ?1
WHERE destination = ?2 AND state IN ('queued', 'retrying')
  AND (claim_until IS NULL OR claim_until < ?1)
  AND next_attempt_at > ?1";

    /// Records that the operator has seen one alert.
    ACKNOWLEDGE = "UPDATE alert_outbox SET operator_ack_at = ?1, updated_at = ?1
WHERE id = ?2 AND operator_ack_at IS NULL";

    /// Ends a claimed row whose stored names could not be parsed, so one bad row cannot stop the
    /// rows behind it. Parameters: now, id, claim token.
    FAIL_INVALID_ROW = "UPDATE alert_outbox
SET state = 'failed', last_error = 'project_invalid', terminal_reason = 'project_invalid',
    claim_until = NULL, claim_token = NULL, claim_owner = NULL, updated_at = ?1
WHERE id = ?2 AND claim_token = ?3";

    /// Up to sixteen rows that are due for terminal settlement at `?1`, oldest first.
    SETTLEMENT_IDS = concat!(
        "SELECT id FROM alert_outbox WHERE ",
        settlement_predicate!(),
        " ORDER BY created_at LIMIT 16"
    );

    /// Settles one row that is still due for settlement. `?3` is the completion token the caller
    /// reads back to learn whether it won.
    SETTLE = concat!(settle_update!(), settlement_predicate!());

    /// [`SETTLE`], applied only when the Telegram fallback with logical id `?4` exists. D1 has no
    /// interactive transaction, so the fallback is inserted first and the settlement depends on it.
    SETTLE_WITH_FALLBACK = concat!(
        settle_update!(),
        settlement_predicate!(),
        " AND EXISTS (
   SELECT 1 FROM alert_outbox AS fallback_row
   WHERE fallback_row.destination = 'telegram' AND fallback_row.logical_id = ?4
)"
    );

    /// Queues an alert. An alert with a known id or dedupe key is ignored.
    INSERT = "INSERT OR IGNORE INTO alert_outbox (
    id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?11)";

    /// Queues an alert unless `?13` or more alerts whose dedupe key matches `?11` were queued since
    /// `?12`. The count and the insert are one statement, so two requests cannot both pass the
    /// limit.
    INSERT_IF_ALLOWED = "INSERT INTO alert_outbox (
    id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
    state, payload_text, attempt_count, next_attempt_at, created_at, updated_at, logical_id
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, 0, ?10, ?10, ?10, ?14
WHERE (
    SELECT COUNT(*) FROM alert_outbox WHERE dedupe_key LIKE ?11 AND created_at >= ?12
) < ?13";

    /// How many alerts whose dedupe key matches `?1` were queued since `?2`.
    COUNT_RECENT = "SELECT COUNT(*) AS n FROM alert_outbox WHERE dedupe_key LIKE ?1 AND created_at >= ?2";

    /// Records the outcome of one attempt on a row the sender still holds. Evidence that a relay
    /// accepted the message is never replaced by weaker evidence.
    FINISH_DELIVERY = "UPDATE alert_outbox
SET state = ?1, attempt_count = ?2, next_attempt_at = ?3, last_error = ?4,
    accepted_relays = ?5, failed_relays = ?6, claim_until = NULL, claim_token = NULL,
    message_phase = CASE
      WHEN ?7 IS NULL THEN message_phase
      WHEN COALESCE(message_state, message_phase, '') IN ('relay_accepted', 'accepted', 'message_accepted', 'published')
        AND ?7 NOT IN ('relay_accepted', 'accepted', 'message_accepted', 'published') THEN message_phase
      ELSE ?7 END,
    push_phase = CASE
      WHEN ?8 IS NULL THEN push_phase
      WHEN COALESCE(push_state, '') = 'relay_accepted'
        AND ?8 IN ('not_attempted', 'unknown', 'not_submitted', 'prepared') THEN push_phase
      ELSE ?8 END,
    message_event_id = COALESCE(message_event_id, ?9),
    push_envelope_json = COALESCE(?10, push_envelope_json), updated_at = ?11,
    message_state = CASE
      WHEN ?7 IS NULL THEN message_state
      WHEN COALESCE(message_state, message_phase, '') IN ('relay_accepted', 'message_accepted', 'accepted', 'published')
        OR ?7 IN ('relay_accepted', 'message_accepted', 'accepted', 'published') THEN 'relay_accepted'
      WHEN ?7 = 'accepted_pending' THEN 'accepted_pending'
      WHEN ?7 = 'completion_unknown' THEN 'completion_unknown'
      WHEN ?7 IN ('message_prepared', 'prepared') THEN 'prepared'
      WHEN ?7 = 'not_submitted' THEN 'not_submitted'
      WHEN ?7 IN ('rejected', 'failed') THEN 'rejected'
      ELSE message_state END,
    push_state = CASE
      WHEN ?8 IS NULL THEN push_state
      WHEN ?8 IN ('relay_accepted', 'push_trigger_accepted') THEN 'relay_accepted'
      WHEN ?8 IN ('token_unavailable', 'push_token_unavailable') THEN 'token_unavailable'
      WHEN ?8 IN ('unobservable', 'push_unobservable') THEN 'unobservable'
      WHEN ?8 IN ('prepared', 'push_trigger_prepared') THEN 'prepared'
      WHEN ?8 = 'pending' THEN 'pending'
      WHEN ?8 IN ('expired', 'push_expired') THEN 'expired'
      WHEN ?8 IN ('unknown', 'not_required', 'not_attempted', 'publication_attempted', 'rejected', 'terminal_failure') THEN ?8
      ELSE push_state END,
    claim_owner = NULL,
    operation_started_at = COALESCE(operation_started_at, created_at),
    message_updated_at = CASE WHEN ?7 IS NOT NULL THEN ?11 ELSE message_updated_at END,
    push_updated_at = CASE WHEN ?8 IS NOT NULL THEN ?11 ELSE push_updated_at END,
    terminal_reason = COALESCE(?4, terminal_reason)
WHERE id = ?12 AND claim_token = ?13 AND claim_until IS NOT NULL AND claim_until >= ?11
      AND (?9 IS NULL OR message_event_id IS NULL OR message_event_id = ?9)";

    /// Records the outcome of one attempt together with the transport's counters and projection
    /// (`?25`), and writes the completion token `?15` the caller reads back. When `?23` is 1 the
    /// row changes only if the Telegram fallback with logical id `?24` exists. D1 sets it because
    /// it has no interactive transaction: it inserts the fallback first and makes this update
    /// depend on it. SQLite passes 0 and rolls its transaction back instead.
    FINISH = "UPDATE alert_outbox
SET state = ?1, attempt_count = ?2, next_attempt_at = ?3, last_error = ?4,
    accepted_relays = ?5, failed_relays = ?6, claim_until = NULL, claim_token = NULL,
    message_phase = CASE
      WHEN ?7 IS NULL THEN message_phase
      WHEN COALESCE(message_state, message_phase, '') IN ('relay_accepted', 'accepted', 'message_accepted', 'published')
        AND ?7 NOT IN ('relay_accepted', 'accepted', 'message_accepted', 'published') THEN message_phase
      ELSE ?7 END,
    push_phase = CASE
      WHEN ?8 IS NULL THEN push_phase
      WHEN COALESCE(push_state, '') = 'relay_accepted'
        AND ?8 IN ('not_attempted', 'unknown', 'not_submitted', 'prepared') THEN push_phase
      ELSE ?8 END,
    message_event_id = COALESCE(message_event_id, ?9),
    push_envelope_json = COALESCE(?10, push_envelope_json), updated_at = ?11,
    logical_id = COALESCE(logical_id, ?12),
    message_state = CASE
      WHEN ?7 IS NULL THEN message_state
      WHEN COALESCE(message_state, message_phase, '') IN ('relay_accepted', 'message_accepted', 'accepted', 'published')
        OR ?7 IN ('relay_accepted', 'message_accepted', 'accepted', 'published') THEN 'relay_accepted'
      WHEN ?7 = 'accepted_pending' THEN 'accepted_pending'
      WHEN ?7 = 'completion_unknown' THEN 'completion_unknown'
      WHEN ?7 IN ('message_prepared', 'prepared') THEN 'prepared'
      WHEN ?7 = 'not_submitted' THEN 'not_submitted'
      WHEN ?7 IN ('rejected', 'failed') THEN 'rejected'
      ELSE message_state END,
    push_state = CASE
      WHEN ?8 IS NULL THEN push_state
      WHEN ?8 IN ('relay_accepted', 'push_trigger_accepted') THEN 'relay_accepted'
      WHEN ?8 = 'unknown' THEN 'unknown'
      WHEN ?8 = 'not_required' THEN 'not_required'
      WHEN COALESCE(push_state, '') = 'relay_accepted'
        AND ?8 IN ('not_attempted', 'unknown', 'not_submitted', 'prepared') THEN push_state
      WHEN ?8 = 'not_attempted' THEN 'not_attempted'
      WHEN ?8 IN ('token_unavailable', 'push_token_unavailable') THEN 'token_unavailable'
      WHEN ?8 IN ('prepared', 'push_trigger_prepared') THEN 'prepared'
      WHEN ?8 = 'pending' THEN 'pending'
      WHEN ?8 = 'publication_attempted' THEN 'publication_attempted'
      WHEN ?8 = 'rejected' THEN 'rejected'
      WHEN ?8 IN ('expired', 'push_expired') THEN 'expired'
      WHEN ?8 IN ('unobservable', 'push_unobservable') THEN 'unobservable'
      WHEN ?8 = 'terminal_failure' THEN 'terminal_failure'
      ELSE push_state END,
    claim_owner = NULL,
    completion_token = ?15,
    operation_started_at = COALESCE(operation_started_at, json_extract(?25, '$.startedAtMs'), created_at),
    started_at_ms = COALESCE(started_at_ms, created_at),
    push_event_id = COALESCE(push_event_id, json_extract(?25, '$.pushEventId')),
    evidence = COALESCE(json_extract(?25, '$.evidence'), evidence),
    transport_disposition = COALESCE(json_extract(?25, '$.disposition'), transport_disposition),
    transport_updated_at = CASE
      WHEN transport_updated_at IS NULL THEN json_extract(?25, '$.updatedAtMs')
      ELSE MAX(transport_updated_at, COALESCE(json_extract(?25, '$.updatedAtMs'), 0)) END,
    message_phase_started_at = CASE
      WHEN ?7 IS NOT NULL AND COALESCE(message_phase, '') != ?7 THEN ?11
      ELSE message_phase_started_at END,
    push_phase_started_at = CASE
      WHEN ?8 IS NOT NULL AND COALESCE(push_phase, '') != ?8 THEN ?11
      ELSE push_phase_started_at END,
    auth_message_submissions = CASE
      WHEN ?16 IS NULL THEN auth_message_submissions
      WHEN auth_message_submissions IS NULL OR ?16 > auth_message_submissions THEN ?16
      ELSE auth_message_submissions END,
    auth_message_publications = CASE
      WHEN ?17 IS NULL THEN auth_message_publications
      WHEN auth_message_publications IS NULL OR ?17 > auth_message_publications THEN ?17
      ELSE auth_message_publications END,
    auth_message_reconciles = CASE
      WHEN ?18 IS NULL THEN auth_message_reconciles
      WHEN auth_message_reconciles IS NULL OR ?18 > auth_message_reconciles THEN ?18
      ELSE auth_message_reconciles END,
    auth_ambiguous_reconciles = CASE
      WHEN ?19 IS NULL THEN auth_ambiguous_reconciles
      WHEN auth_ambiguous_reconciles IS NULL OR ?19 > auth_ambiguous_reconciles THEN ?19
      ELSE auth_ambiguous_reconciles END,
    auth_token_waits = CASE
      WHEN ?20 IS NULL THEN auth_token_waits
      WHEN auth_token_waits IS NULL OR ?20 > auth_token_waits THEN ?20
      ELSE auth_token_waits END,
    auth_push_publications = CASE
      WHEN ?21 IS NULL THEN auth_push_publications
      WHEN auth_push_publications IS NULL OR ?21 > auth_push_publications THEN ?21
      ELSE auth_push_publications END,
    auth_push_reconciles = CASE
      WHEN ?22 IS NULL THEN auth_push_reconciles
      WHEN auth_push_reconciles IS NULL OR ?22 > auth_push_reconciles THEN ?22
      ELSE auth_push_reconciles END,
    settled_at = CASE WHEN ?1 IN ('relay_accepted', 'failed') THEN ?11 ELSE NULL END,
    preserve_message = CASE
      WHEN ?7 IN ('relay_accepted', 'accepted_pending') THEN 1
      ELSE preserve_message END,
    operation_id = COALESCE(operation_id, CASE WHEN destination = 'marmot' THEN id ELSE NULL END),
    message_updated_at = CASE WHEN ?7 IS NOT NULL THEN ?11 ELSE message_updated_at END,
    push_updated_at = CASE WHEN ?8 IS NOT NULL THEN ?11 ELSE push_updated_at END,
    terminal_reason = COALESCE(?4, terminal_reason)
WHERE id = ?13 AND claim_token = ?14 AND claim_until IS NOT NULL AND claim_until >= ?11
  AND (?9 IS NULL OR message_event_id IS NULL OR message_event_id = ?9)
  AND (?23 = 0 OR EXISTS (
    SELECT 1 FROM alert_outbox AS fallback_row
    WHERE fallback_row.destination = 'telegram' AND fallback_row.logical_id = ?24
  ))";

    /// How many retrying rows are due at `?1`.
    COUNT_RETRY_DUE = "SELECT COUNT(*) AS n FROM alert_outbox WHERE state = 'retrying' AND next_attempt_at <= ?1";

    /// How many retrying rows were last attempted at or after `?1`.
    COUNT_RETRYING_SINCE = "SELECT COUNT(*) AS n FROM alert_outbox WHERE state = 'retrying' AND updated_at >= ?1";

    /// One row, with every column the adapters read. The SQLite adapter reads by position, so a new
    /// column goes at the end.
    READ = "SELECT id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity, state,
       payload_text, envelope_json, attempt_count, next_attempt_at, claim_until, claim_token,
       accepted_relays, failed_relays, last_error, created_at, updated_at,
       message_phase, push_phase, push_envelope_json, message_event_id,
       message_state, push_state, message_attempts, push_attempts, message_updated_at,
       push_updated_at, terminal_reason, operator_ack_at, logical_id, submission_generation,
       message_reconcile_attempts, unknown_attempts, token_wait_attempts,
       push_publication_attempts, unobservable_attempts, started_at_ms, preserve_message,
       settled_at, operation_id, claim_owner, operation_started_at,
       message_phase_started_at, push_phase_started_at,
       auth_message_submissions, auth_message_publications, auth_message_reconciles,
       auth_ambiguous_reconciles, auth_token_waits, auth_push_publications,
       auth_push_reconciles, push_event_id, evidence, transport_disposition,
       transport_updated_at
FROM alert_outbox WHERE id = ?1";
}
