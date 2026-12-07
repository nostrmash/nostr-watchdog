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
}
