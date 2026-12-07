//! Transport health observations kept between scheduled runs.

use serde_json::Value;
use watchdog_store::StoreError;

use super::{number, parse_json, text, D1Store};

impl D1Store<'_> {
    pub(crate) async fn transport_observations(
        &self,
        project: &str,
        threshold: i64,
    ) -> Result<Value, StoreError> {
        let row = self.first(
            "WITH terminal AS (
                SELECT destination, state, message_state, push_state, updated_at,
                    ROW_NUMBER() OVER (PARTITION BY destination ORDER BY updated_at DESC, id) AS position,
                    MAX(CASE WHEN state = 'relay_accepted'
                        AND (destination != 'marmot' OR (message_state = 'relay_accepted' AND push_state = 'relay_accepted'))
                        THEN updated_at END) OVER (PARTITION BY destination) AS last_confirmed,
                    MAX(CASE WHEN message_state = 'relay_accepted' THEN message_updated_at END)
                        OVER (PARTITION BY destination) AS last_message,
                    MAX(CASE WHEN push_state = 'relay_accepted' THEN push_updated_at END)
                        OVER (PARTITION BY destination) AS last_push
                FROM alert_outbox
                WHERE state IN ('relay_accepted', 'failed') AND project_id = ?1
                   AND alert_class != 'transport_health'
                   AND COALESCE(last_error, '') NOT IN ('transport_disabled', 'transport_unavailable')
             ), pending AS (
                SELECT destination, MIN(MIN(created_at, COALESCE(operation_started_at, created_at))) AS oldest, COUNT(*) AS count
                FROM alert_outbox WHERE state IN ('queued', 'retrying') AND project_id = ?1
                  AND alert_class != 'transport_health' GROUP BY destination
             )
             SELECT
                (SELECT json_group_array(json_object(
                    'destination', destination, 'state', state, 'message', message_state, 'push', push_state,
                    'observedAt', updated_at, 'lastConfirmed', last_confirmed,
                    'lastMessage', last_message, 'lastPush', last_push))
                  FROM (SELECT * FROM terminal WHERE position <= ?2 ORDER BY position)) AS recent,
                (SELECT json_group_object(destination, json_object('oldest', oldest, 'count', count)) FROM pending) AS pending,
                (SELECT json_group_array(monitor_id) FROM (SELECT DISTINCT monitor_id FROM alert_outbox
                  WHERE state IN ('queued', 'retrying') AND project_id = ?1 AND alert_class = 'transport_health')) AS notices",
            &[text(project), number(threshold)],
        ).await?.ok_or_else(|| StoreError::Database("transport read unavailable".to_owned()))?;
        Ok(serde_json::json!({
            "recent": parse_json(&row["recent"]),
            "pending": parse_json(&row["pending"]),
            "notices": parse_json(&row["notices"])
        }))
    }

    pub(crate) async fn record_transport_observation(
        &self,
        key: &str,
        payload: &Value,
        notices: &[Value],
        now: i64,
    ) -> Result<(), StoreError> {
        let fence = uuid::Uuid::new_v4().to_string();
        let record = self.prepare(
            "INSERT INTO upstream_cache (source_key, etag, payload_json, fetched_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(source_key) DO UPDATE SET etag = excluded.etag,
                 payload_json = excluded.payload_json, fetched_at = excluded.fetched_at
             WHERE excluded.fetched_at > upstream_cache.fetched_at",
            &[
                text(key),
                text(&fence),
                text(&payload.to_string()),
                number(now),
            ],
        )?;
        if notices.is_empty() {
            record
                .run()
                .await
                .map_err(|error| StoreError::Database(error.to_string()))?;
            return Ok(());
        }
        let queue = self.prepare(
            "INSERT OR IGNORE INTO alert_outbox (
                id, alert_class, monitor_id, project_id, dedupe_key, destination, severity,
                state, payload_text, attempt_count, next_attempt_at, created_at, updated_at
             ) SELECT json_extract(value, '$.id'), 'transport_health', json_extract(value, '$.monitorId'),
                      json_extract(value, '$.projectId'), json_extract(value, '$.dedupeKey'),
                      json_extract(value, '$.destination'), json_extract(value, '$.severity'),
                      'queued', json_extract(value, '$.text'), 0, ?3, ?3, ?3
               FROM json_each(?4)
               WHERE EXISTS (SELECT 1 FROM upstream_cache WHERE source_key = ?1 AND etag = ?2)",
            &[text(key), text(&fence), number(now), text(&Value::Array(notices.to_vec()).to_string())],
        )?;
        self.db
            .batch(vec![record, queue])
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        Ok(())
    }
}
