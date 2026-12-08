-- Check history: one row per committed check, and one rollup row per monitor
-- and UTC day. Both are written with the check result. Neither stores a
-- response body, a URL, or a check summary.

CREATE TABLE check_history (
  monitor_id TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  latency_ms INTEGER,
  error_class TEXT,
  PRIMARY KEY (monitor_id, checked_at)
) WITHOUT ROWID;

-- `day` is the first millisecond of the UTC day.
CREATE TABLE check_rollups (
  monitor_id TEXT NOT NULL,
  day INTEGER NOT NULL,
  checks INTEGER NOT NULL DEFAULT 0,
  healthy INTEGER NOT NULL DEFAULT 0,
  degraded INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  inconclusive INTEGER NOT NULL DEFAULT 0,
  latency_sum_ms INTEGER NOT NULL DEFAULT 0,
  latency_count INTEGER NOT NULL DEFAULT 0,
  latency_max_ms INTEGER,
  PRIMARY KEY (monitor_id, day)
) WITHOUT ROWID;

CREATE INDEX incidents_opened ON incidents (opened_at);
