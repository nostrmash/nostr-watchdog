-- The secondary route: when an incident became critical, and when the
-- project's secondary webhook was paged for it. An incident opened before
-- this migration has no `critical_at`; its opening time is used instead.
ALTER TABLE incidents ADD COLUMN critical_at INTEGER;
ALTER TABLE incidents ADD COLUMN secondary_paged_at INTEGER;

-- Maintenance windows: a monitor is not checked between `starts_at` and
-- `ends_at`. Ending a window early moves `ends_at` back.
CREATE TABLE maintenance_windows (
  id TEXT PRIMARY KEY,
  monitor_id TEXT NOT NULL,
  starts_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  note TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX maintenance_windows_ends ON maintenance_windows (ends_at);
