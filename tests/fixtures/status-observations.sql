INSERT INTO vendor_checks
  (monitor_id, vendor, attempted_at, succeeded_at, partial_succeeded_at, releases_checked_at,
   advisories_checked_at, releases_stale, advisories_stale, releases_state, advisories_state,
   coverage, error_code, consecutive_failures, releases_failures, advisories_failures, updated_at)
VALUES
  ('sfs-alby-hub', 'getAlby/hub', 4000, 1000, 3000, 4000, 1000, 0, 1, 'fresh', 'stale',
   'partial', 'rate_limited', 2, 0, 3, 4000),
  ('sfs-btcpay', 'btcpayserver/btcpayserver', 4000, NULL, NULL, NULL, NULL, 1, 1, 'stale', 'stale',
   'unavailable', 'vendor_check_failed', 4, 4, 4, 4000);

INSERT INTO alert_outbox
  (id, dedupe_key, monitor_id, project_id, alert_class, severity, state, last_error, destination,
   payload_text, created_at, updated_at, next_attempt_at)
VALUES
  ('s1','s1','sfs-alby-hub','smartflowsocial','outage','critical','retrying','delivery_failed','nostr','fixture',1,1,1),
  ('s2','s2','sfs-alby-hub','smartflowsocial','outage','critical','failed','delivery_failed','nostr','fixture',2,2,2),
  ('s3','s3','sfs-btcpay','smartflowsocial','outage','critical','failed','relay_rejected','nostr','fixture',3,3,3),
  ('s4','s4','sfs-alby-hub','smartflowsocial','outage','critical','relay_accepted','telegram_failed','nostr','fixture',4,4,4);
