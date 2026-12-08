# Database migrations and rollback

The Cloudflare Worker uses D1 for operational data and its SQLite-backed `MarmotSender` Durable Object for encrypted conversation state. Set up both resources using the [single-Worker install guide](deployment.md#cloudflare-install).

## Operational migration manifest

Apply the files in order. Track the applied versions in each environment. Take an operational database backup before a migration or version rollback.

| Migration                             | Purpose                                                                                         |
| ------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `0001_init.sql`                       | Operational tables for monitors, incidents, heartbeats, outbox, and scheduler.                  |
| `0002_hardening.sql`                  | Inconclusive monitor state and notification claim fields.                                       |
| `0003_vendor_checks.sql`              | Vendor observations and check history.                                                          |
| `0004_vendor_source_state.sql`        | Separate vendor source progress and cached evidence.                                            |
| `0005_source_failures.sql`            | Vendor source failure tracking.                                                                 |
| `0006_marmot.sql`                     | Marmot project metadata.                                                                        |
| `0007_marmot_push_identity.sql`       | Push record identity fields and indexes.                                                        |
| `0008_commit_token.sql`               | Commit tokens for fenced monitor writes.                                                        |
| `0009_operations.sql`                 | Stable delivery operation fields.                                                               |
| `0010_lifecycle.sql`                  | Reconciliation and claim metadata.                                                              |
| `0011_delivery_fencing.sql`           | Authoritative counters and fallback fences.                                                     |
| `0012_transport_evidence.sql`         | Sanitized evidence and timestamps.                                                              |
| `0013_check_history.sql`              | Per-check history and daily totals for uptime.                                                  |
| `0014_secondary_page_maintenance.sql` | Maintenance windows, and when an incident became critical and was paged to the secondary route. |

A build refuses to run against a database that is missing one of its migrations: every route except `/healthz` answers `schema_not_ready` with HTTP 503 and the scheduled cycle does not start. On Cloudflare, apply pending migrations with `wrangler d1 migrations apply` before deploying a build that adds one. The native process applies them itself when it opens the database.

Apply the full migration history to a new database. Before updating a populated database, verify its migration ledger and back it up. After applying pending migrations, check the monitor, heartbeat, incident, outbox, and scheduler records. Preserve existing operation IDs, destinations, and signed events.

## Cryptographic state

On Cloudflare, the `MarmotSender` Durable Object maintains the account row and historical index in its namespace. Snapshot version 2 authenticates the revision, writer, and index commitments. The native helper stores its SQLCipher database and durable operation journal under the same state root. Each platform requires its cryptographic state and journal to restore the original conversation.

Keep sender secrets, MLS state, and wake capabilities in their designated cryptographic or secret stores. The operational migrations carry only the application data and sanitized transport projection needed by the watchdog.

## Production rollback

1. Suspend automatic deployments during incident recovery and reconcile in-flight dispatch operations.
2. Select a Worker version compatible with the current D1 schema, Durable Object namespace, and sealed snapshot. Use the existing storage key and preserve historical operation IDs. Cloudflare version rollback requires compatible resource bindings and Durable Object lifecycle. A version rollback does not move a Durable Object namespace back to the Worker that previously owned it. [Cloudflare rollback limits](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/#bindings)
3. If `MarmotSender` has already moved to `watchdog`, roll the `watchdog` script back to a compatible version. To run `nostr-watchdog` again, stop the `watchdog` cron triggers, transfer `MarmotSender` back with a new migration tag on `nostr-watchdog`, and only then restore that Worker's triggers. Keep D1 database `fbb00d08-4cd1-40a3-a4c5-437a439c1a09` and the original `MARMOT_STORAGE_KEY`. Do not delete the namespace and do not restore an older MLS snapshot over the live one.
4. Check health, scheduler freshness, and the configured WhiteNoise routes before resuming dispatch. Treat restored or incomplete cryptographic storage as a recovery event. Keep affected operations quarantined until the active conversation epoch and deduplication state are verified.

A runtime restart uses the current data. A point-in-time restore can rewind a consistent state and requires explicit operator recovery.
