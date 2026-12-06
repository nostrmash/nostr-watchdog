# Migration and rollback

The TypeScript production reference is `a236b35a9dda14aa6f1a96dc37fc2daccc838ed8`. Use the existing production operational D1 database and a dedicated SQLite Durable Object namespace for Marmot. See [deployment.md](deployment.md#cloudflare-production) for deployment order.

## Operational migration manifest

Apply the files in order. Track the applied versions in each environment. Take an operational database backup before a migration or version rollback.

| Migration                       | Purpose                                                                        |
| ------------------------------- | ------------------------------------------------------------------------------ |
| `0001_init.sql`                 | Operational tables for monitors, incidents, heartbeats, outbox, and scheduler. |
| `0002_hardening.sql`            | Inconclusive monitor state and notification claim fields.                      |
| `0003_vendor_checks.sql`        | Vendor observations and check history.                                         |
| `0004_vendor_source_state.sql`  | Separate vendor source progress and cached evidence.                           |
| `0005_source_failures.sql`      | Vendor source failure tracking.                                                |
| `0006_marmot.sql`               | Marmot project metadata.                                                       |
| `0007_marmot_push_identity.sql` | Push record identity fields and indexes.                                       |
| `0008_commit_token.sql`         | Commit tokens for fenced monitor writes.                                       |
| `0009_operations.sql`           | Stable delivery operation fields.                                              |
| `0010_lifecycle.sql`            | Reconciliation and claim metadata.                                             |
| `0011_delivery_fencing.sql`     | Authoritative counters and fallback fences.                                    |
| `0012_transport_evidence.sql`   | Sanitized evidence and timestamps.                                             |

The TypeScript baseline uses `0001` through `0005`. The next seven migrations add columns, tables, and indexes. Verify the live ledger before applying them. On a restored copy, check integrity and compare all pre-existing columns and rows. Record monitor, heartbeat, incident, acknowledgement, silence, outbox, and scheduler counts before and after migration. Accepted legacy outbox rows keep their IDs, destination, and signed event. Review actionable legacy rows before cutover and quarantine ambiguous rows with their original IDs and envelopes intact.

## Cryptographic state

The `v1` migration on `nostr-watchdog-marmot` created the SQLite Durable Object namespace. The `marmot-consolidation-v1` migration transfers that namespace to `nostr-watchdog`. The runtime maintains the existing account row and historical index. Snapshot version 2 authenticates the revision, writer, and index commitments. The native helper stores its SQLCipher database and durable operation journal under the same state root. Each platform requires its cryptographic state and journal to restore the original conversation.

Keep sender secrets, MLS state, and wake capabilities in their designated cryptographic or secret stores. The operational migrations carry only the application data and sanitized transport projection needed by the watchdog.

## Production rollback

1. Suspend automatic deployments during incident recovery. For a code-only rollback after consolidation, use a combined version compatible with the active Durable Object migration tag and the current sealed snapshot. Leave the additive D1 schema and historical operation IDs in place.
2. To restore the split deployment after consolidation, pause dispatch and reconcile in-flight operations. Deploy the private manifest with a new transfer migration from `nostr-watchdog`, using the existing storage key so the restored Worker opens the same namespace. Deploy the split operational manifest with the cross-script binding and retain the operational Worker's applied migration tag. Verify the namespace ID, signed status, scheduler, and both WhiteNoise routes before resuming dispatch. Cloudflare's version rollback applies only within the same Durable Object lifecycle. [Cloudflare rollback limits](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/#bindings)
3. If reverting to TypeScript, quarantine any actionable Marmot outbox rows, preserving their operation IDs, event IDs, receipts, and dispositions. TypeScript's outbox predates Marmot and may interpret those rows as NIP-17. Verify the restored health, signed status, scheduler, and enabled notification route before resuming.
4. Treat restored or incomplete cryptographic storage as a recovery event. Keep affected operations quarantined pending an integrity check. Use a deliberate fresh onboarding and namespace when the original epoch and deduplication state cannot be proven.

A runtime restart uses the current data. A point-in-time restore can rewind a consistent state and requires explicit operator recovery. Keep one enabled scheduler per project identity through the cutover.
