# Architecture

Nostr Watchdog is one monitoring service with two process shapes. The domain rules live once, in `watchdog-core`. The native binary and the Worker both call `watchdog-engine`. The Worker storage is D1. The native storage is SQLite. MDK state is not in either of those databases.

```text
watchdog-core          decisions, URL policy, incident transitions, alert text
watchdog-store         OperationalStore trait, SQLite behind the sqlite feature
watchdog-notify        NIP-17 gift wrap and inbox selection
watchdog-engine        probe cycle, vendor cycle, operator API
watchdog-native        Tokio, axum, reqwest, WebSocket relays, Marmot helper client
watchdog-worker        wasm32 Worker: D1, Fetch, scheduled checks
watchdog-marmot        separate process; official marmot-app session
probes/mdk-engine      compile probe for cgka-engine, not a running group
```

`probes/mdk-engine` is outside the Cargo workspace. `cargo test --workspace` does not download OpenMLS.

## What is shared

Incident thresholds, monitor status, alert text, SSRF checks, heartbeat canonicalization, and NIP-17 construction are not copied per deployment. `OperationalStore` is an async trait of domain operations. `SqliteStore` implements it when the `sqlite` feature is on. `D1Store` implements it in the Worker. rusqlite is not a dependency of the wasm graph. The official MDK store stays in `watchdog-marmot` because its SQLCipher `libsqlite3-sys` cannot be linked beside the operational SQLite.

The HTTP API is shared as well. `watchdog-engine` turns a parsed request into a response, and each runtime only maps its own request type onto it. The operator dashboard and the public status page are part of that crate: one HTML document each, embedded at build time with its style and script, served by both runtimes and fed by the same JSON routes.

## Notification transports

Marmot is the primary alert transport. Each enabled transport gets its own outbox row so the dispatcher can retry it independently.

| Transport | Role                                                                                                                                                                                                                                                                                                                                                                        |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Marmot    | Delivers alerts to the project's WhiteNoise conversation. Onboard the recipient and verify push readiness before paging. The native helper calls `marmot-app` create, send, and catch-up. Membership other than the sender and configured recipient fails closed. The Cloudflare monitoring module calls `MarmotSender` through the `MARMOT_SENDER` Durable Object binding. |
| NIP-17    | Optional Nostr direct messages for clients that support NIP-17. The native process stores the gift wrap and retries that event. The operational Worker also persists the signed gift wrap and retries the original bytes.                                                                                                                                                   |
| Telegram  | Optional critical paging. `dual` queues a Telegram copy alongside the Nostr alert. With `nostr_fallback`, a qualifying Marmot or NIP-17 delivery failure can trigger one Telegram copy of that notification.                                                                                                                                                                |

NIP-04 is not implemented.

Canonical message and push states are defined in [delivery-states.md](delivery-states.md). When an adapter supplies a known phase, the outbox stores that canonical name. An unknown name is not stored as `rejected`.

## State

SQLite (native) and D1 use migrations `0001` through `0014`. `0006` is left as it was. `0007` adds the push-record identity `(group, member, leaf, platform, server)` and does not treat a fingerprint as a primary key. `0008` through `0012` are additive and are described in [internal/hardening.md](internal/hardening.md). `0013` adds the check history and daily totals behind the uptime routes. `0014` adds the maintenance windows and the two incident times behind the secondary route. The application database is plaintext, mode `0600` on Unix. It stores operational rows and Marmot metadata. MLS private keys stay in the helper's SQLCipher database. Push-token plaintext is not stored here.

Claim tokens fence outbox updates. A stale claimant cannot finish or replace an envelope. Gift-wrap JSON is written only while `envelope_json` is null. Delivery is at least once. It is not exactly once. A lost response after a relay accepted an event can be retried and the relay may see a duplicate of the same event id.

## Scheduling

The native process wakes about once a minute, runs due monitors with the configured concurrency, and attempts delivery even when the check lease is already held. The check lease grows with the number of probe waves and stays between 50 and 180 seconds. Vendor checks run when the last update attempt is missing or older than one hour. A separate native loop asks the helper to catch up on `MARMOT_SYNC_SECONDS` when an effective project route enables Marmot. A sync failure does not stop monitoring.

## More than one location

A check that fails can be repeated from other locations before the transition logic sees it. The check cycle asks a `ProbeLocations` implementation, and `watchdog-core` decides from the answers whether the failure stands. A location is asked by monitor id only. It looks the monitor up in its own catalog and probes the target its own configuration names, so the request cannot make it fetch anything else. On Cloudflare the locations are `ProbeLocation` Durable Objects created with location hints and reached through a binding. On native they are peer instances reached at `POST /v1/probe/<monitorId>` with a shared bearer token. A location stores nothing: the instance that asked records the result. [Configuration](configuration.md#more-than-one-location)

## Cloudflare

The Cloudflare Worker routes monitoring and delivery through its public entry point and per-project Marmot synchronization and maintenance through an internal Durable Object. When `ENABLE_NOSTRMASH_PRIMAL` is true, that same scheduled cycle also opens the public NostrMash Primal cache socket. The cryptographic module runs the official MDK engine with a synchronous storage provider and stores a sealed account per SQLite Durable Object. Each retirement commits the sealed account and authenticated history index in one SQLite transaction. Relay I/O happens after cryptographic admission. The monitoring module keeps only sanitized evidence.

Both runtimes use the same conversation-mode policy. MDK projects an unnamed MLS chat with two distinct account IDs as direct. Each account can have multiple leaves. A nonempty profile name yields a group row. The roster component `0x800e` identifies the hidden account device-management group. WhiteNoise iOS reads MDK's presented chat-list projection. New direct chats use an empty profile name and description and normal Nostr routing, so WhiteNoise can render the other account's identity. [Pinned MDK projection](https://github.com/marmot-protocol/mdk/blob/ca52a04718628f08ed76b777df9c444594074182/crates/storage-sqlite/src/app/chat_list.rs) [WhiteNoise iOS projection client](https://github.com/marmot-protocol/whitenoise-ios/blob/develop/whitenoise-ios/Chats/ChatListProjectionClient.swift)

A conversation migration keeps the source active while preparing a candidate under the same sender and recipient. On Cloudflare the candidate, Welcome and operation bindings live in sealed account state, with individual relay acknowledgements and group-scoped sync cursors. The native helper uses official direct discovery or named chat-list lookup and persists the candidate and cutover with its conversation journal. Cutover changes the pointer for new operations after readiness, a controlled test, and source reconciliation. Both retain historical conversation and operation records. The migration uses an existing suitable conversation or creates one with official metadata. An in-place conversion of a historical production group has not been qualified.

`tests/runtime/worker-scheduled.sh` covers the operational D1 adapter in workerd. The combined Worker test exercises the internal binding from a scheduled incident to an independent MDK recipient, including trigger reconciliation and restart. The [production runbook](deployment.md#cloudflare-production) covers the Worker and its D1 and Durable Object bindings.
