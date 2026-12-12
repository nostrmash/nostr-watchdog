# Changelog

## Unreleased

- A NIP-17 operation binds its recipient, including when the project has only one. The stored gift wrap has to name that recipient. Changing, removing, or rotating the configured recipient does not retarget a pending operation, and a historical row that never recorded a recipient is not guessed from the current list. Email, webhook, and Telegram rows bind a fingerprint of the target. A later edit does not deliver the stored alert to the new target. Marmot rows are unchanged.
- A successful scheduler row records the deployed commit. Deployment verification accepts that success only when the row names the uploaded commit, the commit landed, and the evidence was read. A missing authority check, a JSON error page, or a success from an unnamed build is not a pass.
- The external dead-man GET runs only after this invocation still holds the lease and the scheduler commit matched, and only while every monitor is inside its freshness window. A lost lease, a rejected commit, a stall, a non-2xx answer, and a timeout do not refresh it. The attempt and the acceptance are stored separately. The URL is not logged.
- A vendor commit is dropped when the catalog head is no longer the one the cycle started with, or when the monitor was edited, paused, or removed. The previous history stays. A reminder or a recovery is not written from the dropped result.
- A rejected GitHub token stays `permission_denied` when a later anonymous request succeeds. The public document may be kept. It is not complete coverage. A conditional request is sent only for the same page size and the same auth context. A 304 without that cached representation is not fresh. A smaller page is not complete coverage, and a rate limit is not retried before its reset.
- A vendor feed stores a different state for a fresh list, an unchanged list, a rejected token, a rate limit, a timeout, and a stale cached list. A 429 records `retry-after`. The dashboard does not count a stale advisory feed as healthy.
- `/readyz` names each Telegram state. An empty optional transport stays ready. A chat map or a project route without a token is `requested_but_unconfigured`. A token with a chat map that is not JSON, or a routed project without a numeric chat id, is `invalid_configuration` and is not ready. A parsed configuration with no accepted send is `configured_unverified`. A failed send is `degraded`. An emergency disable or a rejected credential is `unavailable`. The response does not include the token or a chat id. An invalid catalog file is not installed, and its error does not include a pasted key.
- The dashboard's read token can read monitors, history, uptime, maintenance, and metrics. It cannot list incidents, read failed alerts, or change an incident, an alert, or a maintenance window. A wrong token is refused on each of those routes. The overview says `operator` only for the operator token.
- Publish an existing draft release only after both architecture images match the tagged commit, the manifest lists those digests, and the archive checksums match. A published release is not replaced with `--clobber`. Release notes come from that tag's changelog section. `v0.3.0` and its artifact names stay as they are.
- Send an optional email copy of an alert. A project opts in with `NOTIFY_<PROJECT>_EMAIL`. The message is submitted to `EMAIL_SUBMIT_URL`, retried from the outbox, and a failure is recorded without the mailbox or the submission token.
- Keep a GitHub token, an `nsec`, and an authorization header out of vendor state. A failed feed stores a status class. A credential-shaped etag or feed document is not written.
- Add Discord and ntfy webhook presets. Discord receives `{"content": ...}`. ntfy receives the message as plain text with a priority. Neither preset creates a payment or sends a production test by itself.
- Add a `nostr_relay` check that reads the NIP-11 document and then one read-only subscription. The relay is healthy only after `EOSE`. An AUTH challenge is recorded and is not signed. `active: true` is rejected, and the check does not publish.
- Add a `blossom` check that fetches one blob and compares its SHA-256. A missing blob and a digest mismatch are different results. The check does not upload or delete a blob.
- Name an Alby Hub Lightning backend and whether its chain source is Electrum, Esplora, or bitcoind. The chain source address is not recorded. A Cashu or Bark backend is not reported as a ready Lightning node.
- Distinguish a BTCPay Lightning outage from an on-chain processor outage. The check still does not create an invoice.
- A project may list up to eight NIP-17 recipients. Each receives its own gift wrap, retry, and inbox lookup. Marmot still accepts one recipient.
- Pass the release smoke-test operator token into the container. The published v0.4.0 tag stays on `974d7f7`.

## 0.4.0 - 2026-12-12

A catalog publish no longer deletes a revision that lost the race, and a check cycle keeps the catalog snapshot it started with. The published v0.3.0 image is unchanged.

- A D1 catalog publish stores its revision only while the catalog head is still the one the caller read. A publisher that loses that race writes nothing and does not delete or replace another revision.
- A check cycle commits under the catalog generation and revision captured with the configuration it is evaluating. A publication after that read does not make the stale result count.
- Rename the public product to Watchdog by NostrMash. The native binary remains `nostr-watchdog`, and the published v0.3.0 image remains `ghcr.io/nostrmash/nostr-watchdog:0.3.0`.
- Give release, advisory, and transport-failure notices the same alert frame as incidents.
- Report `0.4.0` from the product workspace. The Marmot helper workspaces stay at `0.3.0`. Those crates previously reported `1.0.0-dev` and `0.1.0`.
- Fail CI on any clippy warning.
- Install the `wasm32-unknown-unknown` target and `llvm-tools` from `rust-toolchain.toml`.
- Move the rewrite's engineering records to `docs/internal/` and add `docs/delivery-states.md` for the canonical state names.
- Fix update and security notices on Cloudflare. The Worker compared releases with a version only the update check itself wrote, so the installed BTCPay or Alby Hub version was never known. It now uses the version the health check reports, as the native binary does.
- Apply the same retention on Cloudflare as on SQLite. The Worker now removes expired no-relay-list records, keeps a feed's cache row while its rate limit is active, and ages a closed incident from its close time.
- Run the SQLite and D1 adapters from one copy of each shared SQL statement, and lint the Worker crate in CI.
- Let any catalog HTTP check set `timeoutMs`, a `liveness` fallback, and the `dependencies` a 503 body may name. The bundled Blossom monitor now uses these fields instead of code written for its monitor id, and the Cloudflare cycle budget follows the enabled checks.
- Add the `http`, `tcp`, `dns` and `tls_expiry` monitor kinds to the catalog. `http` checks a page or an endpoint without JSON predicates. `tcp` checks that a port accepts a connection. `dns` checks a record through a DNS-over-HTTPS resolver (`DNS_RESOLVER_URL`). `tls_expiry` warns before a certificate expires and runs on the native runtime only.
- Let an HTTP check set `expectedStatuses`, `bodyContains`, `maxLatencyMs` and `maxBytes`. A passing response slower than `maxLatencyMs` is `degraded`. A 401, 403, 404 or 429 that the catalog lists as expected now passes, and an expected redirect status is not followed.
- Let a monitor set `incidentOnDegraded`.
- Add a webhook transport on both runtimes. `WEBHOOKS` maps a project to an HTTPS endpoint that receives each alert as signed JSON, as a Slack message, or as a PagerDuty event that the recovery resolves. Route it with `NOTIFY_<PROJECT>_WEBHOOK` and stop it with `EMERGENCY_DISABLE_WEBHOOK`.
- Run native check cycles every 10 seconds when an enabled monitor has an interval under a minute.
- Check a monitor whose cycle starts slightly early in its interval. A cycle that started even a millisecond before the interval had passed skipped the monitor until the next cycle, so a 60-second monitor could be checked every two minutes.
- Record every check and keep daily totals. `GET /v1/monitors/<id>/history` lists a monitor's recent checks and `GET /v1/monitors/<id>/uptime` reports uptime and latency for the last 24 hours, 7, 30 and 90 days. Individual checks are kept for 7 days and daily totals for 400. This adds migration `0013_check_history.sql`: on Cloudflare, run `wrangler d1 migrations apply` before deploying, or the Worker answers `schema_not_ready`. Each check now writes two more D1 rows; set `CHECK_HISTORY=false` to stop recording.
- Add `GET /v1/incidents`, which lists open and closed incidents, and `GET /metrics`, which reports monitor, incident, outbox and scheduler state in the Prometheus text format. `STATUS_READ_TOKEN` now also reads monitor history, uptime and metrics.
- Add an operator dashboard at `/dashboard`, served by both runtimes with no external assets. It shows every monitor with its state and daily uptime and, with the operator token, acknowledges and silences incidents, requeues failed alerts and sends test alerts. `DASHBOARD_ENABLED=false` removes the page.
- Add an opt-in public status page at `/status`. `PUBLIC_STATUS_PAGE=true` turns it on, and it shows only the monitors a catalog marks `"public": true`: name, state and 90 days of uptime. `PUBLIC_STATUS_TITLE` sets its heading.
- Add `GET /v1/monitors`, which lists every catalog monitor with its current state and, with `days=90`, its daily uptime. `STATUS_READ_TOKEN` can read it.
- Page a second webhook when a critical incident stays unacknowledged. `SECONDARY_WEBHOOKS` names the target for each project and `SECONDARY_PAGE_SECONDS` sets the delay. The page is sent once, an acknowledgement prevents it, a silence postpones it, and the recovery goes to the same target.
- Add maintenance windows. `POST /v1/monitors/<id>/maintenance` stops the checks of one monitor for a set time, `GET /v1/maintenance` lists the windows and `POST /v1/maintenance/<id>/end` ends one early. The dashboard starts and ends them, the status page shows `maintenance`, and `/metrics` reports `watchdog_monitor_maintenance`.
- Repeat a failed check from other locations before it counts. On Cloudflare, bind the `ProbeLocation` Durable Object and name location hints in `PROBE_LOCATIONS`. On the native runtime, name peer instances in `PROBE_PEERS` and share a `PROBE_PEER_TOKEN`; a peer answers `POST /v1/probe/<monitorId>`. `PROBE_QUORUM` sets how many locations must fail, a majority by default. A location that does not answer counts toward the failure.
- The secondary route and the maintenance windows add migration `0014_secondary_page_maintenance.sql`: on Cloudflare, run `wrangler d1 migrations apply` before deploying, or the Worker answers `schema_not_ready`.
- Record a committed Marmot conversation migration on the native runtime after an alert has been delivered. The commit succeeded in the helper but the operator route answered `migration_projection_pending`, because a delivery clears the recorded conversation id and the update required it to match.
- Reload a native catalog from `WATCHDOG_CATALOG_FILE` on `SIGHUP`. The new text is installed only after it validates; a file that cannot be read or a catalog that fails validation leaves the running catalog in place. `WATCHDOG_CATALOG` and the Cloudflare catalog still change only on restart or redeploy. Environment variables and the TOML file are not re-read.

## 0.3.0 - 2026-12-07

The first published release. The Linux amd64 image is on GHCR and attached to the GitHub release as a checksummed archive.

- Replace the TypeScript Worker with a Rust workspace. One monitoring core runs as the native `nostr-watchdog` binary on SQLite and as a Cloudflare Worker on D1.
- Make Marmot the primary alert transport, delivered to the project's WhiteNoise conversation. The native process calls the official MDK through the `watchdog-marmot` helper. On Cloudflare a Durable Object in the same Worker holds the MDK state.
- Default new Marmot conversations to direct chats, with named groups as a per-project option.
- Keep NIP-17 direct messages and Telegram as optional transports with per-project routing.
- Load projects and monitors from a version 1 JSON catalog on both runtimes.
- Escalate an open warning to critical on the same incident, and report transport health and Marmot storage capacity.
- Report watchdog state from verified observations on `/v1/status`, `/readyz`, and the diagnostics routes.
- Consolidate the production monitoring and Marmot Workers into one deployment.

## 0.2.0 - not released

This release candidate was never published or tagged. Its changes shipped as part of 0.3.0.

- Open outbound Nostr sockets with the Workers `https` WebSocket upgrade. Relay configuration stays `wss://`. `ws://` is rejected.
- Verify kind `10050` event ids and signatures before using inbox relays. Aggregate bootstrap relays and keep the newest valid event.
- When an inbox list is already stored, also read those relays for a newer kind `10050` and keep the newest valid event. Gift wraps still go only to that event's relay tags.
- Fence outbox claims, extend the lease past relay work, and retry the original gift-wrap id. Partial relay acceptance is recorded. Telegram fallback is one message per critical incident.
- Open a warning when monitoring stays inconclusive, without closing a confirmed outage on an unknown sample.
- Report watchdog health on `GET /v1/status` with contract `watchdog-status-v1`. HTTP 200 is reserved for `healthy`.
- Classify BTCPay security updates from GitHub releases, GitHub Security Advisories, and checked vendor statements. A security release without an affected range is a review warning.
- Treat public-only BTCPay health as incomplete coverage. Keep Alby Hub monitoring read-only.
- Add disabled-by-default read and publish gateway monitors. Add retention for closed incidents, accepted alerts, and dead letters.
- Keep TypeScript on 6.0.3, which is the newest stable release `typescript-eslint` 8.73 supports. Do not take the TypeScript 7 Dependabot update until the linter supports it.
- Report `alerts_disabled` when monitoring is on and `ALERTS_ENABLED=false`. HTTP 200 remains reserved for `healthy`.
- Record per-vendor update success separately from the hourly cron finishing. A failed or stale vendor check degrades `/v1/status` and does not replace the last verified advisory.
- Add optional `STATUS_READ_TOKEN` for an external status probe, and optional `/health/deep` monitors for the read and publish gateways.
- Send gateway deep probes with separate bearer secrets, and do not follow redirects on those requests.
- Treat a publish-gateway deep probe as degraded when only some configured relays open.
- Report a software release when the advisory feed is down, and keep verified vendor affected-range alerts usable during a GitHub outage.
- Report incomplete security coverage when the installed version is unknown instead of calling that check successful.
- Keep the last complete security check when only one GitHub feed is fresh. A source that stays down past a two-hour or three-attempt grace degrades `/v1/status`.
- Ignore disabled monitors, their old incidents, and their dead letters when calculating current health. A stale sample for an enabled monitor is visible on its own.
- Repeat critical outages and confirmed vulnerabilities every four hours in the staging and production templates until acknowledgement, recovery, silence, or clearance.

## 0.1.0

- Describe the Worker as a standalone monitor for any configured service.
- Split CI into validate, unit, integration, security, coverage, a dry-run build, a production dependency audit, and a secret scan.
- Add issue templates, a pull request template, Dependabot, and a pre-commit format hook.
