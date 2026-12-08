# Operations

## Routes

| Route                                      | Auth                         | Returns                                                                                                                                                                           |
| ------------------------------------------ | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /healthz`                             | none                         | `status`, service name, and whether the cron flag is on. No D1 read. HTTP 200 means the process answered                                                                          |
| `GET /v1/status`                           | operator or read-only bearer | Operational contract `watchdog-status-v1`. HTTP 200 only when `status` is `healthy`. Other states return 503. The body is signed when `STATUS_SIGNING_SECRET` is set              |
| `GET /v1/status/transports`                | operator bearer              | Per-project transport and storage health with evidence timestamps                                                                                                                 |
| `GET /v1/diagnostics/monitors`             | operator bearer              | Effective enable flags, latest monitor results and signed heartbeat timing                                                                                                        |
| `GET /v1/outbox/failed`                    | operator bearer              | Up to 50 dead letters with sanitized diagnostics                                                                                                                                  |
| `GET /v1/outbox/:id/authority`             | operator bearer              | Read-only authenticated Marmot admission and publication evidence                                                                                                                 |
| `POST /v1/outbox/:id/retry`                | operator bearer              | Requeues one `failed` row and keeps its signed envelope. The id matches `alt_` plus hex                                                                                           |
| `POST /v1/heartbeats/:monitorId`           | HMAC                         | `{ "status": "ok" }` or a generic error                                                                                                                                           |
| `POST /v1/diagnostics/test-alert`          | operator bearer              | Queues a controlled test on the selected transport. Three per project per hour. Marmot supports scheduled dispatch                                                                |
| `GET /v1/diagnostics/relays?project=<id>`  | operator bearer              | Discovered inbox relay URLs and a non-secret error code                                                                                                                           |
| `POST /v1/incidents/:id/ack`               | operator bearer              | Stops reminders for that open incident                                                                                                                                            |
| `POST /v1/incidents/:id/silence`           | operator bearer              | Optional JSON `{ "minutes": 60 }`. Stops reminders until then                                                                                                                     |
| `POST /v1/monitors/:monitorId/maintenance` | operator bearer              | Starts a [maintenance window](#maintenance-windows). Optional JSON `{ "minutes": 60, "startsAt": <ms>, "note": "..." }`                                                           |
| `GET /v1/maintenance`                      | operator or read-only bearer | Maintenance windows that have not ended                                                                                                                                           |
| `POST /v1/maintenance/:id/end`             | operator bearer              | Ends a window now, or cancels one that has not started                                                                                                                            |
| `POST /v1/probe/:monitorId`                | peer bearer                  | Checks one of this instance's monitors for a peer and stores nothing. 404 unless `PROBE_PEER_TOKEN` is set. See [more than one location](configuration.md#more-than-one-location) |
| `GET /v1/incidents`                        | operator bearer              | Open and closed incidents, newest first. Optional `status=open` or `closed`, `monitor=<id>`, and `limit` (default 50, at most 200)                                                |
| `GET /v1/monitors/:monitorId/history`      | operator or read-only bearer | The monitor's recent checks, newest first. Optional `limit` (default 100, at most 1000) and `before`                                                                              |
| `GET /v1/monitors/:monitorId/uptime`       | operator or read-only bearer | Uptime, check counts and latency for the last 24 hours, 7, 30 and 90 days, and one entry per day                                                                                  |
| `GET /metrics`                             | operator or read-only bearer | Prometheus text format                                                                                                                                                            |
| `GET /v1/monitors`                         | operator or read-only bearer | Every catalog monitor with its current state. `days=90` adds 7, 30 and 90 day uptime and one value per day                                                                        |
| `GET /`                                    | none                         | Redirects to `/dashboard` while that page is enabled. 404 when `DASHBOARD_ENABLED=false`                                                                                          |
| `GET /dashboard`                           | none for the page            | The operator dashboard, as one HTML page. It holds no data and asks for a token. `DASHBOARD_ENABLED=false` removes it                                                             |
| `GET /status`                              | none                         | The public status page. 404 unless `PUBLIC_STATUS_PAGE=true`                                                                                                                      |
| `GET /v1/public/status`                    | none                         | The data behind the public status page. 404 unless `PUBLIC_STATUS_PAGE=true`                                                                                                      |

Use the project query parameter on the Marmot and relay diagnostics. The [dashboard and the status page](#dashboard-and-status-page) are the browser views of these routes.

`/v1/status` is the endpoint a second monitor, running outside Cloudflare, should call. Verify `X-Watchdog-Signature` against the raw body with `STATUS_SIGNING_SECRET`. Treat any HTTP status other than 200 as not healthy. `/healthz` only proves the Worker process answered. Neither endpoint proves a phone displayed an alert.

The signed `delivery` object reports `oldestCriticalPendingAgeMs` (null when the queue has no eligible page), `criticalPendingThresholdMs` and `criticalPendingOverdue`. With alerts enabled, a critical page still queued or retrying at the threshold makes an otherwise healthy watchdog return `degraded` and HTTP 503. The default is 600 seconds. Set `TRANSPORT_HEALTH_PENDING_SECONDS` to a value from 60 through 3600 to tune it. Age includes time before the first attempt and across retries. The check covers enabled monitors and transport-health pages for their projects. Test sends, settled pages and disabled monitors do not contribute to this age.

`status` in the body is one of:

| Value             | Meaning                                                                                                                                             |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `healthy`         | Monitoring is on, alerts are on, required destinations are present, the check cycle is current, and every enabled vendor check succeeded recently   |
| `alerts_disabled` | Monitoring is otherwise healthy, but `ALERTS_ENABLED=false`. Failures can still be recorded. This is not a fully operating watchdog                 |
| `disabled`        | `WATCHDOG_ENABLED=false`                                                                                                                            |
| `not_configured`  | Monitoring is on and every monitor is disabled                                                                                                      |
| `misconfigured`   | Alerts are on without a sender, recipient, or bootstrap relays, or an enabled monitor is `misconfigured`                                            |
| `degraded`        | The check cycle is slightly stale or failed, delivery is retrying or dead-lettered, or a required security-update check is overdue or failing       |
| `unhealthy`       | No completed check, the last check is older than three times `SCHEDULER_STALE_SECONDS`, or the last successful vendor cycle is older than six hours |

Customer `down` and `degraded` monitors stay in the body and in incidents. They do not by themselves change this status, so a service outage and a stopped watchdog are separate pages. The body also reports monitor counts, cycle age, open incidents, pending and retrying alerts, dead letters, stale or missing heartbeats, and recent delivery error codes. It does not include secrets.

After onboarding the project and enabling alerts, test the Marmot route through the minute dispatcher.

```sh
curl -sS -X POST https://watchdog.example/v1/diagnostics/test-alert \
  -H "authorization: Bearer $OPERATOR_TOKEN" \
  -H "content-type: application/json" \
  -d '{"projectId":"smartflowsocial","transport":"marmot","dispatch":"scheduled"}'
```

After a test alert is accepted, the response includes its `alertId` and the observed outbox state in `delivery`. If the row is missing or its state cannot be read, the response reports `delivery: "unknown"` and `queued: null`. Keep the alert ID when investigating. Repeating the POST creates a new test alert.

Use the operator token to read `GET /v1/outbox/<alertId>` after the next minute tick. On Cloudflare, check both message and push relay acceptance, then record whether the alert appeared on the locked phone. The native helper reports push publication as `unobservable`. [WhiteNoise acceptance](acceptance.md)

To test an optional route, explicitly set `transport` to `nip17`, `telegram` or `webhook`. Omitting `transport` selects NIP-17 for compatibility. For NIP-17, `GET /v1/diagnostics/relays?project=<id>` lists the recipient’s discovered inbox relays, and `relay_accepted` means at least one inbox relay accepted the gift wrap.

The Rust status response lists enabled projects with critical monitors and no configured critical route in `delivery.projectsWithoutCriticalRoute`. With alerts enabled, a nonempty list makes status `misconfigured` and readiness returns 503. Telegram in fallback mode needs a selected primary route to create the incident notification that can trigger fallback.

## Check history, uptime and metrics

Every committed check adds one row to the monitor's history and one count to its total for the UTC day. Both are written with the check result, so a check that lost a race to a newer one is not counted. A row holds the time, the status, the latency and the error class. It does not hold the URL, the response or the summary text.

`GET /v1/monitors/<id>/history` returns the individual checks, which are kept for 7 days. When a page is full, `nextBefore` is the value to pass as `before` for the next page.

`GET /v1/monitors/<id>/uptime` returns a `windows` object and a `days` list:

- `24h` is counted from the individual checks of the last 24 hours.
- `7d`, `30d` and `90d` are sums of daily totals. Each covers that many UTC days ending with today so far. Daily totals are kept for 400 days.
- `uptime` is the share of conclusive checks that found the service answering, from 0 to 1. `healthy` and `degraded` checks count as answering and `down` checks do not. `unknown` and `misconfigured` checks are reported as `inconclusive` and count on neither side, because they say the watchdog could not judge the service. `uptime` is `null` when no check in the window was conclusive.
- `averageLatencyMs` and `maxLatencyMs` cover the checks that measured a response.

Uptime here is a share of checks. A monitor checked once a minute that fails one check has lost one minute in that count, whatever the real length of the outage. Use the incident list for when an outage was declared and how long it lasted.

`GET /v1/incidents` lists incidents with their open and close reasons. It needs the operator token: a reason can quote what a service answered. Closed incidents are kept for 90 days.

`GET /metrics` reports stored state as gauges. No check runs when it is scraped.

| Metric                                            | Labels                         | Meaning                                                        |
| ------------------------------------------------- | ------------------------------ | -------------------------------------------------------------- |
| `watchdog_monitor_status`                         | `project`, `monitor`, `status` | 1 for the monitor's current status and 0 for each other status |
| `watchdog_monitor_last_check_timestamp_seconds`   | `project`, `monitor`           | When the monitor was last checked                              |
| `watchdog_monitor_last_success_timestamp_seconds` | `project`, `monitor`           | When a check last passed                                       |
| `watchdog_monitor_latency_seconds`                | `project`, `monitor`           | How long the last check took, when it measured a response      |
| `watchdog_monitor_consecutive_failures`           | `project`, `monitor`           | Failed checks in a row                                         |
| `watchdog_monitor_maintenance`                    | `project`, `monitor`           | 1 while the monitor is in a maintenance window                 |
| `watchdog_incidents_open`                         | `project`, `severity`          | Open incidents                                                 |
| `watchdog_outbox_alerts`                          | `destination`, `state`         | Stored alerts by delivery state                                |
| `watchdog_job_last_start_timestamp_seconds`       | `job`                          | When a scheduled job last started                              |
| `watchdog_job_last_success_timestamp_seconds`     | `job`                          | When a scheduled job last finished without an error            |
| `watchdog_job_last_run_failed`                    | `job`                          | 1 when the job's last run ended with an error                  |
| `watchdog_checks_enabled`                         | none                           | 0 when `WATCHDOG_ENABLED` is `false`                           |
| `watchdog_alerts_enabled`                         | none                           | 0 when `ALERTS_ENABLED` is `false`                             |
| `watchdog_build_info`                             | `version`, `schema`            | Always 1                                                       |

Only monitors that are switched on have series. A monitor that has not been checked yet is `unknown`. Give Prometheus the read-only token, not the operator token:

```yaml
scrape_configs:
  - job_name: watchdog
    scheme: https
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/watchdog-read-token
    static_configs:
      - targets: ["watchdog.example.com"]
```

A rule such as `watchdog_monitor_status{status="down"} == 1` alerts on a monitor, and `time() - watchdog_job_last_success_timestamp_seconds{job="checks"} > 300` alerts when the watchdog itself has stopped checking.

On Cloudflare each check writes two more D1 rows than before, one in `check_history` and one in `check_rollups`. Ten monitors on a 60-second interval add about 29,000 row writes a day. The D1 free plan allows 100,000 a day, and a database that reaches its limit refuses every write, including the check results themselves. Set `CHECK_HISTORY=false` to stop recording. The routes then answer with `"recording": false` and whatever was stored before.

## Dashboard and status page

Both pages are built into the binary and the Worker. Each is one HTML document with its style and script inside it. It loads nothing from another host, and its data comes from the JSON routes above.

### Operator dashboard

Open `/dashboard` and paste a token. The page shows every monitor with its state, last check, latency and daily uptime, and a monitor's name opens its recent checks. With the operator token it also lists open incidents, recent closed incidents and failed alerts, and it can:

- acknowledge an open incident, or silence it for 1 hour, 4 hours, 24 hours or 7 days
- start a [maintenance window](#maintenance-windows) of 30 minutes, 1 hour, 4 hours or 24 hours from a monitor's detail, and end it early
- requeue a failed alert
- send a test alert for a project on one transport

With `STATUS_READ_TOKEN` the page shows the monitors only and says so.

The token stays in that browser tab's session storage until you sign out or close the tab. It is sent as an `Authorization` header and never in a URL or a cookie. Serve the dashboard over HTTPS, and do not paste the operator token on a shared computer. The page itself is public and holds no data, so a reverse proxy or Cloudflare Access can restrict `/dashboard` without affecting the API. Set `DASHBOARD_ENABLED=false` to stop serving it. The API routes stay.

The page refreshes once a minute while its tab is visible. A test alert that the page reports as accepted was accepted by a relay or a service. That does not prove it reached a phone.

### Public status page

The status page is off until you set `PUBLIC_STATUS_PAGE=true`. It shows a monitor only when the catalog marks it `"public": true` and its enable flag is on. The bundled catalog marks none, so turning the page on publishes an empty page until you supply a catalog that does. In the [shop example](../examples/shop/catalog.json) only the front page is public.

For each public monitor, anyone who can reach `/status` sees:

- the monitor's `name` and its project's `name` from the catalog
- its state: `operational`, `degraded`, `outage`, `maintenance` or `unknown`
- its uptime over 7, 30 and 90 days and for each of the last 90 UTC days

The page does not show monitor ids, URLs, error codes, incident text, latency or anything about a monitor that is not public. `unknown` covers a monitor that has not been checked, a result older than the stale limit, and `WATCHDOG_ENABLED=false`, so a watchdog that has stopped checking does not go on reporting "operational". A monitor in a [maintenance window](#maintenance-windows) shows `maintenance`, whatever its last result was. Set the heading with `PUBLIC_STATUS_TITLE`.

Uptime on both pages is counted from whole UTC days, as the `7d`, `30d` and `90d` windows are. Days before recording started are shown without a value, and `CHECK_HISTORY=false` leaves the bars empty.

`GET /v1/public/status` needs no token, so its cost is bounded. The answer is built at most once every 30 seconds in each process and is served with `Cache-Control: public, max-age=30`. On Cloudflare the Worker answers `/dashboard`, `/status` and a reused public answer before it opens D1. Each Worker isolate keeps its own copy, so several isolates each read D1 once in 30 seconds. One build reads the monitor states and up to 90 daily totals for each monitor that has been checked: about 900 D1 rows for ten monitors. A dashboard tab reads the same daily totals when it opens, on a manual refresh and every tenth automatic refresh. Put a Cloudflare rate limiting rule or a cache rule on `/v1/public/status` if the page is public and popular.

## Reading an alert

When an open warning on a critical monitor reaches the down threshold, the watchdog sends one critical escalation with the existing incident ID. The reminder interval starts again at escalation. Acknowledgement and silence still govern subsequent reminders.

A failed heartbeat storage read marks the check cycle as failed and preserves that monitor’s last observation. A successful read with no heartbeat counts toward the down threshold. The failed-outbox endpoint returns HTTP 503 when its storage query fails.

Every alert uses the same frame. The first line is a symbol, a status, and the subject. The next line is the project and the UTC observation time, to the minute. Then one reason and any extra facts. When there is something to do, a blank line and one next step follow. A link is labeled `Runbook`, `Release`, or `Advisory`. The last line is `Incident ·` or `Alert ·` plus the id of the message you received. Look that id up with `GET /v1/outbox/<alertId>`.

🔴 marks an urgent condition, ⚠️ a warning, ✅ a confirmed recovery, ℹ️ an informational update, and 🧪 a delivery test. “Monitoring resumed” means the probe produced a conclusive observation. Read the result on the next lines to see whether the service is healthy. A degraded service uses ⚠️. A delivery channel that is paging as critical uses 🔴 Delivery failing. Storage below the critical limit uses ⚠️ Storage warning. Storage at the critical limit uses 🔴 Storage critical.

Follow-ups include how long the condition has been open. Service and transport recoveries report how many healthy checks passed. A release notice shows the installed version and the latest version on one line. An advisory headline distinguishes a confirmed affected version, a version that is still affected, a version that needs review, and an unknown installed version. Telegram copies of an incident, release, advisory, or feed-failure notice are three lines: the headline, the project, and the same kind of id. A transport notice or a delivery test is sent once, so that channel receives the full frame. Times in the message use `YYYY-MM-DD HH:MM UTC`.

`failed` rows in `alert_outbox` are the dead letters. `GET /v1/status` counts them. `last_error` is a short code such as `recipient_inbox_missing`, `relay_rejected`, or `telegram_failed`, not a response body.

Retries use exponential backoff starting at 30 seconds and capping at one hour, for at most 8 attempts. For NIP-17, a missing sender key, missing recipient, empty bootstrap list, or confirmed empty inbox is a permanent delivery error.

## Production checks

Use the [production runbook](deployment.md#cloudflare-production) for Cloudflare configuration and the [WhiteNoise procedure](acceptance.md#cloudflare) for controlled Marmot alerts. Exercise outage, recovery, and retry scenarios with the local workerd fixtures.

## Silence and ack

Ack when a person has seen a critical incident and further reminders would only add noise. Silence when the service is in a known window. Neither closes the incident. Recovery still sends one recovery message after the success threshold, including to Telegram when dual critical delivery is on.

Both actions return 200 after the watchdog confirms the requested state on the open incident. Repeating an acknowledgement preserves its original time. A shorter silence preserves a longer one already in effect. A missing or closed incident returns 404, an open incident whose control could not be confirmed returns 409, and unavailable storage returns 503.

With a [secondary route](configuration.md#secondary-route) configured, an acknowledgement also stops the page to the second webhook, and a silence postpones it. A page that was already sent is not withdrawn. Its alert reads `🔴 Not acknowledged` and carries the incident's id.

## Maintenance windows

A maintenance window stops the checks of one monitor for a set time. Use it for planned work, before the service goes down. Silence is for an incident that is already open.

```sh
curl -sS -X POST https://watchdog.example/v1/monitors/shop-page/maintenance \
  -H "authorization: Bearer $OPERATOR_TOKEN" \
  -H "content-type: application/json" \
  -d '{"minutes":90,"note":"database upgrade"}'
```

- `minutes` defaults to 60 and may be 1 through 43200 (30 days). `startsAt` is a time in Unix milliseconds, up to 90 days ahead, and defaults to now. `note` is up to 200 characters.
- The answer has the window's `id`. `POST /v1/maintenance/<id>/end` ends it now. `GET /v1/maintenance` lists the windows that have not ended, and the dashboard shows and controls them in a monitor's detail.
- While a window is active the monitor is not checked. No result is recorded, so the time is absent from its uptime, and no incident opens, closes or sends a reminder. The first check after the window counts as any other check does.
- An incident that was open when the window started stays open and quiet until the window ends. Close it by letting the service recover after the window, or acknowledge it.
- `/v1/status` lists the monitors in `monitors.inMaintenance` and does not count them as stale. `/v1/monitors` and the dashboard mark them, the status page shows `maintenance`, and `watchdog_monitor_maintenance` is 1.
- A heartbeat monitor still accepts heartbeats during a window. Only the judgement is paused.
- At most 100 windows can be pending or active at once. Ended windows are removed after 7 days.

On Cloudflare the check cycle, `/v1/status`, `/metrics` and the monitor overview each read the active windows with one more D1 query.

## Checklist before enabling a project

1. Accept the project conversation in WhiteNoise. Check Marmot diagnostics for the expected sender, recipient and an active recipient push token.
2. Lock the phone, send the scheduled Marmot test above, and record the alert ID, outbox evidence and observed notification time. Open the alert and verify the project conversation.
3. Test each optional route you enabled. For NIP-17, publish the recipient’s kind `10050` inbox list and verify the encrypted direct message in the intended client. For Telegram, verify the project chat receives the expected critical page under the configured delivery mode.
4. In a local fixture, make an HTTP monitor fail its predicate and recover. Confirm one outage and one recovery alert.
5. In a local fixture, pause a heartbeat emitter and verify the stale heartbeat opens an outage. Check recovery after the emitter resumes. Set `loopAt` when the job loop iterates so it reflects real progress.
6. Retry a failed Marmot publication in a fixture and confirm the alert keeps its operation ID and appears once in the recipient conversation.
7. Confirm production monitors use the intended URLs and the fixtures use separate credentials.
8. From a network that is not Cloudflare, poll `/healthz` or signed `/v1/status` on a schedule. That checker is what pages you if Cloudflare itself is down.

If the hourly vendor cycle skips checks, `scheduler.updates.lastError` reports `budget_exhausted` or `lease_lost` and `lastSuccessfulUpdateAt` keeps the previous successful time. The next cycle checks never-attempted vendors first, followed by those with the oldest attempt. The signed `securityChecks` and `delivery.recentErrors` fields expose the same evidence on Cloudflare and native deployments.

## Limits

- This Worker cannot see a Cloudflare outage that takes the Worker down.
- For optional NIP-17 delivery, kind 10050 discovery starts at the bootstrap relays. After the first list is stored, the next lookup also asks those inbox relays. Both must be reachable from Cloudflare.
- A quiet service is healthy when its heartbeat says the loop is idle. This version does not treat a low request count as an outage.
- An `alby_hub` monitor without a read-only token, and a `btcpay` monitor without a read-only server-info key, cannot prove node health, processor availability, or installed version.
- One slow sample is recorded as latency. A timeout is a failed sample and counts toward the failure threshold.
- GitHub advisory coverage is the published advisories and release text returned for the configured vendor repositories, plus the checked vendor statements in `crates/watchdog-core/src/security_feed.rs`. A security-related release without an affected range is a review warning.
- Closed incidents are kept for 90 days, accepted gift wraps for 14 days, dead letters for 30 days, individual checks for 7 days, and daily check totals for 400 days. Open incidents and queued or retrying alerts are not deleted. Heartbeat nonces and expired relay-list cache rows are removed when they expire. Upstream cache rows older than 7 days are removed unless a rate-limit window is still open.
- D1 stores alert plaintext. Marmot relays carry the encrypted conversation message, and optional NIP-17 inbox relays receive a gift wrap. See [security.md](security.md).
- Production WhiteNoise lock-screen observations are recorded separately from relay evidence. The 100-send iPhone qualification still needs a recorded run. [Marmot push evidence](marmot-push.md)
- Exactly-once publication to independent relays is not available. The outbox makes the same event retryable and suppresses duplicate incident rows.

## Notification transport health

Both runtimes expose operator-authenticated `GET /v1/diagnostics/monitors` and `GET /v1/status/transports`. Native returns `watchdog-transport-evidence-v1` with the latest stored outbox state, message state, push state and timestamp per destination. An empty delivery list means no recorded attempts. Cloudflare returns the sampled health contract below. The per-alert `/authority` endpoint is Cloudflare-specific. On native, inspect the alert's outbox row and project Marmot diagnostics.

On Cloudflare, the minute scheduler samples each project's effective Marmot,
NIP-17 and Telegram routes. The operator-only `GET /v1/status/transports`
returns the sample and its age under the `watchdog-transport-health-v1`
contract. The signed `GET /v1/status` continues to use `watchdog-status-v1`.
Project Marmot diagnostics include the cached health sample alongside live
authority readiness. `GET /v1/diagnostics/monitors` lists each monitor with its
effective enable flag and last recorded result. For signed heartbeat monitors,
compare the most recent receipt and report times with the job-loop and progress
times. All four timestamps are Unix milliseconds. A recent receipt can
accompany a stale job loop when the producer can still sign and send reports.

Health uses delivery receipts, pending-operation age and, for Marmot, account,
conversation, current recipient-token and storage readiness. Confirmed Marmot
delivery requires both application and trigger relay acceptance. A project
without any delivery evidence can stay unverified during a quiet period.
NIP-17 relay acceptance and Telegram API acceptance describe server-side
evidence. The phone acceptance procedure supplies physical evidence.

The scheduler requires three unhealthy samples by default before opening an
episode and two healthy samples before sending recovery. Set
`TRANSPORT_HEALTH_FAILURE_THRESHOLD` to change the opening threshold and
`TRANSPORT_HEALTH_PENDING_SECONDS` to change when a pending operation becomes
a backlog signal. The defaults are 3 and 600 seconds. The scheduler uses an
independent, configured and healthy destination allowed by project routing.
When the status reports `noIndependentHealthyChannel`, the episode is visible
to the operator and waits for an eligible destination. These notifications
are excluded from transport-health evidence and ordinary Telegram fallback.
The hourly vendor checks and routine alert routing follow the existing policy.

Capacity monitoring uses hard limits for sealed and plain snapshots, cryptographic
provider entries, group records and history, and the active publication
journal. Its defaults are 80% warning and 95% critical. Set
`MARMOT_CAPACITY_WARNING_PERCENT` and `MARMOT_CAPACITY_CRITICAL_PERCENT` to
change them. An open warning can send one critical escalation after sustained
critical usage. The diagnostic includes unsettled publication count and retains
the normal journal target as context. Settled occupancy at the normal target
does not open a capacity episode. Investigate pending publication reconciliation
and follow the [capacity runbook](deployment.md#capacity-and-recovery) for
sustained growth.

Set `WATCHDOG_URL` to your own HTTPS origin (or `http://127.0.0.1:8787` for local native development). Check the destination printed in the token prompt. Run `scripts/watchdog-operator.sh overview` for scheduler freshness, monitor
configuration, project identities, active conversations, pending migrations,
capacity and failed alerts. Use `scripts/watchdog-operator.sh outbox <id>`
for operational evidence and `scripts/watchdog-operator.sh authority <id>`
for read-only Marmot admission inspection. The script prompts for the existing
operator token without echoing it and supplies it to curl over standard input.

## Disabled production monitors

The December 2 production audit found blank endpoint settings for the
following disabled monitors. Confirm which services are active before enabling
their checks.

| Monitor                              | Configuration needed                                                                                                                                                                                          |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Alby Hub                             | Set `ALBY_BASE_URL` to the confirmed HTTPS origin and install a valid read-only `ALBY_AUTH_TOKEN`. For Alby Cloud, also set `ALBY_ROUTING_PROFILE=alby_cloud`, `ALBY_HUB_NAME`, and the region when required. |
| BTCPay Server                        | Set `BTCPAY_BASE_URL` to the confirmed HTTPS origin. Full coverage requires a read-only Greenfield `BTCPAY_API_KEY` for `/api/v1/server/info` in addition to public synchronization health.                   |
| NostrMash Read Gateway               | Supply the production `NOSTRMASH_READ_GATEWAY_URL` ending in `/health`. Confirm the gateway still serves the project.                                                                                         |
| NostrMash Read Gateway deep check    | Supply the `NOSTRMASH_READ_GATEWAY_DEEP_URL` ending in `/health/deep` and the separate `READ_GATEWAY_HEALTH_TOKEN`.                                                                                           |
| NostrMash Publish Gateway            | Supply the production `NOSTRMASH_PUBLISH_GATEWAY_URL` ending in `/health`. Confirm the gateway still serves the project.                                                                                      |
| NostrMash Publish Gateway deep check | Supply the `NOSTRMASH_PUBLISH_GATEWAY_DEEP_URL` ending in `/health/deep` and the separate `PUBLISH_GATEWAY_HEALTH_TOKEN`. The probe opens configured relay connections.                                       |

Both billing-service credential names exist in the Worker secret bindings.
Their validity can be checked after the intended endpoints are confirmed. The
gateway deep-check credential bindings were absent. Install credentials
through the secret manager without pasting them into shell history or chat.
See the [integration contracts](integrations.md#read-and-publish-gateways)
and [configuration reference](configuration.md#alby-hub).
