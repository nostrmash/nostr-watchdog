# Configuration

Configure a fresh Cloudflare installation in `wrangler.install.toml` and keep credentials in Worker secrets. Use `.dev.vars` for local fixtures. The existing production deployment uses `wrangler.production.toml` and preserves dashboard variables with `keep_vars = true`. [Cloudflare install guide](deployment.md#cloudflare-install)

Local Worker development uses `wrangler.toml` and the compiled Rust entry point. Run `pnpm dev` to apply local D1 migrations and start the Worker.

## Alert delivery

Marmot is the primary route for paging in WhiteNoise. For a Marmot-only installation, set these values in the existing `[vars]` table, leave Telegram credentials unset, and check for project overrides. These settings route warnings and critical alerts through Marmot. Set `NOTIFY_<PROJECT>_MARMOT = "true"` to include informational alerts for that project.

```toml
[vars]
ENABLE_MARMOT = "true"
ENABLE_NIP17 = "false"
```

Set `ALERTS_ENABLED = "false"` during setup. Configure the sender and recipient, onboard their conversation, and confirm the recipient has an active push token. Enable alerts before running a scheduled test. [Deployment](deployment.md) and [WhiteNoise acceptance](acceptance.md)

- **Optional NIP-17 direct messages.** Set `ENABLE_NIP17 = "true"` and configure the recipient’s inbox relays to deliver a separate encrypted copy to a NIP-17 client. If the flags are omitted, the runtime enables NIP-17 and disables Marmot for compatibility. Set both explicitly when choosing Marmot.
- **Optional Telegram pages.** Configure `TELEGRAM_BOT_TOKEN` and the project’s entry in `TELEGRAM_CHAT_IDS`. The default `TELEGRAM_CRITICAL_MODE = "dual"` sends a critical page alongside Marmot. Use `"nostr_fallback"` to send a critical page when an eligible Marmot or NIP-17 delivery fails or Marmot push delivery is uncertain. Diagnostic test alerts never trigger Telegram fallback.
- **Optional webhook.** Add the project to `WEBHOOKS` to post each alert to an HTTPS endpoint. A webhook receives warnings and critical alerts unless `NOTIFY_<PROJECT>_WEBHOOK` says otherwise. It is an additional copy, not a fallback. [Webhooks](#webhooks)
- **Optional email.** Set `EMAIL_FROM`, `EMAIL_SUBMIT_URL`, the project's mailboxes in `EMAIL_RECIPIENTS`, and `NOTIFY_<PROJECT>_EMAIL`. Nothing is sent until that project opts in. [Email](#email)
- **Optional secondary route.** Add the project to `SECONDARY_WEBHOOKS` and set `SECONDARY_PAGE_SECONDS` to page a second webhook when a critical incident stays unacknowledged. [Secondary route](#secondary-route)
- **Per-project routing.** `NOTIFY_<PROJECT>_<TRANSPORT>` overrides the global routing choice. Use `MARMOT`, `NIP17`, `TELEGRAM`, `WEBHOOK`, or `EMAIL` for the transport. An empty value inherits the default, `false` disables the route, `true` selects all severities, and `warning,critical` selects those two. Email has no default: it stays off until `NOTIFY_<PROJECT>_EMAIL` selects it.

## Webhooks

`WEBHOOKS` is a JSON object from project id to a target. Store it as a secret, because a Slack URL, a Discord webhook URL, an ntfy topic URL, and a PagerDuty routing key are credentials.

```json
{
  "orders": "https://hooks.example.com/watchdog",
  "billing": { "url": "https://hooks.slack.com/services/T000/B000/XXXX", "format": "slack" },
  "payments": { "format": "pagerduty", "routingKey": "00000000000000000000000000000000" }
}
```

- **Signed JSON.** A URL string, or an object with `"format": "json"`, receives the watchdog's own payload: `version`, `id`, `event` (`outage`, `escalation`, `recovery`, `reminder`, `unacknowledged`, `update`, `security`, `integrity` or `test`), `severity`, `project`, `monitor`, `incidentId`, `dedupeKey`, `text` and `createdAt`. Set `WEBHOOK_SIGNING_SECRET` to at least 32 characters. Without it this format is not sent. Each request carries `X-Watchdog-Timestamp` (Unix seconds) and `X-Watchdog-Signature`, which is `sha256=` followed by the hex HMAC-SHA256 of the timestamp, a full stop and the exact request body. Verify the signature, reject an old timestamp, and use `X-Watchdog-Delivery` (the alert id) to ignore a repeat.
- **Slack.** `"format": "slack"` posts `{"text": ...}` to an incoming webhook URL. Services that accept the same body, such as Mattermost, work too.
- **Discord.** `"format": "discord"` posts `{"content": ...}` to an incoming webhook URL. Content longer than 2000 characters is cut.
- **ntfy.** `"format": "ntfy"` posts the message as plain text to the topic URL. A critical alert sets priority 5, a warning sets 4, and a recovery or info alert sets 3. The topic URL is the credential.
- **PagerDuty.** `"format": "pagerduty"` sends an Events API v2 event with the integration's `routingKey`. An incident triggers an event keyed by the incident id, reminders and escalations update it, and the recovery resolves it. `url` defaults to `https://events.pagerduty.com/v2/enqueue`. Set it for the EU service region.
- **Delivery.** Any 2xx answer is accepted. Anything else is retried with the same alert id within the alert's attempt budget. Redirects are not followed. The URL must be `https` on the default port and may not be a private address unless `PRIVATE_NETWORK_PROFILE=true`.
- **Stopping it.** `EMERGENCY_DISABLE_WEBHOOK = "true"` stops webhook delivery for every project. `POST /v1/test-alert` with `"transport": "webhook"` sends a test.

An entry that is not valid configures nothing for that project, and a `WEBHOOKS` value that is not a JSON object configures nothing at all. `/v1/status` reports `delivery.destinationsConfigured.webhook`. Transport health sampling on Cloudflare does not cover the webhook.

## Secondary route

A critical incident that nobody acknowledges can page a second webhook, for example the on-call manager's PagerDuty service. It is off until both settings are present:

- `SECONDARY_WEBHOOKS` has the same shape as `WEBHOOKS` and is also a secret. It maps a project to the target that is paged second.
- `SECONDARY_PAGE_SECONDS` is how long a critical incident may stay unacknowledged. `0` or empty never pages. Any other value is clamped to between 60 seconds and 7 days.

The time counts from when the incident became critical: its opening, or the moment an open warning was raised to critical. When it has passed and the incident is still open, not acknowledged and not silenced, the next check of that monitor sends one alert with the event `unacknowledged` to the secondary target. It is sent once for an incident. Acknowledging the incident before then prevents it, and a silence postpones it until the silence ends. When a paged incident recovers, the secondary target also receives the recovery, so a PagerDuty event there resolves.

- The secondary target receives nothing else: no warnings, no reminders and no first alert.
- `NOTIFY_<PROJECT>_WEBHOOK` does not apply to it. `EMERGENCY_DISABLE_WEBHOOK = "true"` stops both webhooks.
- A JSON target is signed with `WEBHOOK_SIGNING_SECRET`, as the first webhook is.
- PagerDuty keys an event by the incident id. Give the secondary target a different service or routing key from `WEBHOOKS`, or PagerDuty will treat the page as an update to the event it already has.
- `POST /v1/diagnostics/test-alert` with `"transport": "secondary_webhook"` sends a test to it.

## Email

Email is off until a project opts in. Set all of these, then `NOTIFY_<PROJECT>_EMAIL` to `critical`, `warning,critical`, or `true`:

- `EMAIL_FROM` is one mailbox, such as `watchdog@example.com`. A display name is not accepted.
- `EMAIL_RECIPIENTS` is a JSON object from project id to one mailbox or an array of at most eight. A list with a bad address, or with more than eight, configures nothing for that project. Repeated addresses are sent once.
- `EMAIL_SUBMIT_URL` is where the message is submitted. It must be `https` on the default port and may not be a private address unless `PRIVATE_NETWORK_PROFILE=true`. A fixture can use `http://127.0.0.1` only while that profile is on.
- `EMAIL_SUBMIT_TOKEN` is optional. When it is set, the request carries `Authorization: Bearer` and the token is not written into the message.

The body is JSON: `id`, `from`, `to`, `subject`, and `text`. `text` is the same alert the other transports send. `subject` is its first line. Any 2xx answer is accepted. Anything else is retried with the same alert id. The outbox stores the alert text, not the mailbox list. A failure is recorded as `email_rejected` or `email_failed`, without the address or the token. A project whose mail can no longer be built finishes the row as `email_unavailable`.

`EMERGENCY_DISABLE_EMAIL = "true"` stops email for every project. `POST /v1/test-alert` with `"transport": "email"` sends a test when the project is configured. `/v1/status` reports `delivery.destinationsConfigured.email`. Transport health sampling on Cloudflare does not cover email.

## More than one location

A check that fails can be repeated from other locations before it counts, so a fault between one location and the service does not open an incident. It is off until other locations are configured.

**Cloudflare.** Each other location is a Durable Object of the class `ProbeLocation`, created with a [location hint](https://developers.cloudflare.com/durable-objects/reference/data-location/#provide-a-location-hint). Bind the class and name the hints:

```toml
[vars]
PROBE_LOCATIONS = "weur,enam,apac"

[[durable_objects.bindings]]
name = "PROBE_LOCATION"
class_name = "ProbeLocation"

[[migrations]]
tag = "locations-v1"
new_sqlite_classes = ["ProbeLocation"]
```

The hints are `wnam`, `enam`, `sam`, `weur`, `eeur`, `apac`, `oc`, `afr` and `me`. Up to four are used, and a name that is not in the list is ignored. Cloudflare places an object near its hint when the object is first created. The hint is a preference, not a guarantee, and changing `PROBE_LOCATIONS` later does not move an object that already exists. The object keeps no data. It reads the same catalog and settings as the Worker and probes with the same outbound policy.

**Native.** Each other location is another native instance or a Worker, named in `PROBE_PEERS` as a comma-separated list of base URLs, for example `https://watch-eu.example.com,https://watch-us.example.com`. Up to four are used. A peer URL must be `https` on the default port and may not be a private address unless `PRIVATE_NETWORK_PROFILE=true`. Set the same `PROBE_PEER_TOKEN`, of at least 32 characters, on this instance and on every peer. Without it no peer is asked. Each peer needs the same catalog, with the monitor enabled and its URL setting present: a peer is asked by monitor id and checks the target its own configuration names.

**What counts.** Only a `down` result is repeated. Quorum is a count of confirmed failures, including this location. A missing or inconclusive observer is not a failure and is not a pass. The denominator does not shrink when an observer is missing. `PROBE_QUORUM` empty or `0` is a majority of the configured locations: 2 of 2, 2 of 3, 3 of 4, 3 of 5. `PROBE_QUORUM = "1"` lets this location decide alone.

For three locations and a quorum of two:

- Three failures, or two failures and one pass, or two failures and one unknown answer: a confirmed outage. One pass does not veto the two failures.
- One failure and at least one pass: regional degradation. It is stored as `degraded` with error class `location_regional`. It does not open an outage, and it closes a confirmed outage that no longer meets the quorum.
- One failure and no other conclusive answer: unconfirmed. It stays unconfirmed for two further cycles, then pages as `down` with error class `location_unconfirmed`. That page says the other locations did not confirm it. It is not described as a geographic confirmation.

A confirmed outage closes when this location passes, or when a later cycle no longer meets the quorum. `signed_heartbeat` monitors are not repeated, because a heartbeat is judged from what this instance received. Leave `PROBE_LOCATIONS` unset until you intend to ask other locations. The hints do not guarantee distinct regions.

**External dead-man check.** `DEADMAN_URL` is an `https` URL of a checker that is not this Worker, this D1 database, or this account. Watchdog keeps the checks lease until the cycle has recorded its result and, when the cycle qualifies, until the GET has been attempted. A 2xx answer is acceptance. Any other status, and a timeout, is an attempt that did not refresh liveness. The attempt and the acceptance are stored on the `deadman` scheduler row. The URL is not written to logs or to that row.

The GET is sent only when this invocation still owns the lease, the scheduler commit matched, and every enabled monitor is still inside its freshness window. That last case is idle. A monitor outside the window is stalled: the cycle can still record its own check result, and it does not contact the checker. A lost lease or a commit the store rejected does not contact the checker and does not count as a new success. The successful row's owner ends with `WATCHDOG_REVISION`, the commit the deploy uploaded. An older invocation's success does not satisfy a later revision.

One race stays open. The checker can accept the GET and then fail before its own record is durable, or the GET can time out after the checker has already accepted it. Watchdog records a timeout as not accepted, so a later idle cycle sends another GET. The two systems cannot make that exactly once. The URL is still not logged.

A cycle that checked nothing counts only when every enabled monitor was still inside its freshness window (a heartbeat uses `HEARTBEAT_STALE_SECONDS`; any other monitor uses twice its interval plus one minute). The checker pages on silence, through a channel that does not depend on this deployment. Leave the variable unset until that account exists. Creating the account is an owner step when the service requires the owner's name or a paid plan. Do not point the checker back at Watchdog. `WATCHDOG_REVISION` is set by the production deploy to the uploaded commit. It is not a secret. An empty value means this process has no build identity, and its scheduler success does not prove a revision.

**Acknowledgement links.** Set both `ACK_LINK_BASE` (an `https` origin with no user, query, or fragment) and `ACK_LINK_SECRET` (at least 16 characters, not an operator token). Open, reminder, escalation, and unacknowledged messages for Marmot, NIP-17, Telegram, and webhooks then include one link. The link opens a confirmation page. GET does not acknowledge. The page's POST acknowledges that incident only, once, and only while it is still open. The link expires after six hours, grants no other route, and the page loads no remote asset. Leave either variable unset and the links stay off. `ACK_LINK_SECRET` is not `OPERATOR_TOKEN`. The message contains the link, not the secret.

**Telegram evidence.** Readiness asks each project that would actually receive a Telegram alert, using the same rule as delivery: dual mode, the critical route, and that project's own numeric chat id. One project's acceptance does not mark another project healthy, and a project without a chat is not covered by someone else's row. A stored row counts only when its `updated_at` is at or after the first readiness observation in this process. `TELEGRAM_CREDENTIAL_GENERATION`, when set, can only move that floor later. It cannot make an older row prove that the current token and chats worked. `false`, `off`, and `disabled` in `NOTIFY_<PROJECT>_TELEGRAM` are not a request. The default `TELEGRAM_CRITICAL_MODE=dual` is not a request when the token and the chat map are both empty.

**Cost.** A failing check waits for the other locations for up to one more check timeout, inside the same check cycle. On Cloudflare each repeat is one Durable Object request for each hint. Passing checks cost nothing extra. When many monitors fail at once near the end of the cycle budget, the later ones are not repeated and their failures count as they are.

## Service catalog

Supply a version 1 JSON catalog to deploy your own projects and monitors. A supplied catalog replaces the built-in projects. Omitting it keeps existing installations on the bundled catalog, including the Alby and BTCPay adapters and the NostrMash Primal cache probe. Both runtimes validate configuration before running checks. [Complete example](../examples/orders/catalog.json)

- **Native or Docker.** Set `WATCHDOG_CATALOG_FILE` to a readable JSON file, or set `WATCHDOG_CATALOG` to the JSON text. Choose one. A published row in `catalog_head` is used instead of either of those, and instead of the built-in catalog. The document is the self-hosted catalog: it names environment variables, and a document that does not validate stops startup. After you edit the file, and while no revision is published, send the process `SIGHUP` (`docker kill --signal=HUP <container>` for Docker). The process reads the file again and installs it only after the whole catalog validates. When a revision is published, `SIGHUP` re-reads that revision and leaves the file alone. A file that cannot be read, a head that cannot be read, or a catalog that fails validation is logged and the running catalog stays. An unchanged document does nothing. `SIGHUP` does not re-read environment variables or the TOML file, so a URL, a secret, or an enable flag still needs a restart. The bundled catalog has nothing to re-read, and `WATCHDOG_CATALOG` is the process environment, so that form also needs a restart unless a stored revision replaces it. When a reload adds or removes a monitor whose interval is under a minute, the check loop uses the new wake period on its next tick. A project that was not using Marmot starts its sync after the reload.
- **Cloudflare.** In your installation's Wrangler configuration, set `vars.WATCHDOG_CATALOG` to the same JSON object or a TOML multiline string containing its JSON text. Set the catalog's enable flags and URL bindings under `[vars]`, and install its sender and any HTTP bearer bindings as Worker secrets. Only the binding names belong in the catalog. A published row in `catalog_head` is used instead of `WATCHDOG_CATALOG` and instead of the built-in catalog. The Worker reads that row for a request or a cron, keeps the revision in memory, and reads the document again only when the revision id changes. An empty document, a head that names a missing revision, or a document that does not validate does not become the running catalog and does not fall through to `WATCHDOG_CATALOG`. That request answers `catalog_configuration_invalid`. While no revision is published, a new `WATCHDOG_CATALOG` still arrives with the next deployment.

A self-hosted catalog names environment variables, such as `ORDERS_BOT_NSEC`. A hosted catalog may name only credential ids that were issued for that instance. `MARMOT_STORAGE_KEY` is a binding the self-hosted parser accepts and the hosted parser rejects. Putting a raw `nsec1...` value or a generated sender secret into the JSON is rejected. The native store can save a revision and a sender sealed with a caller-supplied key. On startup and on `SIGHUP`, the native process loads that published revision when `catalog_head` names one. Otherwise it loads `WATCHDOG_CATALOG_FILE`, `WATCHDOG_CATALOG`, or the built-in catalog. The Worker loads a published revision from `catalog_head` ahead of `WATCHDOG_CATALOG` and the built-in catalog. On the native process, `POST /v1/catalog` publishes that document and `POST /v1/catalog/rollback` publishes an older revision again. Both require the operator token. The body field `document` is the JSON text, and `expectedRevision` is the revision the caller last read. The first publish omits it. The stored document becomes the running catalog on the next check cycle, without a restart. The request body limit is 16 KiB. This route does not accept a hosted customer URL. The Worker serves the same two routes. A publish is read on the next request or cron, and it is accepted even when the revision already stored does not validate. Rollback of a stored revision restores the document, including a reference to a revoked sender, and does not make that sender usable again. A check that is already in flight is stored only when that monitor is still enabled with the same target, interval, and failure and recovery thresholds. A removed monitor, or one of those changes, drops the result. Checks already stored for that monitor id stay, including after the monitor is removed from the catalog.
- **Project.** Supply `id`, `name`, and `senderSecret`. Optional `contactName` defaults to the project name. Use stable IDs beginning with a lowercase letter, followed by lowercase letters, digits or hyphens (64 characters maximum). IDs identify stored incidents and conversations. Use uppercase binding names with digits or underscores.
- **Monitor.** Supply `id`, `project`, `name`, `kind`, `enableVar`, and `severity` (`info`, `warning` or `critical`). The enable binding must be `"true"` to run. Optional `intervalSeconds` defaults to 60. Cloudflare runs a check cycle once a minute, so a shorter interval has no effect there. The native runtime runs a cycle every 10 seconds when an enabled monitor asks for less than a minute. `failureThreshold` and `recoveryThreshold` default to 2 each. Deployment-level threshold overrides still apply. An optional `runbookPath` starts with a slash.
- **Readiness.** For `http_json`, provide an `http` object with `urlVar`, `path`, and at least one `predicates` entry (`pointer` and `equals`). All predicates must match a successful HTTP 200 response. Supply `bearerSecret` for an endpoint with a dedicated read-only bearer credential.
- **Slow readiness.** Optional `timeoutMs` (1000 to 10000) replaces the default probe timeout for that check. Optional `liveness` (`path`, with `expectedBody` defaulting to `OK` and `timeoutMs` defaulting to 1000, at most 1000) asks a second same-origin endpoint whether the service still answers after readiness fails, and adds the answer to the alert. Both are bounded by the time left in the check cycle. A cycle that ends before the full timeout reports `unknown`, not an outage.
- **Failing dependencies.** Optional `dependencies` lists what an HTTP 503 readiness body may name. Each entry has a `name`, a `label`, and optional `errors` mapping a value of `checks.<name>Error` to a more specific label. A dependency has failed when the body lists its name in `failedChecks` or reports `checks.<name>` as `false` or `"unavailable"`. Only these labels reach an alert. Optional `service` is the name the summaries use.
- **Page or endpoint.** For `http`, provide an `http` object with `urlVar` and `path`. Predicates are optional, and the body does not have to be JSON. The check reads up to 256 KiB. Use it for a page or an endpoint you do not control.
- **What passes.** Both HTTP kinds accept `expectedStatuses` (default `[200]`, up to ten codes), `bodyContains` (text the body must include), `maxLatencyMs` (a slower passing response is `degraded` with the code `slow`) and `maxBytes` (1024 to 1048576). A redirect is followed unless its status is expected. A 401, 403, 404 or 429 is `misconfigured` or `unknown` unless it is expected.
- **TCP port.** For `tcp`, provide a `tcp` object with `addressVar`, the setting that holds `host:port`, and optional `timeoutMs` (100 to 10000). The check passes when the port accepts a connection.
- **DNS record.** For `dns`, provide a `dns` object with `nameVar`, the setting that holds the name, optional `recordType` (`A`, `AAAA`, `CNAME`, `MX`, `NS` or `TXT`, default `A`) and optional `expected` values that must all be among the answers. An MX value is written as the resolver returns it, for example `10 mail.example.com`. The lookup is a DNS-over-HTTPS query to `DNS_RESOLVER_URL`. A resolver that cannot be reached is `unknown`, not an outage.
- **Certificate expiry.** For `tls_expiry`, provide a `tls` object with `addressVar`, the setting that holds `host` or `host:port` (default port 443), and optional `warnDays` (1 to 365, default 14). The certificate must chain to a public authority and match the host. It is `degraded` inside the warning period and `down` when it has expired or fails validation. Only the native runtime supports this kind. A Cloudflare deployment rejects a catalog that uses it.
- **Nostr relay.** For `nostr_relay`, provide a `relay` object with `urlVar`. The setting holds a `wss://` or `https://` URL on port 443. `ws://`, a private host, and a URL with credentials are rejected. The check requests the NIP-11 document over HTTPS with `Accept: application/nostr+json`, then opens one WebSocket and sends a read-only `REQ` that matches no event. Optional `requireNips` lists NIP numbers the document must advertise, at most 16. Optional `expectAuth` (`true` or `false`) requires the AUTH observation to match. Omit it to record whether the relay challenged or the document set `limitation.auth_required`, without failing on that fact alone. Optional `maxLatencyMs` (1 to 60000) marks a slower passing subscription `degraded`. A connection failure or a non-200 answer is a transport result. A 200 body that is not the expected document, a malformed frame, or a subscription that does not finish with `EOSE` is a protocol result. Connecting is not enough to call the relay healthy. `active: true` is rejected. This check does not authenticate and does not publish an event.
- **Blossom blob.** For `blossom`, provide a `blossom` object with `urlVar` and `sha256Var`. The second setting holds the expected SHA-256 as 64 hexadecimal characters. The check reads at most `maxBytes` (1024 to 1048576, default 262144). A non-200 answer or a body over that limit is not an integrity failure. A 200 body with a different digest is `content_integrity`. An `upload` field is rejected. This check does not upload or delete a blob.
- **Public status page.** Optional `public` (default `false`) lets the [public status page](operations.md#public-status-page) show the monitor's name, state and uptime. The page itself is off until `PUBLIC_STATUS_PAGE=true`.
- **Degraded results.** Optional `incidentOnDegraded` decides whether a confirmed `degraded` result opens an incident. It defaults to `true` for `signed_heartbeat` and `tls_expiry` and to `false` for the other kinds.
- **Targets.** `addressVar` and `nameVar` may not name a setting the watchdog reads for itself or a sender secret, because the value is connected to or sent to the resolver. Addresses follow the same outbound policy as probe URLs. [Complete example](../examples/shop/catalog.json)
- **Job loop.** For `signed_heartbeat`, omit `http`. Add a secret of at least 32 characters under the monitor ID in `HEARTBEAT_KEYS`, then send signed requests to `/v1/heartbeats/<monitor-id>`. [Heartbeat integration](integrations.md#signed-heartbeat)

## Projects

A project is an id, a display name, a contact name, and the name of the secret that holds its sender `nsec`. Define it in your service catalog. Alerts from different projects use different keys, so a messenger shows them as different chats.

An empty `PROJECT_RECIPIENTS` map uses `ADMIN_NPUB`. With a nonempty map, configure each project’s recipient explicitly. A value is one `npub` or 64-character hex, or a JSON array of up to eight of those. NIP-17 sends one gift wrap to each distinct key, with its own outbox row, retry, and inbox lookup. A single string keeps the previous one-recipient behavior. Marmot still accepts one recipient: an array is `multiple_recipient_accounts_unsupported` for that transport and does not start a group. Invalid JSON in `PROJECT_RECIPIENTS` disables delivery for every project, even when `ADMIN_NPUB` is set.

On Cloudflare, `MARMOT_BOOTSTRAP_RELAYS` supplies Marmot discovery relays. The native process passes `BOOTSTRAP_RELAYS` to the helper it starts. For optional NIP-17 delivery, both runtimes use `BOOTSTRAP_RELAYS` (comma-separated `wss://` URLs) to discover the recipient's kind `10050` inbox list. After an inbox list has been stored, the next lookup also reads that list's relays and keeps the newest valid event. Gift wraps go only to the `relay` tags in the chosen event. This Worker does not fall back to kind `10002` relays.

Generate one sender identity per project. The command prints an `nsec`. Paste it only into `wrangler secret put` or `.dev.vars`, then clear the terminal scrollback.

```sh
pnpm exec node --input-type=module -e '
import { generateSecretKey, getPublicKey } from "nostr-tools/pure";
import { nsecEncode, npubEncode } from "nostr-tools/nip19";
const key = generateSecretKey();
console.log("npub", npubEncode(getPublicKey(key)));
console.log("nsec", nsecEncode(key));
'
```

Publish the `npub` under the project's contact name. Some clients hide messages from unknown senders. Do not reuse a wallet seed, a personal key, or an application's signing key.

The sample projects bind `SFS_BOT_NSEC` and `NOSTRMASH_BOT_NSEC`. Those names are only the current sample bindings. When you replace the samples, change `secrets.required` to the secret names you actually use.

## Monitors

A monitor has an id, a project, a kind, a display name, an enable flag, an interval, failure and recovery thresholds, a severity, and either an HTTP contract, a TCP address, a DNS name, a TLS address, a heartbeat id, or a vendor adapter. Define it in your service catalog. Set its enable flag and URL or credential bindings in your Worker configuration.

An `http_json` check requires an expected path, expected statuses, and JSON predicates. HTTP 200 by itself is not success. An `http` check passes on an expected status alone unless you add a keyword or predicates, so prefer `http_json` for a service you can give a readiness endpoint. A check can set its own readiness timeout and a liveness fallback. The bundled Blossom monitor uses a 10-second readiness timeout and, after a failed readiness check, allows up to one second for a same-origin `/health` check. Both are bounded by the time remaining in the health cycle. Heartbeat ids must match a key in `HEARTBEAT_KEYS`.

The tree ships sample monitors with every enable flag set to `false`. Their URLs are empty. An empty URL is `misconfigured`, not healthy. Replace the samples before you enable anything.

## Secrets

| Name                           | When you need it               | Purpose                                                                                                                                                              |
| ------------------------------ | ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OPERATOR_TOKEN`               | operator routes                | Bearer token for diagnostics, status, silence, and ack                                                                                                               |
| `MARMOT_OPERATOR_TOKEN`        | Cloudflare Marmot              | Separate bearer token for the internal Marmot Durable Object binding                                                                                                 |
| `MARMOT_STORAGE_KEY`           | Cloudflare Marmot              | 32-byte key encoded as 64 hex characters. Keep it with the original Marmot namespace                                                                                 |
| `STATUS_READ_TOKEN`            | read-only routes               | Optional bearer for `GET /v1/status`, `GET /v1/monitors`, monitor history and uptime, and `GET /metrics`. It cannot list incidents, ack, retry, or send a test alert |
| `READ_GATEWAY_HEALTH_TOKEN`    | deep read-gateway probe        | Sent only to that monitor's URL. Leave empty while the deep monitor is disabled                                                                                      |
| `PUBLISH_GATEWAY_HEALTH_TOKEN` | deep publish-gateway probe     | Separate from the read token and from the gateway's publish API token                                                                                                |
| `STATUS_SIGNING_SECRET`        | a signed status body           | HMAC key for `X-Watchdog-Signature` on `GET /v1/status`                                                                                                              |
| sender `nsec` bindings         | sending for that project       | Project sender for Marmot and optional NIP-17 delivery                                                                                                               |
| `HEARTBEAT_KEYS`               | a heartbeat monitor is enabled | JSON object of monitor id to a secret of at least 32 characters                                                                                                      |
| `HEARTBEAT_KEYS_PREVIOUS`      | key rotation                   | Same shape. Use `{}` when nothing is rotating                                                                                                                        |
| `ALBY_AUTH_TOKEN`              | an `alby_hub` monitor          | Read-only Hub JWT. Empty until then                                                                                                                                  |
| `BTCPAY_API_KEY`               | version and processor detail   | Separate read-only Greenfield key. Empty skips server info                                                                                                           |
| `TELEGRAM_BOT_TOKEN`           | Telegram                       | Bot token. Empty disables Telegram                                                                                                                                   |
| `TELEGRAM_CHAT_IDS`            | Telegram                       | JSON object of project id to a numeric chat id                                                                                                                       |
| `WEBHOOKS`                     | a webhook                      | JSON object of project id to a webhook target                                                                                                                        |
| `WEBHOOK_SIGNING_SECRET`       | a signed JSON webhook          | HMAC key of at least 32 characters for `X-Watchdog-Signature` on webhook requests                                                                                    |
| `EMAIL_RECIPIENTS`             | email                          | JSON object of project id to one mailbox or an array of at most eight                                                                                               |
| `EMAIL_SUBMIT_TOKEN`           | email                          | Optional bearer for `EMAIL_SUBMIT_URL`. It is sent as `Authorization` and is not written into the message or the delivery error                                     |
| `SECONDARY_WEBHOOKS`           | a secondary route              | JSON object of project id to the webhook target paged when a critical incident stays unacknowledged                                                                  |
| `PROBE_PEER_TOKEN`             | peers repeat failed checks     | Shared bearer of at least 32 characters for `POST /v1/probe/<monitorId>`. Set the same value on every peer. Unset removes the route                                  |
| `GITHUB_TOKEN`                 | optional                       | Raises the GitHub API rate limit. Empty uses the anonymous limit                                                                                                     |

`secrets.required` makes Wrangler refuse to start when a name is missing. An empty value is still present. Heartbeats fail closed when `HEARTBEAT_KEYS` is empty. Vendor calls that need a token report `misconfigured` instead of healthy.

Generate heartbeat secrets with `openssl rand -base64 32`. The JSON keys are monitor ids:

```json
{ "worker-loop": "replace-with-a-random-string-at-least-32-chars" }
```

Rotation: copy the current JSON to `HEARTBEAT_KEYS_PREVIOUS`, put the new JSON in `HEARTBEAT_KEYS`, deploy, restart the emitters, then set the previous secret back to `{}`. Both keys verify during the overlap. A secret shorter than 32 characters is rejected.

## Schedule and thresholds

| Var                          | Default                                | Meaning                                                                                                                                                                                                                     |
| ---------------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `WATCHDOG_ENABLED`           | `true`                                 | `false` skips both crons                                                                                                                                                                                                    |
| `ALERTS_ENABLED`             | `true`                                 | `false` still stores incidents and outbox rows, and does not deliver them. A test alert still sends                                                                                                                         |
| `CHECK_CONCURRENCY`          | `4`                                    | Parallel probes, clamped to 1–6                                                                                                                                                                                             |
| `CHECK_TIMEOUT_MS`           | `5000`                                 | Per request, clamped to 1–15 seconds                                                                                                                                                                                        |
| `FAILURE_THRESHOLD`          | empty                                  | Empty uses each monitor's own threshold, which defaults to 2                                                                                                                                                                |
| `RECOVERY_THRESHOLD`         | empty                                  | Empty uses 2                                                                                                                                                                                                                |
| `CRITICAL_REMINDER_SECONDS`  | `0` in development                     | `0` disables reminders. Staging and production templates use `14400` (4 hours). Critical outages repeat until acknowledgement, recovery, or silence. A confirmed vulnerability repeats on the same interval until it clears |
| `SECONDARY_PAGE_SECONDS`     | `0`                                    | Seconds a critical incident may stay unacknowledged before the [secondary route](#secondary-route) is paged. `0` never pages. Otherwise clamped to 60 seconds through 7 days                                                |
| `PROBE_LOCATIONS`            | empty                                  | Cloudflare only. Location hints of the Durable Objects that repeat a failed check. See [more than one location](#more-than-one-location)                                                                                    |
| `PROBE_PEERS`                | empty                                  | Native only. Base URLs of the instances that repeat a failed check                                                                                                                                                          |
| `PROBE_QUORUM`               | empty                                  | Locations, this one included, that must fail before a failure counts. Empty or `0` is a majority. Clamped to at most 5                                                                                                      |
| `UNKNOWN_THRESHOLD`          | `5`                                    | Consecutive `unknown` samples before one monitoring-integrity warning. Clamped to 2–100                                                                                                                                     |
| `DELIVERY_CLAIM_MS`          | `120000`                               | Outbox claim lease. Clamped to 30–300 seconds. Extended again before publish                                                                                                                                                |
| `SCHEDULER_STALE_SECONDS`    | `180`                                  | Age of the last check cycle before `/v1/status` becomes degraded. Three times that is unhealthy                                                                                                                             |
| `RELAY_LIST_TTL_SECONDS`     | `3600`                                 | Kind 10050 cache lifetime                                                                                                                                                                                                   |
| `HEARTBEAT_MAX_SKEW_SECONDS` | `300`                                  | Accepted clock skew for signed heartbeats                                                                                                                                                                                   |
| `HEARTBEAT_STALE_SECONDS`    | `180`                                  | Age after which a heartbeat or loop timestamp is down                                                                                                                                                                       |
| `HEARTBEAT_PROGRESS_SECONDS` | `600`                                  | A non-idle heartbeat with unchanged progress becomes degraded                                                                                                                                                               |
| `TELEGRAM_CRITICAL_MODE`     | `dual`                                 | `dual` or `nostr_fallback`                                                                                                                                                                                                  |
| `PRIVATE_NETWORK_PROFILE`    | `false`                                | `true` allows HTTP and private addresses. Leave this false for public probes                                                                                                                                                |
| `DNS_RESOLVER_URL`           | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS endpoint that answers `dns` checks in JSON (`application/dns-json`). Google's `https://dns.google/resolve` also works                                                                                        |
| `CHECK_HISTORY`              | `true`                                 | `false` stops recording each check in the monitor's history and daily totals. See [check history](operations.md#check-history-uptime-and-metrics)                                                                           |
| `DASHBOARD_ENABLED`          | `true`                                 | `false` stops serving the operator dashboard at `/dashboard`. The API routes are unaffected. See [dashboard and status page](operations.md#dashboard-and-status-page)                                                       |
| `PUBLIC_STATUS_PAGE`         | `false`                                | `true` serves `/status` and `/v1/public/status` without a token. They show only the monitors the catalog marks `"public": true`                                                                                             |
| `PUBLIC_STATUS_TITLE`        | `Service status`                       | Heading of the public status page. At most 80 characters                                                                                                                                                                    |
| `RUNBOOK_BASE_URL`           | empty                                  | HTTPS origin prepended to each monitor's runbook path                                                                                                                                                                       |
| `GITHUB_API_BASE`            | `https://api.github.com`               | Only `api.github.com` or a `*.github.com` HTTPS host is accepted                                                                                                                                                            |

## Alby Hub

`ALBY_ROUTING_PROFILE` is `self_hosted` or `alby_cloud`.

- Self-hosted: `ALBY_BASE_URL` is that hub's origin. `https://my.albyhub.com` is rejected unless the profile is `alby_cloud`.
- Cloud: profile `alby_cloud`, base URL `https://my.albyhub.com`, `ALBY_HUB_NAME` set, and `ALBY_HUB_REGION` set when the hub is not in the default region. The Worker sends `AlbyHub-Name` and, when set, `AlbyHub-Region`.

`ALBY_AUTH_TOKEN` must be a read-only JWT from `hub-cli unlock --permission readonly`. Do not use a wallet password, mnemonic, full-access JWT, or an NWC connection string. Without the token, a successful info response is still `misconfigured`. Redirects are not followed.

- The API is unreachable: `down`.
- HTTP 401 or 403 on health or node status: `misconfigured`.
- The node is not running or not ready: `degraded`, not a host-down outage.
- Known channel, relay, subscription, or service alarms: `degraded`.
- An unrecognized alarm or a body that does not match the schema: `unknown`.
- `backendType` of `CASHU` or `BARK`: `degraded`. Those are not Lightning nodes. `LDK`, `LND`, `PHOENIX`, and `CLN` are.
- `backendType` `LDK` with no `chainDataSourceType`: `degraded`. `electrum`, `esplora`, and `bitcoind` are the accepted chain sources. The chain source address is not stored in the result.

The adapter does not log node internals.

## BTCPay Server

`GET /api/v1/health` is called without a key. `synchronized: true` and no key is `degraded` with `coverage_incomplete`: the public endpoint answered, and version and processor status were not checked. `synchronized: false` is degraded. A public-only check is not full monitoring.

With `BTCPAY_API_KEY`, the Worker also calls `GET /api/v1/server/info`. Create that key as its own read-only credential. Do not reuse a key that can create invoices or move funds.

- 401 or 403 on server info: `misconfigured`. The instance may still be up.
- `fullySynched: false`: degraded.
- A `BTC-LN` processor reported unavailable: degraded, `lightning_unavailable`.
- A `BTC-CHAIN` processor reported unavailable: degraded, `chain_unavailable`.
- An unlabeled processor, or more than one processor, reported unavailable: degraded, `processor_unavailable`.
- Redirects are not followed. The check never creates an invoice.
