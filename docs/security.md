# Security model

Watchdog sends operational alerts. Treat the sender keys, operator token, vendor tokens, and stored Marmot MLS state as secrets. The service does not need the operator's personal Nostr key.

## What the native process protects

- `POST /v1/catalog` and `POST /v1/catalog/rollback` accept a self-hosted catalog document from the operator token. The document names environment variables. It is rejected when it contains `nsec1`, when it does not validate, or when `expectedRevision` is not the current revision. The route does not open sealed credentials and does not accept a customer URL. Probe, redirect, size, and private-address rules still apply when a check runs. The Worker serves the same routes and reads the new revision on the next request. A hosted customer document remains a separate API and is not exposed.
- Probe URLs must be `https`, or `http` only when `PRIVATE_NETWORK_PROFILE=true`, on the host that was configured. Credentials, non-default ports, localhost, `.local`, `.internal`, `.home.arpa`, and private, link-local, metadata, CGNAT, and documentation addresses are rejected. Decimal and hex IPv4 literals are rejected.
- Redirects are limited to two hops and the original host. An authenticated probe does not follow a redirect.
- A `tcp` or `tls_expiry` check connects only to a host that passes the same host rules. The native process resolves the name first and refuses a private result unless `PRIVATE_NETWORK_PROFILE=true`. A `tls_expiry` check verifies the certificate against the public authorities and the host name before it reads the expiry.
- A `dns` check sends the configured name to `DNS_RESOLVER_URL` over HTTPS. The catalog cannot point a TCP, TLS or DNS target at a setting the watchdog reads for itself or at a sender secret, so a credential cannot be sent as a lookup or a connection target.
- A webhook URL passes the same policy as a probe URL, is resolved and pinned before the request, and is never redirected. The watchdog's own webhook payload is sent only with an HMAC-SHA256 signature over the timestamp and the body. A catalog cannot use `WEBHOOKS` or `WEBHOOK_SIGNING_SECRET` as a probe credential or a check target.
- The secondary webhook follows the same rules as the first, and a catalog cannot use `SECONDARY_WEBHOOKS` or `PROBE_PEER_TOKEN` as a probe credential or a check target either.
- Another location is asked to repeat a check by monitor id only. `POST /v1/probe/<monitorId>` takes no URL and no body, checks a monitor only when this instance's own catalog has it switched on, stores nothing, and answers with the status, the error class and the latency: no response text. The route does not exist until `PROBE_PEER_TOKEN` is set to at least 32 characters, and the token is compared as the operator token is. A peer URL in `PROBE_PEERS` passes the probe URL policy and is resolved and pinned like a probe. On Cloudflare the `ProbeLocation` Durable Object has no public route. Only the Worker's binding reaches it, and it never receives `MARMOT_STORAGE_KEY`.
- Relay URLs must be `wss` on port 443 and must not be a private address. `ws://` is rejected. Inbox relays that fail that check are dropped before use.
- GitHub requests are limited to `https` hosts `api.github.com` or `*.github.com`. Other bases are treated as unavailable. Redirects are not followed.
- Heartbeats use HMAC-SHA256. The current key and, on failure, the previous key are checked. Nonces are stored and a repeat is `401`. A valid older observation is `409` and does not replace newer progress. Equal timestamps keep the first committed row.
- Operator and status tokens are compared by hashing both sides and comparing the digests. The status body can be signed with `STATUS_SIGNING_SECRET`.
- The dashboard and the status page are each one HTML document with an inline style and script. A Content Security Policy allows only those two blocks, by hash, and requests to the same origin. It allows no other script, style, frame, form target or host. The pages may not be framed. The script builds the page from text nodes, so a monitor name, an incident reason or an error code from the API is never parsed as HTML.
- The dashboard keeps the token in the tab's session storage and sends it only as an `Authorization` header. There is no cookie and no session on the server, so another site cannot make a signed-in browser act on the watchdog.
- The public status routes are off by default. When they are on, they answer with the display name, state and daily uptime of the monitors the catalog marks `public`, and with nothing about any other monitor. A stale result is published as `unknown`.
- Logs go through the existing redaction idea for token-like fields. Private keys, MLS secrets, and push tokens are not written by this code because it does not hold the latter two. Do not add debug prints of `nsec`, `TELEGRAM_BOT_TOKEN`, `GITHUB_TOKEN`, or authorization headers.
- The SQLite file is created mode `0600` on Unix. That is filesystem permissions, not encryption. Anyone who can read the file can read alert text and the stored NIP-17 gift wrap.
- The native helper configures its process-local SOCKS5 proxy before the MDK relay client and runtime start. The proxy bounds handshakes, DNS lookups, and connections separately from established forwarding.

## What it does not protect

- Marmot encrypts the alert for the project conversation. Optional NIP-17 delivery encrypts a separate direct message for the recipient. If Telegram paging is enabled, the Telegram Bot API receives the alert text for the configured chat.
- D1 and SQLite are not application-level encrypted. A copy of the database is a copy of the alert history.
- Memory zeroization of secrets is limited. `nsec` values are ordinary `String`s. WASM and a moving garbage-collected host would not honor zeroize anyway. The native process drops them when the request ends, which is not a guarantee against swapping or core dumps.
- Relay `OK` is not evidence the operator's phone showed the alert.
- Anyone who holds `PROBE_PEER_TOKEN` can make an instance probe its own enabled monitors as often as they ask, and can read each monitor's current status one id at a time. Treat it as a secret, use a value that is not the operator token, and rate limit `/v1/probe/` at the proxy when the instance is public. A peer that answers falsely can suppress or confirm a failure, so only name peers you operate.
- A script running in the dashboard's origin could read the operator token from session storage. The Content Security Policy is the defence against that. Serve the dashboard over HTTPS and from an origin that hosts nothing else, and set `DASHBOARD_ENABLED=false` when you do not use it.
- `GET /v1/public/status` is unauthenticated when the status page is on. Its answer is reused for 30 seconds, which bounds the database work but not the number of requests. Rate limit it at the proxy or at Cloudflare.
- Native HTTP, Telegram, and relay sockets resolve once, reject private answers unless the monitor explicitly allows them, and connect to that address while TLS still checks the original name. DNS, TCP, TLS, and the body share one deadline. The Worker `fetch` API cannot pin DNS. Its URL policy rejects literal private hosts before the request, which is weaker than the native pin.
- Discovery relays never receive a signed NIP-42 identity. Publication relays are signed only after they require authentication, and the original event is resent once with the same id.
- Operator routes require the operator token. The status reader token can read status, the monitor list, a monitor's check history and uptime, and the metrics page. It cannot list incidents, acknowledge, silence, or onboard.
- Marmot device tokens are wake capabilities. The cryptographic authority handles them. The operational stores retain sanitized delivery evidence and keep the legacy encrypted-token column unused. External diagnostics expose readiness and relay evidence.

## Dependencies

CI runs `cargo deny` and `cargo audit` across the operational workspace and both Marmot lockfiles. The MDK revision still requires the `libsqlite3-sys` 0.38 interface through rusqlite. A local compatibility crate re-exports upstream `libsqlite3-sys` 0.40.0, which links SQLCipher 4.20.0 and SQLite 3.54.1. The native acceptance suite verifies both linked versions directly. The production Cloudflare Worker uses Durable Object SQLite and does not link SQLCipher. The independent Rust recipient in the Cloudflare qualification suite uses the same patched library. [RustSec binding advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html) · [RustSec SQLCipher advisory](https://rustsec.org/advisories/RUSTSEC-2026-0502.html)

The upstream MDK, binding, and SQLCipher notices are in `LICENSES/` and installed in the native image.

## Cloudflare production

The production Worker invokes `MarmotSender` through an internal Durable Object binding authenticated by `MARMOT_OPERATOR_TOKEN`. The cryptographic object receives `MARMOT_STORAGE_KEY` through its environment. The Worker disables global environment imports and omits the storage key from the bindings passed to HTTP and scheduled monitoring handlers. The monitoring and cryptographic modules now share one Cloudflare deployment and trust boundary. Keep the existing storage key in secure recovery custody. See [deployment.md](deployment.md#cloudflare-production) for cutover and recovery.
