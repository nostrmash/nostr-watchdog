# Watchdog

Watchdog by NostrMash monitors your infrastructure and sends encrypted Marmot alerts to your project’s conversation in WhiteNoise. Run it on Cloudflare or on your own infrastructure. You can also enable NIP-17 direct messages for other Nostr clients and Telegram for critical pages. [Alert delivery settings](docs/configuration.md#alert-delivery)

The default Cloudflare setup uses one Rust Worker for monitoring, alert delivery, and the internal Marmot Durable Object. New installations create their own D1 database and Durable Object namespace. [Cloudflare quick start](docs/deployment.md#cloudflare-install)

The project is licensed under the [Unlicense](LICENSE). Third-party crates keep their own licenses. See [deny.toml](deny.toml).

## Monitor your own service

Use the tagged Linux amd64 image and the Orders example to run a readiness check, trigger an outage, and receive the recovery in WhiteNoise. The same JSON catalog configures native and Cloudflare deployments. [First service walkthrough](examples/orders/README.md) · [Self-hosted trial](docs/self-host-trial.md) · [Catalog configuration](docs/configuration.md#service-catalog)

## Capabilities

The native binary (`nostr-watchdog`) runs the shared monitoring core:

- Configurable projects, HTTP readiness checks and job heartbeats. Each monitor has its own enable flag.
- HTTP JSON checks, signed heartbeats, Alby Hub, and BTCPay Server.
- Incident thresholds, recovery, reminders, acknowledgement, and silence.
- A durable notification outbox with claim leases and per-alert delivery evidence. On Cloudflare, Marmot records relay acceptance separately for the encrypted message and its push trigger.
- Hourly GitHub release and advisory checks for Alby Hub and BTCPay.
- Operator routes for status, heartbeats, test alerts, failed outbox rows, and incident ack/silence.

Marmot delivery on the native process goes through `watchdog-marmot`, a separate executable that links official `marmot-app` at MDK `ca52a04`. It is a separate process because that crate's SQLCipher build and the operational SQLite database both export `links = "sqlite3"`, and Cargo can link only one of them. The helper reports application-message relay acceptance and native push uncertainty separately. Physical WhiteNoise acceptance remains pending.

On Cloudflare, the Worker runs the shared engine and D1 outbox and calls its internal Marmot Durable Object through `MARMOT_SENDER`. Local workerd tests exercised a scheduled incident, independent MDK decryption, trigger recovery, and restart. [Integration evidence](docs/internal/integration.md)

New Marmot conversations are direct by default. WhiteNoise displays the project's existing Nostr identity as the chat peer. Set a project mode to `group` and supply a group name to create a named chat. Existing conversations keep receiving alerts until the operator explicitly switches the route. [Configuration and migration](docs/deployment.md#marmot-conversation-modes)

## Requirements

- Rust 1.100.0, pinned in `rust-toolchain.toml`. The main workspace builds with Rust 1.91 and later. The Marmot helper and the Marmot Worker need 1.94, which OpenMLS requires.
- No Node.js runtime for the native binary.
- Cloudflare bundles use `worker-build` 0.9.0 and the Wrangler version pinned in the lockfile.

## Local Worker development

Install the [Worker build prerequisites](docs/deployment.md#cloudflare-install), run `pnpm install --frozen-lockfile`, then `pnpm dev`. This builds the Rust monitoring Worker and Marmot Durable Object, applies migrations to local D1 and starts Wrangler. Alerts are disabled by default.

## Native quick start

```bash
cargo run -p watchdog-native
```

The process listens on `127.0.0.1:8787` and stores state in `data/watchdog.sqlite` (file mode `0600` on Unix). `GET /healthz` is liveness. `GET /readyz` checks storage, scheduler progress and required alert routes.

```bash
curl -sS http://127.0.0.1:8787/healthz
```

Configure the native service with these environment variables.

| Variable                             | Meaning                                                                                                                                                                           |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_PATH`                      | SQLite file. Default `data/watchdog.sqlite`.                                                                                                                                      |
| `LISTEN_ADDR`                        | Default `127.0.0.1:8787`.                                                                                                                                                         |
| `WATCHDOG_CONFIG`                    | Optional TOML file whose `[vars]` table is loaded before the environment. Environment variables win.                                                                              |
| `ENABLE_MARMOT`                      | Set to `true` for Marmot paging. Defaults to off. Native delivery needs the helper below.                                                                                         |
| `ENABLE_NIP17`                       | Set to `false` for Marmot-only delivery. An omitted flag enables NIP-17 for compatibility.                                                                                        |
| `MARMOT_ROOT`                        | Directory for the helper's SQLCipher state. Mode `0700`.                                                                                                                          |
| `MARMOT_SOCKET`                      | Unix socket. Default `$MARMOT_ROOT/watchdog.sock`.                                                                                                                                |
| `MARMOT_CONVERSATION_MODE`           | Global default. Valid values are `direct` and `group`. Defaults to `direct`.                                                                                                      |
| `MARMOT_<PROJECT>_CONVERSATION_MODE` | Optional project override. Use the uppercase project ID with hyphens replaced by underscores.                                                                                     |
| `MARMOT_<PROJECT>_GROUP_NAME`        | Required when the effective project mode is `group`.                                                                                                                              |
| `MARMOT_HELPER`                      | Path to `watchdog-marmot`. The native process spawns it when the socket is absent.                                                                                                |
| `MARMOT_SYNC_SECONDS`                | How often the native process asks the helper to catch up. Clamped to 30–3600. Default 60.                                                                                         |
| `NOTIFY_<PROJECT>_<TRANSPORT>`       | Optional per-project override. `false` disables that transport. `true` allows every severity. A comma list such as `warning,critical` filters. Empty inherits the global default. |

Build the helper with the Odin compiler MDK pins (`dev-2026-10`, commit `84bc3fc`). The upstream installer is `scripts/install-odin.sh` in the MDK checkout:

```bash
export ODIN="$HOME/.local/share/mdk-odin/odin"
cargo build --manifest-path crates/watchdog-marmot/Cargo.toml
```

`watchdog-marmot --root data/marmot --socket data/marmot/watchdog.sock --relay wss://relay.example` serves one JSON command per connection. The socket mode is `0600`. Commands are `import`, `create_group`, `members`, `send`, `sync`, and `ping`. `send` refuses a group whose members are not the sender plus the configured recipient, and it does not encrypt the same alert id twice.

Every monitor stays off until its `ENABLE_*` flag is `true` and its URL or key is set. `OPERATOR_TOKEN` must be set before operator routes answer. A missing token is `503 not_configured`, not a successful anonymous read.

## Checks

`sh scripts/check-all.sh` runs every check below across the main workspace, the Marmot Worker workspace and the Marmot helper, then prints which steps passed, failed or were skipped. A step is skipped when its tool is missing, such as `ODIN` for the helper. Add `--integration` to also run the two workerd suites. The individual commands are:

`cargo fmt --all -- --check`

`cargo clippy --workspace --all-targets -- -D warnings`

`cargo test --workspace`

The Worker's handlers and D1 adapter build only for `wasm32`. The host commands above cover its decision logic in `crates/watchdog-worker/src/logic`. Lint the rest with:

`cargo clippy -p watchdog-worker --target wasm32-unknown-unknown -- -D warnings`

The MDK helper and the compile probe are outside the workspace. The helper needs `ODIN` pointing at `dev-2026-10`:

`cargo check --manifest-path crates/watchdog-marmot/Cargo.toml`

`cargo check --manifest-path probes/mdk-engine/Cargo.toml --target wasm32-unknown-unknown`

## Documentation

- [Architecture](docs/architecture.md)
- [Delivery states](docs/delivery-states.md)
- [Engineering records](docs/internal/README.md)
- [MDK and Cloudflare compatibility](docs/mdk-compatibility.md)
- [Marmot and push notifications](docs/marmot-push.md)
- [Security model](docs/security.md)
- [Deployment](docs/deployment.md)
- [WhiteNoise acceptance](docs/acceptance.md)
- [Database migrations and rollback](docs/migration.md)
- [Contributing](CONTRIBUTING.md)

## Release status

See the [integration evidence](docs/internal/integration.md) for the qualified runtime behavior. The [production and phone procedures](docs/acceptance.md) describe how to verify relay evidence and observe delivery on an iPhone.
