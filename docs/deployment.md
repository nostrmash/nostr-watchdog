# Deployment

The Rust watchdog runs as a native executable or as one Cloudflare Worker. Both can send through Marmot, NIP-17, or Telegram according to the project's routing policy. The native process uses a separate MDK helper. The Cloudflare Worker binds its internal Marmot Durable Object as `MARMOT_SENDER`.

## Native process

```bash
export ODIN="$HOME/.local/odin-dev-2026-10/odin"
"$ODIN" version
cargo build --locked --release -p watchdog-native
cargo build --locked --release --manifest-path crates/watchdog-marmot/Cargo.toml
```

Use Odin `dev-2026-10` revision `84bc3fc`. Configure `DATABASE_PATH`, `LISTEN_ADDR`, `MARMOT_HELPER`, and `MARMOT_ROOT`. The watchdog accepts a `WATCHDOG_CONFIG` TOML file with a `[vars]` table. Environment variables override the file. Keep configuration files containing credentials mode `0600`.

```toml
[vars]
WATCHDOG_ENABLED = "false"
ALERTS_ENABLED = "false"
ENABLE_MARMOT = "false"
ENABLE_NIP17 = "false"
DATABASE_PATH = "/var/lib/nostr-watchdog/watchdog.sqlite"
MARMOT_HELPER = "/usr/local/bin/watchdog-marmot"
MARMOT_ROOT = "/var/lib/nostr-watchdog/marmot"
```

Set the project sender and recipient, complete onboarding, and check the authenticated Marmot diagnostics before enabling monitors and alerts. `/healthz` is process liveness. `/readyz` checks operational storage, scheduler progress, and required transport state. Native Marmot diagnostics can report token availability, group membership, and the helper's upstream publication limits.

Run native Marmot in a dedicated two-account conversation. Keep membership and device provisioning stable while dispatch is enabled. Before changing a member, adding or removing a device, or re-onboarding, stop new dispatch and drain or fence the existing outbox. Verify the canonical roster, the original operation bindings and the active recipient token before resuming. The helper refuses a missing or unusable roster. Its separate roster check and upstream kind-9 submission leave a race if membership changes during a send. The pinned upstream membership-guarded custom API rejects reserved kind 9. The helper reports alert-specific native push publication as `unobservable`.

SIGINT and SIGTERM stop the scheduler, allow active work to drain for up to 25 seconds, release owned claims, and signal the helper. A systemd service should use a dedicated account, a protected environment file, and `TimeoutStopSec=30` or longer.

### Backup and recovery

Use SQLite's online backup API for the operational database or stop the process before copying it. Back up the helper's SQLCipher database and journal together while the helper is stopped. The watchdog's SQLite backup contains incidents, heartbeats, and outbox metadata. The helper's state is needed to restore an MLS conversation.

After state loss or a point-in-time restore, suspend Marmot delivery until the original state and operation history are reconciled. Treat a complete rollback as an operator recovery event. A fully rolled-back database can carry internally consistent old metadata. If recovery cannot prove the live epoch and the original operation identities, quarantine affected outbox rows and onboard a fresh sender, group, and storage namespace.

### Docker

```bash
docker build --platform linux/amd64 -t nostr-watchdog:local .
docker run --rm -p 127.0.0.1:8787:8787 -v watchdog-data:/data \
  --env-file /path/to/isolated-watchdog.env nostr-watchdog:local
```

The shipped image supports Linux amd64. It runs as UID 10001 with `/data/watchdog.sqlite`, `/data/marmot`, and the helper at `/usr/local/bin/watchdog-marmot`. Keep the same volume when replacing a container. Keep these paths together for backup and recovery. Odin and the Rust toolchain stay in build stages. The optional `image-test-driver` stage builds the independent MDK qualification driver used in CI.

## Cloudflare install

A fresh installation deploys one Worker. It uses D1 for monitors, incidents, and the outbox, and a SQLite-backed Durable Object in the same Worker for Marmot state. Use the Workers Paid plan for the 30-second CPU budget in this example. [Cloudflare Workers limits](https://developers.cloudflare.com/workers/platform/limits/)

### Build the Worker

From the repository root, use the Rust toolchain pinned in `rust-toolchain.toml`, Node.js 26.13.1 or later, and the pnpm version pinned in `package.json`.

```bash
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools
cargo install worker-build --version 0.9.0 --locked
pnpm install --frozen-lockfile
pnpm build:production
pnpm exec wrangler login
```

### Create the configuration and database

Save this example as `wrangler.install.toml` in the repository root. Set `name` to the Worker name you want in your account. If Wrangler has access to multiple accounts, add the intended `account_id` at the top level. The `marmot-v1` migration creates a namespace for this install.

```toml
name = "nostr-watchdog"
main = "crates/watchdog-worker/production.mjs"
compatibility_date = "2026-11-22"
compatibility_flags = ["nodejs_compat", "disallow_importable_env"]
workers_dev = true
preview_urls = false

[limits]
cpu_ms = 30000

[observability]
enabled = true

[triggers]
crons = ["* * * * *", "0 * * * *"]

[vars]
ENVIRONMENT = "production"
WATCHDOG_ENABLED = "true"
ALERTS_ENABLED = "false"
ENABLE_NIP17 = "false"
ENABLE_MARMOT = "false"
MARMOT_ALLOW_LOOPBACK = "0"
MARMOT_BOOTSTRAP_RELAYS = "wss://nos.lol,wss://relay.primal.net"

[secrets]
required = ["OPERATOR_TOKEN", "MARMOT_OPERATOR_TOKEN", "MARMOT_STORAGE_KEY"]

[[d1_databases]]
binding = "DB"
database_name = "nostr-watchdog"
database_id = "replace-with-your-d1-database-id"
migrations_dir = "migrations"

[[durable_objects.bindings]]
name = "MARMOT_SENDER"
class_name = "MarmotSender"

[[migrations]]
tag = "marmot-v1"
new_sqlite_classes = ["MarmotSender"]
```

Create the D1 database, then paste its returned ID into `database_id`.

```bash
pnpm exec wrangler d1 create nostr-watchdog --config wrangler.install.toml --update-config=false
pnpm exec wrangler d1 migrations apply DB --remote --config wrangler.install.toml
```

### Create the secrets and deploy

Generate the three credentials once into the git-ignored `.setup-secrets.json` file. The command creates a new file exclusively. Keep the existing file or its secure backup for later deploys, since `MARMOT_STORAGE_KEY` opens this installation's stored conversation state.

```bash
node --input-type=module <<'JS'
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";

const randomKey = () => randomBytes(32).toString("hex");
const secrets = {
  OPERATOR_TOKEN: randomKey(),
  MARMOT_OPERATOR_TOKEN: randomKey(),
  MARMOT_STORAGE_KEY: randomKey(),
};
writeFileSync(".setup-secrets.json", JSON.stringify(secrets), { mode: 0o600, flag: "wx" });
JS

pnpm exec wrangler deploy --config wrangler.install.toml --secrets-file .setup-secrets.json
```

Open `/healthz` at the Worker URL printed by Wrangler. Check `/readyz` after the first scheduled run. Configure monitor URLs and credentials before setting their `ENABLE_*` flags. Apply config changes with `pnpm exec wrangler deploy --config wrangler.install.toml`. [Projects and monitor configuration](configuration.md)

### Enable WhiteNoise alerts

Configure a dedicated sender for each project you want to alert from. The built-in `smartflowsocial` project uses `SFS_BOT_NSEC`. The `nostrmash` project uses `NOSTRMASH_BOT_NSEC`. Add the selected sender key with `pnpm exec wrangler secret put SFS_BOT_NSEC --config wrangler.install.toml` or the corresponding `NOSTRMASH_BOT_NSEC` command. Under `[vars]`, set the recipient public key in `PROJECT_RECIPIENTS` and enable the project's `NOTIFY_<PROJECT>_MARMOT` flag. For example, replace `npub1...` with your recipient's public key in this SmartFlowSocial configuration. [Sender and recipient configuration](configuration.md#projects)

```toml
PROJECT_RECIPIENTS = '{"smartflowsocial":"npub1..."}'
NOTIFY_SMARTFLOWSOCIAL_MARMOT = "true"
```

Redeploy the Worker and follow the WhiteNoise acceptance procedure with your Worker URL, project ID, and `OPERATOR_TOKEN`. Onboard the direct conversation, accept it on the phone, and check push readiness. Then set `ALERTS_ENABLED = "true"`, redeploy, and send a scheduled test alert. [WhiteNoise acceptance](acceptance.md#cloudflare)

## Cloudflare production

This section covers the repository's existing production deployment. Fresh installations use the [Cloudflare install guide](#cloudflare-install).

| Component             | Production configuration                                                                               |
| --------------------- | ------------------------------------------------------------------------------------------------------ |
| Worker                | `nostr-watchdog` at `https://nostr-watchdog.birwix.workers.dev`, managed by `wrangler.production.toml` |
| Operational storage   | The existing `nostr-watchdog` D1 database through `DB`                                                 |
| Scheduled jobs        | Checks and dispatch each minute, vendor updates each hour                                              |
| Cryptographic storage | The existing SQLite-backed `MarmotSender` Durable Object namespace through `MARMOT_SENDER`             |

The production entry point forwards HTTP and cron events to the monitoring module and exports the internal `MarmotSender` Durable Object. The Worker uses a CPU budget of 30 seconds. Preserve the production monitor and recipient variables already attached to `nostr-watchdog`. Set project routing flags on that Worker so they survive subsequent deployments. `MARMOT_BOOTSTRAP_RELAYS` configures initial Marmot key-package discovery independently of the NIP-17 `BOOTSTRAP_RELAYS`.

### Build and deploy

Cloudflare Workers Builds watches `main`. Use `sh scripts/build-production-workers.sh --install-toolchain` as the build command and `npm run deploy:production` as the deploy command. Wrangler packages the two compiled modules into one Worker and records the Git commit on the Worker version. Leave branch previews disabled. GitHub Actions runs qualification on the integration branch and `main`.

For an explicitly authorized local deploy, install the pinned Rust toolchain and Wrangler dependencies, then use the same build and deploy scripts.

```bash
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools
cargo install worker-build --version 0.9.0 --locked
pnpm install --frozen-lockfile
pnpm build:production
pnpm deploy:production
```

`wrangler.jsonc` and the TypeScript tree are retained for rollback reference and development. Their production environment belongs to the legacy deployment.

### Consolidation cutover

1. Record both deployed versions, both project conversation identities, the Durable Object namespace ID and the operational D1 binding and migration ledger. Verify backups and secure access to the existing `MARMOT_STORAGE_KEY`.
2. Coordinate the deployment with Workers Builds. Supply the existing `MARMOT_STORAGE_KEY` in a protected Wrangler `--secrets-file` for the first combined deployment. The `marmot-consolidation-v1` migration transfers the namespace from `nostr-watchdog-marmot`. The deployment keeps the existing D1 binding and sender identities. Subsequent deployments inherit the key and retain the transfer tag.
3. Check `/healthz`, `/readyz`, signed `/v1/status`, fresh scheduler and heartbeat data, the Durable Object namespace ID, token readiness, and the conversation identities for both projects. Verify that `/marmot` stays internal and that test alerts reach the existing WhiteNoise conversations. Retire the source Worker only after verifying the transfer and recovery procedure. [WhiteNoise procedure](acceptance.md#cloudflare)

`wrangler.marmot-production.toml` describes the source Worker before the transfer. See [production rollback](migration.md#production-rollback) for recovery across this migration.

### Capacity and recovery

Watch `authority.storageCapacity` in the authenticated project diagnostics, including sealed state size, publication journal, retired operations, and the largest history bucket. Watch pending operation age and collect CPU, wall time, exceptions, and Durable Object storage from the production account. Preserve the same namespace and storage key throughout code rollbacks and redeployments. [Rollback procedure](migration.md#production-rollback)

### Diagnose Marmot delivery

Use the operator authorization helper in the conversation migration procedure.
`GET /v1/outbox/failed` lists terminal failures, and `GET /v1/outbox/<id>`
shows the stored application and push evidence. When present, `transportFailure`
contains the last observed stage, code, HTTP status, retry eligibility, and
admission evidence for that request. Match the project and operation ID to
the `marmot_transport_failure` and `marmot_authority_failure` Workers Logs
events. `GET /v1/diagnostics/marmot?project=<id>` reports authority readiness
and includes a sanitized failure when the authority cannot answer.

`GET /v1/outbox/<id>/authority` checks the same operation ID against the
authenticated journal and historical index. An `absent` result is the
authority's answer at the displayed time. An `admitted` result includes
available event IDs, publication states, and counters. The lookup does not
requeue the operation or publish events. Keep ambiguous historical rows
quarantined in the failed outbox until there is authoritative evidence.

When MDK applies a retained MLS commit during send preparation, the branch
pin can change before encryption. The authority rechecks membership and
re-pins once in the same engine after MDK confirms this specific pre-encryption
refusal. It records convergence effects and the single signed application
event together before relay publication. An unsettled or second changed epoch
still returns a retryable admission error. Keep the same operation ID when the
dispatcher reconciles any uncertain reply.

## Marmot conversation modes

Configure modes on the operational Worker or in the native `[vars]` table. Precedence is project override, global mode, then `direct`. Values are `direct` and `group`. An invalid value fails validation. Group mode requires a nonempty project name no longer than 256 UTF-8 bytes after trimming. A group name has no effect in direct mode.

Both projects use their existing sender identity in a direct WhiteNoise chat.

```dotenv
MARMOT_CONVERSATION_MODE=direct
```

SmartFlowSocial uses a named group and NostrMash inherits direct mode.

```dotenv
MARMOT_CONVERSATION_MODE=direct
MARMOT_SMARTFLOWSOCIAL_CONVERSATION_MODE=group
MARMOT_SMARTFLOWSOCIAL_GROUP_NAME=SmartFlowSocial Alerts
```

For NostrMash the override keys are `MARMOT_NOSTRMASH_CONVERSATION_MODE` and `MARMOT_NOSTRMASH_GROUP_NAME`. Both modes authorize one configured recipient account per project. `PROJECT_RECIPIENTS` still maps project IDs to a single public key, and `ADMIN_NPUB` remains the fallback when the map is absent. Multiple distinct recipient accounts are unsupported. The canonical roster can contain multiple MLS devices for either authorized account. Cloudflare founder discovery can select up to five eligible public device packages for the recipient.

### Migrate the existing production conversations

Wait for the feature PR's six CI jobs and an isolated rehearsal before merging. Workers Builds deploys from `main`. Keep branch previews disabled and keep the existing sender keys, private Durable Object namespace, encryption key, and D1 binding during the rollout.

After deployment, the authenticated `GET /v1/diagnostics/marmot?project=<id>` reports the desired and canonical active modes. For the existing `watchdog` groups, expect `configuredConversationMode: direct`, `activeConversationMode: group`, and `migrationRequired: true`. The current conversations continue to receive alerts. Keep scheduled Marmot sync enabled for both projects during the migration.

Run the following definitions in an operator shell. Use a hidden prompt for the existing operational bearer token.

```bash
read -r -s watchdog_operator_token
watchdog_url=https://nostr-watchdog.birwix.workers.dev
watchdog_request() {
  printf 'Authorization: Bearer %s\n' "$watchdog_operator_token" |
    curl --fail-with-body --silent --show-error --header @- "$@"
}
watchdog_migrate() {
  watchdog_request "$watchdog_url/v1/diagnostics/marmot/onboard" \
    --json "{\"projectId\":\"$1\",\"operationId\":\"$2\",\"migration\":\"$3\"}"
}
```

Run each stage for SmartFlowSocial first. Repeat it for NostrMash after acceptance.

```bash
watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=smartflowsocial"
watchdog_migrate smartflowsocial production-smartflowsocial-direct-v1 prepare

watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=nostrmash"
watchdog_migrate nostrmash production-nostrmash-direct-v1 prepare
```

Keep the same operation ID when retrying after a network error or restart. Inspect diagnostics, accept the candidate in WhiteNoise, and leave the app open until `authority.pendingMigration.testReady` is true on Cloudflare. The candidate must complete synchronization after preparation and have an acknowledged Welcome, observed recipient participation, exactly the authorized member accounts, and an active recipient token. The app should show the sender's existing name and avatar. The previous conversation continues serving alerts during preparation.

Lock the iPhone before the controlled test and record the displayed notification. On Cloudflare wait for the test response to show `messageState: relay_accepted` and `pushState: relay_accepted`. Retrying `test` uses the recorded alert identity.

```bash
watchdog_migrate smartflowsocial production-smartflowsocial-direct-v1 test
watchdog_migrate nostrmash production-nostrmash-direct-v1 test
```

After observing the test in WhiteNoise and checking the recorded evidence, explicitly commit each route.

```bash
watchdog_migrate smartflowsocial production-smartflowsocial-direct-v1 commit
watchdog_migrate nostrmash production-nostrmash-direct-v1 commit
watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=smartflowsocial"
watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=nostrmash"
```

A successful commit returns `migrationStatus: committed`. While it reports `source_operations_pending`, allow the old outbox to reconcile and retry the same commit. Keep historical operation identities and storage intact if an operation needs manual recovery. Confirm a fresh scheduled alert in each new conversation. The owner may archive the old chats in WhiteNoise after acceptance. [Phone acceptance](acceptance.md#cloudflare)

For native use the same endpoint on the local operational service. Check the `targetReadiness` returned by `prepare` for current membership and active recipient tokens. Verify the controlled test's application-message receipt and observe the phone before committing. Native MDK cannot report per-alert push acknowledgement to Watchdog.

### Rollback

Before commit, use the same operation ID with `cancel` to abandon the candidate and keep the source active. Retry any unfinished test reconciliation before cancelling. After commit, set the desired mode back to the original mode. For the original Cloudflare production chats set each project's mode to `group` and its name to `watchdog`. Run `prepare`, `test`, and `commit` with a **new** operation ID. The retained matching conversation can be reused once current membership and token readiness are verified. Keep the old chat until the rollback window closes.

A Worker version rollback alone leaves persistent routing and operation records at their current state. Preserve both bindings and use the explicit conversation procedure for routing rollback.

## Isolated Cloudflare staging

Follow the [Cloudflare install guide](#cloudflare-install) with a separate Worker name, D1 database, Marmot namespace, storage key, and operator credentials. Use dedicated sender and recipient identities. Keep incident alerts disabled until the staging conversation and its push token are ready.

### Build and dry-run

```bash
pnpm build:production
pnpm exec wrangler deploy --config wrangler.install.toml --dry-run --outdir /tmp/watchdog-staging
```

Wrangler packages both compiled modules into the single staging Worker.

### Qualify the staging deployment

1. Apply the D1 migrations to the staging database and deploy the single Worker with its own secrets. Check `/healthz` and `/readyz`.
2. Enable Marmot for the selected project, onboard it with a stable operation ID, and verify conversation and push readiness. Follow the [WhiteNoise acceptance procedure](acceptance.md#cloudflare) to enable delivery and verify a scheduled test alert.
3. Configure and enable one staging monitor. Verify scheduler freshness, the D1 outbox, Worker metrics, and Durable Object recovery before expanding the rehearsal.

Use the same staging D1 database, Durable Object namespace, and storage key when exercising code rollback. Pause monitoring and alerts with `WATCHDOG_ENABLED=false` and `ALERTS_ENABLED=false`, and reconcile any in-flight operations. Set `EMERGENCY_DISABLE_MARMOT=true` when delivery must stop immediately. Roll back to a version compatible with the current D1 schema and Marmot state with `pnpm exec wrangler rollback <version-id> --config wrangler.install.toml`.

### Capacity and staging measurements

Collect authenticated `GET /v1/diagnostics/marmot?project=<id>` samples at onboarding, after each controlled send and after a restart. Record usage, limits, `authority.storageCapacity.warnings`, the retired-operation count, the peak history bucket and the age and acceptance of pending outbox rows. Confirm clean recovery and unchanged operation IDs. Record remote Worker wall time, CPU time, platform memory-limit errors, Durable Object storage and remote D1 convergence using the staging account observability and usage data. Record available platform limits and the deployed version alongside the samples. Local process RSS cannot establish remote isolate headroom.

Investigate any rising warning before enabling more traffic. A journal target warning during settled traffic can be normal. Growth toward the hard journal limit calls for reconciling unresolved publication and trigger evidence. Sustained growth in persisted state or a history bucket calls for planned rotation. Stop new Marmot dispatch and finish or quarantine existing outbox rows with their original identity and receipts. Keep the old account, operation history, encryption key and backup together and available for reconciliation. After owner authorization, use a fresh generated sender in a fresh namespace, onboard the dedicated recipient, verify readiness and resume with new operations. Leave old outbox rows fenced to their original identity. Preserve the existing namespace and its history when rolling back application code.

### Local reproduction

Apply the migrations to local D1 and use a local `.dev.vars` file with test-only credentials. The controlled integration test creates its own configuration and identities, opens an incident, and verifies relay events from an independent recipient.

```bash
pnpm exec wrangler d1 migrations apply DB --local --config wrangler.install.toml
pnpm exec wrangler dev --config wrangler.install.toml --test-scheduled
```

Confirm the staging account supports the configured cron CPU budget. Measure startup time, isolate memory, CPU, remote D1 convergence, and recovery in the staging account. Local workerd evidence is recorded with the qualification results. [Cloudflare Workers limits](https://developers.cloudflare.com/workers/platform/limits/) · [Integration evidence](integration.md)
