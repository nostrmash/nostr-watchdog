# Deployment

The Rust watchdog runs as a native executable or as one Cloudflare Worker. Both page operators through Marmot conversations in WhiteNoise. NIP-17 direct messages and Telegram critical pages are optional. The native process uses a separate MDK helper. The Cloudflare Worker binds its internal Marmot Durable Object as `MARMOT_SENDER`.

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
DATABASE_PATH = "/var/lib/watchdog/watchdog.sqlite"
MARMOT_HELPER = "/usr/local/bin/watchdog-marmot"
MARMOT_ROOT = "/var/lib/watchdog/marmot"
```

Set the project sender, recipient and `BOOTSTRAP_RELAYS` for the native helper. Set `ENABLE_MARMOT = "true"`, complete onboarding, and check the authenticated Marmot diagnostics before enabling monitors and alerts. Leave `ENABLE_NIP17 = "false"` and Telegram credentials unset for Marmot-only delivery. [Alert delivery settings](configuration.md#alert-delivery)

`/healthz` is process liveness. `/readyz` checks operational storage, scheduler progress, and required transport state. Native Marmot diagnostics can report token availability, group membership, and the helper's upstream publication limits.

Run native Marmot in a dedicated two-account conversation. Keep membership and device provisioning stable while dispatch is enabled. Before changing a member, adding or removing a device, or re-onboarding, stop new dispatch and drain or fence the existing outbox. Verify the canonical roster, the original operation bindings and the active recipient token before resuming. The helper refuses a missing or unusable roster. Its separate roster check and upstream kind-9 submission leave a race if membership changes during a send. The pinned upstream membership-guarded custom API rejects reserved kind 9. The helper reports alert-specific native push publication as `unobservable`.

SIGINT and SIGTERM stop the scheduler, allow active work to drain for up to 25 seconds, release owned claims, and signal the helper. A systemd service should use a dedicated account, a protected environment file, and `TimeoutStopSec=30` or longer.

### Backup and recovery

Use SQLite's online backup API for the operational database or stop the process before copying it. Back up the helper's SQLCipher database and journal together while the helper is stopped. The watchdog's SQLite backup contains incidents, heartbeats, and outbox metadata. The helper's state is needed to restore an MLS conversation.

After state loss or a point-in-time restore, suspend Marmot delivery until the original state and operation history are reconciled. Treat a complete rollback as an operator recovery event. A fully rolled-back database can carry internally consistent old metadata. If recovery cannot prove the live epoch and the original operation identities, quarantine affected outbox rows and onboard a fresh sender, group, and storage namespace.

### Docker

The [Orders walkthrough](../examples/orders/README.md) uses the versioned image, a mounted service catalog and an isolated fixture. To build the image from source on a Linux amd64 or arm64 host, run the following.

```bash
docker build -t watchdog:local .
docker run --rm -p 127.0.0.1:8787:8787 -v watchdog-data:/data \
  --env-file /path/to/isolated-watchdog.env watchdog:local
```

Release v0.3.0 is `ghcr.io/nostrmash/nostr-watchdog:0.3.0` (`sha256:e7aa7979254cc2edfecb9f2d61c22a339e143521e22cb96606faf2ffa21acb52`) and stays a single amd64 archive named `nostr-watchdog-linux-amd64.tar.gz`. Later releases publish `ghcr.io/nostrmash/watchdog` as one manifest with linux/amd64 and linux/arm64, plus `watchdog-linux-amd64.tar.gz` and `watchdog-linux-arm64.tar.gz`. A tag publishes only when that commit is on `main` and every required CI job, including the secret scan, succeeded. A source build produces an image for the architecture of the build host, and CI builds and tests both amd64 and arm64. The image runs as UID 10001 with `/data/watchdog.sqlite`, `/data/marmot`, and the helper at `/usr/local/bin/watchdog-marmot`. Keep the same volume when replacing a container. Keep these paths together for backup and recovery. Odin and the Rust toolchain stay in build stages. The optional `image-test-driver` stage builds the independent MDK qualification driver used in CI.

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

Copy the tracked example to `wrangler.install.toml` in the repository root. Git ignores the copy.

```bash
cp wrangler.install.example.toml wrangler.install.toml
```

Set `name` to the Worker name you want in your account. If Wrangler has access to multiple accounts, add the intended `account_id` at the top level. The `marmot-v1` migration creates a namespace for this install. The example also has a commented binding for the optional `ProbeLocation` class, which repeats a failed check from [other Cloudflare locations](configuration.md#more-than-one-location).

Create the D1 database, then paste its returned ID into `database_id`.

```bash
pnpm exec wrangler d1 create watchdog --config wrangler.install.toml --update-config=false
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

Configure a dedicated sender for each project you want to alert from. The built-in `smartflowsocial` project uses `SFS_BOT_NSEC`. The `nostrmash` project uses `NOSTRMASH_BOT_NSEC`. Add the selected sender key with `pnpm exec wrangler secret put SFS_BOT_NSEC --config wrangler.install.toml` or the corresponding `NOSTRMASH_BOT_NSEC` command. In the existing `[vars]` table, keep `ENABLE_NIP17 = "false"` and set the recipient and Marmot route for the project. This enables all alert severities for that project. For example, replace `npub1...` with your recipient's public key in this SmartFlowSocial configuration. [Sender and recipient configuration](configuration.md#projects)

```toml
PROJECT_RECIPIENTS = '{"smartflowsocial":"npub1..."}'
NOTIFY_SMARTFLOWSOCIAL_MARMOT = "true"
```

Redeploy the Worker and follow the WhiteNoise acceptance procedure with your Worker URL, project ID, and `OPERATOR_TOKEN`. Onboard the direct conversation, accept it on the phone, and check push readiness. Then set `ALERTS_ENABLED = "true"`, redeploy, and send a scheduled test alert. [WhiteNoise acceptance](acceptance.md#cloudflare)

## Cloudflare production

This section covers the repository's existing production deployment. Fresh installations use the [Cloudflare install guide](#cloudflare-install).

| Component             | Production configuration                                                                                                                                                   |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Worker                | `watchdog`, managed by `wrangler.production.toml`. It answers `https://watchdog.nostrmash.com` and `https://watchdog.birwix.workers.dev`                                   |
| Operational storage   | The existing D1 database `nostr-watchdog` (`fbb00d08-4cd1-40a3-a4c5-437a439c1a09`) through `DB`. The database keeps its name.                                              |
| Scheduled jobs        | Checks and dispatch each minute, vendor updates each hour. Only `watchdog` may hold these triggers.                                                                        |
| Cryptographic storage | The existing SQLite-backed `MarmotSender` namespace (`b47d426a56c1400394b9006a7225c355`) through `MARMOT_SENDER`                                                           |

`wrangler.production.toml` deploys the existing production data as `watchdog`. It is not a fresh install. Its migration tag `marmot-transfer-v1` moved `MarmotSender` from the previous Worker onto `watchdog`. Wrangler applies that tag once. Leave it in the manifest so a later deploy does not create a second namespace. Do not add `deleted_classes` for `MarmotSender`. A new installation uses [the install guide](#cloudflare-install) and `new_sqlite_classes` instead of this transfer.

The script `nostr-watchdog` no longer exists. Do not recreate it, and do not deploy a transfer that names it. A version rollback of `watchdog` does not move `MarmotSender`. Qualify a recovery on a non-production account before any further destructive change: a new script name, crons stopped on the live script first, the same storage key, and no restore of an older MLS snapshot onto the live object.

The production entry point forwards HTTP and cron events to the monitoring module and exports the internal `MarmotSender` Durable Object. The Worker uses a CPU budget of 30 seconds. The plain-text monitor and route variables live in `wrangler.production.toml`, and `keep_vars` preserves any additional non-secret variables already on `watchdog`. `MARMOT_BOOTSTRAP_RELAYS` configures initial Marmot key-package discovery independently of the NIP-17 `BOOTSTRAP_RELAYS`.

### Build and deploy

Production uploads go through `.github/workflows/deploy-production.yml`. The workflow runs after CI and the secret scan have succeeded for one commit on `main`. It checks out that commit, not whatever `main` points at when a later step starts. Deploys queue on the `watchdog-production` concurrency group. A failed or cancelled check does not upload. An older queued success does not upload once `main` has moved, and it does not upload over a live revision that is not its ancestor. Wrangler packages the two compiled modules into one Worker and records that commit on the Worker version.

After the upload, the job reads the live revision, bindings, cron ownership, the checks scheduler, and dead letters through the Cloudflare API. It also reads `/healthz` and `/readyz` on the public name and, when that name answers with a Cloudflare challenge, on `workers.dev`. It tries twelve times, about twenty seconds apart, so a minute cron and a slow answer are still inside the window. A challenge means the runner was not allowed to read the page. It does not by itself fail the deploy when the revision matches and the checks scheduler has succeeded since the upload. A fetched document that is not live, a connection failure, or any HTTP error that is not a challenge still fails the job. A Worker `503` is that last kind of error, not a challenge.

The workflow uploads only when the repository variable `WATCHDOG_PRODUCTION_DEPLOY` is `true`. Until then it runs the gate fixtures and leaves production untouched. Set that variable in the same change that removes the Workers Builds deploy command for this Worker. A Builds project that can still upload is a bypass, and the concurrency group does not cover it.

`wrangler.production.toml` names the Worker `watchdog`. Deploying the old script name would create a second Worker. Do not recreate `nostr-watchdog`.

An emergency deploy is a `workflow_dispatch` with `emergency` set and a written reason. The actor and the reason are stored in the deployment message. A push cannot set that flag. Emergency deploys use the same schema rules. They are not the normal path.

The schema sequence is two revisions. The first lists the new migration id in `schema/forward-compatible.txt` and does not add a SQL file. The second adds the file and removes the id from that list. `scripts/production-deploy.sh` applies a file only when the revision already live declared it. There is no down migration.

A code rollback is `wrangler rollback` to a revision that already accepts the current ledger. Rolling back to a build that never declared an applied id stops the Worker with `schema_unsupported`. A version rollback does not move `MarmotSender`. The script `nostr-watchdog` no longer exists, so a procedure that transfers the namespace back to that name cannot be followed. Qualify a recovery on a non-production account before any further destructive change: a new script name, crons stopped on the live script first, the same storage key, and no restore of an older MLS snapshot onto the live object.

For a local rehearsal against a non-production Worker, install the pinned toolchain and use that Worker's own config. Do not point it at `wrangler.production.toml` unless `WATCHDOG_PRODUCTION_DEPLOY` is the path you mean to take.

```bash
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools
cargo install worker-build --version 0.9.0 --locked
pnpm install --frozen-lockfile
pnpm build:production
# The first deploy needs the original secrets. Later deploys inherit them:
# pnpm deploy:production
pnpm exec wrangler deploy --config wrangler.production.toml \
  --secrets-file /secure/watchdog-production-secrets.json \
  --message "$(git rev-parse HEAD)"
```

### Capacity and recovery

Watch `authority.storageCapacity` in the authenticated project diagnostics, including sealed state size, publication journal, retired operations, and the largest history bucket. Watch pending operation age and collect CPU, wall time, exceptions, and Durable Object storage from the production account. Preserve the same namespace and storage key throughout code rollbacks and redeployments. [Rollback procedure](migration.md#production-rollback)

### Diagnose Marmot delivery

Use the operator authorization helper in the [WhiteNoise acceptance procedure](acceptance.md#cloudflare).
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

### Change an active conversation's mode

Set the desired mode in your Worker configuration and deploy it. The authenticated `GET /v1/diagnostics/marmot?project=<id>` reports the configured mode, the active mode, and whether a conversation change is required. Keep scheduled Marmot sync enabled for the project throughout the change.

Run the following definitions in an operator shell. Use a hidden prompt for the existing operational bearer token.

```bash
read -r -s watchdog_operator_token
watchdog_url="https://<worker-name>.<your-subdomain>.workers.dev"
watchdog_request() {
  printf 'Authorization: Bearer %s\n' "$watchdog_operator_token" |
    curl --fail-with-body --silent --show-error --header @- "$@"
}
watchdog_migrate() {
  watchdog_request "$watchdog_url/v1/diagnostics/marmot/onboard" \
    --json "{\"projectId\":\"$1\",\"operationId\":\"$2\",\"migration\":\"$3\"}"
}
```

Run the stages for the project whose conversation mode you are changing. This example uses `smartflowsocial` and an operation ID chosen for this change.

```bash
watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=smartflowsocial"
watchdog_migrate smartflowsocial smartflowsocial-direct-v1 prepare
```

Keep the same operation ID when retrying after a network error or restart. Inspect diagnostics, accept the candidate in WhiteNoise, and leave the app open until `authority.pendingMigration.testReady` is true on Cloudflare. The candidate must complete synchronization after preparation and have an acknowledged Welcome, observed recipient participation, exactly the authorized member accounts, and an active recipient token. The app should show the sender's existing name and avatar. The previous conversation continues serving alerts during preparation.

Lock the iPhone before the controlled test and record the displayed notification. On Cloudflare wait for the test response to show `messageState: relay_accepted` and `pushState: relay_accepted`. Retrying `test` uses the recorded alert identity.

```bash
watchdog_migrate smartflowsocial smartflowsocial-direct-v1 test
```

After observing the test in WhiteNoise and checking the recorded evidence, explicitly commit each route.

```bash
watchdog_migrate smartflowsocial smartflowsocial-direct-v1 commit
watchdog_request "$watchdog_url/v1/diagnostics/marmot?project=smartflowsocial"
```

A successful commit returns `migrationStatus: committed`. While it reports `source_operations_pending`, allow the old outbox to reconcile and retry the same commit. Keep historical operation identities and storage intact if an operation needs manual recovery. Confirm a fresh scheduled alert in each new conversation. The owner may archive the old chats in WhiteNoise after acceptance. [Phone acceptance](acceptance.md#cloudflare)

For native use the same endpoint on the local operational service. Check the `targetReadiness` returned by `prepare` for current membership and active recipient tokens. Verify the controlled test's application-message receipt and observe the phone before committing. Native MDK cannot report per-alert push acknowledgement to Watchdog.

### Rollback

Before commit, use the same operation ID with `cancel` to abandon the candidate and keep the source active. Retry any unfinished test reconciliation before cancelling. After commit, restore the previous mode and group name where applicable. Run `prepare`, `test`, and `commit` with a **new** operation ID. The retained matching conversation can be reused once current membership and token readiness are verified. Keep the old chat until the rollback window closes.

A Worker version rollback alone leaves persistent routing and operation records at their current state. Preserve both bindings and use the explicit conversation procedure for routing rollback.

## Isolated Cloudflare staging

Follow the [Cloudflare install guide](#cloudflare-install) with a separate Worker name, D1 database, Marmot namespace, storage key, and operator credentials. Use dedicated sender and recipient identities. Keep incident alerts disabled until the staging conversation and its push token are ready.

For the existing split-worker staging setup, configure its dedicated D1 binding in `wrangler.staging.toml`, apply `pnpm migrate:staging`, deploy the Marmot Worker with `pnpm exec wrangler deploy --config wrangler.marmot-staging.toml`, then run `pnpm deploy:staging` for the monitoring Worker. These commands use the Rust staging manifests. A fresh single-Worker installation uses the install manifest below.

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

Confirm the staging account supports the configured cron CPU budget. Measure startup time, isolate memory, CPU, remote D1 convergence, and recovery in the staging account. Local workerd evidence is recorded with the qualification results. [Cloudflare Workers limits](https://developers.cloudflare.com/workers/platform/limits/) · [Integration evidence](internal/integration.md)
