# Monitor your first service

This example starts the native watchdog and a small HTTP service. Its project, `orders`, and its two monitors come from [catalog.json](catalog.json). The HTTP check is enabled. The optional job heartbeat stays off until you connect an emitter.

## Start the example

From a checkout of the release, run the following in Bash with Docker Compose installed. Both containers run locally. The watchdog image supports Linux amd64.

```bash
release_url=https://github.com/nostrmash/watchdog/releases/download/v0.3.0
curl -fLO "$release_url/nostr-watchdog-linux-amd64.tar.gz" -O "$release_url/SHA256SUMS"
shasum -a 256 -c SHA256SUMS
docker load -i nostr-watchdog-linux-amd64.tar.gz

cd examples/orders
# v0.3.0 was published before the repository rename. Later tags use ghcr.io/nostrmash/watchdog.
export WATCHDOG_IMAGE=ghcr.io/nostrmash/nostr-watchdog:0.3.0
export OPERATOR_TOKEN="$(openssl rand -hex 32)"
docker compose up -d --no-build
export WATCHDOG_URL=http://127.0.0.1:8787
orders_request() {
  printf 'Authorization: Bearer %s\n' "$OPERATOR_TOKEN" |
    curl --disable --fail-with-body --silent --show-error --header @- "$@"
}
orders_request "$WATCHDOG_URL/v1/diagnostics/monitors"
```

The [release page](https://github.com/nostrmash/watchdog/releases/tag/v0.3.0) provides the Docker archive and checksum. The v0.3.0 image is `ghcr.io/nostrmash/nostr-watchdog:0.3.0`, digest `sha256:e7aa7979254cc2edfecb9f2d61c22a339e143521e22cb96606faf2ffa21acb52`. If you have registry access, pull that tag with `docker pull --platform linux/amd64 "$WATCHDOG_IMAGE"`. Do not retag or overwrite it. Later releases publish `ghcr.io/nostrmash/watchdog`.

For a source build, unset `WATCHDOG_IMAGE` and use `docker compose up -d --build`. Within a minute the `orders-api` monitor should show `healthy`. The service returns `{"status":"ready"}` at `/ready`.

## Receive the first outage and recovery in WhiteNoise

Choose a dedicated Nostr sender and a recipient account in WhiteNoise with notifications enabled and a published key package. Set the recipient and relay list to real values, then enter the sender’s private key at the hidden prompt. Keep these environment variables for subsequent Compose commands. [Project identities](../../docs/configuration.md#projects)

```bash
read -rsp 'Orders sender nsec: ' ORDERS_BOT_NSEC; printf '\n'
export ORDERS_BOT_NSEC
export PROJECT_RECIPIENTS='{"orders":"<recipient-npub>"}'
export BOOTSTRAP_RELAYS='wss://nos.lol,wss://relay.primal.net'
docker compose up -d watchdog
orders_request "$WATCHDOG_URL/v1/diagnostics/marmot/onboard" \
  --json '{"projectId":"orders","operationId":"initial:orders"}'
orders_request "$WATCHDOG_URL/v1/diagnostics/marmot?project=orders"
```

Accept the conversation on the recipient’s phone. Check the sender, recipient and active recipient token before enabling delivery. The named volume preserves the conversation and the operational database when the container is recreated.

```bash
export ALERTS_ENABLED=true
docker compose up -d watchdog
printf '%s\n' '{"status":"down"}' > fixture/ready
```

Wait for two failed samples, allowing several minute ticks, and look for the Orders API outage in WhiteNoise. Restore the service and wait for two healthy samples.

```bash
printf '%s\n' '{"status":"ready"}' > fixture/ready
orders_request "$WATCHDOG_URL/v1/diagnostics/monitors"
orders_request "$WATCHDOG_URL/v1/status/transports"
```

The recovery should arrive in the same conversation with the same incident ID. Native diagnostics show the latest stored delivery for each transport. Native push publication can be `unobservable`. Record what appeared on the phone separately. [Phone acceptance](../../docs/acceptance.md)

## Point it at your service

Copy the catalog, change the project and monitor IDs, and point the URL binding at your real HTTPS readiness endpoint. Match its path and JSON fields in the monitor’s HTTP contract. The Compose example enables the private network profile to reach the fixture. Use `PRIVATE_NETWORK_PROFILE=false` for public endpoints. Replace the sample sender, recipient map and bindings with your own.

To enable the job monitor, add `ENABLE_ORDERS_WORKER=true` and `HEARTBEAT_KEYS` with an entry for `orders-worker` to the watchdog environment. Send a signed heartbeat from each successful job-loop observation. [Heartbeat integration](../../docs/integrations.md#signed-heartbeat)

Run `docker compose down` when finished. Retain the named volume if you plan to use the conversation again. For Cloudflare, use the same catalog as the `WATCHDOG_CATALOG` Worker variable and follow the [Cloudflare installation](../../docs/deployment.md#cloudflare-install).
