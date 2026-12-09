# Self-hosted trial

This is for someone who already has the repository or the published v0.3.0 image and wants to run Watchdog on their own machine. It does not create an account, and it does not send anything to NostrMash.

v0.4.0 is not published. The current published image is Linux amd64 only:

`ghcr.io/nostrmash/nostr-watchdog:0.3.0`

The archive for that release keeps the name `nostr-watchdog-linux-amd64.tar.gz`. A later release, once tagged from a CI-qualified commit on `main`, will be `ghcr.io/nostrmash/watchdog` with linux/amd64 and linux/arm64 in one manifest.

## Install

Follow one of these, and stop before enabling alerts:

1. The Orders example, for a local readiness check with alerts disabled: [examples/orders/README.md](../examples/orders/README.md).
2. A native build: [docs/deployment.md](deployment.md#native-process). The binary name stays `nostr-watchdog`.
3. A container from source, on the architecture of the host: [docs/deployment.md](deployment.md#docker).
4. A new Cloudflare account of your own: [docs/deployment.md](deployment.md#cloudflare-install). Do not point it at the NostrMash production Worker or database.

Set `WATCHDOG_ENABLED=false` and `ALERTS_ENABLED=false` until `/healthz` answers and `/readyz` reports storage. `OPERATOR_TOKEN` must be set before operator routes answer. A missing token is `503 not_configured`.

Leave `DEADMAN_URL`, Telegram, and acknowledgement links unset unless you already have those credentials. Marmot needs a dedicated sender key generated for Watchdog, not a personal Nostr private key, plus the recipient's public key. The conversation steps are in [docs/deployment.md](deployment.md#marmot-conversation-modes).

Keep `/data/watchdog.sqlite` and `/data/marmot` on the same volume when you replace a container. Do not restore an old Marmot snapshot over a newer one.

## What to write down

If you try it, these notes are the useful ones. Send them only if you already have a way to reach the maintainer. This repository does not collect them.

- The install path you used: native, container, or your own Cloudflare account.
- The first command or page that was unclear.
- Whether `/healthz` and `/readyz` succeeded, and the error name if they did not. Do not include tokens, sender keys, or chat contents.
- Which check you wanted that the catalog does not have.
- Whether you would rather keep running it yourself.

Do not include secret values. Relay acceptance in the diagnostics is not the same as the message appearing in WhiteNoise on a phone.
