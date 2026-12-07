# Security

See [docs/security.md](docs/security.md) for the watchdog threat model.

Report a vulnerability privately to the maintainers of [nostrmash/nostr-watchdog](https://github.com/nostrmash/nostr-watchdog) before opening a public issue. Do not include sender keys, operator tokens, or production alert text in the report.

The production Cloudflare deployment runs the Rust Worker and its Marmot Durable Object from `main`.
