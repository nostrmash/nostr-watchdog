# Contributing

Work happens on a branch. Cloudflare Workers Builds deploys the Rust Worker and its Marmot Durable Object from `main`. Use `pnpm dev` to run the compiled Rust Worker locally and `pnpm test` for the Rust workspace and Node client/tool tests. The standalone TypeScript heartbeat signer is for applications that call the watchdog.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`sh scripts/check-all.sh` runs these and the other CI checks across all three workspaces in one pass.

The handlers and D1 adapter in `watchdog-worker` build only for `wasm32`. Lint them with `cargo clippy -p watchdog-worker --target wasm32-unknown-unknown -- -D warnings`. Put a Worker decision that needs neither D1 nor the Workers runtime in `crates/watchdog-worker/src/logic`, which also builds for the host, and test it there. The MDK probe is `probes/mdk-engine` and is not part of the workspace.

Do not add a homemade MLS, NIP-44, or push-token implementation. If MDK needs a change, keep it as a small patch against the pinned revision and describe it in `docs/mdk-compatibility.md`.

Keep Wrangler secrets, `.dev.vars`, `.setup-secrets.json`, and operational backups out of Git and logs.

The license is the Unlicense. Do not add a dependency whose license `deny.toml` rejects without explaining the exception.
