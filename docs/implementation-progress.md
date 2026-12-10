# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` is `520713e6e3da223f0affa421281620a337113001`. It declares `0015_catalog_revisions` and does not apply it. Production is still Worker version `3ea8bae0-74cd-4b82-ba27-99b6327f9de3`, message `f7dd639`, which has not declared that id. This branch adds `migrations/0015_catalog_revisions.sql` and removes the id from `schema/forward-compatible.txt`. Do not merge it until the live message is a revision that declares `0015` and does not include this SQL. Deploy run `48379000107` received the Cloudflare secrets and stopped because `wrangler deployments status --json` is one object. That reader is on `main`.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Live revision matches `f7dd639`. The gated uploader has not uploaded yet. | `.github/workflows/deploy-production.yml` | CI run `48348131275`. Deploy run `48354290401` refused the upload. Workers Builds config returns 404. Attempt 3 of run `48379000107` received both Cloudflare secrets and stopped because `wrangler deployments status --json` is one deployment object. | The reader is on `main`. Do not merge this SQL until production is serving that declaration. Do not recreate Workers Builds. |
| 3.3 Schema sequence | This branch requires `0015_catalog_revisions` and includes its SQL | `migrations/0015_catalog_revisions.sql` | `schema_status` rejects a ledger that stops at `0014` | Merge only after production is serving a revision that lists `0015` in `schema/forward-compatible.txt` and does not contain the SQL file. `520713e` is that revision and is not live yet. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker does not read these rows yet. |
| 8.1 Dynamic catalog | Revisions persist. The running catalog is still the file, the environment, or the built-in one | `catalog_revisions` | the same test reloads the rolled-back document and does not find the secret in the tables | Precedence does not consult the stored revision yet. No dashboard edit. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |

Pull request 47 also edits this ledger and adds `docs/self-host-trial.md`. Merge that documentation with this branch rather than dropping either one.
