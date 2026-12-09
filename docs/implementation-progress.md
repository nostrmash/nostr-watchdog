# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` is `56ffa05bec35348b7b57062eac421e843565b2a5` (pull request 48, merged 20:23 Europe/Riga). CI for that commit passed. Deploy run `48379000107` reached the upload step at 20:59 Europe/Riga because `WATCHDOG_PRODUCTION_DEPLOY` was `true`, then stopped: `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` were empty, so no upload ran. Production is still Worker version `3ea8bae0-74cd-4b82-ba27-99b6327f9de3`, message `f7dd639`. Do not merge this branch until that live message is `56ffa05`. This branch adds `migrations/0015_catalog_revisions.sql`, and the deploy gate refuses a new migration the live revision has not declared.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Qualified `56ffa05` and tried to upload. The Cloudflare token and account id were empty in the production environment. | `.github/workflows/deploy-production.yml` | Deploy run `48379000107`, job `deploy`, step "Confirm main still contains this SHA". Production deployment is still `8d7a2428-e778-40c3-82f4-4a634403b70e`. | An administrator sets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` on the production environment, then re-runs that workflow. Do not recreate Workers Builds. Do not upload from this branch first. |
| 3.3 Schema sequence | This branch requires `0015_catalog_revisions` and includes its SQL | `migrations/0015_catalog_revisions.sql` | `schema_status` rejects a ledger that stops at `0014` | Merge only after production is serving `56ffa05`, which declared the id and does not apply it. |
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
