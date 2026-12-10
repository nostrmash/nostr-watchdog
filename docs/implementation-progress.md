# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` at the start of this branch is `f7dd63941db8a3442b61cebf3caa30bbb4fd918e`. Pull requests 43, 44, and 46 are merged. CI for that merge commit passed, including Gitleaks. Production Worker version `3ea8bae0-74cd-4b82-ba27-99b6327f9de3` was uploaded by Workers Builds at 18:29 Europe/Riga, before the last CI job finished. That Builds configuration was deleted at 19:20 Europe/Riga and a following read returned HTTP 404. The gated deploy run `48354290401` did not upload. The owner later set `WATCHDOG_PRODUCTION_DEPLOY`. This token still cannot read the variable (HTTP 403), so a merge to `main` may upload through the gate.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Live revision matches `f7dd639`. The gated uploader has not uploaded yet. | `.github/workflows/deploy-production.yml` | CI run `48348131275`. Deploy run `48354290401` refused the upload. Workers Builds config returns 404. Attempt 3 of run `48379000107` received both Cloudflare secrets and stopped because `wrangler deployments status --json` is one deployment object. Deploy run `48492702064` for `520713e` reached Wrangler and stopped because the bundle artifact dropped the `crates/` prefix. | The bundles are packed as one tar that keeps that prefix. Copying the stripped layout is not the upload path. The Node.js 20 action warning is separate and did not fail the job. Do not recreate Workers Builds. |
| 3.3 Schema sequence | `0015_catalog_revisions` is declared and not applied | `schema/forward-compatible.txt` | `startup_plan` accepts that id and does not require it | The following revision adds the SQL file and removes the id from the forward-compatible list. This branch does not add the file. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Policy tested, not stored | `crates/watchdog-core/src/catalog_book.rs` | `cargo test -p watchdog-core catalog_book` | Generate, rotate, revoke, and roll back in memory. The old secret is not usable and is absent from the export and the audit. No database table yet. No real `nsec` is minted. |
| 8.1 Dynamic catalog | Validator tested. Stored revisions are not active | `validate_catalog` | hosted rejection of `MARMOT_STORAGE_KEY`; self-hosted acceptance | Precedence is still file, environment, then built-in. A stored revision waits on migration `0015`. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |

Pull request 47 also edits this ledger and adds `docs/self-host-trial.md`. Merge that documentation with this branch rather than dropping either one.
