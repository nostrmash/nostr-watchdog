# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` includes the post-upload check and the bundle tar (`bb6aa46`). Production is still `51228d91e0ce848676d14f4305e51417c45b13e2` until the gated deploys of those commits finish. This branch does not add a migration. The Worker loads a published catalog revision from D1 ahead of `WATCHDOG_CATALOG`. There is no operator route. Do not re-run `48513099793` or `48492702064`. Do not recreate Workers Builds.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Production message is `51228d9`. Pull requests 54 and 51 are on `main`. Their deploys follow CI. | `.github/workflows/deploy-production.yml` | Deploy run `48513099793` applied `0015` and printed `uploaded 51228d9`. Health was live at 13:12 Europe/Riga. | Do not re-run that run. Do not recreate Workers Builds. |
| 3.3 Schema sequence | `0015_catalog_revisions` is required by the live binary and is applied | `migrations/0015_catalog_revisions.sql` | Remote D1 reported the migration successful. `/readyz` reported `schema: ok` at 13:12 Europe/Riga. | No next id is declared. Do not add SQL until a live revision lists it. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker does not read these rows yet. |
| 8.1 Dynamic catalog | The Worker installs the published revision ahead of `WATCHDOG_CATALOG` and the built-in catalog. An invalid document does not replace the last good one and does not fall through. | `crates/watchdog-worker/src/logic/catalog.rs` | `preferred_catalog` tests | Native precedence is still pull request 53. No operator route. No dashboard edit. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
