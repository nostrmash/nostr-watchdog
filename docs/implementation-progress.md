# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` and production are `51228d91e0ce848676d14f4305e51417c45b13e2`. Deploy run `48513099793` applied `0015_catalog_revisions` and uploaded that SHA at 11:26 Europe/Riga. The job stayed red because the post-upload check stopped before health answered. At 13:12 Europe/Riga health and readiness were ok. This branch does not add a migration. The Worker still does not read stored catalog rows. Do not re-run `48513099793` or `48492702064`. Do not recreate Workers Builds.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Production message is `51228d9`. The upload succeeded and the following health window failed. | `.github/workflows/deploy-production.yml` | Deploy run `48513099793` applied `0015` and printed `uploaded 51228d9`. Workers Builds config returns 404. | Do not re-run that run. Do not recreate Workers Builds. Pull request 51 keeps the bundle tar and is not merged. |
| 3.3 Schema sequence | `0015_catalog_revisions` is required by the live binary and is applied | `migrations/0015_catalog_revisions.sql` | Remote D1 reported the migration successful. `/readyz` reported `schema: ok` at 13:12 Europe/Riga. | No next id is declared. Do not add SQL until a live revision lists it. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker does not read these rows yet. |
| 8.1 Dynamic catalog | Native startup and `SIGHUP` load the published revision ahead of the file, the environment, and the built-in catalog | `crates/watchdog-native/src/config.rs` | `preferred_catalog` test and `active_catalog_document` on the rolled-back revision | The Worker does not read the rows. No operator route. No dashboard edit. An invalid stored document stops startup and does not fall through to the file. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
