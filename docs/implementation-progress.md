# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` is `afb65db5abed2b3b90b42df494c11287c00acf64`. Production is `34f4f1fc53204041eb6f91a461d2857750b6ec81`. Deploy run `48657350082` uploaded that SHA at 00:05 Europe/Riga. The first post-upload check failed and the second passed. This branch adds the Worker publish and rollback routes and no migration. Do not re-run `48513099793` or `48492702064`. Do not recreate Workers Builds.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Production message is `34f4f1f`. The upload and the following check both succeeded. | `.github/workflows/deploy-production.yml` | Deploy run `48657350082` printed `uploaded 34f4f1f`. The first check failed and the second passed. | Do not re-run `48513099793`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | `0015_catalog_revisions` is required by the live binary and is applied | `migrations/0015_catalog_revisions.sql` | Remote D1 reported the migration successful. `/readyz` reported `schema: ok` at 13:12 Europe/Riga. | No next id is declared. Do not add SQL until a live revision lists it. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. | `crates/watchdog-native/src/routes.rs`, `crates/watchdog-worker/src/runtime/catalog_route.rs` | native route test and `plan_self_hosted` | No dashboard edit. A hosted customer URL is not accepted. An invalid document does not become active. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
