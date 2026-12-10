# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` is `34f4f1fc53204041eb6f91a461d2857750b6ec81`. Production is `bb6aa460640980b0dcc8f3a00c6f8289cc7de146`, uploaded by deploy run `48613483329` at 20:21 Europe/Riga. CI on `5035fc2` succeeded after its deploy had already skipped, and `34f4f1f` is now the commit waiting for CI. This branch adds the native publish and rollback routes and no migration. Do not re-run `48513099793` or `48492702064`. Do not recreate Workers Builds.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Production message is `bb6aa46`. The upload and the following check both succeeded. | `.github/workflows/deploy-production.yml` | Deploy run `48613483329` printed `uploaded bb6aa46`. The first check failed and the second passed. | Do not re-run `48513099793`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | `0015_catalog_revisions` is required by the live binary and is applied | `migrations/0015_catalog_revisions.sql` | Remote D1 reported the migration successful. `/readyz` reported `schema: ok` at 13:12 Europe/Riga. | No next id is declared. Do not add SQL until a live revision lists it. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native startup, `SIGHUP`, and `POST /v1/catalog` load a published revision ahead of the file. The Worker loads it from D1. | `crates/watchdog-native/src/routes.rs`, `crates/watchdog-store/src/sqlite/catalog.rs` | route test publishes, conflicts, edits, and rolls back; sealed credentials stay sealed | The Worker has no publish route. No dashboard edit. A hosted customer URL is not accepted. An invalid document does not become active. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
