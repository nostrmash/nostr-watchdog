# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` and production are `71d127a64176fdede52f062588faab5ce9f02f9a`. Deploy run `48739988646` uploaded that SHA at 09:58 Europe/Riga. The first post-upload check failed and the second passed. Deploy run `48732303460` had uploaded `06ed641` at 09:04 Europe/Riga and was replaced by this one. This branch declares `0016_catalog_revision` and does not add its SQL. It also shows that check history for a monitor id stays after a catalog edit and after that monitor is removed. Do not re-run `48513099793`, `48492702064`, `48665547934`, `48732303460`, or `48739988646`. Do not recreate Workers Builds.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Production message is `71d127a`. The upload and the following check both succeeded. | `.github/workflows/deploy-production.yml` | Deploy run `48739988646` printed `uploaded 71d127a`. The first check failed and the second passed. | Do not re-run `48739988646`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | `0015_catalog_revisions` is required by the live binary and is applied. `0016_catalog_revision` is declared and is not applied. | `schema/forward-compatible.txt` | schema test accepts a ledger that already contains `0016_catalog_revision` | Do not add `migrations/0016_catalog_revision.sql` until a live revision lists that id. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main` | v0.4.0 is not tagged. v0.3.0 names stay. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. An in-flight check is not stored when that monitor was removed or its target, interval, or thresholds changed. History for a monitor id stays after an edit and after removal. | `crates/watchdog-engine/tests/catalog_history.rs` | `history_for_a_monitor_id_survives_a_catalog_edit_and_removal` | No dashboard edit. A hosted customer URL is not accepted. History rows do not yet store the catalog revision. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| Force-push protection on `main` | Blocked | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
