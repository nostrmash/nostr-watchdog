# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

`main` includes `784aea145902d712799b77aeff6342f653347c4f` (pull request 61). Production is `9ee0b085e1bd8ba0d10ebede5d580677660dfe22`, uploaded by deploy run `48751854743` at 11:20 Europe/Riga. Version ID `6ff122a8-833d-4d56-bb03-762fb516b578`. The first post-upload check failed and the second passed. That live revision declares `0016_catalog_revision` and does not contain its SQL. The migration is not applied. This branch stops a deploy from passing when health, checks, or monitor evidence was not actually read. Do not re-run `48513099793`, `48492702064`, `48665547934`, `48732303460`, `48739988646`, `48747313072`, or `48751854743`. Do not recreate Workers Builds. Do not dispatch Deploy production by hand.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | deployed | `.github/workflows/deploy-production.yml` | Deploy run `48751854743` printed `uploaded 9ee0b08` at 11:20 Europe/Riga. The first check failed and the second passed. | Do not re-run `48751854743`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | compatibility revision is live | `schema/forward-compatible.txt` on `9ee0b08` | Deploy `48751854743` verified that revision. The SQL file is still absent and the ledger does not contain `0016_catalog_revision`. | The next schema change may add the SQL. The deploy path applies it only because the live revision already lists the id. |
| 3.4 Verification evidence | in progress | `scripts/verify-production.sh`, `scripts/production_evidence.py` | `production-evidence.test.sh` and `verify-production.test.sh` | A bare HTTP 403, a missing checks row, a pre-upload success, a stale repeat-SHA success, and an unread monitor query no longer pass. A real Cloudflare challenge still does. The live deploy still uses the previous verifier. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.1 Release qualification | merged | `scripts/qualify-commit.py` on `784aea14` | Pull request 61. `scripts/qualify-commit.test.sh` passed locally and CI on `99ee5af` was green. | v0.4.0 is not tagged. v0.3.0 names stay. Do not create a git tag. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. An in-flight check is not stored when that monitor was removed or its target, interval, or thresholds changed. History for a monitor id stays after an edit and after removal. | `crates/watchdog-engine/tests/catalog_history.rs` | `history_for_a_monitor_id_survives_a_catalog_edit_and_removal` | No dashboard edit. A hosted customer URL is not accepted. History rows do not yet store the catalog revision. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| 4.1 Obsolete probe fence | not started | `crates/watchdog-engine/src/cycle.rs` | `catalog_still_matches` reads the process-local catalog | The database commit must reject an obsolete probe in the same transaction as the writes. |
| 8.2 Guided onboarding | not started | | | The nine-step operator path is not implemented. |
| 8.3 Dashboard | partial | existing pages | | No catalog editor, and archived history is not shown after a monitor is removed. |
| 9.1 Nostr relay monitor | not started | | | Read-only relay checks are not implemented. |
| 9.2 Blossom integrity | not started | | | Digest checks are not implemented. |
| 10 Hosted beta | not started | | | No separate customer Worker. Invitations stay with the owner. |
| 11 Commercial hosting | intentionally deferred | | | Billing waits for real beta evidence. |
| Force-push protection on `main` | owner acceptance pending | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
