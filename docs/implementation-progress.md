# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

Production is `9ee0b085e1bd8ba0d10ebede5d580677660dfe22`, uploaded by deploy run `48751854743` at 11:20 Europe/Riga on 11 Dec 2026, Version ID `6ff122a8-833d-4d56-bb03-762fb516b578`. The first post-upload check failed and the second passed. That revision declared `0016_catalog_revision` and did not contain its SQL. The migration is not applied. `main` before this change is `784aea145902d712799b77aeff6342f653347c4f` (pull request 61). v0.4.0 is not tagged. Do not create a git tag. Do not re-run `48513099793`, `48492702064`, `48665547934`, `48732303460`, `48739988646`, `48747313072`, or `48751854743`. Do not recreate Workers Builds. Do not dispatch Deploy production by hand. Do not apply `0016` by hand.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | deployed | `.github/workflows/deploy-production.yml` | Deploy run `48751854743` printed `uploaded 9ee0b08` at 11:20 Europe/Riga. The first check failed and the second passed. `784aea14` is on main and is not uploaded. | Do not re-run `48751854743`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | SQL in this change, not applied | `migrations/0016_catalog_revision.sql` | Live `9ee0b08` lists `0016_catalog_revision` and does not contain the file. This change adds the file and removes the id from `schema/forward-compatible.txt`. | The gated deploy applies it. Do not apply it by hand. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | live `vendor_checks` rows at 19:20 Europe/Riga | Alby Hub advisories and BTCPay releases and advisories were cached and stale. The updates job recorded `vendor_checks_failed`. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.1 Release qualification | merged | `784aea145902d712799b77aeff6342f653347c4f` | `scripts/qualify-commit.test.sh` | v0.4.0 is not tagged. v0.3.0 names stay. Do not create a git tag. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. History for a monitor id stays after an edit and after removal. | `crates/watchdog-engine/tests/catalog_history.rs` | `history_for_a_monitor_id_survives_a_catalog_edit_and_removal` | No dashboard edit. A hosted customer URL is not accepted. History routes still answer `unknown_monitor` after removal. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| 3.4 Verification evidence | implemented, gaps remain | `scripts/verify-production.sh`, `scripts/production_evidence.py` | Existing fixtures still accept a bare HTTP 403 as a challenge and a zero deploy threshold as scheduler success. | Missing checks, a stale same-SHA success, a pre-upload success, a missing monitor read, and application JSON 403 must not pass. |
| 4.1 Obsolete probe fence | in this change | `COMMIT_STATE` and `cycle.rs` | A check commit matches the catalog generation and revision inside the monitor write. A miss changes zero rows, so history, incidents, and the outbox stay unchanged. New rows store `catalog_revision`. A process-local reload is discarded by catalog epoch and a full monitor compare. | A Worker/D1 test with two publishers and a delayed probe is not in this change. |
| 8.2 Guided onboarding | not started | | | The nine-step operator path is not implemented. |
| 8.3 Dashboard | partial | existing pages | | No catalog editor, and archived history is not shown after a monitor is removed. |
| 9.1 Nostr relay monitor | not started | | | Read-only relay checks are not implemented. |
| 9.2 Blossom integrity | not started | | | Digest checks are not implemented. |
| 10 Hosted beta | not started | | | No separate customer Worker. Invitations stay with the owner. |
| 11 Commercial hosting | intentionally deferred | | | Billing waits for real beta evidence. |
| Force-push protection on `main` | owner acceptance pending | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
