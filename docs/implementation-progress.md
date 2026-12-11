# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

Production is `4f5befd298a7630ae7472e1773e6d2c6e226c91a`, uploaded by deploy run `48782023488` at 14:32 Europe/Riga on 11 Dec 2026, Version ID `e8b92061-e949-4e88-ba53-9973eb7fb8ae`. The first two post-upload checks failed because there was no checks scheduler success after the upload. The third passed at 14:33 Europe/Riga. Operational warnings remained for `sfs-alby-hub` coverage partial and `sfs-btcpay` coverage unavailable. That live revision declares `0016_catalog_revision` and does not contain its SQL. The migration is not applied. `main` is `e5d65f853941922f005a48437925854519142a0c` (pull request 63). That commit adds the SQL and the catalog fence and is not confirmed uploaded. v0.4.0 is not tagged. Do not create a git tag. Do not apply `0016` by hand. Do not re-run `48513099793`, `48492702064`, `48665547934`, `48732303460`, `48739988646`, `48747313072`, `48751854743`, `48777995133`, or `48782023488`. Do not recreate Workers Builds. Do not dispatch Deploy production by hand.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | deployed | `.github/workflows/deploy-production.yml` | Deploy run `48782023488` printed `uploaded 4f5befd` at 14:32 Europe/Riga. The first two checks failed and the third passed. `e5d65f8` is on main and is not confirmed uploaded. | Do not re-run `48782023488`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | SQL on main, not applied | `migrations/0016_catalog_revision.sql` on `e5d65f8` | Live `4f5befd` lists `0016_catalog_revision` and does not contain the file. | The gated deploy of `e5d65f8` applies it. Do not apply it by hand. |
| 3.4 Verification evidence | live | `4f5befd298a7630ae7472e1773e6d2c6e226c91a` | Deploy `48782023488` rejected two reads with no post-upload scheduler success, then passed. | Vendor coverage warnings are operational, not a failed deploy. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged. Production still reports stale feeds | `updates.rs` | Deploy `48782023488` warned `sfs-alby-hub` coverage partial and `sfs-btcpay` coverage unavailable | Explain the stale Alby Hub and BTCPay feeds without changing production alert settings. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.1 Release qualification | merged | `784aea145902d712799b77aeff6342f653347c4f` | `scripts/qualify-commit.test.sh` | v0.4.0 is not tagged. v0.3.0 names stay. Do not create a git tag. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. History and uptime routes return retained rows after the monitor id leaves the catalog. A name that was never stored is still `unknown_monitor`. | `crates/watchdog-engine/tests/catalog_history.rs` | `history_for_a_monitor_id_survives_a_catalog_edit_and_removal` | No dashboard edit. A hosted customer URL is not accepted. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| 4.1 Obsolete probe fence | merged, not confirmed uploaded | `e5d65f853941922f005a48437925854519142a0c` | A check commit matches the catalog generation and revision inside the monitor write. A miss changes zero rows. New rows store `catalog_revision`. | A Worker/D1 test with two publishers and a delayed probe is not in that change. |
| 8.2 Guided onboarding | not started | | | The nine-step operator path is not implemented. |
| 8.3 Dashboard | partial | existing pages | | No catalog editor. The page lists the current catalog, so a removed id is not offered there. The history and uptime routes still return its retained rows. |
| 9.1 Nostr relay monitor | not started | | | Read-only relay checks are not implemented. |
| 9.2 Blossom integrity | not started | | | Digest checks are not implemented. |
| 10 Hosted beta | not started | | | No separate customer Worker. Invitations stay with the owner. |
| 11 Commercial hosting | intentionally deferred | | | Billing waits for real beta evidence. |
| Force-push protection on `main` | owner acceptance pending | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
