# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

Production is `178dcc9c081ac08830a4e1af252034590266f938`, uploaded by deploy run `48834956201` at 19:26 Europe/Riga on 11 Dec 2026, Version ID `016687e2-00e5-41eb-bf0e-1688e2839eff`. The deploy printed `NONE` for pending migrations. `0016_catalog_revision` stays applied from deploy `48805903255`. The first post-upload check failed because there was no checks scheduler success after the upload. The second passed at 19:27 Europe/Riga. Operational warnings were `sfs-alby-hub` coverage unavailable (`rate_limited`) and `sfs-btcpay` coverage unavailable (`rate_limited`). `main` is that same commit (pull request 66). v0.4.0 is not tagged. Do not create a git tag. Do not re-run `48513099793`, `48492702064`, `48665547934`, `48732303460`, `48739988646`, `48747313072`, `48751854743`, `48777995133`, `48782023488`, `48800247787`, `48805903255`, `48812049722`, `48816683147`, `48829515716`, `48829521397`, `48834374532`, or `48834956201`. Deploys `48829515716`, `48829521397`, and `48834374532` qualified `178dcc9` and skipped the upload. Do not recreate Workers Builds. Do not dispatch Deploy production by hand.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | deployed | `.github/workflows/deploy-production.yml` | Deploy run `48834956201` printed `uploaded 178dcc9` at 19:26 Europe/Riga. The first check failed and the second passed. | Do not re-run `48834956201`. Do not recreate Workers Builds. |
| 3.3 Schema sequence | applied | `migrations/0016_catalog_revision.sql` | Deploy `48805903255` printed `APPLY 0016_catalog_revision` and marked the file applied before upload. | No further migration is declared. |
| 3.4 Verification evidence | live | `178dcc9c081ac08830a4e1af252034590266f938` | Deploy `48834956201` rejected one read with no post-upload scheduler success, then passed. | Vendor coverage warnings are operational, not a failed deploy. |
| 3.5 Telegram states | Merged, not exercised in production | readiness | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Explained. Both feeds are rate limited | `updates.rs` | Deploy `48834956201` warned `sfs-alby-hub` coverage unavailable (`rate_limited`) and `sfs-btcpay` coverage unavailable (`rate_limited`) | No cached GitHub body was available, so coverage stayed unavailable. A rate limit does not count as a hard vendor failure. Alert settings stay as they are. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset until an operator sets it. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| 6.1 Release qualification | merged | `784aea145902d712799b77aeff6342f653347c4f` | `scripts/qualify-commit.test.sh` | v0.4.0 is not tagged. v0.3.0 names stay. Do not create a git tag. |
| 8.0 Credential lifecycle | Stored on the native SQLite adapter, sealed with a caller-supplied key | `crates/watchdog-store/src/sqlite/catalog.rs` | catalog round-trip test: rotate, revoke, roll back, wrong key fails, a second writer conflicts | No operator route. No real `nsec` is minted. The Worker reads the published document and does not open the sealed credential rows. |
| 8.1 Dynamic catalog | Native and the Worker publish a self-hosted revision with `POST /v1/catalog` and roll it back with `POST /v1/catalog/rollback`. The stored revision wins over the file and the environment. History and uptime routes return retained rows after the monitor id leaves the catalog. A name that was never stored is still `unknown_monitor`. | `crates/watchdog-engine/tests/catalog_history.rs` | `history_for_a_monitor_id_survives_a_catalog_edit_and_removal` | No dashboard edit. A hosted customer URL is not accepted. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | engine `ack_link` test and CI on `6b5602f` | Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |
| 4.1 Obsolete probe fence | live | `178dcc9c081ac08830a4e1af252034590266f938` includes `e5d65f8` | Deploy `48834956201` uploaded that revision. A check commit matches the catalog generation and revision inside the monitor write. | A Worker/D1 test with two publishers and a delayed probe is not in that change. |
| 8.2 Guided onboarding | not started | | | The nine-step operator path is not implemented. |
| 8.3 Dashboard | partial | existing pages | | No catalog editor. The page lists the current catalog, so a removed id is not offered there. The history and uptime routes still return its retained rows. |
| 9.1 Nostr relay monitor | not started | | | Read-only relay checks are not implemented. |
| 9.2 Blossom integrity | not started | | | Digest checks are not implemented. |
| 10 Hosted beta | not started | | | No separate customer Worker. Invitations stay with the owner. |
| 11 Commercial hosting | intentionally deferred | | | Billing waits for real beta evidence. |
| Force-push protection on `main` | owner acceptance pending | GitHub branch protection | HTTP 403 reading branch protection | An administrator must block force-pushes. |
