# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

Merged at 18:22 Europe/Riga on 9 December 2026. `main` is `f7dd63941db8a3442b61cebf3caa30bbb4fd918e`. That merge commit includes:

- https://github.com/nostrmash/watchdog/pull/43 at `5c1a2a023d2e2a3c55cd9bcf3604f2d72901e1b3`
- https://github.com/nostrmash/watchdog/pull/44 at `ec79d1832da52fec1fd3c6a0f9f831d1a69be6d4`
- https://github.com/nostrmash/watchdog/pull/46 at `6b5602fca51f89864c099f6da3c6068457f1dc77`

Each of those three heads passed all ten CI jobs and Gitleaks. CI for the merge commit `f7dd639` itself had not finished when this row was written. Production was still `2b320fe`. This ledger is not a claim that production has moved.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Merged, not activated | `main` `f7dd639`, `.github/workflows/deploy-production.yml` | CI runs `48326736313`, `48327128156`, `48329939695` plus their Gitleaks runs, all success on the three heads | `WATCHDOG_PRODUCTION_DEPLOY` is unset. Workers Builds was not confirmed absent (builds list API returned 404). Do not set the variable until CI for `f7dd639` is green and the old uploader is disabled in the same change. |
| 3.3 Schema sequence | Merged | `scripts/migration-set.sh`, `schema/forward-compatible.txt` | `scripts/deploy-gate.test.sh`; native unknown-id test | No production migration is pending. Unexpected pending ids fail closed. |
| 3.4 Live verification | Merged, not run against production | `scripts/production_evidence.py` | `scripts/production-evidence.test.sh` | The live collector runs only when an upload is enabled. |
| 3.5 Telegram states | Merged, not deployed | readiness and `http_api` | readiness unit tests | No production test send. |
| 3.6 Vendor coverage | Merged, not deployed | `updates.rs` | engine test for a rejected token and an oversized page | Production coverage stays stale until a qualified deploy. |
| 3.7 Dead-man | Merged, production unset | `cycle.rs`, `docs/configuration.md` | freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Merged | `locations.rs`, `tests/runtime/worker-scheduled.sh` | workerd job success on `5c1a2a0` | `PROBE_LOCATIONS` stays unset in production until this code is the live revision. |
| 3.9 Dead-letter export | Merged | export route | existing store tests | Do not replay historical Marmot rows. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| Docker image | CI qualified on the three heads | `Dockerfile` copies `schema/` | image and image-arm64 success | Not a published release image. |
| 6.2 Multi-arch release | Merged, not tagged | `.github/workflows/release.yml` | workflow is on `main`; no tag has been pushed | v0.4.0 waits until CI for `f7dd639` is green. v0.3.0 names stay. |
| 8.4 Acknowledgement links | Merged, not enabled | `crates/watchdog-core/src/ack_link.rs` | `cargo test -p watchdog-engine --test ack_link` and CI on `6b5602f` | Production links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. Do not paste the secret in chat. |
| Force-push protection on `main` | Blocked | GitHub branch protection | `GET /branches/main/protection` returned HTTP 403, "Resource not accessible by integration" | An administrator must block force-pushes. This token cannot read or change that setting. |

Next independent work after CI for `f7dd639` is green: activate the deploy gate only if the old uploader can be disabled, then continue credential storage and the dynamic catalog. Do not tag v0.4.0 before that CI result.
