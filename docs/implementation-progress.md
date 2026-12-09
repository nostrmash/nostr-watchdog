# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Implemented, locally qualified | `cursor/phase5-reliability-72b2` | `scripts/deploy-gate.test.sh` | Not on `main`. `WATCHDOG_PRODUCTION_DEPLOY` is unset. Workers Builds was not confirmed absent (builds list API returned 404). |
| 3.3 Schema sequence | Implemented, locally qualified | same branch | `scripts/migration-set.sh` covered by `scripts/deploy-gate.test.sh`; native unknown-id test | No production migration is pending. Unexpected pending ids fail closed. |
| 3.4 Live verification | Implemented, locally qualified | `scripts/production_evidence.py`, `scripts/verify-production.sh` | `scripts/production-evidence.test.sh`, `scripts/verify-production.test.sh` | Runs only after the workflow is on `main` and the upload variable is set. |
| 3.5 Telegram states | Implemented, locally qualified | readiness and `http_api` | readiness unit tests; clippy | No production test send. Per-project evidence does not cross isolates. |
| 3.6 Vendor coverage | Implemented, not deployed | `updates.rs` | engine test for a rejected token and an oversized page | Production still on `2b320fe`, so Alby Hub and BTCPay stay stale until a qualified deploy. |
| 3.7 Dead-man | Implemented, production unset | `cycle.rs`, `docs/configuration.md` | engine compiles; freshness rule is in the cycle | No external account. Do not buy one. |
| 3.8 Location quorum | Implemented | `locations.rs`, `tests/runtime/worker-scheduled.sh` | engine location tests. Workerd suite is the CI job that was failing on the old expectation | CI must show the workerd job green. |
| 3.9 Dead-letter export | Implemented earlier on this branch | export route | existing store tests | Do not replay historical Marmot rows. |
| 3.10 Physical WhiteNoise | Blocked | `docs/acceptance.md` | Relay acceptance is not phone delivery | Owner runs the iPhone script. |
| Docker image | Fix in this branch | `Dockerfile` copies `schema/` | CI image jobs are the proof. This machine has no Docker daemon | Both architectures must pass CI. |
| Phase 5 head | Pushed, CI pending | `5c1a2a023d2e2a3c55cd9bcf3604f2d72901e1b3` on `cursor/phase5-reliability-72b2` | local shell tests and clippy | PR https://github.com/nostrmash/watchdog/pull/43. Do not merge until image, image-arm64, workerd, and Gitleaks are green on this SHA. |
| 6.2 Multi-arch release | Implemented, not tagged | `cursor/phase6-release-images-72b2` | workflow review only; a tag has not been pushed | Stacked on PR 43. v0.4.0 waits until the deploy gate is on green `main`. |
| 8.4 Acknowledgement links | Locally qualified | `cursor/phase8-ack-links-72b2` | `cargo test -p watchdog-engine --test ack_link`; core `ack_link` tests; clippy including wasm worker | GET does not ack. One incident, one POST, replay and a closed incident do not ack. Not deployed. Links stay off until `ACK_LINK_BASE` and `ACK_LINK_SECRET` are set. |

Production at the last read was still `2b320fe`. This ledger is not a claim that production has moved.
