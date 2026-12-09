# Implementation progress

Status of the approved roadmap. Secret values and private payloads are not recorded here. Another session can resume from the latest row whose status is past "in progress".

Merged at 18:22 Europe/Riga on 9 December 2026. `main` is `f7dd63941db8a3442b61cebf3caa30bbb4fd918e`. That merge commit includes:

- https://github.com/nostrmash/watchdog/pull/43 at `5c1a2a023d2e2a3c55cd9bcf3604f2d72901e1b3`
- https://github.com/nostrmash/watchdog/pull/44 at `ec79d1832da52fec1fd3c6a0f9f831d1a69be6d4`
- https://github.com/nostrmash/watchdog/pull/46 at `6b5602fca51f89864c099f6da3c6068457f1dc77`

Each of those three heads passed all ten CI jobs and Gitleaks. CI for the merge commit `f7dd639` also passed, including Gitleaks. The last required job, `native-marmot`, finished at 18:51 Europe/Riga. Run `48348131275`.

Production is now version `3ea8bae0-74cd-4b82-ba27-99b6327f9de3`, deployment `8d7a2428-e778-40c3-82f4-4a634403b70e`, created at 18:29 Europe/Riga. Its message is `f7dd639`. That upload came from Workers Builds, before `native-marmot` and the image jobs had finished. The gated workflow run `48354290401` reached the deploy job at 18:59 Europe/Riga and printed `No upload` because `WATCHDOG_PRODUCTION_DEPLOY` was empty.

At 19:20 Europe/Riga the Workers Builds configuration for script tag `b32081285c004c779445b0f4546e1783` was deleted. A following read returned HTTP 404, code 12040. `https://watchdog.birwix.workers.dev/healthz` returned 200 and `/readyz` reported `ready: true`, schema ok, and a fresh checks scheduler with no error. D1 `d1_migrations` is still ids 1–14. The hourly updates job recorded `vendor_checks_failed`: Alby Hub advisories are cached and stale, and BTCPay releases and advisories are cached and stale. The public custom domain answers with a Cloudflare challenge from this machine, so the workers.dev responses are the live evidence.

| Roadmap | Status | Where | Evidence | Remaining |
| --- | --- | --- | --- | --- |
| 3.1 CI-gated deploy | Live revision matches the qualified SHA. The gated uploader has not uploaded yet. | `main` `f7dd639` | CI run `48348131275` and Gitleaks run `48348131265` succeeded. Deploy run `48354290401` refused the upload. Workers Builds config now 404s. | Creating the repository variable returned HTTP 403, "Resource not accessible by integration". An administrator sets `WATCHDOG_PRODUCTION_DEPLOY` to `true` when the next green `main` commit should upload. Do not recreate the Workers Builds configuration. |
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
