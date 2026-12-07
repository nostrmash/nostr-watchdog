# Marmot and WhiteNoise push

Marmot is the watchdog’s primary alert transport and supports lock-screen delivery in WhiteNoise. On December 2, 2026, the owner confirmed locked-screen notifications from the production SmartFlowSocial and NostrMash direct-conversation tests. The outbox records relay and trigger acknowledgements separately from phone observations.

## What the protocol requires

The adopted note is [features/push-notifications.md](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md) in `marmot-protocol/marmot`. The pinned MDK `marmot-app` code is the interoperability reference.

From that MDK tree at the pinned revision, the push path uses:

- Gossip kinds 447, 448, and 449.
- Owner proof kind 451. Kind 450 is legacy.
- Rumor kind 446.
- Server inbox kind 10050.
- Version string `marmot-push-v1`.
- Encrypted token records of 1084 bytes over a 1024-byte plaintext.
- HKDF salt `marmot-push-token-v1` and info `marmot-push-token-encryption`, as implemented in that file.

The native helper calls `MarmotAppRuntime::submit_text` with the alert ID as the client token. The pinned runtime accepts the application message independently of push and gives the helper no alert-specific push acknowledgement. The helper reports `token_unavailable` or `unobservable` as appropriate.

The Cloudflare Marmot Worker processes signed recipient gossip, checks the active group, leaf and full capability identity, and generates kind-446 notification rumors. It publishes each gift wrap, records the relay acknowledgement for its exact event ID, and retries unresolved targets independently. Telegram fallback uses an independent outbox row. Both operational stores keep sanitized evidence.

The sender reads MDK's authenticated canonical device roster to check existing
wake capabilities after an epoch changes. An eligible device can keep its
capability through key updates that preserve its leaf. If MDK reports that a
device leaf left or was replaced, the authority retires the stored capability.
It requires a newer owner-signed announcement from the current device before
using that slot again. Signed token revocations remain enforced independently.

## Identity

Each project keeps its own sender. SmartFlowSocial uses `SFS_BOT_NSEC`. NostrMash uses `NOSTRMASH_BOT_NSEC`. The operator's personal key is not a sender. Development must use separate test keys and a test WhiteNoise account. Do not point staging at the production recipient.

## Ordering

Before `submit_text`, the helper records the account, group, and payload hash. A later call with the same alert id reads `local_send_status` first. A stored `accepted_pending` result is not treated as final. `published` and `rejected` are the terminal dispositions. If MDK has no record after a submission was recorded, the helper reports `completion_unknown` and does not encrypt that alert again. None of these states means the phone displayed a notification.

Group creation uses the official runtime, which publishes the creator's key package when account import asks for it. Before a send, the helper reads `group_members` and rejects the send when any member is not the local account or the configured recipient. Extra devices of an allowed account share that account id and stay allowed. An unexpected account fails closed.

Welcome processing on native stays inside `marmot-app` catch-up. On Cloudflare the SQLite-backed sender restores its group and operation history from sealed state. An authorized retry keeps the original ciphertext and event identity. A revoked capability discovered during reconciliation is excluded before further publication.

Operator diagnostics require `OPERATOR_TOKEN` and expose readiness without exposing token bytes. The control fixture checked relay retrieval, independent decryption, notification gift-wrap structure, and restart. A recorded observation on the test phone is the physical gate. [Integration evidence](internal/integration.md) · [Acceptance procedure](acceptance.md)

## Direct and named conversations

Both conversation modes use the same authenticated kind-447 through kind-449 token gossip and kind-446 notification triggers carried by kind-1059 gift wrap. The authorized recipient remains one account per project, and tokens are scoped to active MLS leaves. A device contributes its own token while conversation classification counts distinct accounts. Token owner proofs, revocations and notification server inbox discovery still apply.

Cloudflare confirms each exact signed trigger event and reconciles failed targets independently across restart. When changing a conversation's mode, the existing route stays active until the operator commits the candidate. A relay acknowledgement records transport acceptance. The owner verifies actual delivery on the locked iPhone. The native transport continues to report push acknowledgement as `unobservable`. [Change an active conversation's mode](deployment.md#change-an-active-conversations-mode)
