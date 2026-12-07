# Delivery states

The operational store keeps a sanitized projection of each alert. Native MDK and the Cloudflare Durable Object stay authoritative for the cryptographic operation. The names below are defined once in `watchdog_core::delivery` and used by both runtimes.

## Outbox row

`queued`, `relay_accepted`, `retrying`, `failed`.

`relay_accepted` means at least one relay accepted the prepared event. It does not mean a phone displayed a notification.

## Application message

`not_submitted`, `prepared`, `accepted_pending`, `relay_accepted`, `rejected`, `completion_unknown`.

Older names are accepted when a transport reports them and stored under the canonical name:

| Incoming                                    | Canonical        |
| ------------------------------------------- | ---------------- |
| `message_prepared`                          | `prepared`       |
| `message_accepted`, `accepted`, `published` | `relay_accepted` |
| `failed`                                    | `rejected`       |

## Push

`unknown`, `not_required`, `not_attempted`, `token_unavailable`, `prepared`, `pending`, `publication_attempted`, `relay_accepted`, `rejected`, `expired`, `unobservable`, `terminal_failure`.

| Incoming                 | Canonical           |
| ------------------------ | ------------------- |
| `push_token_unavailable` | `token_unavailable` |
| `push_trigger_prepared`  | `prepared`          |
| `push_trigger_accepted`  | `relay_accepted`    |
| `push_expired`           | `expired`           |
| `push_unobservable`      | `unobservable`      |

## Unknown names

A state name that is not listed here is not stored as `rejected`. The row keeps its previous state and the delivery error is `unknown_transport_state`.

The contract these names came from, including the reconciliation budgets as they were first specified, is kept in [internal/agent-c-integration.md](internal/agent-c-integration.md).
