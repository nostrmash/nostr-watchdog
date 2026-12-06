#!/usr/bin/env bash
set -euo pipefail

watchdog_url=${WATCHDOG_URL:-https://nostr-watchdog.birwix.workers.dev}
case "$watchdog_url" in
    https://*) ;;
    *) printf 'WATCHDOG_URL must be an HTTPS origin.\n' >&2; exit 2 ;;
esac
watchdog_url=${watchdog_url%/}

read -r -s -p 'Watchdog operator token: ' watchdog_operator_token </dev/tty
printf '\n' >/dev/tty
trap 'unset watchdog_operator_token' EXIT

watchdog_get() {
    local route=$1
    shift
    if [ "$route" != /v1/status ]; then set -- --fail-with-body; fi
    printf 'Authorization: Bearer %s\n' "$watchdog_operator_token" |
        curl "$@" --silent --show-error --max-time 25 --header @- "$watchdog_url$route"
}

case "${1:-overview}" in
    overview)
        {
            watchdog_get /v1/status
            watchdog_get /v1/status/transports
            watchdog_get /v1/diagnostics/monitors
            watchdog_get /v1/outbox/failed
            for project in smartflowsocial nostrmash; do
                watchdog_get "/v1/diagnostics/marmot?project=$project"
            done
        } | jq -es 'select(.[0].contract == "watchdog-status-v1" and .[1].contract == "watchdog-transport-health-v1") | {
            status: .[0].status,
            delivery: .[0].delivery,
            scheduler: .[0].scheduler,
            transportHealth: .[1].projects,
            monitors: .[2].monitors,
            failed: .[3].alerts,
            projects: (.[4:] | map({
                projectId, pubkey, peer,
                conversation: (.authority | {
                    binding, conversationId, configuredConversationMode, activeConversationMode, migrationRequired,
                    pendingMigration, welcomeAccepted, recipientParticipationObserved, recipientTokenReady
                })
            }))
        }'
        ;;
    outbox|authority)
        alert_id=${2:-}
        if [[ ! "$alert_id" =~ ^alt_[a-zA-Z0-9_-]+$ ]]; then
            printf 'Supply an outbox ID in the form alt_…\n' >&2
            exit 2
        fi
        suffix=
        if [ "$1" = authority ]; then suffix=/authority; fi
        watchdog_get "/v1/outbox/$alert_id$suffix" | jq .
        ;;
    *)
        printf 'Usage: %s [overview | outbox <id> | authority <id>]\n' "$0" >&2
        exit 2
        ;;
esac
