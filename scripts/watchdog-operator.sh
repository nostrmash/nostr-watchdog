#!/usr/bin/env bash
set -euo pipefail

watchdog_url=${WATCHDOG_URL:-}
watchdog_url=${watchdog_url%/}
https_origin='^https://([[:alnum:]]([[:alnum:].-]*[[:alnum:]])?|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$'
loopback_origin='^http://(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?$'
if [[ ! "$watchdog_url" =~ $https_origin && ! "$watchdog_url" =~ $loopback_origin ]]; then
    printf 'Set WATCHDOG_URL to your HTTPS origin or an HTTP loopback origin.\n' >&2
    exit 2
fi
read -r -s -p "Operator token for $watchdog_url: " watchdog_operator_token </dev/tty
printf '\n' >/dev/tty
trap 'unset watchdog_operator_token' EXIT

watchdog_get() {
    local route=$1
    shift
    if [ "$route" != /v1/status ]; then set -- --fail-with-body; fi
    printf 'Authorization: Bearer %s\n' "$watchdog_operator_token" |
        curl --disable --globoff --no-location "$@" --silent --show-error --max-time 25 --header @- "$watchdog_url$route"
}

case "${1:-overview}" in
    overview)
        {
            status=$(watchdog_get /v1/status)
            printf '%s\n' "$status"
            watchdog_get /v1/status/transports
            watchdog_get /v1/diagnostics/monitors
            watchdog_get /v1/outbox/failed
            projects=$(jq -er 'select(.contract == "watchdog-status-v1") | .projects | map(@uri) | join(" ")' <<<"$status")
            for project in $projects; do
                watchdog_get "/v1/diagnostics/marmot?project=$project"
            done
        } | jq -es 'select(.[0].contract == "watchdog-status-v1" and (.[1].contract == "watchdog-transport-health-v1" or .[1].contract == "watchdog-transport-evidence-v1")) | {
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
