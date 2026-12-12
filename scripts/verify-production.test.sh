#!/bin/sh
# Fixtures for deployment verification. Nothing here sends an alert.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

write_base() {
  dir=$1
  mkdir -p "$dir"
  printf '%s\n' "$2" >"$dir/expected_sha"
  printf '%s\n' "$3" >"$dir/deployment_sha"
  printf '%s\n' '{"live":true,"status":"ok"}' >"$dir/healthz.json"
  printf '%s\n' '{"ready":true,"database":"ok","schema":"ok","configuration":"ok","scheduler":"fresh","transports":{"marmot":"ready","telegram":"intentionally_disabled"}}' >"$dir/readyz.json"
  printf '%s\n' '{"scripts":[{"name":"watchdog","crons":["* * * * *"]}]}' >"$dir/schedules.json"
  printf '%s\n' '{"names":["DB","MARMOT_SENDER"]}' >"$dir/bindings.json"
  printf '%s\n' "{\"available\":true,\"databaseId\":\"db\",\"durableObject\":\"MARMOT_SENDER\",\"revision\":\"$2\",\"pendingAgeMs\":0,\"conversationReady\":true,\"recipientTokenReady\":true,\"storageIntegrity\":\"checked\",\"capacityWarning\":null}" >"$dir/authority.json"
  printf '%s\n' '{"successAfterUpload":true}' >"$dir/scheduler.json"
  printf '%s\n' '{"newDeployFaults":0}' >"$dir/dead_letters.json"
  printf '%s\n' 'challenge' >"$dir/canonical.txt"
  printf '%s\n' 'ok' >"$dir/workers_dev.txt"
  printf '%s\n' '{"monitors":[{"id":"remote","status":"down"}]}' >"$dir/baseline.json"
  printf '%s\n' '{"monitors":[{"id":"remote","status":"down","failureKind":"timeout"}],"vendorFeeds":[{"id":"alby","coverage":"unavailable"}]}' >"$dir/after.json"
}

write_base "$root/good" abc abc
out=$(sh scripts/verify-production.sh --fixture "$root/good")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "operational warning: remote was already down"
printf '%s\n' "$out" | grep -q "operational warning: alby coverage unavailable"
printf '%s\n' "$out" | grep -q "challenge"

write_base "$root/reason" abc abc
printf '%s\n' '{"monitors":[{"id":"remote","status":"down","failureKind":"timeout"}],"vendorFeeds":[{"id":"alby","coverage":"unavailable","reason":"feeds_unavailable"},{"id":"btcpay","coverage":"unavailable","reason":"not a token"}]}' >"$root/reason/after.json"
out=$(sh scripts/verify-production.sh --fixture "$root/reason")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "operational warning: alby coverage unavailable (feeds_unavailable)"
printf '%s\n' "$out" | grep -q "operational warning: btcpay coverage unavailable$"

write_base "$root/sha" abc def
if sh scripts/verify-production.sh --fixture "$root/sha" >/tmp/verify-sha.txt 2>&1; then
  echo "a wrong revision passed verification" >&2
  exit 1
fi
grep -q "correctness: fail" /tmp/verify-sha.txt

write_base "$root/db" abc abc
printf '%s\n' '{"ready":false,"database":"unavailable","schema":"ok","configuration":"ok"}' >"$root/db/readyz.json"
if sh scripts/verify-production.sh --fixture "$root/db" >/tmp/verify-db.txt 2>&1; then
  echo "a lost database passed verification" >&2
  exit 1
fi
grep -q "correctness: fail" /tmp/verify-db.txt

write_base "$root/regress" abc abc
printf '%s\n' '{"monitors":[{"id":"remote","status":"healthy"}]}' >"$root/regress/baseline.json"
printf '%s\n' '{"monitors":[{"id":"remote","status":"down","failureKind":"schema"}],"vendorFeeds":[]}' >"$root/regress/after.json"
if sh scripts/verify-production.sh --fixture "$root/regress" >/tmp/verify-regress.txt 2>&1; then
  echo "a schema regression passed verification" >&2
  exit 1
fi

# A remote outage that began after upload is a warning, not a failed deploy.
write_base "$root/remote" abc abc
printf '%s\n' '{"monitors":[{"id":"remote","status":"healthy"}]}' >"$root/remote/baseline.json"
printf '%s\n' '{"monitors":[{"id":"remote","status":"down","failureKind":"timeout"}],"vendorFeeds":[]}' >"$root/remote/after.json"
out=$(sh scripts/verify-production.sh --fixture "$root/remote")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "remote failure is not a rollback"

# Another Worker with its own cron does not reject Watchdog's deployment.
write_base "$root/others" abc abc
python3 - "$root/others/schedules.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
body["scripts"].append({"name": "unrelated", "crons": ["0 0 * * *"]})
json.dump(body, open(sys.argv[1], "w"))
PY
out=$(sh scripts/verify-production.sh --fixture "$root/others")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "operational warning: unrelated also has cron triggers"

write_base "$root/scheduler" abc abc
printf '%s\n' '{"successAfterUpload":false,"failedAfterUpload":true,"checks":{"available":true,"successAfterUpload":false,"failedAfterUpload":true}}' >"$root/scheduler/scheduler.json"
if sh scripts/verify-production.sh --fixture "$root/scheduler" >/tmp/verify-scheduler.txt 2>&1; then
  echo "a failed scheduler run passed verification" >&2
  exit 1
fi
grep -q "correctness: fail" /tmp/verify-scheduler.txt

write_base "$root/letters" abc abc
printf '%s\n' '{"available":true,"newDeployFaults":1}' >"$root/letters/dead_letters.json"
if sh scripts/verify-production.sh --fixture "$root/letters" >/tmp/verify-letters.txt 2>&1; then
  echo "a new deploy-fault dead letter passed verification" >&2
  exit 1
fi

write_base "$root/unknown" abc abc
printf '%s\n' '{"available":false}' >"$root/unknown/dead_letters.json"
if sh scripts/verify-production.sh --fixture "$root/unknown" >/tmp/verify-unknown.txt 2>&1; then
  echo "missing dead-letter evidence passed verification" >&2
  exit 1
fi

# A challenge on every hostname is not a successful HTTP verification, even
# when D1 and the checks row are readable.
write_base "$root/challenge" abc abc
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/challenge/healthz.json"
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/challenge/readyz.json"
printf '%s\n' 'challenge' >"$root/challenge/workers_dev.txt"
if sh scripts/verify-production.sh --fixture "$root/challenge" >/tmp/verify-challenge.txt 2>&1; then
  echo "an unread health document passed verification" >&2
  exit 1
fi
grep -q "health evidence is unavailable" /tmp/verify-challenge.txt

# The same unread pages do not excuse a checks run that never succeeded.
write_base "$root/challenge-scheduler" abc abc
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/challenge-scheduler/healthz.json"
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/challenge-scheduler/readyz.json"
printf '%s\n' 'challenge' >"$root/challenge-scheduler/workers_dev.txt"
printf '%s\n' '{"successAfterUpload":false}' >"$root/challenge-scheduler/scheduler.json"
if sh scripts/verify-production.sh --fixture "$root/challenge-scheduler" >/tmp/verify-challenge-scheduler.txt 2>&1; then
  echo "a challenge hid a missing scheduler success" >&2
  exit 1
fi
grep -q "no checks scheduler success" /tmp/verify-challenge-scheduler.txt

# Neither hostname returned a Worker document.
write_base "$root/down" abc abc
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/down/healthz.json"
printf '%s\n' '{"available":false,"observation":"challenge"}' >"$root/down/readyz.json"
printf '%s\n' 'fail' >"$root/down/workers_dev.txt"
if sh scripts/verify-production.sh --fixture "$root/down" >/tmp/verify-down.txt 2>&1; then
  echo "an unanswered workers.dev passed verification" >&2
  exit 1
fi
grep -q "health evidence is unavailable" /tmp/verify-down.txt

write_base "$root/gone" abc abc
printf '%s\n' '{"monitorsAvailable":false,"monitors":[],"vendorFeedsAvailable":true,"vendorFeeds":[]}' >"$root/gone/after.json"
printf '%s\n' '{"monitorsAvailable":true,"monitors":[{"id":"remote","status":"down"}]}' >"$root/gone/baseline.json"
if sh scripts/verify-production.sh --fixture "$root/gone" >/tmp/verify-gone.txt 2>&1; then
  echo "missing monitor evidence passed verification" >&2
  exit 1
fi
grep -q "monitor evidence is unavailable" /tmp/verify-gone.txt

write_base "$root/removed" abc abc
printf '%s\n' '{"monitorsAvailable":true,"monitors":[],"vendorFeedsAvailable":true,"vendorFeeds":[]}' >"$root/removed/after.json"
if sh scripts/verify-production.sh --fixture "$root/removed" >/tmp/verify-removed.txt 2>&1; then
  echo "a disappeared monitor passed verification" >&2
  exit 1
fi
grep -q "monitors disappeared" /tmp/verify-removed.txt
printf '%s\n' '{"monitorsAvailable":true,"monitors":[],"vendorFeedsAvailable":true,"vendorFeeds":[],"catalogChange":"monitors-removed"}' >"$root/removed/after.json"
out=$(sh scripts/verify-production.sh --fixture "$root/removed")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "catalog removed remote"

# The public health document was read. workers.dev being unreachable is a warning.
write_base "$root/workers-warn" abc abc
printf '%s\n' 'fail' >"$root/workers-warn/workers_dev.txt"
out=$(sh scripts/verify-production.sh --fixture "$root/workers-warn")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "operational warning: workers.dev did not answer"

# An unread health document is still a failure when workers.dev claims it answered.
write_base "$root/unread" abc abc
printf '%s\n' '{"available":false}' >"$root/unread/healthz.json"
if sh scripts/verify-production.sh --fixture "$root/unread" >/tmp/verify-unread.txt 2>&1; then
  echo "unreadable health passed verification" >&2
  exit 1
fi
grep -q "healthz is not live" /tmp/verify-unread.txt

write_base "$root/no-authority" abc abc
rm "$root/no-authority/authority.json"
if sh scripts/verify-production.sh --fixture "$root/no-authority" >/tmp/verify-authority.txt 2>&1; then
  echo "missing authority evidence passed verification" >&2
  exit 1
fi
grep -q "authority evidence is unavailable" /tmp/verify-authority.txt

write_base "$root/denied" abc abc
printf '%s\n' '{"live":true,"status":"ok","observation":"fail","available":false}' >"$root/denied/healthz.json"
if sh scripts/verify-production.sh --fixture "$root/denied" >/tmp/verify-denied.txt 2>&1; then
  echo "a JSON error document passed verification" >&2
  exit 1
fi
grep -q "healthz is not live" /tmp/verify-denied.txt

echo "verify production ok"
