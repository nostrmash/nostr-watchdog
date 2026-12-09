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

echo "verify production ok"
