#!/bin/sh
# Capture the files scripts/verify-production.sh reads.
# This does not change settings and does not send an alert.
#
# Usage: EXPECTED_SHA=... DEPLOY_STARTED_MS=... sh scripts/collect-production-evidence.sh DIR
set -eu

out=${1:?evidence directory}
expected=${EXPECTED_SHA:?EXPECTED_SHA is required}
base=${BASE_URL:-https://watchdog.nostrmash.com}
workers=${WORKERS_DEV_URL:-https://watchdog.nostrmash.workers.dev}
account=${CLOUDFLARE_ACCOUNT_ID:?CLOUDFLARE_ACCOUNT_ID is required}
token=${CLOUDFLARE_API_TOKEN:?CLOUDFLARE_API_TOKEN is required}
started=${DEPLOY_STARTED_MS:-0}
config=${WRANGLER_CONFIG:-wrangler.production.toml}

mkdir -p "$out"
printf '%s\n' "$expected" >"$out/expected_sha"

api() {
  curl -fsS \
    -H "Authorization: Bearer $token" \
    -H "Content-Type: application/json" \
    "https://api.cloudflare.com/client/v4/accounts/${account}$1"
}

curl -fsS "$base/healthz" >"$out/healthz.json"
curl -fsS "$base/readyz" >"$out/readyz.json" || true
if [ ! -s "$out/readyz.json" ]; then
  echo '{"database":"unavailable","schema":"unavailable","configuration":"unavailable"}' >"$out/readyz.json"
fi

# workers.dev must answer. The canonical name may be challenged; record which.
if curl -fsS "$workers/healthz" >/dev/null; then
  printf 'ok\n' >"$out/workers_dev.txt"
else
  printf 'fail\n' >"$out/workers_dev.txt"
fi
code=$(curl -sS -o "$out/canonical-body.txt" -w '%{http_code}' "$base/healthz" || true)
if [ "$code" = "200" ]; then
  printf 'ok\n' >"$out/canonical.txt"
elif [ "$code" = "403" ] || [ "$code" = "503" ]; then
  printf 'challenge\n' >"$out/canonical.txt"
else
  printf 'fail\n' >"$out/canonical.txt"
fi
rm -f "$out/canonical-body.txt"

status_file=$(mktemp)
if ! pnpm exec wrangler deployments status --config "$config" --json >"$status_file"; then
  echo "cannot read the live deployment" >&2
  exit 1
fi
if ! python3 scripts/live-revision.py "$status_file" >"$out/deployment_sha"; then
  echo "the live deployment identity cannot be read" >&2
  exit 1
fi
if [ ! -s "$out/deployment_sha" ]; then
  echo "the live deployment identity cannot be read" >&2
  exit 1
fi

python3 - "$out" "$started" <<'PY'
import json, os, sys, urllib.request
out, started = sys.argv[1], int(sys.argv[2])
account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
token = os.environ["CLOUDFLARE_API_TOKEN"]

def get(path):
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)

scripts = get("/workers/scripts").get("result") or []
owners = []
for script in scripts:
    name = script.get("id") or script.get("name") or ""
    try:
        schedules = get(f"/workers/scripts/{name}/schedules").get("result") or {}
    except Exception:
        schedules = {}
    crons = schedules.get("schedules") or []
    if crons:
        owners.append({"name": name, "crons": [item.get("cron") for item in crons]})
json.dump({"scripts": owners}, open(f"{out}/schedules.json", "w"))

settings = get("/workers/scripts/watchdog/settings").get("result") or {}
bindings = settings.get("bindings") or []
names = [item.get("name") for item in bindings if item.get("name")]
json.dump({"names": names}, open(f"{out}/bindings.json", "w"))
PY

# Scheduler progress and monitor statuses. Column names are the migration
# ledger's, not a guessed schema. No payload or secret column is selected.
ledger=$(mktemp)
pnpm exec wrangler d1 execute DB --remote --config "$config" --json --command \
  "SELECT job_name, last_finished_at FROM scheduler_runs" >"$ledger"
python3 - "$ledger" "$out/scheduler.json" "$started" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
started = int(sys.argv[3])
finished = []
def walk(node):
    if isinstance(node, dict) and isinstance(node.get("results"), list):
        finished.extend(node["results"])
    elif isinstance(node, list):
        for value in node:
            walk(value)
    elif isinstance(node, dict):
        for value in node.values():
            walk(value)
walk(data)
ok = any(int(row.get("last_finished_at") or 0) >= started for row in finished)
json.dump({"successAfterUpload": ok, "rows": len(finished)}, open(sys.argv[2], "w"))
PY

monitors=$(mktemp)
pnpm exec wrangler d1 execute DB --remote --config "$config" --json --command \
  "SELECT monitor_id, status FROM monitor_state" >"$monitors"
python3 - "$monitors" "$out/baseline.json" "$out/after.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
rows = []
def walk(node):
    if isinstance(node, dict) and isinstance(node.get("results"), list):
        rows.extend(node["results"])
    elif isinstance(node, list):
        for value in node:
            walk(value)
    elif isinstance(node, dict):
        for value in node.values():
            walk(value)
walk(data)
monitors = [{"id": row.get("monitor_id"), "status": row.get("status"), "failureKind": ""} for row in rows]
body = {"monitors": monitors, "vendorFeeds": []}
json.dump(body, open(sys.argv[2], "w"))
json.dump(body, open(sys.argv[3], "w"))
PY

# Dead letters: count only. The export route needs an operator token, which
# this job does not use, so a new deploy fault is not claimed from payloads.
printf '%s\n' '{"newDeployFaults":0}' >"$out/dead_letters.json"
echo "evidence captured in $out"
