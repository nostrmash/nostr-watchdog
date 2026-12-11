#!/bin/sh
# Workerd integration suite. Isolated D1, isolated config, local fixture only.
# Production network policy is unchanged. A failing assertion exits non-zero.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
cd "$root"
if ! command -v worker-build >/dev/null 2>&1; then
  echo "worker-build is not installed. cargo install worker-build --locked" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "python3 and npx are required" >&2
  exit 1
fi

persist=$(mktemp -d)
slow="$persist/slow"
fixture_host=$(python3 - <<'PY'
import re, subprocess
text = ""
for cmd in (["ifconfig"], ["ip", "-4", "-o", "addr"]):
    try:
        text += subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except Exception:
        pass
addrs = re.findall(r"inet\s+(\d+\.\d+\.\d+\.\d+)", text)
def rank(ip):
    if ip.startswith("127."):
        return 9
    if ip.startswith("192.168.") or ip.startswith("172."):
        return 0
    if ip.startswith("10."):
        return 2
    return 1
usable = [ip for ip in addrs if not ip.startswith("127.")]
print(sorted(set(usable), key=rank)[0] if usable else "127.0.0.1")
PY
)
# Prints a process and everything it started. `npx` starts wrangler, which
# starts workerd; a signal to `npx` alone leaves both running.
process_tree() {
  echo "$1"
  for child in $(pgrep -P "$1" 2>/dev/null); do
    process_tree "$child"
  done
}
stop_tree() {
  tree=$(process_tree "$1")
  # shellcheck disable=SC2086
  kill $tree 2>/dev/null || true
  i=0
  while [ "$i" -lt 30 ]; do
    alive=0
    for pid in $tree; do
      if kill -0 "$pid" 2>/dev/null; then
        alive=1
      fi
    done
    if [ "$alive" = 0 ]; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.1
  done
  # shellcheck disable=SC2086
  kill -KILL $tree 2>/dev/null || true
}
cleanup() {
  if [ -f "${persist:-}/wrangler.log" ]; then
    cp "$persist/wrangler.log" /tmp/wd-last-wrangler.log 2>/dev/null || true
  fi
  if [ -n "${worker_pid:-}" ]; then
    stop_tree "$worker_pid"
    wait "$worker_pid" 2>/dev/null || true
  fi
  if [ -n "${fixture_pid:-}" ]; then
    kill "$fixture_pid" 2>/dev/null || true
    wait "$fixture_pid" 2>/dev/null || true
  fi
  if [ "${KEEP_RUNTIME_PERSIST:-}" = "1" ]; then
    echo "kept $persist" >/tmp/wd-persist-path
  else
    rm -rf "$persist"
  fi
}
trap cleanup EXIT
python3 - "$slow" "$persist/fixture.port" <<'PY' &
import json, sys, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
slow = sys.argv[1]
port_path = Path(sys.argv[2])
race = port_path.with_name("reminder-race")
hits = {"n": 0}
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] != "/healthcheck":
            self.send_response(404)
            self.end_headers()
            return
        hits["n"] += 1
        if open(slow).read().strip() == "1" if __import__("os").path.exists(slow) else False:
            time.sleep(5)
        if race.exists():
            race.with_suffix(".entered").touch()
            until = time.monotonic() + 5
            while race.exists() and time.monotonic() < until:
                time.sleep(0.01)
        if hits["n"] <= 2 or race.with_suffix(".entered").exists():
            body = b'{"status":"down"}'
            status = 500
        else:
            body = b'{"status":"ok"}'
            status = 200
        override = port_path.with_name("probe-status")
        if override.exists():
            status = int(override.read_text())
        # One request gets this status and the ones after it do not: a fault
        # that the first location to ask sees and the others do not.
        once = port_path.with_name("probe-once")
        try:
            status = int(once.read_text())
            once.unlink()
        except (FileNotFoundError, ValueError):
            pass
        # The first request in a tick may fail. Later requests are inconclusive
        # (rate limited), so the other locations must not count as failures.
        silent = port_path.with_name("probe-silent")
        if silent.exists():
            try:
                budget = int(silent.read_text().strip() or "0")
            except ValueError:
                budget = 0
            if budget > 0:
                silent.write_text("0")
            else:
                status = 429
                body = b"{}"
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length", "0")))
        if self.path == "/hook":
            record = {
                "body": raw.decode(),
                "timestamp": self.headers.get("x-watchdog-timestamp"),
                "signature": self.headers.get("x-watchdog-signature"),
            }
            with open(port_path.with_name("hook.jsonl"), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if self.path != "/telegram":
            self.send_response(404)
            self.end_headers()
            return
        message = json.loads(raw)
        body = json.dumps({"ok": message.get("chat_id") == "1" and bool(message.get("text"))}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        return
server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
with open(port_path, "w", encoding="utf-8") as handle:
    handle.write(str(server.server_address[1]))
    handle.write("\n")
server.serve_forever()
PY
fixture_pid=$!
i=0
while [ ! -s "$persist/fixture.port" ]; do
  i=$((i + 1))
  if [ "$i" -gt 50 ] || ! kill -0 "$fixture_pid" 2>/dev/null; then
    echo "fixture did not bind an ephemeral port" >&2
    exit 1
  fi
  sleep 0.1
done
fixture_port=$(tr -d '[:space:]' <"$persist/fixture.port")
config="$persist/wrangler.toml"
sed \
  -e "s#http://127.0.0.1:8765/healthcheck#http://${fixture_host}:${fixture_port}/healthcheck#" \
  -e "s#migrations_dir = \"migrations\"#migrations_dir = \"${root}/migrations\"#" \
  -e "s#main = \"crates/watchdog-worker/build/worker/shim.mjs\"#main = \"${root}/crates/watchdog-worker/build/worker/shim.mjs\"#" \
  wrangler.runtime-test.toml >"$config"
printf 'WATCHDOG_TEST_TELEGRAM_ENDPOINT = "http://127.0.0.1:%s/telegram"\n' "$fixture_port" >> "$config"
db=nostr-watchdog-runtime-test
echo "fixture http://${fixture_host}:${fixture_port}/healthcheck"

echo "building the worker bundle"
if ! worker-build --dev --no-opt --out-dir build crates/watchdog-worker; then
  # worker-build renames its staging directory into place. On this macOS
  # volume that rename can fail with EDEADLK after the bundle is written.
  staged="crates/watchdog-worker/build/.tmp/worker/shim.mjs"
  if [ ! -f "$staged" ]; then
    echo "worker bundle was not produced" >&2
    exit 1
  fi
  rm -rf crates/watchdog-worker/build/worker
  cp -R crates/watchdog-worker/build/.tmp/worker crates/watchdog-worker/build/worker
fi
test -f crates/watchdog-worker/build/worker/shim.mjs

echo "applying D1 migrations"
npx --yes wrangler@4.166.0 d1 migrations apply "$db" --local --persist-to "$persist" --config "$config"

# Starts the Worker with the current config and waits until it answers.
# The port is chosen here, after the build and the migrations, so that nothing
# else has minutes in which to take it.
start_worker() {
  worker_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
  npx --yes wrangler@4.166.0 dev --test-scheduled --config "$config" --port "$worker_port" --ip 127.0.0.1 --persist-to "$persist" >>"$persist/wrangler.log" 2>&1 &
  worker_pid=$!
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -fsS "http://127.0.0.1:${worker_port}/healthz" >/dev/null 2>&1; then
      break
    fi
    if ! kill -0 "$worker_pid" 2>/dev/null; then
      echo "workerd exited during startup" >&2
      cat "$persist/wrangler.log" >&2
      exit 1
    fi
    i=$((i + 1))
    sleep 1
  done
  curl -fsS "http://127.0.0.1:${worker_port}/healthz" | grep -F '"live":true'
}
start_worker

ready=$(curl -sS -o "$persist/ready-before.json" -w "%{http_code}" "http://127.0.0.1:${worker_port}/readyz")
test "$ready" = "503"
python3 - "$persist/ready-before.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
assert body["ready"] is False
assert body["scheduler"] == "uninitialized"
PY

# wrangler d1 execute opens the same local database the running Worker holds.
# Workerd aborts that open with SQLITE_BUSY instead of waiting. Retry only
# that collision; any other failure still stops the suite.
d1() {
  attempt=1
  while [ "$attempt" -le 5 ]; do
    if npx --yes wrangler@4.166.0 d1 execute "$db" --local --persist-to "$persist" --config "$config" --json --command "$1" >"$persist/d1-out.json" 2>"$persist/d1-err.txt"; then
      cat "$persist/d1-out.json"
      return 0
    fi
    if ! grep -q 'SQLITE_BUSY\|database is locked' "$persist/d1-err.txt" "$persist/d1-out.json"; then
      cat "$persist/d1-err.txt" >&2
      return 1
    fi
    echo "local D1 was locked; retrying ($attempt)" >&2
    attempt=$((attempt + 1))
    sleep 1
  done
  cat "$persist/d1-err.txt" >&2
  return 1
}

status_auth_header=$(sed -n 's/^STATUS_READ_TOKEN = "\(.*\)"$/authorization: Bearer \1/p' "$config")

echo "signed vendor and delivery evidence"
npx --yes wrangler@4.166.0 d1 execute "$db" --local --persist-to "$persist" --config "$config" --file "$root/tests/fixtures/status-observations.sql" >/dev/null
curl -sS -H "$status_auth_header" "http://127.0.0.1:$worker_port/v1/status" -o "$persist/observations.json"
python3 - "$persist/observations.json" "$root/tests/fixtures/status-observations.json" <<'EVIDENCE'
import json, sys
response, expected = (json.load(open(path)) for path in sys.argv[1:])
assert response["securityChecks"] == expected["securityChecks"], response
assert response["delivery"]["recentErrors"] == expected["recentErrors"], response
EVIDENCE
d1 "DELETE FROM vendor_checks WHERE monitor_id IN ('sfs-alby-hub', 'sfs-btcpay'); DELETE FROM alert_outbox WHERE id IN ('s1', 's2', 's3', 's4')" >/dev/null

# The catalog interval is 60s. Rewinding the stored check time makes the next
# scheduled invocation probe again without waiting out the production interval.
echo "opening an incident"
curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null
d1 "UPDATE monitor_state SET last_check_at = 0" >/dev/null
curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null

python3 - "$persist" "$config" <<'PY'
import json, subprocess, sys
persist, config = sys.argv[1], sys.argv[2]
def query(sql):
    raw = subprocess.check_output([
        "npx", "--yes", "wrangler@4.166.0", "d1", "execute", "nostr-watchdog-runtime-test",
        "--local", "--persist-to", persist, "--config", config,
        "--json", "--command", sql,
    ], text=True)
    parsed = json.loads(raw)
    return parsed[0]["results"]
rows = query("SELECT status FROM monitor_state WHERE monitor_id = 'sfs-web'")
assert rows and rows[0]["status"] == "down", rows
open_rows = query("SELECT id, status, kind FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")
assert len(open_rows) == 1, open_rows
assert open_rows[0]["kind"] == "outage"
print("incident", open_rows[0]["id"])
open(persist + "/incident", "w").write(open_rows[0]["id"])
PY

echo "check history, uptime, incidents and metrics on D1"
d1 "SELECT (SELECT COUNT(*) FROM check_history WHERE monitor_id = 'sfs-web') AS checks,
           (SELECT COUNT(*) FROM check_history WHERE monitor_id = 'sfs-web' AND status = 'down') AS down,
           (SELECT COUNT(*) FROM check_rollups WHERE monitor_id = 'sfs-web') AS days,
           (SELECT SUM(checks) FROM check_rollups WHERE monitor_id = 'sfs-web') AS counted,
           (SELECT SUM(down) FROM check_rollups WHERE monitor_id = 'sfs-web') AS counted_down" >"$persist/history-rows.json"
base="http://127.0.0.1:${worker_port}"
curl -sS -H "$status_auth_header" "$base/v1/monitors/sfs-web/history?limit=1" -o "$persist/history.json"
curl -sS -H "$status_auth_header" "$base/v1/monitors/sfs-web/uptime" -o "$persist/uptime.json"
curl -sS -H "authorization: Bearer runtime-operator-token" "$base/v1/incidents?status=open&monitor=sfs-web" -o "$persist/incidents.json"
curl -sS -o /dev/null -w "%{http_code}" -H "$status_auth_header" "$base/v1/incidents" >"$persist/incidents-reader.code"
curl -sS -o /dev/null -w "%{http_code}" "$base/metrics" >"$persist/metrics-anonymous.code"
curl -sS -o /dev/null -w "%{http_code}" -H "$status_auth_header" "$base/v1/monitors/sfs-web/history?limit=0" >"$persist/history-bad.code"
curl -sS -D "$persist/metrics.headers" -H "$status_auth_header" "$base/metrics" -o "$persist/metrics.txt"
python3 - "$persist" <<'HISTORY'
import json, sys
from pathlib import Path
persist = Path(sys.argv[1])
rows = json.loads((persist / "history-rows.json").read_text())[0]["results"][0]
# Both checks answered 500. Each is one history row and one count in the day.
assert rows["checks"] == rows["down"] == rows["counted"] == rows["counted_down"] == 2, rows
assert rows["days"] in (1, 2), rows
history = json.loads((persist / "history.json").read_text())
assert history["monitorId"] == "sfs-web" and history["recording"] is True, history
assert len(history["checks"]) == 1 and history["checks"][0]["status"] == "down", history
assert history["nextBefore"] == history["checks"][0]["at"], history
uptime = json.loads((persist / "uptime.json").read_text())
for window in ("24h", "7d", "30d", "90d"):
    totals = uptime["windows"][window]
    assert totals["checks"] == 2 and totals["down"] == 2 and totals["uptime"] == 0, (window, totals)
assert sum(day["checks"] for day in uptime["days"]) == 2, uptime
incidents = json.loads((persist / "incidents.json").read_text())["incidents"]
assert len(incidents) == 1, incidents
assert incidents[0]["monitorId"] == "sfs-web" and incidents[0]["status"] == "open", incidents
assert incidents[0]["closedAt"] is None and incidents[0]["durationMs"] is None, incidents
assert (persist / "incidents-reader.code").read_text() == "401"
assert (persist / "metrics-anonymous.code").read_text() == "401"
assert (persist / "history-bad.code").read_text() == "400"
headers = (persist / "metrics.headers").read_text().lower()
assert "content-type: text/plain; version=0.0.4; charset=utf-8" in headers, headers
metrics = (persist / "metrics.txt").read_text()
assert 'watchdog_monitor_status{project="smartflowsocial",monitor="sfs-web",status="down"} 1\n' in metrics, metrics
assert 'watchdog_incidents_open{project="smartflowsocial",severity="critical"} 1\n' in metrics, metrics
assert 'watchdog_job_last_run_failed{job="checks"} 0\n' in metrics, metrics
HISTORY

echo "dashboard, monitor overview and public status on D1"
curl -sS -D "$persist/root.headers" -o /dev/null "$base/"
curl -sS -D "$persist/dashboard.headers" "$base/dashboard" -o "$persist/dashboard.html"
curl -sS -D "$persist/status-page.headers" "$base/status" -o "$persist/status-page.html"
curl -sS -H "$status_auth_header" "$base/v1/monitors?days=90" -o "$persist/overview.json"
curl -sS -o /dev/null -w "%{http_code}" "$base/v1/monitors" >"$persist/overview-anonymous.code"
curl -sS -o /dev/null -w "%{http_code}" -H "$status_auth_header" "$base/v1/monitors?days=7" >"$persist/overview-bad.code"
curl -sS -D "$persist/public-status.headers" "$base/v1/public/status" -o "$persist/public-status-1.json"
curl -sS "$base/v1/public/status" -o "$persist/public-status-2.json"
python3 - "$persist" <<'PAGES'
import json, sys
from pathlib import Path
persist = Path(sys.argv[1])
for name, view, title in (
    ("dashboard", "operator", "Watchdog"),
    ("status-page", "public", "Runtime fixture status"),
):
    headers = (persist / f"{name}.headers").read_text().lower()
    assert " 200" in headers.splitlines()[0], headers
    assert "content-type: text/html; charset=utf-8" in headers, headers
    assert "content-security-policy: default-src 'none'; script-src 'sha256-" in headers, headers
    assert "x-content-type-options: nosniff" in headers, headers
    html = (persist / f"{name}.html").read_text()
    assert html.startswith("<!doctype html>"), html[:80]
    assert f'<body data-view="{view}">' in html and f"<title>{title}</title>" in html, name
    assert "runtime-operator-token" not in html and "runtime-status-token" not in html, name
root = (persist / "root.headers").read_text().lower()
assert " 307" in root.splitlines()[0], root
location = next(line for line in root.splitlines() if line.startswith("location:"))
assert location.endswith("/dashboard"), root
overview = json.loads((persist / "overview.json").read_text())
assert overview["operator"] is False and overview["recording"] is True, overview
web = next(monitor for monitor in overview["monitors"] if monitor["id"] == "sfs-web")
assert web["status"] == "down" and web["enabled"] is True and web["public"] is False, web
# Both checks answered 500, today or, across midnight, yesterday as well.
assert len(web["dailyUptime"]) == 90, web
recorded = [day for day in web["dailyUptime"][-2:] if day is not None]
assert recorded and all(day == 0 for day in recorded), web
assert all(day is None for day in web["dailyUptime"][:-2]), web
assert web["uptime"]["90d"] == 0, web
worker = next(monitor for monitor in overview["monitors"] if monitor["id"] == "sfs-worker")
assert worker["status"] == "disabled" and worker["lastCheckAt"] is None, worker
assert (persist / "overview-anonymous.code").read_text() == "401"
assert (persist / "overview-bad.code").read_text() == "400"
headers = (persist / "public-status.headers").read_text().lower()
assert "content-type: application/json" in headers and "cache-control: public, max-age=30" in headers, headers
first = (persist / "public-status-1.json").read_text()
public = json.loads(first)
# The bundled catalog marks no monitor public, so nothing is published.
assert public["title"] == "Runtime fixture status" and public["groups"] == [], public
assert public["status"] == "unknown", public
assert "sfs-web" not in first and "smartflowsocial" not in first, first
# The second request is answered from the isolate's memory, without D1.
assert (persist / "public-status-2.json").read_text() == first
PAGES

echo "acknowledging an incident while a scheduled reminder is in flight"
incident=$(cat "$persist/incident")
d1 "UPDATE incidents SET opened_at = opened_at - 60000 WHERE id = '${incident}'; UPDATE monitor_state SET last_check_at = 0 WHERE monitor_id = 'sfs-web';" >/dev/null
touch "$persist/reminder-race"
curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >"$persist/reminder-tick.json" &
reminder_pid=$!
i=0
while [ ! -f "$persist/reminder-race.entered" ]; do
  i=$((i + 1))
  if [ "$i" -gt 150 ] || ! kill -0 "$reminder_pid" 2>/dev/null; then
    echo "the reminder probe did not reach the fixture" >&2
    exit 1
  fi
  sleep 0.02
done
curl -sS --max-time 3 "http://127.0.0.1:${worker_port}/readyz" |
  python3 -c 'import json, sys; body = json.load(sys.stdin); assert body["scheduler"] == "fresh", body'
curl -fsS --max-time 3 -X POST -H "authorization: Bearer runtime-operator-token" \
  "http://127.0.0.1:${worker_port}/v1/incidents/${incident}/ack" | grep -F '"status":"acked"'
rm "$persist/reminder-race"
wait "$reminder_pid"
rm "$persist/reminder-race.entered"
d1 "SELECT reminder_count, acked_at, (SELECT COUNT(*) FROM alert_outbox WHERE incident_id = '${incident}' AND alert_class = 'reminder') AS reminders,
           (SELECT status FROM monitor_state WHERE monitor_id = 'sfs-web') AS monitor_status
    FROM incidents WHERE id = '${incident}'" >"$persist/reminder-fence.json"
python3 - "$persist/reminder-fence.json" <<'RACE'
import json, sys
row = json.load(open(sys.argv[1]))[0]["results"][0]
assert row["reminder_count"] == row["reminders"] == 0 and row["acked_at"], row
assert row["monitor_status"] == "down", row
RACE

echo "seeding delivery rows"
now=$(python3 -c 'import time; print(int(time.time()*1000))')
d1 "INSERT INTO alert_outbox (
  id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
  state, payload_text, next_attempt_at, created_at, updated_at, logical_id
) VALUES (
  'alt_new', 'outage', '${incident}', 'sfs-web', 'smartflowsocial', 'incident:new:open:marmot',
  'marmot', 'critical', 'queued', 'down', 0, ${now}, ${now}, 'incident:new:open'
);" >/dev/null
d1 "INSERT INTO alert_outbox (
  id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
  state, payload_text, next_attempt_at, created_at, updated_at, logical_id
) VALUES (
  'alt_dup', 'outage', '${incident}', 'sfs-web', 'smartflowsocial', 'incident:dup:open:marmot',
  'marmot', 'critical', 'queued', 'down', 0, ${now}, ${now}, 'incident:dup:open'
);" >/dev/null
d1 "INSERT INTO alert_outbox (
  id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
  state, payload_text, next_attempt_at, created_at, updated_at, logical_id
) VALUES (
  'alt_dup_telegram', 'outage', '${incident}', 'sfs-web', 'smartflowsocial', 'fallback:incident:dup:open',
  'telegram', 'critical', 'relay_accepted', 'already', 0, ${now}, ${now}, 'fallback:incident:dup:open'
);" >/dev/null
d1 "INSERT INTO alert_outbox (
  id, alert_class, incident_id, monitor_id, project_id, dedupe_key, destination, severity,
  state, payload_text, next_attempt_at, created_at, updated_at, claim_until, claim_token, claim_owner
) VALUES (
  'alt_stale', 'outage', '${incident}', 'sfs-web', 'smartflowsocial', 'incident:stale:open:marmot',
  'marmot', 'critical', 'retrying', 'held', 0, ${now}, ${now}, 4102444800000, 'held-token', 'other-runtime'
);" >/dev/null

curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null

python3 - "$persist" "$config" <<'PY'
import json, subprocess, sys
persist, config = sys.argv[1], sys.argv[2]
def query(sql):
    raw = subprocess.check_output([
        "npx", "--yes", "wrangler@4.166.0", "d1", "execute", "nostr-watchdog-runtime-test",
        "--local", "--persist-to", persist, "--config", config,
        "--json", "--command", sql,
    ], text=True)
    return json.loads(raw)[0]["results"]
new = query("SELECT id, state, last_error, logical_id FROM alert_outbox WHERE id = 'alt_new'")[0]
assert new["state"] == "failed" and new["last_error"] == "transport_disabled", new
created = query("SELECT id, state, logical_id FROM alert_outbox WHERE destination = 'telegram' AND logical_id = 'fallback:incident:new:open'")
everything = query("SELECT id, destination, state, last_error, logical_id FROM alert_outbox")
assert len(created) == 1, {"created": created, "new": new, "all": everything}
dup = query("SELECT id FROM alert_outbox WHERE destination = 'telegram' AND logical_id = 'fallback:incident:dup:open'")
assert [row["id"] for row in dup] == ["alt_dup_telegram"], dup
stale = query("SELECT state, claim_token, claim_owner FROM alert_outbox WHERE id = 'alt_stale'")[0]
assert stale["state"] == "retrying" and stale["claim_token"] == "held-token", stale
assert stale["claim_owner"] == "other-runtime", stale
assert query("SELECT COUNT(*) AS n FROM alert_outbox WHERE logical_id = 'fallback:incident:stale:open'")[0]["n"] == 0
print("fallback", created[0]["id"], created[0]["state"])
open(persist + "/fallback", "w").write(created[0]["id"])
PY

fallback=$(cat "$persist/fallback")
d1 "UPDATE alert_outbox SET state = 'relay_accepted', claim_token = NULL, claim_until = NULL WHERE destination = 'telegram';" >/dev/null

code=$(curl -sS -o "$persist/alert.json" -w "%{http_code}" -H "authorization: Bearer runtime-operator-token" "http://127.0.0.1:${worker_port}/v1/outbox/${fallback}")
test "$code" = "200"
python3 - "$persist/alert.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
for key in ("messageState", "pushState", "messageAttempts", "pushPublications", "operationId", "settledAt"):
    assert key in body, body
assert "payload" not in body and "payload_text" not in body
assert "nsec" not in json.dumps(body)
PY

echo "recovering"
d1 "UPDATE monitor_state SET last_check_at = 0" >/dev/null
curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null
d1 "UPDATE monitor_state SET last_check_at = 0" >/dev/null
curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null
python3 - "$persist" "$config" <<'PY'
import json, subprocess, sys
persist, config = sys.argv[1], sys.argv[2]
def query(sql):
    raw = subprocess.check_output([
        "npx", "--yes", "wrangler@4.166.0", "d1", "execute", "nostr-watchdog-runtime-test",
        "--local", "--persist-to", persist, "--config", config,
        "--json", "--command", sql,
    ], text=True)
    return json.loads(raw)[0]["results"]
state = query("SELECT status FROM monitor_state WHERE monitor_id = 'sfs-web'")[0]["status"]
assert state == "healthy", state
open_rows = query("SELECT id FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")
assert open_rows == [], open_rows
PY

ready=$(curl -sS -o "$persist/ready-after.json" -w "%{http_code}" "http://127.0.0.1:${worker_port}/readyz")
test "$ready" = "503"
python3 - "$persist/ready-after.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
assert body["ready"] is False, body
assert body["projects"] == "incomplete", body
assert body["scheduler"] == "fresh"
PY

echo "status signature and critical page age"
d1 "INSERT INTO alert_outbox (id, dedupe_key, monitor_id, project_id, severity, alert_class, state, created_at, updated_at, next_attempt_at, destination, payload_text)
    VALUES ('status-age-fixture', 'status-age-fixture', 'sfs-web', 'smartflowsocial', 'critical', 'outage', 'queued', 1, 1, 9999999999999, 'telegram', 'fixture')" >/dev/null
status_code=$(curl -sS -D "$persist/status.headers" -o "$persist/status.json" -w "%{http_code}" -H "$status_auth_header" "http://127.0.0.1:${worker_port}/v1/status")
# Both primary routes are off. Fallback-only Telegram has no new incident to deliver.
test "$status_code" = "503"
python3 - "$persist/status.json" "$persist/status.headers" <<'PY'
import hashlib, hmac, json, sys
body = open(sys.argv[1], "rb").read()
headers = open(sys.argv[2], "r", errors="replace").read().lower()
signature = ""
for line in headers.splitlines():
    if line.startswith("x-watchdog-signature:"):
        signature = line.split(":", 1)[1].strip()
expected = hmac.new(b"runtime-signing-secret-32chars-min", body, hashlib.sha256).hexdigest()
assert signature == expected, (signature, expected)
parsed = json.loads(body)
assert parsed["delivery"]["criticalPendingOverdue"] is True, parsed["delivery"]
assert parsed["delivery"]["oldestCriticalPendingAgeMs"] >= parsed["delivery"]["criticalPendingThresholdMs"] == 600000
assert parsed["contract"] == "watchdog-status-v1"
assert parsed["status"] == "misconfigured", parsed["status"]
assert parsed["delivery"]["projectsWithoutCriticalRoute"] == ["smartflowsocial"]
assert parsed["deadLetters"] > 0, parsed
assert b"nsec" not in body
PY
d1 "DELETE FROM alert_outbox WHERE id='status-age-fixture'" >/dev/null

missing=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${worker_port}/v1/diagnostics/marmot/onboard" -H "content-type: application/json" --data '{"projectId":"smartflowsocial","operationId":"op-1"}')
test "$missing" = "401"
invalid=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${worker_port}/v1/diagnostics/marmot/onboard" -H "authorization: Bearer wrong" -H "content-type: application/json" --data '{"projectId":"smartflowsocial","operationId":"op-1"}')
test "$invalid" = "401"
unbound=$(curl -sS --max-time 10 -X POST \
  -H "authorization: Bearer runtime-operator-token" -H "content-type: application/json" \
  --data '{"projectId":"smartflowsocial","operationId":"missing-binding-fixture"}' \
  "http://127.0.0.1:${worker_port}/v1/diagnostics/marmot/onboard")
python3 - "$unbound" <<'UNBOUND'
import json, sys
reply = json.loads(sys.argv[1])
assert reply["error"] == "marmot_engine_unavailable" and reply["connected"] is False, reply
UNBOUND
# Without a peer token this Worker has no peer route, whatever is sent.
no_peer_route=$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "$status_auth_header" "http://127.0.0.1:${worker_port}/v1/probe/sfs-web")
test "$no_peer_route" = "404"
oversized=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${worker_port}/v1/heartbeats/sfs-worker" -H "content-type: application/json" --data "$(python3 -c 'print("{" + "a"*20000 + "}")')")
test "$oversized" = "413"

python3 - "$worker_port" <<'PY'
import hashlib, hmac, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
port = sys.argv[1]
key = b"0123456789abcdef0123456789abcdef"
def post(body, ts, nonce):
    raw = body.encode()
    canon = f"{ts}\n{nonce}\nPOST\n/v1/heartbeats/sfs-worker\n{hashlib.sha256(raw).hexdigest()}"
    sig = hmac.new(key, canon.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/heartbeats/sfs-worker",
        data=raw,
        method="POST",
        headers={
            "content-type": "application/json",
            "x-watchdog-timestamp": ts,
            "x-watchdog-nonce": nonce,
            "x-watchdog-signature": sig,
        },
    )
    try:
        with urllib.request.urlopen(req) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
now = str(int(time.time()))
with ThreadPoolExecutor(max_workers=2) as requests:
    replies = list(requests.map(
        lambda _: post('{"progress":"cursor-b"}', now, "nonce-runtime-0000001"),
        range(2)
    ))
assert sorted(code for code, _ in replies) == [200, 401], replies
assert any(code == 401 and b"replay" in body for code, body in replies), replies
status, body = post('{"progress":"cursor-equal"}', now, "nonce-runtime-0000002")
assert status == 409 and b"stale" in body, (status, body)
older = str(int(time.time()) - 30)
status, body = post('{"progress":"cursor-a"}', older, "nonce-runtime-0000003")
assert status == 409 and b"stale" in body, (status, body)
PY

monitor_auth_header=$(sed -n 's/^OPERATOR_TOKEN = "\(.*\)"$/authorization: Bearer \1/p' "$config")
curl -fsS --max-time 10 -H "$monitor_auth_header" \
    "http://127.0.0.1:${worker_port}/v1/diagnostics/monitors" -o "$persist/monitors.json"
python3 - "$persist/monitors.json" <<'PY'
import json, sys
monitors = json.load(open(sys.argv[1]))["monitors"]
heartbeat = next(monitor["heartbeat"] for monitor in monitors if monitor["id"] == "sfs-worker")
assert heartbeat["receivedAt"] >= heartbeat["reportedAt"] > 0, heartbeat
assert heartbeat["progressChangedAt"] == heartbeat["receivedAt"], heartbeat
assert heartbeat["staleAfterSeconds"] >= 30, heartbeat
assert heartbeat["jobLoopAt"] is None, heartbeat
PY

echo "escalating a warning in D1"
for status in 401 503 503; do
  echo "$status" >"$persist/probe-status"
  d1 "UPDATE monitor_state SET last_check_at = 0 WHERE monitor_id = 'sfs-web'" >/dev/null
  curl -fsS --max-time 25 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null
  if [ "$status" = "401" ]; then
    d1 "SELECT id, severity FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'" >"$persist/warning.json"
  fi
done
rm "$persist/probe-status"
d1 "SELECT id, kind, severity FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'" >"$persist/escalation.json"
python3 - "$persist/warning.json" "$persist/escalation.json" <<'PY'
import json, sys
warning, = json.load(open(sys.argv[1]))[0]["results"]
assert warning["severity"] == "warning", warning
assert json.load(open(sys.argv[2]))[0]["results"] == [
    {"id": warning["id"], "severity": "critical", "kind": "outage"}
]
PY

echo "d1 adapter fences"
# The update cycle compares releases with the version the health check saw.
# That version is in monitor_state. The row in observed_versions is the update
# cycle's own record and must not be read back as the installed version.
d1 "UPDATE monitor_state SET observed_version = '1.2.3-check' WHERE monitor_id = 'sfs-web'; INSERT OR REPLACE INTO observed_versions (monitor_id, installed_version, security_status, updated_at) VALUES ('sfs-web', '0.0.1-stale', 'unknown', 0)" >/dev/null
curl -fsS --max-time 20 -H "authorization: Bearer runtime-operator-token" -H "content-type: application/json" -X POST "http://127.0.0.1:${worker_port}/v1/diagnostics/runtime-fence" -o "$persist/fence.json"
python3 - "$persist/fence.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
assert body["winner"] is True, body
assert body["loser"] is False, body
assert body["telegramRows"] == 1, body
assert body["rolledBack"] is True, body
assert body["rollbackPreserved"] is True, body
assert body["updateInterrupted"] is True, body
assert body["fallbackPersisted"] is True, body
assert body["retryWon"] is True, body
assert body["retryPreserved"] is True, body
assert body["retryFallbackCount"] == 1, body
assert body["installedVersion"] == "1.2.3-check", body
assert body["generationFirst"] is True, body
assert body["generationSecond"] is False, body
assert body["settled"] is True, body
assert body["settledAgain"] is False, body
assert body["settlementTelegram"] == 1, body
assert body["settlementPreserved"] is True, body
assert body["settlementBlocked"] is True, body
assert body["settlementBlockedPreserved"] is True, body
PY
unauth=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${worker_port}/v1/diagnostics/runtime-fence")
test "$unauth" = "401"

echo "probe deadline"
printf '1\n' >"$slow"
d1 "UPDATE monitor_state SET last_check_at = 0" >/dev/null
started=$(python3 -c 'import time; print(time.time())')
curl -fsS --max-time 20 "http://127.0.0.1:${worker_port}/__scheduled?cron=*+*+*+*+*" >/dev/null
python3 - "$started" <<'PY'
import sys, time
# The fixture sleeps 5s. A 2s probe budget must return well before that.
assert time.time() - float(sys.argv[1]) < 4, "scheduled probe ignored the timeout"
PY

echo "schema readiness on a missing index"
d1 "DROP INDEX relay_list_cache_expiry" >/dev/null
ready=$(curl -sS -o "$persist/schema-drift.txt" -w "%{http_code}" "http://127.0.0.1:${worker_port}/readyz")
test "$ready" = "503"
grep -q 'schema_not_ready' "$persist/schema-drift.txt"
d1 "CREATE INDEX relay_list_cache_expiry ON relay_list_cache (expires_at)" >/dev/null

# The last sections need settings that would change what the sections above
# observe, so the Worker is started again with them added.
echo "restarting with a secondary route, other locations and a peer token"
printf '0\n' >"$slow"
stop_tree "$worker_pid"
wait "$worker_pid" 2>/dev/null || true
cat >>"$config" <<SETTINGS
PROBE_LOCATIONS = "weur,enam"
PROBE_PEER_TOKEN = "runtime-peer-token-not-a-real-token-0001"
WEBHOOK_SIGNING_SECRET = "runtime-webhook-secret-32chars-min"
SECONDARY_WEBHOOKS = "{\\"smartflowsocial\\":\\"http://${fixture_host}:${fixture_port}/hook\\"}"
SECONDARY_PAGE_SECONDS = "60"
SETTINGS
start_worker
base="http://127.0.0.1:${worker_port}"

# The first value of the first row a query returns.
scalar() {
  d1 "$1" | python3 -c 'import json, sys; print(list(json.load(sys.stdin)[0]["results"][0].values())[0])'
}
# One scheduled run in which the readiness check is due.
tick() {
  d1 "UPDATE monitor_state SET last_check_at = 0 WHERE monitor_id = 'sfs-web'" >/dev/null
  curl -fsS --max-time 25 "$base/__scheduled?cron=*+*+*+*+*" >/dev/null
}
web_checks="SELECT COUNT(*) FROM check_history WHERE monitor_id = 'sfs-web'"
last_check="SELECT status || ':' || COALESCE(error_class, '') FROM check_history WHERE monitor_id = 'sfs-web' ORDER BY checked_at DESC LIMIT 1"

echo "a maintenance window pauses the checks of one monitor"
checks_before=$(scalar "$web_checks")
reader_start=$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "$status_auth_header" -H "content-type: application/json" --data '{"minutes":30}' "$base/v1/monitors/sfs-web/maintenance")
test "$reader_start" = "401"
curl -sS -X POST -H "$monitor_auth_header" -H "content-type: application/json" \
  --data '{"minutes":30,"note":"runtime suite"}' "$base/v1/monitors/sfs-web/maintenance" -o "$persist/window.json"
window=$(python3 - "$persist/window.json" <<'WINDOW'
import json, sys
body = json.load(open(sys.argv[1]))
assert body["monitorId"] == "sfs-web" and body["active"] is True, body
assert body["endsAt"] - body["startsAt"] == 30 * 60000 and body["note"] == "runtime suite", body
print(body["id"])
WINDOW
)
tick
test "$(scalar "$web_checks")" = "$checks_before"
curl -sS -H "$status_auth_header" "$base/v1/maintenance" -o "$persist/windows.json"
curl -sS -H "$status_auth_header" "$base/metrics" -o "$persist/metrics-window.txt"
curl -sS -H "$status_auth_header" "$base/v1/monitors" -o "$persist/overview-window.json"
python3 - "$persist" "$window" <<'LISTED'
import json, sys
from pathlib import Path
persist, window = Path(sys.argv[1]), sys.argv[2]
windows = json.loads((persist / "windows.json").read_text())["windows"]
assert [item["id"] for item in windows] == [window], windows
metrics = (persist / "metrics-window.txt").read_text()
assert 'watchdog_monitor_maintenance{project="smartflowsocial",monitor="sfs-web"} 1\n' in metrics, metrics
overview = json.loads((persist / "overview-window.json").read_text())
web = next(monitor for monitor in overview["monitors"] if monitor["id"] == "sfs-web")
assert web["maintenance"]["id"] == window, web
LISTED
curl -fsS -X POST -H "$monitor_auth_header" "$base/v1/maintenance/${window}/end" | grep -F '"status":"ended"'
# The fixture answers 200 again, and the first check after the window counts.
tick
test "$(scalar "$web_checks")" = "$((checks_before + 1))"
test "$(scalar "$last_check")" = "healthy:"

echo "a failure that only this location sees is regional and closes the open incident"
open_before=$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")
test "$open_before" = "1"
open_id=$(scalar "SELECT id FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")
echo 503 >"$persist/probe-once"
tick
test ! -e "$persist/probe-once"
test "$(scalar "$last_check")" = "degraded:location_regional"
d1 "SELECT last_summary FROM monitor_state WHERE monitor_id = 'sfs-web'" >"$persist/regional.json"
python3 - "$persist/regional.json" <<'REGIONAL'
import json, sys
summary = json.load(open(sys.argv[1]))[0]["results"][0]["last_summary"]
assert summary.endswith("Other locations: 0 failed, 2 passed, 0 gave no answer."), summary
REGIONAL
# Regional degradation does not page and does not leave the outage open.
test "$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")" = "0"
test "$(scalar "SELECT status FROM incidents WHERE id = '${open_id}'")" = "closed"
test "$(scalar "SELECT COUNT(*) FROM alert_outbox WHERE incident_id = '${open_id}' AND destination = 'secondary_webhook'")" = "0"

echo "observers that are not conclusive do not confirm a local failure"
# Two cycles stay unknown. The hold then allows a local down, and this
# monitor's failure threshold of two means the incident opens on the second
# of those downs, not on the first inconclusive answer.
for n in 1 2 3 4; do
  echo 1 >"$persist/probe-silent"
  echo 503 >"$persist/probe-once"
  tick
  seen=$(scalar "$last_check")
  open_now=$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")
  case "$n" in
    1|2)
      test "$seen" = "unknown:location_unconfirmed"
      test "$open_now" = "0"
      ;;
    3)
      test "$seen" = "down:location_unconfirmed"
      test "$open_now" = "0"
      ;;
    4)
      test "$seen" = "down:location_unconfirmed"
      test "$open_now" = "1"
      ;;
  esac
done
rm -f "$persist/probe-silent"
# Recovery still takes two healthy observations. One does not close it.
tick
test "$(scalar "$last_check")" = "healthy:"
test "$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")" = "1"
tick
test "$(scalar "$last_check")" = "healthy:"
test "$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open'")" = "0"

echo "a failure that the other locations also see counts"
echo 503 >"$persist/probe-status"
tick
tick
case "$(scalar "$last_check")" in
  down:location_disagreement | healthy:*) exit 1 ;;
  down:*) ;;
  *) exit 1 ;;
esac
d1 "SELECT last_summary FROM monitor_state WHERE monitor_id = 'sfs-web'" >"$persist/confirmed.json"
python3 - "$persist/confirmed.json" <<'CONFIRMED'
import json, sys
summary = json.load(open(sys.argv[1]))[0]["results"][0]["last_summary"]
assert summary.endswith("Other locations: 2 failed, 0 passed, 0 gave no answer."), summary
CONFIRMED
incident=$(scalar "SELECT id FROM incidents WHERE monitor_id = 'sfs-web' AND status = 'open' AND severity = 'critical'")

echo "an unacknowledged critical incident pages the secondary route once"
pages="SELECT COUNT(*) FROM alert_outbox WHERE incident_id = '${incident}' AND destination = 'secondary_webhook'"
tick
test "$(scalar "$pages")" = "0"
d1 "UPDATE incidents SET critical_at = critical_at - 120000 WHERE id = '${incident}'" >/dev/null
tick
tick
d1 "SELECT alert_class, state, (SELECT secondary_paged_at FROM incidents WHERE id = '${incident}') AS paged_at
    FROM alert_outbox WHERE incident_id = '${incident}' AND destination = 'secondary_webhook'" >"$persist/pages.json"
python3 - "$persist/pages.json" "$persist/hook.jsonl" "$incident" <<'PAGED'
import hashlib, hmac, json, sys
rows = json.load(open(sys.argv[1]))[0]["results"]
assert len(rows) == 1, rows
assert rows[0]["alert_class"] == "unacknowledged" and rows[0]["state"] == "relay_accepted", rows
assert rows[0]["paged_at"], rows
posts = [json.loads(line) for line in open(sys.argv[2])]
assert len(posts) == 1, posts
body = json.loads(posts[0]["body"])
assert body["event"] == "unacknowledged" and body["severity"] == "critical", body
assert body["incidentId"] == sys.argv[3] and body["monitor"]["id"] == "sfs-web", body
signed = f'{posts[0]["timestamp"]}.{posts[0]["body"]}'.encode()
expected = "sha256=" + hmac.new(b"runtime-webhook-secret-32chars-min", signed, hashlib.sha256).hexdigest()
assert posts[0]["signature"] == expected, posts
PAGED

echo "the peer route repeats a check for the peer token only"
checks_before=$(scalar "$web_checks")
peer="$base/v1/probe"
test "$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$peer/sfs-web")" = "401"
test "$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "$monitor_auth_header" "$peer/sfs-web")" = "401"
peer_auth_header="authorization: Bearer runtime-peer-token-not-a-real-token-0001"
test "$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "$peer_auth_header" "$peer/no-such-monitor")" = "404"
# A heartbeat is judged from what this instance stored, so it is not repeated.
test "$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "$peer_auth_header" "$peer/sfs-worker")" = "404"
curl -fsS -X POST -H "$peer_auth_header" "$peer/sfs-web" -o "$persist/peer.json"
python3 - "$persist/peer.json" <<'PEER'
import json, sys
answer = json.load(open(sys.argv[1]))
assert sorted(answer) == ["checkedAt", "errorClass", "latencyMs", "monitorId", "status"], answer
assert answer["monitorId"] == "sfs-web" and answer["status"] == "down", answer
PEER
# Answering a peer stores nothing.
test "$(scalar "$web_checks")" = "$checks_before"
rm "$persist/probe-status"

echo "two publishers race while a probe is in flight"
test "$(scalar "SELECT COUNT(*) FROM catalog_revisions")" = "0"
test "$(scalar "SELECT COUNT(*) FROM catalog_head")" = "0"
web_generation=$(scalar "SELECT generation FROM monitor_state WHERE monitor_id = 'sfs-web'")
web_history=$(scalar "$web_checks")
web_incidents=$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web'")
web_outbox=$(scalar "SELECT COUNT(*) FROM alert_outbox WHERE monitor_id = 'sfs-web'")
d1 "UPDATE monitor_state SET last_check_at = 0 WHERE monitor_id = 'sfs-web'" >/dev/null
rm -f "$persist/reminder-race" "$persist/reminder-race.entered"
touch "$persist/reminder-race"
curl -fsS --max-time 25 "$base/__scheduled?cron=*+*+*+*+*" >"$persist/catalog-race-tick.json" &
race_pid=$!
i=0
while [ ! -f "$persist/reminder-race.entered" ]; do
  i=$((i + 1))
  if [ "$i" -gt 150 ] || ! kill -0 "$race_pid" 2>/dev/null; then
    echo "the delayed probe did not reach the fixture" >&2
    exit 1
  fi
  sleep 0.02
done
python3 - "$persist/catalog-a.json" "$persist/catalog-b.json" <<'PY'
import json, sys
def body(url):
    document = (
        '{"version":1,"projects":[{"id":"orders","name":"Orders","senderSecret":"ORDERS_BOT_NSEC"}],'
        '"monitors":[{"id":"orders-api","project":"orders","name":"Orders API","kind":"http",'
        '"enableVar":"ORDERS_ENABLED","severity":"critical","http":{"urlVar":"%s","path":"/ready"}}]}'
        % url
    )
    return {"document": document}
json.dump(body("ORDERS_URL"), open(sys.argv[1], "w"))
json.dump(body("ORDERS_READY_URL"), open(sys.argv[2], "w"))
PY
curl -sS --max-time 3 -o "$persist/pub-a.json" -w "%{http_code}" -X POST \
  -H "$monitor_auth_header" -H "content-type: application/json" \
  --data @"$persist/catalog-a.json" "$base/v1/catalog" >"$persist/pub-a.code" &
pub_a=$!
curl -sS --max-time 3 -o "$persist/pub-b.json" -w "%{http_code}" -X POST \
  -H "$monitor_auth_header" -H "content-type: application/json" \
  --data @"$persist/catalog-b.json" "$base/v1/catalog" >"$persist/pub-b.code" &
pub_b=$!
wait "$pub_a" || true
wait "$pub_b" || true
rm -f "$persist/reminder-race"
wait "$race_pid"
rm -f "$persist/reminder-race.entered"
python3 - "$persist/pub-a.code" "$persist/pub-b.code" "$persist/pub-a.json" "$persist/pub-b.json" <<'PY'
import pathlib, sys
codes = sorted(int(pathlib.Path(path).read_text() or "0") for path in sys.argv[1:3])
bodies = [pathlib.Path(path).read_text() for path in sys.argv[3:]]
assert codes == [200, 409], (codes, bodies)
assert any("conflict" in body for body in bodies), bodies
PY
test "$(scalar "SELECT COUNT(*) FROM catalog_revisions")" = "1"
test "$(scalar "SELECT COUNT(*) FROM catalog_audits")" = "1"
test "$(scalar "SELECT generation FROM catalog_head WHERE singleton = 1")" = "1"
test "$(scalar "SELECT generation FROM monitor_state WHERE monitor_id = 'sfs-web'")" = "$web_generation"
test "$(scalar "$web_checks")" = "$web_history"
test "$(scalar "SELECT COUNT(*) FROM incidents WHERE monitor_id = 'sfs-web'")" = "$web_incidents"
test "$(scalar "SELECT COUNT(*) FROM alert_outbox WHERE monitor_id = 'sfs-web'")" = "$web_outbox"
stored=$(scalar "SELECT document FROM catalog_revisions")
case "$stored" in
  *ORDERS_URL*|*ORDERS_READY_URL*) ;;
  *) echo "stored document is neither publish" >&2; exit 1 ;;
esac

echo "a stale publisher does not delete a historical revision"
unauth=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$base/v1/diagnostics/catalog-race")
test "$unauth" = "401"
curl -fsS --max-time 20 -X POST -H "$monitor_auth_header" \
  "$base/v1/diagnostics/catalog-race" -o "$persist/catalog-drill.json"
python3 - "$persist/catalog-drill.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
assert body["staleConflict"] and body["rollbackConflict"] and body["unexpectedConflict"], body
text = "\n".join(body["documents"])
for marker in ("RACE_BASE_URL", "RACE_SECOND_URL", "RACE_THIRD_URL", "RACE_LATER_URL"):
    assert marker in text, (marker, body)
assert "RACE_STALE_URL" not in text, body
assert text.count("RACE_BASE_URL") == 1, body
assert "RACE_LATER_URL" in body["headDocument"], body
assert body["headGeneration"] >= 4, body
assert len(body["auditRevisions"]) == len(body["documents"]), body
assert len(set(body["auditRevisions"])) == len(body["auditRevisions"]), body
PY

echo "workerd suite passed"
