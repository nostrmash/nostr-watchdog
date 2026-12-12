#!/bin/sh
# Read a deployment and print two results.
#
#   correctness: pass|fail
#   operational: ok|warning
#
# The script does not change settings and does not send an alert.
# `--fixture DIR` reads files instead of production. The files are:
#   expected_sha, deployment_sha, healthz.json, readyz.json,
#   schedules.json, bindings.json, baseline.json, after.json,
#   dead_letters.json, canonical.txt, workers_dev.txt, scheduler.json
set -eu

fixture=
while [ $# -gt 0 ]; do
  case $1 in
    --fixture)
      fixture=$2
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$fixture" ]; then
  echo "live production verification is not run from this entry point" >&2
  echo "pass --fixture with a captured directory" >&2
  exit 2
fi

read_file() {
  cat "$fixture/$1"
}

fail=0
warn=0
note() {
  echo "correctness: $1"
}

expected=$(read_file expected_sha)
deployed=$(read_file deployment_sha)
if [ "$expected" != "$deployed" ]; then
  echo "revision mismatch: expected $expected, live $deployed"
  fail=1
fi

health=$(read_file healthz.json)
ready=$(read_file readyz.json)
python3 - "$health" "$ready" <<'PY' || fail=1
import json, sys
health = json.loads(sys.argv[1])
ready = json.loads(sys.argv[2])

def challenged(document):
    return document.get("observation") == "challenge"

# A challenge is the runner not being allowed to read the page. It is not a
# Worker that answered and said it was down. Both documents have to be
# unreadable for that to stand in for the health check. The scheduler check
# still has to pass. An HTTP error body is not that challenge, even when the
# JSON repeats a healthy shape.
if health.get("observation") == "fail" or ready.get("observation") == "fail":
    raise SystemExit("healthz is not live")
if challenged(health) and challenged(ready):
    print("operational: public health returned a challenge; the runner did not read it")
elif health.get("live") is not True or health.get("status") != "ok":
    raise SystemExit("healthz is not live")
elif ready.get("database") != "ok" or ready.get("schema") != "ok":
    raise SystemExit("database or schema is not compatible")
elif ready.get("configuration") != "ok":
    raise SystemExit("configuration did not load")
PY

python3 - "$fixture/schedules.json" "$fixture/bindings.json" "$fixture/scheduler.json" "$fixture/dead_letters.json" "$fixture/baseline.json" "$fixture/after.json" "$fixture/canonical.txt" "$fixture/workers_dev.txt" <<'PY' || fail=1
import json, pathlib, sys
fixture = pathlib.Path(sys.argv[1]).parent
schedules = json.loads(pathlib.Path(sys.argv[1]).read_text())
bindings = json.loads(pathlib.Path(sys.argv[2]).read_text())
scheduler = json.loads(pathlib.Path(sys.argv[3]).read_text())
dead = json.loads(pathlib.Path(sys.argv[4]).read_text())
baseline = json.loads(pathlib.Path(sys.argv[5]).read_text())
after = json.loads(pathlib.Path(sys.argv[6]).read_text())
canonical = pathlib.Path(sys.argv[7]).read_text().strip()
workers = pathlib.Path(sys.argv[8]).read_text().strip()

watchdog = [
    item
    for item in schedules.get("scripts", [])
    if item.get("name") == "watchdog" and item.get("crons")
]
others = [
    item
    for item in schedules.get("scripts", [])
    if item.get("name") != "watchdog" and item.get("crons")
]
others.extend(schedules.get("otherCronOwners") or [])
if len(watchdog) != 1:
    raise SystemExit("watchdog does not own its production crons")
for item in others:
    print(f"operational warning: {item.get('name')} also has cron triggers")
required = {"DB", "MARMOT_SENDER"}
names = set(bindings.get("names", []))
if not required.issubset(names):
    raise SystemExit("a required binding is missing")
authority_path = fixture / "authority.json"
if not authority_path.exists():
    raise SystemExit("authority evidence is unavailable")
authority = json.loads(authority_path.read_text())
expected_sha = (fixture / "expected_sha").read_text().strip()
if authority.get("available") is not True:
    raise SystemExit("authority evidence is unavailable")
if not authority.get("databaseId") or authority.get("durableObject") != "MARMOT_SENDER":
    raise SystemExit("a required binding is missing")
if authority.get("revision") != expected_sha:
    raise SystemExit("authority revision does not match the upload")
for key in ("conversationReady", "recipientTokenReady", "storageIntegrity", "pendingAgeMs"):
    if key not in authority or authority.get(key) is None:
        raise SystemExit("authority evidence is unavailable")
capacity = authority.get("capacityWarning")
if capacity:
    print(f"operational warning: {capacity}")
checks = scheduler.get("checks") if isinstance(scheduler.get("checks"), dict) else scheduler
if checks.get("available") is False:
    raise SystemExit("scheduler evidence is unavailable")
if checks.get("failedAfterUpload") is True:
    raise SystemExit("the checks scheduler finished unsuccessfully after upload")
if not checks.get("successAfterUpload"):
    raise SystemExit("no checks scheduler success after upload")
if dead.get("available") is False or "newDeployFaults" not in dead:
    raise SystemExit("dead-letter evidence is unavailable")
if int(dead.get("newDeployFaults") or 0) > 0:
    raise SystemExit("a new deploy-fault dead letter appeared")
health = json.loads((fixture / "healthz.json").read_text())
ready = json.loads((fixture / "readyz.json").read_text())
public_ok = (
    health.get("live") is True
    and health.get("status") == "ok"
    and ready.get("database") == "ok"
    and ready.get("schema") == "ok"
    and ready.get("configuration") == "ok"
)
public_challenge = (
    health.get("observation") == "challenge" and ready.get("observation") == "challenge"
)
if public_challenge and workers == "ok":
    raise SystemExit("healthz is not live")
if not public_ok:
    raise SystemExit("health evidence is unavailable")
if workers == "challenge":
    print("operational: workers.dev returned a challenge; origin was not observed")
elif workers != "ok":
    if public_ok:
        print("operational warning: workers.dev did not answer")
    else:
        raise SystemExit("workers.dev did not answer")
if canonical == "challenge":
    print("operational: canonical hostname returned a challenge; origin was not observed")
elif canonical != "ok":
    raise SystemExit("canonical hostname failed")

if after.get("monitorsAvailable") is False or baseline.get("monitorsAvailable") is False:
    raise SystemExit("monitor evidence is unavailable")
if after.get("vendorFeedsAvailable") is False or baseline.get("vendorFeedsAvailable") is False:
    raise SystemExit("vendor evidence is unavailable")
base = {item["id"]: item for item in baseline.get("monitors", [])}
seen = {item["id"] for item in after.get("monitors", [])}
removed = sorted(set(base) - seen)
if removed and after.get("catalogChange") != "monitors-removed":
    raise SystemExit("monitors disappeared: " + ", ".join(removed))
if removed:
    print("operational: catalog removed " + ", ".join(removed))
for item in after.get("monitors", []):
    previous = base.get(item["id"], {})
    was = previous.get("status")
    now = item.get("status")
    kind = item.get("failureKind", "")
    if was == "healthy" and now != "healthy" and kind in {"schema", "binding", "panic"}:
        raise SystemExit(f"{item['id']} failed because of the deploy")
    if was == now and now != "healthy":
        print(f"operational warning: {item['id']} was already {now}")
    elif was == "healthy" and now != "healthy":
        print(f"operational warning: {item['id']} is {now} and was healthy; remote failure is not a rollback")
for feed in after.get("vendorFeeds", []):
    if feed.get("coverage") != "complete":
        reason = str(feed.get("reason") or "")
        suffix = f" ({reason})" if reason.isidentifier() else ""
        print(f"operational warning: {feed['id']} coverage {feed.get('coverage')}{suffix}")
PY

if [ "$fail" -ne 0 ]; then
  echo "correctness: fail"
  exit 1
fi
echo "correctness: pass"
exit 0
