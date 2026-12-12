#!/bin/sh
# The collector against canned API responses. Nothing here contacts production.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

write_api() {
  dir=$1
  status=$2
  success_at=$3
  coverage=$4
  fault=$5
  mkdir -p "$dir"
  printf '%s\n' "{\"sha\":\"$6\"}" >"$dir/deployment.json"
  printf '%s\n' '{"live":true,"status":"ok"}' >"$dir/healthz.json"
  printf '%s\n' '{"database":"ok","schema":"ok","configuration":"ok"}' >"$dir/readyz.json"
  printf '%s\n' 'challenge' >"$dir/canonical.txt"
  printf '%s\n' 'ok' >"$dir/workers_dev.txt"
  printf '%s\n' '{"scripts":[{"name":"watchdog","crons":["* * * * *"]},{"name":"other","crons":["0 0 * * *"]}]}' >"$dir/schedules.json"
  printf '%s\n' '{"names":["DB","MARMOT_SENDER"]}' >"$dir/bindings.json"
  printf '%s\n' "{\"results\":[{\"job_name\":\"checks\",\"last_success_at\":$success_at,\"last_finished_at\":$success_at,\"last_error\":null,\"run_owner\":\"worker:$6\"}]}" >"$dir/scheduler.json"
  printf '%s\n' "{\"available\":true,\"databaseId\":\"db\",\"durableObject\":\"MARMOT_SENDER\",\"revision\":\"$6\",\"pendingAgeMs\":0,\"conversationReady\":true,\"recipientTokenReady\":true,\"storageIntegrity\":\"checked\"}" >"$dir/authority.json"
  printf '%s\n' "{\"results\":[{\"monitor_id\":\"sfs-web\",\"status\":\"$status\",\"error_class\":\"\"}]}" >"$dir/monitors.json"
  printf '%s\n' "{\"results\":[{\"monitor_id\":\"sfs-alby-hub\",\"coverage\":\"$coverage\",\"error_code\":\"feeds_not_fresh\"}]}" >"$dir/vendor.json"
  if [ "$fault" = "yes" ]; then
    printf '%s\n' '{"results":[{"updated_at":5000,"last_error":"schema_not_ready"}]}' >"$dir/dead.json"
  else
    printf '%s\n' '{"results":[{"updated_at":1000,"last_error":"relay timeout"}]}' >"$dir/dead.json"
  fi
}

write_api "$root/before-api" healthy 1000 unavailable no abcdefabcdefabcdefabcdefabcdefabcdefabcd
write_api "$root/after-api" down 5000 unavailable no abcdefabcdefabcdefabcdefabcdefabcdefabcd
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/before-api" "$root/before"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/after"
# The two observations are different, and neither collect copied itself into both roles.
before=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["monitors"][0]["status"])' "$root/before/observation.json")
after=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["monitors"][0]["status"])' "$root/after/observation.json")
test "$before" = "healthy"
test "$after" = "down"
test "$before" != "$after"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); feed=body["vendorFeeds"][0]; assert feed["coverage"]=="unavailable" and feed["reason"]=="feeds_not_fresh"' "$root/after/after.json"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["newDeployFaults"]==0 and body["available"] is True' "$root/after/dead_letters.json"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is True and body["buildId"]=="abcdefabcdefabcdefabcdefabcdefabcdefabcd"' "$root/after/scheduler.json"
printf '%s\n' '{"results":[{"job_name":"checks","last_success_at":5000,"last_finished_at":5000,"last_error":null,"run_owner":"worker"}]}' >"$root/after-api/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/unnamed"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is False' "$root/unnamed/scheduler.json"
printf '%s\n' "{\"results\":[{\"job_name\":\"checks\",\"last_success_at\":5000,\"last_finished_at\":5000,\"last_error\":null,\"run_owner\":\"worker:abcdefabcdefabcdefabcdefabcdefabcdefabcd\"}]}" >"$root/after-api/scheduler.json"

# No checks row must not satisfy a zero threshold. A success from before the
# upload must not satisfy the post-upload fence. A same-SHA success older than
# the freshness window must not pass a repeat verification.
printf '%s\n' '{"results":[{"job_name":"updates","last_success_at":5000,"last_finished_at":5000,"last_error":null}]}' >"$root/after-api/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=0 NOW_MS=6000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/no-checks"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is False and body["available"] is True' "$root/no-checks/scheduler.json"
printf '%s\n' '{"results":[{"job_name":"checks","last_success_at":1000,"last_finished_at":1000,"last_error":null,"run_owner":"worker:abcdefabcdefabcdefabcdefabcdefabcdefabcd"}]}' >"$root/after-api/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/pre-upload"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is False' "$root/pre-upload/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=0 NOW_MS=400000 CHECKS_FRESH_MS=180000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/stale"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is False' "$root/stale/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=0 NOW_MS=2000 CHECKS_FRESH_MS=180000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/repeat"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is True' "$root/repeat/scheduler.json"
rm "$root/after-api/monitors.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/no-monitors"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["monitorsAvailable"] is False and body["vendorFeedsAvailable"] is True' "$root/no-monitors/after.json"
printf '%s\n' '{"results":[]}' >"$root/after-api/monitors.json"
printf '%s\n' '{"results":[]}' >"$root/after-api/vendor.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/empty-optional"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["monitorsAvailable"] is True and body["vendorFeedsAvailable"] is True and body["vendorFeeds"]==[]' "$root/empty-optional/after.json"

# A checks run that finished after the upload without a success does not pass.
printf '%s\n' '{"results":[{"job_name":"checks","last_success_at":1000,"last_finished_at":5000,"last_error":"check_cycle_failed","run_owner":"worker:abcdefabcdefabcdefabcdefabcdefabcdefabcd"}]}' >"$root/after-api/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/failed"
python3 -c 'import json,sys; body=json.load(open(sys.argv[1])); assert body["successAfterUpload"] is False and body["failedAfterUpload"] is True' "$root/failed/scheduler.json"

# A schema dead letter after the upload is counted. The raw error is not copied through as success.
printf '%s\n' '{"results":[{"updated_at":5000,"last_error":"schema_not_ready panic token=secret"}]}' >"$root/after-api/dead.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/fault"
python3 -c 'import json,sys; text=open(sys.argv[1]).read(); assert "secret" not in text and json.loads(text)["newDeployFaults"]==1' "$root/fault/dead_letters.json"

# Missing authenticated reads stay unavailable.
rm "$root/after-api/dead.json" "$root/after-api/scheduler.json"
EXPECTED_SHA=abcdefabcdefabcdefabcdefabcdefabcdefabcd DEPLOY_STARTED_MS=2000 \
  python3 scripts/production_evidence.py --fixture "$root/after-api" "$root/missing"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["available"] is False' "$root/missing/dead_letters.json"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["available"] is False' "$root/missing/scheduler.json"

# Assemble the real before and after and confirm the verifier sees the difference
# as an external outage, not a deploy failure. Vendor coverage was already incomplete.
mkdir -p "$root/assembled"
cp "$root/after/expected_sha" "$root/after/deployment_sha" "$root/after/healthz.json" \
  "$root/after/readyz.json" "$root/after/schedules.json" "$root/after/bindings.json" \
  "$root/after/scheduler.json" "$root/after/dead_letters.json" "$root/after/canonical.txt" \
  "$root/after/workers_dev.txt" "$root/after/after.json" "$root/after/authority.json" "$root/assembled/"
# The failed scheduler overwrite above is not in after/. Use the first after collect.
# Re-collect a clean after into assembled directly.
write_api "$root/clean-api" down 5000 unavailable no abcdefabcdefabcdefabcdefabcdefabcdefabcd
printf '%s\n' '{"monitors":[{"id":"sfs-web","status":"down","failureKind":"timeout"}],"vendorFeeds":[{"id":"sfs-alby-hub","coverage":"unavailable"}]}' >"$root/assembled/after.json"
cp "$root/before/observation.json" "$root/assembled/baseline.json"
# The clean scheduler from the first after run succeeded.
cp "$root/after/scheduler.json" "$root/assembled/scheduler.json"
out=$(sh scripts/verify-production.sh --fixture "$root/assembled")
printf '%s\n' "$out" | grep -q "correctness: pass"
printf '%s\n' "$out" | grep -q "remote failure is not a rollback"
printf '%s\n' "$out" | grep -q "operational warning: other also has cron triggers"
printf '%s\n' "$out" | grep -q "coverage unavailable"

python3 - <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location("production_evidence", "scripts/production_evidence.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert not mod.looks_like_challenge(403, {}, b"")
assert not mod.looks_like_challenge(403, {}, b'{"error":"access_denied"}')
assert mod.classify_http(403, {}, b'{"error":"access_denied"}') == "fail"
assert mod.looks_like_challenge(503, {"cf-mitigated": "challenge"}, b"")
assert mod.looks_like_challenge(200, {}, b"<!DOCTYPE html>Just a moment")
assert not mod.looks_like_challenge(503, {}, b'{"ready":false,"database":"unavailable"}')
assert not mod.looks_like_challenge(200, {}, b'{"live":true,"status":"ok"}')
assert mod.classify_http(503, {}, b'{"ready":false}') == "fail"
assert mod.classify_http(200, {}, b'{"live":true}') == "ok"
assert mod.classify_http(200, {}, b"Just a moment") == "challenge"

live = {"live": True, "status": "ok"}
ready = {"database": "ok", "schema": "ok", "configuration": "ok"}
challenge = {"available": False, "observation": "challenge"}
failure = {"available": False, "observation": "fail"}
assert mod.document_from("ok", b'{"live":true,"status":"ok"}') == live
assert mod.document_from("challenge", b"Just a moment") == challenge
assert mod.document_from("ok", b"<html>") == failure
assert mod.document_from("fail", b'{"database":"unavailable","schema":"ok","configuration":"ok"}')["database"] == "unavailable"
denied = mod.document_from("fail", b'{"live":true,"status":"ok","database":"ok","schema":"ok","configuration":"ok"}')
assert denied["observation"] == "fail"
assert denied["available"] is False
assert not mod.document_observed(denied)
assert mod.classify_http(403, {}, b'{"live":true,"status":"ok"}') == "fail"
assert not mod.looks_like_challenge(403, {}, b'{"live":true,"status":"ok"}')
assert mod.choose_document(challenge, live) == live
assert mod.choose_document(live, challenge) == live
assert mod.choose_document(challenge, challenge) == challenge
assert mod.choose_document(challenge, failure) == failure
assert mod.choose_document(failure, challenge) == failure
PY

echo "production evidence ok"
