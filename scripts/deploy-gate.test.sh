#!/bin/sh
# Demonstrates the production deploy gate without uploading anything.
set -eu
cd "$(dirname "$0")/.."

decide() {
  TARGET_SHA=$1 \
  MAIN_SHA=$2 \
  LIVE_SHA=$3 \
  LIVE_IS_ANCESTOR=$4 \
  CI_CONCLUSION=$5 \
  SCAN_CONCLUSION=$6 \
  TRIGGER=$7 \
  EMERGENCY=$8 \
  EMERGENCY_REASON=$9 \
  sh scripts/deploy-decision.sh
}

plan() {
  LIVE_FORWARD=$1 NEW_REQUIRED=$2 NEW_FILES=$3 APPLIED=$4 sh scripts/schema-plan.sh
}

assert_eq() {
  if [ "$1" != "$2" ]; then
    echo "expected [$2], got [$1]" >&2
    exit 1
  fi
}

# A failed CI run does not deploy. This is the 6bdf3fa case.
assert_eq "$(decide aaa aaa "" "" failure success workflow_run false "")" "skip"
assert_eq "$(decide aaa aaa "" "" cancelled success workflow_run false "")" "skip"
assert_eq "$(decide aaa aaa "" "" success failure workflow_run false "")" "skip"
assert_eq "$(decide aaa aaa "" "" pending success workflow_run false "")" "skip"

# An older queued SHA does not overwrite a newer main, and does not overwrite
# a live revision that is not its ancestor.
assert_eq "$(decide old new old yes success success workflow_run false "")" "skip"
assert_eq "$(decide old new new no success success workflow_run false "")" "skip"

# The qualified SHA deploys when both checks succeeded and it is main.
assert_eq "$(decide new new old yes success success workflow_run false "")" "deploy"
# Repeating the same revision is allowed.
assert_eq "$(decide new new new yes success success workflow_run false "")" "deploy"
# The first deploy, with nothing live yet.
assert_eq "$(decide new new "" "" success success workflow_run false "")" "deploy"

# A normal dispatch cannot sneak past CI, and an emergency needs a reason.
assert_eq "$(decide new new old yes success success workflow_dispatch false "")" "refuse"
assert_eq "$(decide new new old yes failure failure workflow_dispatch true "")" "refuse"
assert_eq "$(decide new new old yes failure failure workflow_dispatch true "ci is down")" "deploy"
# An emergency flag on a push event is ignored as a deploy and refused.
assert_eq "$(decide new new old yes failure failure workflow_run true "ci is down")" "refuse"

# Compatibility revision: the id is known to the live binary and this upload
# does not require it, so nothing is applied.
assert_eq "$(plan 0002_future 0001_init 0001_init,0002_future 0001_init)" "NONE"
# Migration revision: the live binary declared the id, so it may be applied.
assert_eq "$(plan 0002_future 0001_init,0002_future 0001_init,0002_future 0001_init)" "APPLY 0002_future"
# Applying before the compatibility revision is live is refused.
if plan "" 0001_init,0002_future 0001_init,0002_future 0001_init >/tmp/schema-plan-stop.txt 2>/dev/null; then
  echo "expected the schema plan to stop" >&2
  exit 1
fi
grep -q "0002_future" /tmp/schema-plan-stop.txt
# A repeated deploy applies nothing.
assert_eq "$(plan 0002_future 0001_init,0002_future 0001_init,0002_future 0001_init,0002_future)" "NONE"

mig=$(mktemp -d)
mkdir -p "$mig/live" "$mig/next"
printf 'same\n' >"$mig/live/0001_init.sql"
printf 'same\n' >"$mig/next/0001_init.sql"
printf 'new\n' >"$mig/next/0002_future.sql"
assert_eq "$(CANDIDATE_DIR=$mig/next LIVE_DIR=$mig/live LIVE_FORWARD=0002_future APPLIED=0001_init sh scripts/migration-set.sh)" "APPLY 0002_future"
assert_eq "$(CANDIDATE_DIR=$mig/next LIVE_DIR=$mig/live LIVE_FORWARD=0002_future APPLIED=0001_init,0002_future sh scripts/migration-set.sh)" "NONE"
if CANDIDATE_DIR=$mig/next LIVE_DIR=$mig/live LIVE_FORWARD= APPLIED=0001_init sh scripts/migration-set.sh >/tmp/migration-set-stop.txt 2>/dev/null; then
  echo "an undeclared migration was authorized" >&2
  exit 1
fi
grep -q "0002_future" /tmp/migration-set-stop.txt
printf 'same\n' >"$mig/live/0003_missed.sql"
printf 'same\n' >"$mig/next/0003_missed.sql"
if CANDIDATE_DIR=$mig/next LIVE_DIR=$mig/live LIVE_FORWARD=0002_future,0003_missed APPLIED=0001_init sh scripts/migration-set.sh >/tmp/migration-set-unexpected.txt 2>/dev/null; then
  echo "an unexpected pending migration was authorized" >&2
  exit 1
fi
grep -q "0003_missed" /tmp/migration-set-unexpected.txt
printf 'changed\n' >"$mig/next/0001_init.sql"
if CANDIDATE_DIR=$mig/next LIVE_DIR=$mig/live LIVE_FORWARD= APPLIED=0001_init,0003_missed sh scripts/migration-set.sh >/tmp/migration-set-edit.txt 2>/dev/null; then
  echo "an edited applied migration was authorized" >&2
  exit 1
fi
grep -q "0001_init changed" /tmp/migration-set-edit.txt

sh scripts/check-migrations.sh

checks=$(sed '/^#/d; /^$/d' .github/required-checks.txt)
jobs=$(printf '%s\n' "$checks" | awk '{print $0 "\tsuccess"}')
assert_eq "$(REQUIRED_CHECKS="$checks" JOBS="$jobs" sh scripts/qualify-jobs.sh)" "accept"
# A skipped required job is not a success, and an unrelated success does not fill it.
jobs=$(printf '%s\n' "$checks" | awk 'NR==1 {print $0 "\tskipped"; next} {print $0 "\tsuccess"}')
assert_eq "$(REQUIRED_CHECKS="$checks" JOBS="$jobs" sh scripts/qualify-jobs.sh)" "reject"
jobs=$(printf '%s\tsuccess\nunrelated\tsuccess\n' rust)
assert_eq "$(REQUIRED_CHECKS="$checks" JOBS="$jobs" sh scripts/qualify-jobs.sh)" "reject"
pair=$(printf '%s\n%s\n' \
  '[{"databaseId":11,"headSha":"abc","event":"push","conclusion":"success"}]' \
  '[{"databaseId":22,"headSha":"abc","event":"push","conclusion":"success"}]')
assert_eq "$(printf '%s\n' "$pair" | python3 scripts/select-qualified-runs.py abc)" "11 22"
skipped=$(printf '%s\n%s\n' \
  '[{"databaseId":11,"headSha":"abc","event":"push","conclusion":"success"}]' \
  '[{"databaseId":22,"headSha":"abc","event":"push","conclusion":"skipped"}]')
assert_eq "$(printf '%s\n' "$skipped" | python3 scripts/select-qualified-runs.py abc)" ""
newer=$(mktemp)
printf '%s\n' '{"deployments":[
  {"created_on":"2026-12-08T21:00:00Z","annotations":{"workers/message":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
  {"created_on":"2026-12-09T09:00:00Z","annotations":{"workers/message":"emergency octo: relay down bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
]}' >"$newer"
assert_eq "$(python3 scripts/live-revision.py "$newer")" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
single=$(mktemp)
printf '%s\n' '{"id":"deploy-1","created_on":"2026-12-09T16:29:31.790963Z","annotations":{"workers/message":"cccccccccccccccccccccccccccccccccccccccc"},"versions":[{"version_id":"v1","percentage":100}]}' >"$single"
assert_eq "$(python3 scripts/live-revision.py "$single")" "cccccccccccccccccccccccccccccccccccccccc"
empty=$(mktemp)
printf '%s\n' '{}' >"$empty"
assert_eq "$(python3 scripts/live-revision.py "$empty")" ""
if python3 scripts/live-revision.py "$newer" >/dev/null; then
  :
fi
broken=$(mktemp)
printf '%s\n' '{"deployments":[{"created_on":"2026-12-09T09:00:00Z","annotations":{"workers/message":"not-a-sha"}}]}' >"$broken"
if python3 scripts/live-revision.py "$broken" >/dev/null; then
  echo "an unreadable live revision must fail" >&2
  exit 1
fi

sh scripts/qualify-commit.test.sh
sh scripts/place-production-bundles.test.sh

bundle=$(mktemp -d)
mkdir -p "$bundle/crates/watchdog-worker/build/worker" \
  "$bundle/crates/watchdog-marmot-worker/worker/build/worker"
printf 'worker\n' >"$bundle/crates/watchdog-worker/build/worker/shim.mjs"
printf 'marmot\n' >"$bundle/crates/watchdog-marmot-worker/worker/build/worker/shim.mjs"
archive=$(mktemp)
sh scripts/pack-production-bundles.sh "$bundle" "$archive"
tar -tf "$archive" | grep -qx 'crates/watchdog-worker/build/worker/shim.mjs'
tar -tf "$archive" | grep -qx 'crates/watchdog-marmot-worker/worker/build/worker/shim.mjs'
restored=$(mktemp -d)
sh scripts/restore-production-bundles.sh "$archive" "$restored"
assert_eq "$(cat "$restored/crates/watchdog-worker/build/worker/shim.mjs")" "worker"
assert_eq "$(cat "$restored/crates/watchdog-marmot-worker/worker/build/worker/shim.mjs")" "marmot"

# The release smoke test must hand its shell token to the container. A bare
# `-e OPERATOR_TOKEN` reads the process environment and leaves the container
# with no token, so the diagnostics check is rejected.
if grep -Eq -- '-e OPERATOR_TOKEN( |\\|$)' .github/workflows/release.yml; then
  echo "release smoke passes an unexported OPERATOR_TOKEN" >&2
  exit 1
fi
grep -q 'OPERATOR_TOKEN=${OPERATOR_TOKEN}' .github/workflows/release.yml

sh scripts/publish-github-release.test.sh
sh scripts/release-notes.test.sh
sh scripts/assemble-release-manifest.test.sh
sh scripts/record-image-digest.test.sh

echo "deploy gate ok"
