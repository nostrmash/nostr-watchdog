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

sh scripts/check-migrations.sh

echo "deploy gate ok"
