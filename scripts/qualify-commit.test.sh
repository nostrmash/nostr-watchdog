#!/bin/sh
# The release workflow's qualification command, fed realistic API captures.
set -eu
cd "$(dirname "$0")/.."

checks=.github/required-checks.txt
names=$(sed '/^#/d; /^$/d' "$checks")
sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
repo=nostrmash/watchdog

run_json() {
  printf '%s' "$1"
}

job() {
  name=$1
  conclusion=$2
  printf '{"name":"%s","conclusion":"%s","status":"completed"}' "$name" "$conclusion"
}

ci_jobs() {
  first=1
  printf '['
  for name in $names; do
    if [ "$name" = "Gitleaks" ]; then
      continue
    fi
    if [ "$first" -eq 0 ]; then
      printf ','
    fi
    first=0
    conclusion=success
    if [ "$name" = "${FAIL_JOB:-}" ]; then
      conclusion=${FAIL_CONCLUSION:-failure}
    fi
    job "$name" "$conclusion"
  done
  printf ']'
}

scan_jobs() {
  printf '[%s]' "$(job Gitleaks "${GITLEAKS:-success}")"
}

evidence() {
  ci_sha=${CI_SHA:-$sha}
  scan_sha=${SCAN_SHA:-$sha}
  ci_event=${CI_EVENT:-push}
  scan_event=${SCAN_EVENT:-push}
  ci_conclusion=${CI_CONCLUSION:-success}
  scan_conclusion=${SCAN_CONCLUSION:-success}
  ci_repo=${CI_REPO:-$repo}
  total=${CI_TOTAL:-}
  jobs=$(ci_jobs)
  count=$(printf '%s' "$jobs" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
  if [ -n "$total" ]; then
    count=$total
  fi
  cat <<EOF
{"ci_runs":[{"databaseId":101,"name":"CI","headSha":"$ci_sha","event":"$ci_event","conclusion":"$ci_conclusion","status":"completed","headRepository":{"full_name":"$ci_repo"}}],"scan_runs":[{"databaseId":202,"name":"Secret scan","headSha":"$scan_sha","event":"$scan_event","conclusion":"$scan_conclusion","status":"completed","headRepository":{"name":"watchdog","owner":{"login":"nostrmash"}}}],"jobs":{"101":{"total_count":$count,"jobs":$jobs},"202":{"total_count":1,"jobs":$(scan_jobs)}}}
EOF
}

qualify() {
  TRUSTED_REPOSITORY=$repo python3 scripts/qualify-commit.py "$1" "$checks"
}

expect_reject() {
  label=$1
  shift
  if output=$("$@" 2>/dev/null); then
    echo "$label accepted: $output" >&2
    exit 1
  fi
  printf '%s' "$output" | grep -q '^reject '
}

expect_accept() {
  output=$(qualify "$sha")
  if [ "$output" != "accept $sha" ]; then
    echo "valid pair rejected: $output" >&2
    exit 1
  fi
}

expect_reject "missing sha" python3 scripts/qualify-commit.py "$checks" <<EOF
$(evidence)
EOF

expect_reject "incorrect shape" qualify "$sha" <<EOF
{"workflow_runs":[{"id":1,"head_sha":"$sha","event":"push","conclusion":"success"}]}
EOF

expect_reject "unrelated sha" qualify "$sha" <<EOF
$(CI_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb evidence)
EOF

expect_reject "pull request run" qualify "$sha" <<EOF
$(CI_EVENT=pull_request evidence)
EOF

expect_reject "empty sha" python3 scripts/qualify-commit.py "" "$checks" <<EOF
$(evidence)
EOF

# Drop one CI job from an otherwise valid document.
dropped=$(evidence | python3 -c '
import json,sys
doc=json.load(sys.stdin)
jobs=doc["jobs"]["101"]["jobs"]
doc["jobs"]["101"]["jobs"]=jobs[:-1]
doc["jobs"]["101"]["total_count"]=len(jobs)-1
json.dump(doc, sys.stdout)
')
expect_reject "missing job name" qualify "$sha" <<EOF
$dropped
EOF

expect_reject "failed job" qualify "$sha" <<EOF
$(FAIL_JOB=rust FAIL_CONCLUSION=failure evidence)
EOF

expect_reject "cancelled job" qualify "$sha" <<EOF
$(FAIL_JOB=workerd FAIL_CONCLUSION=cancelled evidence)
EOF

expect_reject "skipped job" qualify "$sha" <<EOF
$(FAIL_JOB=coverage FAIL_CONCLUSION=skipped evidence)
EOF

expect_reject "incomplete pages" qualify "$sha" <<EOF
$(CI_TOTAL=99 evidence)
EOF

expect_reject "other repository" qualify "$sha" <<EOF
$(CI_REPO=someone/watchdog evidence)
EOF

expect_accept <<EOF
$(evidence)
EOF

# The same command the workflow uses, with files and paginated job bodies.
tmp=$(mktemp -d)
evidence | python3 -c '
import json,sys
doc=json.load(sys.stdin)
json.dump(doc["ci_runs"], open(sys.argv[1], "w"))
json.dump(doc["scan_runs"], open(sys.argv[2], "w"))
jobs=doc["jobs"]["101"]["jobs"]
mid=max(1, len(jobs)//2)
page1={"total_count":len(jobs),"jobs":jobs[:mid]}
page2={"total_count":len(jobs),"jobs":jobs[mid:]}
open(sys.argv[3], "w").write(json.dumps(page1)+"\n"+json.dumps(page2))
open(sys.argv[4], "w").write(json.dumps(doc["jobs"]["202"]))
' "$tmp/ci.json" "$tmp/scan.json" "$tmp/101.json" "$tmp/202.json"
mkdir -p "$tmp/jobs"
mv "$tmp/101.json" "$tmp/202.json" "$tmp/jobs/"
output=$(TRUSTED_REPOSITORY=$repo python3 scripts/qualify-commit.py "$sha" "$checks" \
  --ci "$tmp/ci.json" --scan "$tmp/scan.json" --jobs-dir "$tmp/jobs")
if [ "$output" != "accept $sha" ]; then
  echo "file interface rejected: $output" >&2
  exit 1
fi
rm -rf "$tmp"

echo "qualify commit ok"
