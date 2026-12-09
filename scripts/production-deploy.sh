#!/bin/sh
# Upload one qualified SHA. Called only after scripts/deploy-decision.sh has
# already accepted the CI result. This script re-checks the live revision so
# an older queued job cannot overwrite a newer one, then applies only a
# migration the live revision declared.
set -eu
cd "$(dirname "$0")/.."

config=wrangler.production.toml
sha=${SHA:?}
message=${DEPLOY_MESSAGE:?}

ids_from_tree() {
  rev=$1
  git ls-tree -r --name-only "$rev" migrations 2>/dev/null |
    sed -n 's#^migrations/\(.*\)\.sql$#\1#p' |
    paste -sd, -
}

strip_ids() {
  printf '%s\n' "$1" | sed '/^$/d; /^#/d' | paste -sd, -
}

status_file=$(mktemp)
if ! pnpm exec wrangler deployments status --config "$config" --json >"$status_file"; then
  echo "cannot read the live deployment" >&2
  exit 1
fi
if ! live=$(python3 scripts/live-revision.py "$status_file"); then
  echo "the live deployment identity cannot be read" >&2
  exit 1
fi

if [ -n "$live" ] && [ "$live" != "$sha" ]; then
  if ! git cat-file -e "$live^{commit}" 2>/dev/null; then
    git fetch origin "$live" || true
  fi
  if git merge-base --is-ancestor "$live" "$sha"; then
    ancestor=yes
  else
    ancestor=no
  fi
else
  ancestor=yes
fi

decision=$(
  TARGET_SHA="$sha" \
  MAIN_SHA="$sha" \
  LIVE_SHA="$live" \
  LIVE_IS_ANCESTOR="$ancestor" \
  CI_CONCLUSION=success \
  SCAN_CONCLUSION=success \
  TRIGGER=workflow_run \
  EMERGENCY=false \
  EMERGENCY_REASON= \
  sh scripts/deploy-decision.sh
)
if [ "$decision" != "deploy" ]; then
  echo "refusing upload: live revision ${live:-none} is not behind $sha" >&2
  exit 1
fi

if [ -n "$live" ] && git cat-file -e "$live^{commit}" 2>/dev/null; then
  live_files=$(ids_from_tree "$live")
  live_forward=$(strip_ids "$(git show "$live:schema/forward-compatible.txt" 2>/dev/null || true)")
else
  live_files=
  live_forward=
fi
new_files=$(ls migrations/*.sql | sed 's#migrations/##; s#\.sql$##' | paste -sd, -)
new_ids=
old_ifs=$IFS
IFS=,
# shellcheck disable=SC2086
set -- $new_files
IFS=$old_ifs
for id in "$@"; do
  [ -n "$id" ] || continue
  case ",$live_files," in
    *",$id,"*) ;;
    *)
      if [ -n "$new_ids" ]; then
        new_ids=$new_ids,$id
      else
        new_ids=$id
      fi
      ;;
  esac
done

ledger_file=$(mktemp)
if ! pnpm exec wrangler d1 execute DB --remote --config "$config" --command "SELECT name FROM d1_migrations ORDER BY id" --json >"$ledger_file"; then
  echo "cannot read the D1 migration ledger" >&2
  exit 1
fi
if ! applied=$(python3 - "$ledger_file" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(3)
names = []
saw_results = False
def walk(node):
    global saw_results
    if isinstance(node, dict):
        if isinstance(node.get("results"), list):
            saw_results = True
            for row in node["results"]:
                name = row.get("name") if isinstance(row, dict) else None
                if isinstance(name, str) and name:
                    names.append(name.removesuffix(".sql"))
        for value in node.values():
            walk(value)
    elif isinstance(node, list):
        for value in node:
            walk(value)
walk(data)
if not saw_results:
    raise SystemExit(3)
print(",".join(names))
PY
); then
  echo "the D1 migration ledger cannot be read" >&2
  exit 1
fi

set +e
plan=$(LIVE_FORWARD="$live_forward" NEW_REQUIRED="$new_ids" NEW_FILES="$new_ids" APPLIED="$applied" sh scripts/schema-plan.sh)
plan_status=$?
set -e
printf '%s\n' "$plan"
if [ "$plan_status" -ne 0 ]; then
  exit "$plan_status"
fi
if printf '%s\n' "$plan" | grep -q '^APPLY '; then
  pnpm exec wrangler d1 migrations apply DB --remote --config "$config"
fi

pnpm exec wrangler deploy --config "$config" --message "$message"
echo "uploaded $sha"
