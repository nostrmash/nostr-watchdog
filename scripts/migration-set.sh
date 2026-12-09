#!/bin/sh
# The exact migration set Wrangler would apply, and whether each id is allowed.
#
# CANDIDATE_DIR  directory of *.sql files in the revision being uploaded
# LIVE_DIR       the same files from the revision that is already live.
#                Missing files are new. A file that exists in both trees and
#                differs is immutable history and stops the deploy.
# APPLIED        comma-separated ledger ids, without the .sql suffix
# LIVE_FORWARD   comma-separated ids the live revision declared and will not
#                apply itself
#
# Prints APPLY <id> in filename order, or STOP <reason>. Exit 1 on STOP.
# An id that was already in the live tree and is missing from the ledger is
# unexpected: this deploy does not apply it. A new id is applied only when
# the live revision declared it.
set -u

candidate=${CANDIDATE_DIR:?}
live=${LIVE_DIR:?}
applied=${APPLIED:-}
forward=${LIVE_FORWARD:-}

contains() {
  list=$1
  item=$2
  old_ifs=$IFS
  IFS=,
  # shellcheck disable=SC2086
  set -- $list
  IFS=$old_ifs
  for candidate_id in "$@"; do
    if [ "$candidate_id" = "$item" ]; then
      return 0
    fi
  done
  return 1
}

apply=
for path in "$candidate"/*.sql; do
  [ -f "$path" ] || continue
  id=$(basename "$path" .sql)
  if contains "$applied" "$id"; then
    if [ -f "$live/$id.sql" ] && ! cmp -s "$path" "$live/$id.sql"; then
      echo "STOP $id changed after it was applied"
      exit 1
    fi
    continue
  fi
  if [ -f "$live/$id.sql" ]; then
    if ! cmp -s "$path" "$live/$id.sql"; then
      echo "STOP $id changed and is not in the ledger"
      exit 1
    fi
    echo "STOP $id is pending and was already in the live revision"
    exit 1
  fi
  if ! contains "$forward" "$id"; then
    echo "STOP live revision has not declared $id forward compatible"
    exit 1
  fi
  apply="$apply $id"
done

if [ -z "$apply" ]; then
  echo NONE
  exit 0
fi
for id in $apply; do
  echo "APPLY $id"
done
exit 0
