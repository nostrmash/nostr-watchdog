#!/bin/sh
# Which migration files this deploy may apply.
#
# LIVE_FORWARD, NEW_REQUIRED, NEW_FILES, and APPLIED are comma-separated ids.
# Prints APPLY <id> lines, or NONE. Exits 1 and prints STOP when the revision
# being uploaded requires an id the live revision has not declared.
set -u

live=${LIVE_FORWARD:-}
required=${NEW_REQUIRED:-}
files=${NEW_FILES:-}
applied=${APPLIED:-}

contains() {
  list=$1
  item=$2
  old_ifs=$IFS
  IFS=,
  # shellcheck disable=SC2086
  set -- $list
  IFS=$old_ifs
  for candidate in "$@"; do
    if [ "$candidate" = "$item" ]; then
      return 0
    fi
  done
  return 1
}

old_ifs=$IFS
IFS=,
# shellcheck disable=SC2086
set -- $required
IFS=$old_ifs
for id in "$@"; do
  [ -n "$id" ] || continue
  if contains "$applied" "$id"; then
    continue
  fi
  if ! contains "$live" "$id"; then
    echo "STOP live revision has not declared $id forward compatible"
    exit 1
  fi
  if ! contains "$files" "$id"; then
    echo "STOP migration file for $id is not in this revision"
    exit 1
  fi
done

count=0
old_ifs=$IFS
IFS=,
# shellcheck disable=SC2086
set -- $files
IFS=$old_ifs
for id in "$@"; do
  [ -n "$id" ] || continue
  if contains "$applied" "$id"; then
    continue
  fi
  if contains "$required" "$id" && contains "$live" "$id"; then
    echo "APPLY $id"
    count=$((count + 1))
  fi
done

if [ "$count" -eq 0 ]; then
  echo NONE
fi
exit 0
