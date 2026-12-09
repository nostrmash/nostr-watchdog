#!/bin/sh
# Backstop for migration files. A text scan cannot decide compatibility.
# DROP TABLE, DROP COLUMN, and RENAME are refused unless the file says
# `-- migration-class: incompatible` on its own line.
set -eu
cd "$(dirname "$0")/.."

failed=0
for file in migrations/*.sql; do
  if grep -q '^-- migration-class: incompatible$' "$file"; then
    continue
  fi
  if grep -E -n -i 'DROP[[:space:]]+TABLE|DROP[[:space:]]+COLUMN|RENAME[[:space:]]+(TO|COLUMN)' "$file"; then
    echo "$file uses a destructive statement and is not marked incompatible" >&2
    failed=1
  fi
done

exit "$failed"
