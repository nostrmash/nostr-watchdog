#!/bin/sh
# Accept a deploy only when every required check succeeded for this SHA.
# A skipped, cancelled, failed, pending, or missing check is not a success.
#
# REQUIRED_CHECKS is a newline-separated list of job names.
# JOBS is a newline-separated list of "name<TAB>conclusion".
# Prints accept or reject.
set -u

required=${REQUIRED_CHECKS:-}
jobs=${JOBS:-}

conclusion_for() {
  printf '%s\n' "$jobs" | awk -F '\t' -v name="$1" '
    $1 == name { print $2; found = 1; exit }
    END { if (!found) exit 1 }
  '
}

result=accept
while IFS= read -r name; do
  [ -n "$name" ] || continue
  case $name in
    \#*) continue ;;
  esac
  if ! found=$(conclusion_for "$name"); then
    echo "reject $name missing" >&2
    result=reject
    break
  fi
  if [ "$found" != "success" ]; then
    echo "reject $name $found" >&2
    result=reject
    break
  fi
done <<EOF
$required
EOF
echo "$result"
exit 0
