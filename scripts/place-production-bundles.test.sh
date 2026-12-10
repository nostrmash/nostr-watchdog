#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

root=$(mktemp -d)
artifact="$root/artifact"
dest="$root/tree"
mkdir -p "$artifact/watchdog-worker/build/worker" \
  "$artifact/watchdog-marmot-worker/worker/build/worker" \
  "$dest/crates/watchdog-worker" \
  "$dest/crates/watchdog-marmot-worker/worker"
printf 'worker\n' >"$artifact/watchdog-worker/build/worker/shim.mjs"
printf 'marmot\n' >"$artifact/watchdog-marmot-worker/worker/build/worker/shim.mjs"
# A shim already in the tree must be replaced by the artifact.
mkdir -p "$dest/crates/watchdog-worker/build/worker"
printf 'stale\n' >"$dest/crates/watchdog-worker/build/worker/shim.mjs"

sh scripts/place-production-bundles.sh "$artifact" "$dest"
test "$(cat "$dest/crates/watchdog-worker/build/worker/shim.mjs")" = "worker"
test "$(cat "$dest/crates/watchdog-marmot-worker/worker/build/worker/shim.mjs")" = "marmot"

if sh scripts/place-production-bundles.sh "$root/missing" "$dest" >/dev/null 2>&1; then
  echo "a missing bundle was accepted" >&2
  exit 1
fi

rm -rf "$root"
echo "place production bundles ok"
