#!/bin/sh
# upload-artifact stores every uploaded path relative to their least common
# ancestor. These two build directories meet at crates/, so the download is
# watchdog-worker/build and watchdog-marmot-worker/worker/build, not under
# crates/. Wrangler imports the shims from the crate paths.
set -eu

artifact=${1:?}
dest=${2:?}

worker="$artifact/watchdog-worker/build/worker/shim.mjs"
marmot="$artifact/watchdog-marmot-worker/worker/build/worker/shim.mjs"
if [ ! -f "$worker" ] || [ ! -f "$marmot" ]; then
  echo "production bundles are not in the upload-artifact layout" >&2
  exit 1
fi

rm -rf "$dest/crates/watchdog-worker/build" \
  "$dest/crates/watchdog-marmot-worker/worker/build"
mkdir -p "$dest/crates/watchdog-worker" \
  "$dest/crates/watchdog-marmot-worker/worker"
cp -a "$artifact/watchdog-worker/build" "$dest/crates/watchdog-worker/build"
cp -a "$artifact/watchdog-marmot-worker/worker/build" \
  "$dest/crates/watchdog-marmot-worker/worker/build"
test -f "$dest/crates/watchdog-worker/build/worker/shim.mjs"
test -f "$dest/crates/watchdog-marmot-worker/worker/build/worker/shim.mjs"
