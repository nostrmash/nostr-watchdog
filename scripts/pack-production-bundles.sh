#!/bin/sh
# Pack the two release build directories with their repository paths.
# upload-artifact v4 uses the least common ancestor of several paths as the
# archive root. Listing both build directories that way drops crates/ and the
# deploy job cannot resolve the worker shims. One tar keeps the paths.
set -eu
root=${1:?tree}
out=${2:?archive}
cd "$root"
test -s crates/watchdog-worker/build/worker/shim.mjs
test -s crates/watchdog-marmot-worker/worker/build/worker/shim.mjs
tar -cf "$out" \
  crates/watchdog-worker/build \
  crates/watchdog-marmot-worker/worker/build
