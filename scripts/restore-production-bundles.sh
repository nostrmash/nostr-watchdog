#!/bin/sh
# Unpack a production-bundles archive onto a checkout.
set -eu
archive=${1:?archive}
dest=${2:?destination}
tar -xf "$archive" -C "$dest"
test -s "$dest/crates/watchdog-worker/build/worker/shim.mjs"
test -s "$dest/crates/watchdog-marmot-worker/worker/build/worker/shim.mjs"
