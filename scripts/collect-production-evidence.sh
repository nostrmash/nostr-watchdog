#!/bin/sh
# Capture one observation for scripts/verify-production.sh.
# Pass a fixture directory as the second argument to avoid production.
# Live mode does not send an alert and does not print credentials.
set -eu
out=${1:?evidence directory}
if [ -n "${EVIDENCE_FIXTURE:-}" ]; then
  EXPECTED_SHA=${EXPECTED_SHA:?} python3 scripts/production_evidence.py --fixture "$EVIDENCE_FIXTURE" "$out"
  exit 0
fi
exec python3 scripts/production_evidence.py --live "$out"
