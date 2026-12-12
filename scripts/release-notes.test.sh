#!/bin/sh
# Release notes come from the tagged version section. Unreleased text,
# including post-tag email and relay work, stays out.
set -eu
cd "$(dirname "$0")/.."

amd=$(mktemp)
arm=$(mktemp)
printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >"$amd"
printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' >"$arm"
notes=$(mktemp)
sh scripts/release-notes.sh CHANGELOG.md v0.4.0 \
  974d7f7d870c33dbe9df5cdcbc0eda4d2f092f0d \
  ghcr.io/nostrmash/watchdog:0.4.0 "$amd" "$arm" >"$notes"
grep -q 'A catalog publish no longer deletes' "$notes"
grep -q '974d7f7d870c33dbe9df5cdcbc0eda4d2f092f0d' "$notes"
grep -q 'nostr-watchdog-linux-amd64.tar.gz' "$notes"
grep -q 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$notes"
if grep -q 'NOTIFY_<PROJECT>_EMAIL' "$notes" \
  || grep -q 'nostr_relay' "$notes" \
  || grep -q 'retry-after' "$notes" \
  || grep -q 'Discord' "$notes"; then
  echo "release notes include work that is not in 0.4.0" >&2
  exit 1
fi

empty=$(mktemp)
cat >"$empty" <<'EOF'
# Changelog

## Unreleased

- later
EOF
if sh scripts/release-notes.sh "$empty" v0.4.0 abc image "$amd" "$arm" >/tmp/release-notes-missing.txt 2>&1; then
  echo "a changelog without 0.4.0 was accepted" >&2
  exit 1
fi

echo "release notes ok"
