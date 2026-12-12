#!/bin/sh
# The recorded digest is the one this push reported. A local RepoDigest that
# disagrees is rejected. An empty local list does not invent a different one.
set -eu
cd "$(dirname "$0")/.."

image=ghcr.io/nostrmash/watchdog:0.4.0-amd64
digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
push=$(mktemp)
inspect=$(mktemp)
out=$(mktemp)
printf '%s\n' "0.4.0-amd64: digest: ${digest} size: 1234" >"$push"
printf '%s\n' "ghcr.io/nostrmash/watchdog@${digest}" >"$inspect"
sh scripts/record-image-digest.sh "$image" "$push" "$inspect" "$out"
grep -qx "ghcr.io/nostrmash/watchdog@${digest}" "$out"

: >"$inspect"
sh scripts/record-image-digest.sh "$image" "$push" "$inspect" "$out"
grep -qx "ghcr.io/nostrmash/watchdog@${digest}" "$out"

printf '%s\n' "ghcr.io/nostrmash/watchdog@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" >"$inspect"
if sh scripts/record-image-digest.sh "$image" "$push" "$inspect" "$out" >/tmp/record-digest-mismatch.txt 2>&1; then
  echo "a different local digest was accepted" >&2
  exit 1
fi

printf '%s\n' "pushed without a digest line" >"$push"
if sh scripts/record-image-digest.sh "$image" "$push" "$inspect" "$out" >/tmp/record-digest-missing.txt 2>&1; then
  echo "a push without a digest was accepted" >&2
  exit 1
fi

echo "record digest ok"
