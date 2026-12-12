#!/bin/sh
# The manifest is created from this run's digests. A published retry only
# reads the tag. A mismatched revision or a shared digest is rejected.
set -eu
cd "$(dirname "$0")/.."

bin=$(mktemp -d)
log=$(mktemp)
cat >"$bin/docker" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$DOCKER_LOG"
if [ "$1" = "buildx" ] && [ "$2" = "imagetools" ] && [ "$3" = "inspect" ]; then
  ref=$4
  case "$ref" in
    *@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
      if [ "${WRONG_REVISION:-}" = "1" ]; then
        printf '%s\n' "Platform: linux/amd64" "org.opencontainers.image.revision: 0000000000000000000000000000000000000000"
      else
        printf '%s\n' "Platform: linux/amd64" "org.opencontainers.image.revision: ${EXPECTED_SHA}"
      fi
      ;;
    *@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)
      printf '%s\n' "Platform: linux/arm64" "org.opencontainers.image.revision: ${EXPECTED_SHA}"
      ;;
    ghcr.io/nostrmash/watchdog:0.4.0)
      printf '%s\n' \
        "ghcr.io/nostrmash/watchdog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
        "ghcr.io/nostrmash/watchdog@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      ;;
    *)
      echo "unexpected inspect $ref" >&2
      exit 1
      ;;
  esac
  exit 0
fi
if [ "$1" = "buildx" ] && [ "$2" = "imagetools" ] && [ "$3" = "create" ]; then
  exit 0
fi
echo "unexpected docker $*" >&2
exit 1
EOF
chmod +x "$bin/docker"

sha=974d7f7d870c33dbe9df5cdcbc0eda4d2f092f0d
amd=$(mktemp)
arm=$(mktemp)
printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >"$amd"
printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' >"$arm"
out=$(mktemp)
export DOCKER_LOG="$log" PATH="$bin:$PATH" EXPECTED_SHA="$sha"
: >"$log"
sh scripts/assemble-release-manifest.sh \
  ghcr.io/nostrmash/watchdog 0.4.0 v0.4.0 "$sha" "$amd" "$arm" "$out"
grep -q 'buildx imagetools create --tag ghcr.io/nostrmash/watchdog:0.4.0' "$log"
grep -q 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$log"
grep -q 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' "$log"
if grep -q 'watchdog:0.4.0-amd64' "$log" || grep -q 'watchdog:0.4.0-arm64' "$log"; then
  echo "the manifest used a movable arch tag" >&2
  exit 1
fi

: >"$log"
sh scripts/assemble-release-manifest.sh --check-only \
  ghcr.io/nostrmash/watchdog 0.4.0 v0.4.0 "$sha" "$amd" "$arm" "$out"
if grep -q 'imagetools create' "$log"; then
  echo "a published release moved the manifest" >&2
  exit 1
fi

printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' >"$arm"
if sh scripts/assemble-release-manifest.sh \
  ghcr.io/nostrmash/watchdog 0.4.0 v0.4.0 "$sha" "$amd" "$arm" "$out" >/tmp/assemble-same.txt 2>&1; then
  echo "one digest was accepted for both architectures" >&2
  exit 1
fi

printf '%s\n' 'ghcr.io/nostrmash/watchdog@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' >"$arm"
if WRONG_REVISION=1 sh scripts/assemble-release-manifest.sh \
  ghcr.io/nostrmash/watchdog 0.4.0 v0.4.0 "$sha" "$amd" "$arm" "$out" >/tmp/assemble-revision.txt 2>&1; then
  echo "the wrong image revision was accepted" >&2
  exit 1
fi

echo "assemble manifest ok"
