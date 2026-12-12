#!/bin/sh
# Build one multi-arch manifest from the two digests this run pushed.
#
# The sources are registry digests, not the movable arch tags. A later push
# of those tags cannot change which images this manifest contains. After the
# manifest is written, it is read back and rejected unless both digests are
# still the ones named here. Two runs can still race that read-back. The
# caller must not publish the GitHub release when this script fails.
#
# --check-only reads the version tag and does not create or replace it. A
# published release uses that path so a retry cannot substitute another image.
set -eu

check_only=0
if [ "${1:-}" = "--check-only" ]; then
  check_only=1
  shift
fi
repo=${1:?repo}
version=${2:?version}
tag=${3:?tag}
sha=${4:?sha}
amd_file=${5:?amd64 digest file}
arm_file=${6:?arm64 digest file}
out=${7:?inspect output}

amd=$(tr -d '[:space:]' <"$amd_file")
arm=$(tr -d '[:space:]' <"$arm_file")
python3 - "$repo" "$amd" "$arm" <<'PY'
import sys

repo, amd, arm = sys.argv[1:]

def check(ref):
    prefix = repo + "@sha256:"
    if not ref.startswith(prefix) or len(ref) != len(prefix) + 64:
        sys.exit("digest is not a registry digest for this repository")
    if any(char not in "0123456789abcdef" for char in ref[-64:]):
        sys.exit("digest is not hexadecimal")

check(amd)
check(arm)
if amd == arm:
    sys.exit("the two architectures have the same digest")
PY

inspect_platform() {
  platform=$1
  ref=$2
  report=$(mktemp)
  docker buildx imagetools inspect "$ref" >"$report"
  if ! grep -q "Platform: linux/${platform}" "$report" \
    && ! grep -q "Architecture: ${platform}" "$report"; then
    echo "image is not linux/${platform}" >&2
    rm -f "$report"
    exit 1
  fi
  if ! grep -F "org.opencontainers.image.revision" "$report" | grep -F -q "$sha"; then
    echo "image revision is not the qualified commit" >&2
    rm -f "$report"
    exit 1
  fi
  rm -f "$report"
}

inspect_platform amd64 "$amd"
inspect_platform arm64 "$arm"
if [ "$check_only" -eq 0 ]; then
  docker buildx imagetools create --tag "${repo}:${version}" "$amd" "$arm"
  docker buildx imagetools create --tag "${repo}:${tag}" "$amd" "$arm"
fi
docker buildx imagetools inspect "${repo}:${version}" | tee "$out"
for ref in "$amd" "$arm"; do
  short=${ref##*@}
  if ! grep -F -q "$short" "$out"; then
    echo "manifest does not contain this run's digest" >&2
    exit 1
  fi
done
