#!/bin/sh
# Notes for the tagged commit only. The changelog section is the version
# heading, not Unreleased and not a later version. Post-tag work that lives
# above that heading stays out.
set -eu

changelog=${1:?changelog}
tag=${2:?tag}
sha=${3:?sha}
image=${4:?image}
amd_file=${5:?amd64 digest file}
arm_file=${6:?arm64 digest file}
version=${tag#v}
case "$version" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "tag is not a release version" >&2
    exit 1
    ;;
esac
amd=$(tr -d '[:space:]' <"$amd_file")
arm=$(tr -d '[:space:]' <"$arm_file")
section=$(python3 - "$changelog" "$version" <<'PY'
import sys

path, version = sys.argv[1:]
text = open(path, encoding="utf-8").read()
heading = f"## {version}"
if text.startswith(heading):
    start = 0
else:
    found = text.find("\n" + heading)
    if found < 0:
        sys.exit(f"changelog has no {heading} section")
    start = found + 1
rest = text[start + len(heading) :]
next_at = rest.find("\n## ")
body = rest if next_at < 0 else rest[:next_at]
body = body.strip("\n")
if not body.strip():
    sys.exit("changelog section is empty")
sys.stdout.write(body)
if not body.endswith("\n"):
    sys.stdout.write("\n")
PY
)

cat <<EOF
## Install

Download \`watchdog-linux-amd64.tar.gz\`, \`watchdog-linux-arm64.tar.gz\`, and \`SHA256SUMS\`.
Run \`sha256sum -c SHA256SUMS\`, then \`docker load\` each archive.
The multi-arch image is \`${image}\`.
linux/amd64: \`${amd}\`
linux/arm64: \`${arm}\`
Commit: \`${sha}\`
\`v0.3.0\` keeps \`nostr-watchdog-linux-amd64.tar.gz\` and is not republished.

## ${version}

EOF
printf '%s\n' "$section"
