#!/bin/sh
# Print draft, published, or missing for one tag. Does not change the release.
set -eu

tag=${1:?tag}
repo=${GITHUB_REPOSITORY:?}
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
payload=$(gh api --paginate "repos/${repo}/releases?per_page=100")
if [ -z "$payload" ]; then
  echo "the release list was empty" >&2
  exit 1
fi
printf '%s' "$payload" | python3 "$root/classify-release.py" "$tag" | awk 'NR == 1 { print; exit }'
