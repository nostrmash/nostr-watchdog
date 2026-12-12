#!/bin/sh
# Publish a draft after the caller has already checked the images and archives.
# A published release is left unchanged. This script does not upload assets.
set -eu

tag=${1:?tag}
repo=${GITHUB_REPOSITORY:?}
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
payload=$(gh api --paginate "repos/${repo}/releases?per_page=100")
if [ -z "$payload" ]; then
  echo "the release list was empty" >&2
  exit 1
fi
action=$(printf '%s' "$payload" | python3 "$root/classify-release.py" "$tag" | awk 'NR == 1 { print; exit }')
case "$action" in
  draft)
    gh release edit "$tag" --repo "$repo" --draft=false
    ;;
  published)
    echo "release $tag is already published"
    ;;
  missing)
    echo "release $tag does not exist" >&2
    exit 1
    ;;
  *)
    echo "unexpected release state" >&2
    exit 1
    ;;
esac
