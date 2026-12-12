#!/bin/sh
# Attach archives to the GitHub release for this tag.
# A draft may be replaced, because a retry of an unpublished release is the
# same release. A published release is not passed --clobber: an asset that is
# already there is left alone, and a missing one is uploaded only as a new
# name. This script never publishes a draft. The caller does that after the
# image and checksum checks, with publish-draft-release.sh.
set -eu

tag=${1:?tag}
notes=${2:?notes}
shift 2
if [ "$#" -eq 0 ]; then
  echo "no release assets" >&2
  exit 1
fi
for arg in "$@"; do
  case "$arg" in
    --draft|--draft=*|--latest|--latest=*|--prerelease|--prerelease=*|--clobber)
      echo "refusing a flag that changes whether a release is a draft" >&2
      exit 1
      ;;
  esac
done
repo=${GITHUB_REPOSITORY:?}
if [ ! -f "$notes" ]; then
  echo "notes file is missing" >&2
  exit 1
fi
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
payload=$(gh api --paginate "repos/${repo}/releases?per_page=100")
if [ -z "$payload" ]; then
  echo "the release list was empty" >&2
  exit 1
fi
plan=$(printf '%s' "$payload" | python3 "$root/classify-release.py" "$tag" "$@")
action=$(printf '%s\n' "$plan" | awk 'NR == 1 { print; exit }')
case "$action" in
  missing)
    # Stay a draft until publish-draft-release.sh runs after the last check.
    gh release create "$tag" --draft --verify-tag --title "$tag" --repo "$repo" \
      --notes-file "$notes" "$@"
    ;;
  draft)
    gh release upload "$tag" --repo "$repo" --clobber "$@"
    gh release edit "$tag" --repo "$repo" --title "$tag" --notes-file "$notes"
    ;;
  published)
    for path in "$@"; do
      name=$(basename "$path")
      kind=$(printf '%s\n' "$plan" | awk -v name="$name" '$2 == name { print $1; exit }')
      case "$kind" in
        skip) ;;
        upload)
          gh release upload "$tag" --repo "$repo" "$path"
          ;;
        *)
          echo "no plan for $name" >&2
          exit 1
          ;;
      esac
    done
    ;;
  *)
    echo "unexpected release state" >&2
    exit 1
    ;;
esac
