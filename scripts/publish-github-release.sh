#!/bin/sh
# Attach archives to a GitHub release for this tag, including a draft.
# Create the release only when the tag has none.
# A draft stays a draft: this script never passes a flag that publishes one.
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
    --draft|--draft=*|--latest|--latest=*|--prerelease|--prerelease=*)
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

payload=$(gh api --paginate "repos/${repo}/releases?per_page=100")
if [ -z "$payload" ]; then
  echo "the release list was empty" >&2
  exit 1
fi
found=$(printf '%s' "$payload" | python3 -c '
import json, sys
tag = sys.argv[1]
raw = sys.stdin.read()
dec = json.JSONDecoder()
index = 0
count = 0
while index < len(raw):
    while index < len(raw) and raw[index].isspace():
        index += 1
    if index >= len(raw):
        break
    value, end = dec.raw_decode(raw, index)
    index = end
    rows = value if isinstance(value, list) else [value]
    for row in rows:
        if isinstance(row, dict) and row.get("tag_name") == tag:
            count += 1
print(count)
' "$tag")

if [ "$found" != "0" ]; then
  gh release upload "$tag" --repo "$repo" --clobber "$@"
  gh release edit "$tag" --repo "$repo" --title "$tag" --notes-file "$notes"
else
  gh release create "$tag" --verify-tag --title "$tag" --repo "$repo" \
    --notes-file "$notes" "$@"
fi
