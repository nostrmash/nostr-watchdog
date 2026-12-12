#!/bin/sh
# The publish step updates an existing release, including a draft, and
# creates one only when the tag has no release. It never publishes a draft.
set -eu
cd "$(dirname "$0")/.."

if grep -n 'gh release' scripts/publish-github-release.sh | grep -Eq -- '--draft|--latest|--prerelease'; then
  echo "a gh release command changes whether the release is a draft" >&2
  exit 1
fi
if grep -Eq -- '--draft=false|--draft false' .github/workflows/release.yml scripts/publish-github-release.sh; then
  echo "the release workflow publishes a draft" >&2
  exit 1
fi

# The image is built from the tagged commit. The workflow file on a
# dispatch comes from the branch that was selected, which is main.
grep -q 'ref: refs/tags/${{ steps.tag.outputs.tag }}' .github/workflows/release.yml
grep -q 'ref: ${{ needs.qualify.outputs.sha }}' .github/workflows/release.yml
grep -q 'test "$(git rev-parse HEAD)" = "${{ needs.qualify.outputs.sha }}"' .github/workflows/release.yml
grep -q 'sh scripts/publish-github-release.sh' .github/workflows/release.yml
# The publish job reads the workflow commit so it can run this script.
# It does not check out the tag, and it does not build the image.
publish=$(awk '/^  publish:/{p=1} p {print}' .github/workflows/release.yml)
printf '%s\n' "$publish" | grep -q 'ref: ${{ github.sha }}'
if printf '%s\n' "$publish" | grep -q 'refs/tags/'; then
  echo "the publish job checks out the tag" >&2
  exit 1
fi

bin=$(mktemp -d)
log=$(mktemp)
cat >"$bin/gh" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$GH_LOG"
if [ "$1" = "api" ]; then
  cat "$GH_API_BODY"
  exit 0
fi
exit 0
EOF
chmod +x "$bin/gh"

notes=$(mktemp)
printf 'notes\n' >"$notes"
export GH_LOG="$log" PATH="$bin:$PATH" GITHUB_REPOSITORY=nostrmash/watchdog

run_case() {
  body=$1
  printf '%s' "$body" >"$bin/body.json"
  : >"$log"
  GH_API_BODY="$bin/body.json" sh scripts/publish-github-release.sh \
    v0.4.0 "$notes" archive.tar.gz SHA256SUMS
}

run_case '[{"tag_name":"v0.3.0","draft":false}][{"tag_name":"v0.4.0","draft":true}]'
grep -q 'api --paginate repos/nostrmash/watchdog/releases?per_page=100' "$log"
grep -q 'release upload v0.4.0 --repo nostrmash/watchdog --clobber archive.tar.gz SHA256SUMS' "$log"
grep -q "release edit v0.4.0 --repo nostrmash/watchdog --title v0.4.0 --notes-file $notes" "$log"
if grep -q 'release create' "$log"; then
  echo "an existing draft was created again" >&2
  exit 1
fi
if grep -Eq -- '--draft|--latest|--prerelease' "$log"; then
  echo "the draft path passed a publish flag" >&2
  exit 1
fi

run_case '[{"tag_name":"v0.3.0","draft":false}]'
if grep -q 'release upload' "$log" || grep -q 'release edit' "$log"; then
  echo "a missing release was edited" >&2
  exit 1
fi
grep -q "release create v0.4.0 --verify-tag --title v0.4.0 --repo nostrmash/watchdog --notes-file $notes archive.tar.gz SHA256SUMS" "$log"
if grep -Eq -- '--draft|--latest|--prerelease' "$log"; then
  echo "the create path passed a publish flag" >&2
  exit 1
fi

if GH_API_BODY="$bin/body.json" sh scripts/publish-github-release.sh \
  v0.4.0 "$notes" archive.tar.gz --draft=false >/tmp/publish-release-flag.txt 2>&1; then
  echo "a publish flag was accepted" >&2
  exit 1
fi
grep -q "refusing a flag" /tmp/publish-release-flag.txt

echo "publish release ok"
