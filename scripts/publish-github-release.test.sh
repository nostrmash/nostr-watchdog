#!/bin/sh
# A draft is updated in place and is not published here. A missing release is
# created as a draft. publish-draft-release.sh is the only command that
# publishes, and the workflow calls it after the last manifest check.
# A published release is not passed --clobber.
set -eu
cd "$(dirname "$0")/.."

if grep -n 'gh release' scripts/publish-github-release.sh | grep -Eq -- '--draft=|--latest|--prerelease'; then
  echo "a gh release command publishes or marks a prerelease" >&2
  exit 1
fi
if grep -n 'gh release' scripts/publish-github-release.sh | grep -v 'release create' | grep -q -- '--draft'; then
  echo "an upload or edit changes draft state" >&2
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
grep -q 'sh scripts/publish-draft-release.sh' .github/workflows/release.yml
grep -q 'sh scripts/assemble-release-manifest.sh' .github/workflows/release.yml
grep -q 'sha256sum -c SHA256SUMS' .github/workflows/release.yml
grep -q 'name: tagged-changelog' .github/workflows/release.yml
grep -q 'dist/tagged-changelog/CHANGELOG.md' .github/workflows/release.yml
grep -q 'path: trusted' .github/workflows/release.yml
grep -q 'trusted/scripts/record-image-digest.sh' .github/workflows/release.yml
grep -q 'group: release-image' .github/workflows/release.yml
grep -q 'cancel-in-progress: false' .github/workflows/release.yml
grep -q 'watchdog-linux-${ARCH}.digest' .github/workflows/release.yml
if grep -q 'docker manifest create' .github/workflows/release.yml; then
  echo "the manifest is assembled from movable tags" >&2
  exit 1
fi
if grep -q -- '--clobber' scripts/publish-draft-release.sh; then
  echo "publishing a draft also replaces assets" >&2
  exit 1
fi
grep -q -- '--draft=false' scripts/publish-draft-release.sh
# The publish job reads the workflow commit so it can run this script.
# It does not check out the tag, and it does not build the image.
publish=$(awk '/^  publish:/{p=1} p {print}' .github/workflows/release.yml)
printf '%s\n' "$publish" | grep -q 'ref: ${{ github.sha }}'
if printf '%s\n' "$publish" | grep -q 'refs/tags/'; then
  echo "the publish job checks out the tag" >&2
  exit 1
fi
awk '
  /sha256sum -c SHA256SUMS/ { checks = NR }
  /assemble-release-manifest.sh --check-only/ { last = NR }
  /publish-draft-release.sh/ { publish = NR }
  END {
    if (checks == 0 || last == 0 || publish == 0 || checks > last || last > publish)
      exit 1
  }
' .github/workflows/release.yml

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
grep -q "release create v0.4.0 --draft --verify-tag --title v0.4.0 --repo nostrmash/watchdog --notes-file $notes archive.tar.gz SHA256SUMS" "$log"
if grep -Eq -- '--latest|--prerelease|--draft=false' "$log"; then
  echo "the create path published the release" >&2
  exit 1
fi

run_case '[{"tag_name":"v0.4.0","draft":false,"immutable":true,"assets":[{"name":"archive.tar.gz"},{"name":"SHA256SUMS"}]}]'
if grep -q 'release upload' "$log" || grep -q 'release edit' "$log" || grep -q -- '--clobber' "$log"; then
  echo "a published release was replaced" >&2
  exit 1
fi

run_case '[{"tag_name":"v0.4.0","draft":false,"immutable":true,"assets":[{"name":"SHA256SUMS"}]}]'
grep -q 'release upload v0.4.0 --repo nostrmash/watchdog archive.tar.gz' "$log"
if grep -q -- '--clobber' "$log"; then
  echo "a published release was passed --clobber" >&2
  exit 1
fi
if grep -q 'release edit' "$log"; then
  echo "a published release's notes were edited" >&2
  exit 1
fi
if grep -q 'upload v0.4.0 --repo nostrmash/watchdog SHA256SUMS' "$log"; then
  echo "an existing published asset was uploaded again" >&2
  exit 1
fi

if GH_API_BODY="$bin/body.json" sh scripts/publish-github-release.sh \
  v0.4.0 "$notes" archive.tar.gz --draft=false >/tmp/publish-release-flag.txt 2>&1; then
  echo "a publish flag was accepted" >&2
  exit 1
fi
grep -q "refusing a flag" /tmp/publish-release-flag.txt

printf '%s' '[{"tag_name":"v0.4.0","draft":true}]' >"$bin/body.json"
: >"$log"
GH_API_BODY="$bin/body.json" sh scripts/publish-draft-release.sh v0.4.0
grep -q 'release edit v0.4.0 --repo nostrmash/watchdog --draft=false' "$log"
if grep -q 'release upload' "$log" || grep -q -- '--clobber' "$log"; then
  echo "publishing a draft replaced its assets" >&2
  exit 1
fi

printf '%s' '[{"tag_name":"v0.4.0","draft":false,"immutable":true}]' >"$bin/body.json"
: >"$log"
GH_API_BODY="$bin/body.json" sh scripts/publish-draft-release.sh v0.4.0
if grep -q 'release edit' "$log"; then
  echo "an already published release was edited" >&2
  exit 1
fi

printf '%s' '[{"tag_name":"v0.3.0","draft":false}]' >"$bin/body.json"
if GH_API_BODY="$bin/body.json" sh scripts/publish-draft-release.sh v0.4.0 >/tmp/publish-missing.txt 2>&1; then
  echo "a missing release was published" >&2
  exit 1
fi

echo "publish release ok"
