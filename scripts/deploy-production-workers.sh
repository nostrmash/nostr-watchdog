#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

commit=$(git rev-parse HEAD)
config=wrangler.production.toml
secrets_file=false
for arg in "$@"; do
  case "$arg" in
    --secrets-file | --secrets-file=*) secrets_file=true ;;
  esac
done

# A missing Worker must not be created without the original secrets. Wrangler
# also rejects that deploy, before upload, when secrets.required is unmet.
if [ "$secrets_file" = false ] && ! wrangler deployments status --config "$config" >/dev/null 2>&1; then
  echo "watchdog does not exist yet. Pass --secrets-file with the original production secrets before transferring MarmotSender." >&2
  exit 1
fi

wrangler deploy --config "$config" --message "$commit" "$@"
