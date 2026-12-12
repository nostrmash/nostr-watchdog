#!/bin/sh
# Record the digest of the image this run pushed.
# The push log is the source. When the local image also has a RepoDigest for
# the same name, it must be that same digest. A later move of the registry
# tag is not read here.
set -eu

image=${1:?image}
push_log=${2:?push log}
inspect_file=${3:?inspect output}
out=${4:?digest file}
name=${image%%:*}
pushed=$(sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' "$push_log" | tail -n 1)
if [ -z "$pushed" ]; then
  echo "push did not report a digest" >&2
  exit 1
fi
inspected=$(awk -v prefix="${name}@" 'index($0, prefix) == 1 { print; exit }' "$inspect_file")
if [ -n "$inspected" ]; then
  case "$inspected" in
    "${name}@${pushed}") ;;
    *)
      echo "push digest does not match the local image" >&2
      exit 1
      ;;
  esac
  printf '%s\n' "$inspected" >"$out"
else
  printf '%s\n' "${name}@${pushed}" >"$out"
fi
