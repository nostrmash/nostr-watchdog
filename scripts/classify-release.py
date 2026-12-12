#!/usr/bin/env python3
"""Classify one GitHub release list for a tag.

Stdin is the `gh api` releases payload, including pages concatenated
without a comma. Arguments are the tag and the local asset paths.
Stdout is `missing`, `draft`, or `published` plus `skip` or `upload`
lines for a published release. A published release is never a request
to replace an existing asset.
"""

import json
import os
import sys


def releases(raw):
    decoder = json.JSONDecoder()
    index = 0
    while index < len(raw):
        while index < len(raw) and raw[index].isspace():
            index += 1
        if index >= len(raw):
            break
        value, end = decoder.raw_decode(raw, index)
        index = end
        rows = value if isinstance(value, list) else [value]
        for row in rows:
            if isinstance(row, dict) and "tag_name" in row:
                yield row


def main():
    tag = sys.argv[1]
    names = [os.path.basename(path) for path in sys.argv[2:]]
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stderr.write("the release list was empty\n")
        return 1
    found = [row for row in releases(raw) if row.get("tag_name") == tag]
    if len(found) > 1:
        sys.stderr.write("more than one release uses this tag\n")
        return 1
    if not found:
        print("missing")
        return 0
    row = found[0]
    if row.get("draft") is True:
        print("draft")
        return 0
    if row.get("draft") is not False:
        sys.stderr.write("the release draft field is missing\n")
        return 1
    present = set()
    for asset in row.get("assets") or []:
        if isinstance(asset, dict) and asset.get("name"):
            present.add(asset["name"])
    print("published")
    for name in names:
        print(("skip " if name in present else "upload ") + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
