#!/usr/bin/env python3
"""Print the commit SHA of the newest deployment in wrangler JSON.

Accepts a deployments list or the single object printed by
`wrangler deployments status --json`. Exits 0 and prints nothing when the
document is an empty object or list, which is a Worker with no deployment
yet. Exits 3 when a deployment exists but its commit cannot be read. The SHA
is the last 40-hex token of workers/message, so an emergency message can
carry a reason and the SHA.
"""

import json
import re
import sys

PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")


def sha_from_message(message):
    for token in reversed(str(message).split()):
        if PATTERN.match(token):
            return token
    return ""


def message_of(node):
    if not isinstance(node, dict):
        return ""
    annotations = node.get("annotations") or {}
    if isinstance(annotations, dict):
        return annotations.get("workers/message") or ""
    return ""


def deployments(data):
    if isinstance(data, dict):
        result = data.get("result")
        if isinstance(result, dict) and isinstance(result.get("deployments"), list):
            return result["deployments"]
        if isinstance(data.get("deployments"), list):
            return data["deployments"]
        # `wrangler deployments status --json` prints the latest deployment
        # object itself. A list wrapper is the deployments API shape.
        if any(key in data for key in ("created_on", "annotations", "versions")):
            return [data]
    if isinstance(data, list):
        return data
    return []


def main():
    try:
        data = json.load(open(sys.argv[1]))
    except Exception:
        raise SystemExit(3)
    rows = deployments(data)
    if rows:
        def stamp(item):
            if isinstance(item, dict):
                return str(item.get("created_on") or "")
            return ""

        # Newest created_on wins. Equal stamps keep the earlier list entry,
        # which the API returns first.
        newest = max(rows, key=stamp)
        found = sha_from_message(message_of(newest))
        if found:
            print(found)
            return
        raise SystemExit(3)
    if data in ({}, [], None):
        return
    raise SystemExit(3)


if __name__ == "__main__":
    main()
