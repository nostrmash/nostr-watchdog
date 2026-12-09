#!/usr/bin/env python3
"""Print the CI and secret-scan run ids for one SHA.

Stdin is two JSON documents, each a list of workflow runs. A run counts
only when its head SHA, event, and conclusion match. Prints two ids, or
nothing when either workflow has no match.
"""

import json
import sys


def documents(text):
    decoder = json.JSONDecoder()
    index = 0
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        value, end = decoder.raw_decode(text, index)
        yield value
        index = end


def main():
    sha = sys.argv[1]
    ids = []
    for runs in documents(sys.stdin.read()):
        match = next(
            (
                run
                for run in runs
                if run.get("headSha") == sha
                and run.get("event") == "push"
                and run.get("conclusion") == "success"
            ),
            None,
        )
        if match is None:
            return
        ids.append(str(match["databaseId"]))
    if len(ids) == 2:
        print(" ".join(ids))


if __name__ == "__main__":
    main()
