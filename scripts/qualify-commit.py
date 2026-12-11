#!/usr/bin/env python3
"""Decide whether one commit's CI and secret scan qualify a release.

Usage:
  qualify-commit.py SHA REQUIRED_CHECKS_FILE < evidence.json
  qualify-commit.py SHA REQUIRED_CHECKS_FILE --ci ci.json --scan scan.json --jobs-dir dir

evidence.json is one object:
  ci_runs:   a `gh run list` array for the CI workflow
  scan_runs: a `gh run list` array for the Secret scan workflow
  jobs:      map of decimal run id to a jobs API body, or a list of those
             bodies when the response was paginated

A REST `{workflow_runs: ...}` document is the wrong shape and is rejected.
A run counts only when headSha is this SHA, event is push, and conclusion
is success. When headRepository is present it must name TRUSTED_REPOSITORY.
A pull_request run does not fill a missing push run.

Job pages are concatenated. When a page reports total_count, the collected
jobs for that run must cover it. Every name in the required-checks file
must appear at least once across the two selected runs and conclude success.
Missing, failed, cancelled, skipped, or pending required jobs reject.

Prints `accept SHA` or `reject reason`. Exit 0 only for accept.
"""

import json
import os
import sys
from pathlib import Path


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


def fail(reason):
    print(f"reject {reason}")
    raise SystemExit(1)


def repository_name(value):
    if isinstance(value, str) and "/" in value:
        return value
    if isinstance(value, dict):
        full = value.get("full_name") or value.get("fullName")
        if isinstance(full, str) and "/" in full:
            return full
        name = value.get("name")
        owner = value.get("owner")
        login = owner.get("login") if isinstance(owner, dict) else None
        if isinstance(name, str) and isinstance(login, str):
            return f"{login}/{name}"
    return None


def eligible(run, sha, trusted):
    if not isinstance(run, dict):
        return False
    if run.get("headSha") != sha or run.get("event") != "push":
        return False
    if run.get("conclusion") != "success" or run.get("status") not in (None, "completed"):
        return False
    if trusted:
        named = repository_name(run.get("headRepository"))
        if named is not None and named != trusted:
            return False
    return True


def first_eligible(runs, sha, trusted):
    if not isinstance(runs, list):
        fail("incorrect response shape")
    for run in runs:
        if eligible(run, sha, trusted):
            return run
    return None


def job_rows(body):
    pages = body if isinstance(body, list) else [body]
    rows = []
    expected = None
    for page in pages:
        if isinstance(page, list):
            rows.extend(page)
            continue
        if not isinstance(page, dict) or not isinstance(page.get("jobs"), list):
            fail("incorrect response shape")
        rows.extend(page["jobs"])
        total = page.get("total_count")
        if total is not None:
            if not isinstance(total, int) or (expected is not None and expected != total):
                fail("incorrect response shape")
            expected = total
    if expected is not None and len(rows) != expected:
        fail("incomplete job pages")
    return rows


def required_names(path):
    names = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(line)
    if not names:
        fail("no required checks")
    return names


def evidence_from_args(argv):
    if "--ci" in argv:
        def take(flag):
            index = argv.index(flag)
            return argv[index + 1]

        jobs = {}
        jobs_dir = Path(take("--jobs-dir"))
        for path in sorted(jobs_dir.glob("*.json")):
            pages = list(documents(path.read_text(encoding="utf-8")))
            jobs[path.stem] = pages if len(pages) != 1 else pages[0]
        return {
            "ci_runs": json.loads(Path(take("--ci")).read_text(encoding="utf-8")),
            "scan_runs": json.loads(Path(take("--scan")).read_text(encoding="utf-8")),
            "jobs": jobs,
        }
    try:
        return json.load(sys.stdin)
    except json.JSONDecodeError:
        fail("incorrect response shape")


def main():
    if len(sys.argv) < 3 or not sys.argv[1] or sys.argv[1].startswith("-"):
        fail("missing sha")
    sha = sys.argv[1]
    checks_file = sys.argv[2]
    payload = evidence_from_args(sys.argv[3:])
    if not isinstance(payload, dict) or "workflow_runs" in payload:
        fail("incorrect response shape")
    if "ci_runs" not in payload or "scan_runs" not in payload or "jobs" not in payload:
        fail("incorrect response shape")
    trusted = os.environ.get("TRUSTED_REPOSITORY") or None
    ci = first_eligible(payload["ci_runs"], sha, trusted)
    scan = first_eligible(payload["scan_runs"], sha, trusted)
    if ci is None:
        fail("no successful push run for CI")
    if scan is None:
        fail("no successful push run for secret scan")
    jobs = payload["jobs"]
    if not isinstance(jobs, dict):
        fail("incorrect response shape")
    conclusions = {}
    for run in (ci, scan):
        run_id = str(run.get("databaseId"))
        if run_id not in jobs:
            fail(f"missing jobs for {run_id}")
        for row in job_rows(jobs[run_id]):
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                fail("incorrect response shape")
            name = row["name"]
            conclusion = row.get("conclusion")
            conclusions.setdefault(name, []).append(conclusion)
    for name in required_names(checks_file):
        found = conclusions.get(name)
        if not found:
            fail(f"{name} missing")
        if any(item != "success" for item in found):
            fail(f"{name} {next(item for item in found if item != 'success')}")
    print(f"accept {sha}")


if __name__ == "__main__":
    main()
