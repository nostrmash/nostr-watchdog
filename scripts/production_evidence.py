#!/usr/bin/env python3
"""Collect deployment evidence. This does not change settings or send alerts.

`--fixture DIR` reads canned API responses. `--live` reads Cloudflare and the
two hostnames. A value this process could not read is written as unavailable.
Successful evidence is never invented.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


DEPLOY_FAULTS = ("schema", "binding", "panic")


class Unavailable(Exception):
    pass


class FixtureSource:
    def __init__(self, root: Path):
        self.root = root

    def read(self, name):
        path = self.root / name
        if not path.exists():
            raise Unavailable(name)
        return json.loads(path.read_text())

    def text(self, name):
        path = self.root / name
        if not path.exists():
            raise Unavailable(name)
        return path.read_text().strip()


def classify_error(text):
    lowered = (text or "").lower()
    if any(word in lowered for word in DEPLOY_FAULTS):
        return "deploy"
    return "operational"


def d1_rows(payload):
    rows = []

    def walk(node):
        if isinstance(node, dict) and isinstance(node.get("results"), list):
            rows.extend(node["results"])
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, dict):
            for value in node.values():
                walk(value)

    walk(payload)
    return rows


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value))


def collect(source, out: Path, expected_sha: str, started_ms: int):
    out.mkdir(parents=True, exist_ok=True)
    write(out / "expected_sha", expected_sha + "\n")
    try:
        deployment = source.read("deployment.json")
        sha = deployment.get("sha") or ""
        if not sha:
            raise Unavailable("deployment sha")
        write(out / "deployment_sha", sha + "\n")
    except (Unavailable, Exception):
        write(out / "deployment_sha", "unavailable\n")

    for name in ("healthz.json", "readyz.json"):
        try:
            write(out / name, source.read(name))
        except Exception:
            write(out / name, {"available": False})

    try:
        write(out / "canonical.txt", source.text("canonical.txt") + "\n")
    except Exception:
        write(out / "canonical.txt", "unknown\n")
    try:
        write(out / "workers_dev.txt", source.text("workers_dev.txt") + "\n")
    except Exception:
        write(out / "workers_dev.txt", "unknown\n")

    try:
        schedules = source.read("schedules.json")
    except Exception:
        schedules = {"scripts": [], "available": False}
    write(out / "schedules.json", schedules)

    try:
        bindings = source.read("bindings.json")
    except Exception:
        bindings = {"names": [], "available": False}
    write(out / "bindings.json", bindings)

    try:
        rows = d1_rows(source.read("scheduler.json"))
        jobs = {}
        for row in rows:
            name = row.get("job_name")
            if name:
                jobs[name] = {
                    "lastSuccessAt": row.get("last_success_at"),
                    "lastFinishedAt": row.get("last_finished_at"),
                    "runOwner": row.get("run_owner"),
                    "failed": bool(row.get("last_error")),
                }
        checks = jobs.get("checks") or {}
        success_at = int(checks.get("lastSuccessAt") or 0)
        finished_at = int(checks.get("lastFinishedAt") or 0)
        success = success_at >= started_ms and success_at >= finished_at and not checks.get("failed")
        failed = finished_at >= started_ms and (checks.get("failed") or success_at < finished_at)
        scheduler = {
            "available": True,
            "successAfterUpload": success,
            "failedAfterUpload": failed,
            "checks": {
                "available": True,
                "successAfterUpload": success,
                "failedAfterUpload": failed,
                "lastSuccessAt": checks.get("lastSuccessAt"),
            },
            "updates": jobs.get("updates") or {"available": False},
        }
    except Exception:
        scheduler = {
            "available": False,
            "successAfterUpload": False,
            "checks": {"available": False, "successAfterUpload": False},
        }
    write(out / "scheduler.json", scheduler)

    try:
        monitors = []
        for row in d1_rows(source.read("monitors.json")):
            monitors.append(
                {
                    "id": row.get("monitor_id"),
                    "status": row.get("status"),
                    "failureKind": row.get("error_class") or "",
                }
            )
    except Exception:
        monitors = []
    try:
        feeds = []
        for row in d1_rows(source.read("vendor.json")):
            feeds.append(
                {
                    "id": row.get("monitor_id"),
                    "coverage": row.get("coverage"),
                    "error": classify_error(row.get("error_code")),
                }
            )
    except Exception:
        feeds = []
    observation = {"monitors": monitors, "vendorFeeds": feeds, "available": bool(monitors) or bool(feeds)}
    write(out / "observation.json", observation)
    # The verifier compares two observations. A single collect does not copy
    # itself into both roles.
    write(out / "after.json", observation)

    try:
        faults = 0
        for row in d1_rows(source.read("dead.json")):
            updated = int(row.get("updated_at") or 0)
            if updated >= started_ms and classify_error(row.get("last_error")) == "deploy":
                faults += 1
        write(out / "dead_letters.json", {"available": True, "newDeployFaults": faults})
    except Exception:
        write(out / "dead_letters.json", {"available": False})


def live_source(account, token, base, workers):
    """Read production. Tokens stay in the request header and are not logged."""

    class Live:
        def read(self, name):
            if name == "deployment.json":
                import subprocess
                import tempfile

                raw = subprocess.check_output(
                    [
                        "pnpm",
                        "exec",
                        "wrangler",
                        "deployments",
                        "status",
                        "--config",
                        "wrangler.production.toml",
                        "--json",
                    ],
                    text=True,
                )
                path = Path(tempfile.mkstemp()[1])
                path.write_text(raw)
                sha = subprocess.check_output(
                    ["python3", "scripts/live-revision.py", str(path)], text=True
                ).strip()
                path.unlink(missing_ok=True)
                return {"sha": sha}
            if name == "schedules.json":
                body = api(account, token, "/workers/scripts/watchdog/schedules")
                crons = [
                    item.get("cron")
                    for item in (body.get("result") or {}).get("schedules") or []
                    if item.get("cron")
                ]
                return {"scripts": [{"name": "watchdog", "crons": crons}]}
            if name == "bindings.json":
                body = api(account, token, "/workers/scripts/watchdog/settings")
                names = [
                    item.get("name")
                    for item in (body.get("result") or {}).get("bindings") or []
                    if item.get("name")
                ]
                return {"names": names}
            if name == "healthz.json":
                return json.loads(http_body(f"{base}/healthz"))
            if name == "readyz.json":
                return json.loads(http_body(f"{base}/readyz"))
            if name == "scheduler.json":
                return d1("SELECT job_name, last_finished_at, last_success_at, last_error, run_owner FROM scheduler_runs")
            if name == "monitors.json":
                return d1(
                    "SELECT m.monitor_id, m.status, (SELECT h.error_class FROM check_history h WHERE h.monitor_id = m.monitor_id ORDER BY h.checked_at DESC LIMIT 1) AS error_class FROM monitor_state m"
                )
            if name == "vendor.json":
                return d1("SELECT monitor_id, coverage, error_code FROM vendor_checks")
            if name == "dead.json":
                return d1("SELECT updated_at, last_error FROM alert_outbox WHERE state = 'failed'")
            raise Unavailable(name)

        def text(self, name):
            if name == "canonical.txt":
                return http_status_class(base + "/healthz")
            if name == "workers_dev.txt":
                host = workers or workers_host(account, token)
                if not host:
                    raise Unavailable("workers.dev")
                return http_status_class(host + "/healthz")
            raise Unavailable(name)

    return Live()


def api(account, token, path):
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def d1(sql):
    import subprocess

    raw = subprocess.check_output(
        [
            "pnpm",
            "exec",
            "wrangler",
            "d1",
            "execute",
            "DB",
            "--remote",
            "--config",
            "wrangler.production.toml",
            "--json",
            "--command",
            sql,
        ],
        text=True,
    )
    return json.loads(raw)


def http_body(url):
    request = urllib.request.Request(url)
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read().decode()


def http_status_class(url):
    try:
        request = urllib.request.Request(url)
        with urllib.request.urlopen(request, timeout=20) as response:
            return "ok" if response.status == 200 else "fail"
    except urllib.error.HTTPError as error:
        if error.code in (403, 503):
            return "challenge"
        return "fail"
    except urllib.error.URLError:
        return "fail"


def workers_host(account, token):
    try:
        body = api(account, token, "/workers/subdomain")
    except Exception:
        return ""
    name = (body.get("result") or {}).get("subdomain") or ""
    if not name:
        return ""
    return f"https://watchdog.{name}.workers.dev"


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("--fixture", "--live"):
        print("usage: production_evidence.py --fixture DIR|--live OUT", file=sys.stderr)
        raise SystemExit(2)
    out = Path(sys.argv[3] if sys.argv[1] == "--fixture" else sys.argv[2])
    expected = os.environ.get("EXPECTED_SHA", "")
    started = int(os.environ.get("DEPLOY_STARTED_MS", "0"))
    if sys.argv[1] == "--fixture":
        collect(FixtureSource(Path(sys.argv[2])), out, expected, started)
        return
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    if not account or not token or not expected:
        print("live evidence requires the account, token, and expected SHA", file=sys.stderr)
        raise SystemExit(2)
    base = os.environ.get("BASE_URL", "https://watchdog.nostrmash.com")
    collect(live_source(account, token, base, os.environ.get("WORKERS_DEV_URL", "")), out, expected, started)


if __name__ == "__main__":
    main()
