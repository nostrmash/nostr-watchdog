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
        success_at = checks.get("lastSuccessAt")
        finished_at = checks.get("lastFinishedAt")
        try:
            success_at = int(success_at)
            finished_at = int(finished_at or 0)
        except (TypeError, ValueError):
            success_at = 0
            finished_at = 0
        now_ms = int(os.environ.get("NOW_MS", "0") or 0)
        fresh_ms = int(os.environ.get("CHECKS_FRESH_MS", "180000") or 180000)
        owner = str(checks.get("runOwner") or "")
        suffix = owner.rsplit(":", 1)[-1] if ":" in owner else ""
        identified = (
            len(expected_sha) == 40
            and len(suffix) == 40
            and suffix == expected_sha
            and all(ch in "0123456789abcdef" for ch in suffix)
        )
        present = (
            identified
            and "checks" in jobs
            and success_at > 0
            and success_at >= finished_at
            and not checks.get("failed")
        )
        if started_ms > 0:
            success = present and success_at >= started_ms
        else:
            success = present and now_ms > 0 and now_ms - success_at <= fresh_ms
        failed = "checks" in jobs and finished_at > 0 and (
            started_ms <= 0 or finished_at >= started_ms
        ) and (checks.get("failed") or success_at < finished_at)
        scheduler = {
            "available": True,
            "successAfterUpload": success,
            "failedAfterUpload": failed,
            "buildId": suffix if identified else "",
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
        authority = source.read("authority.json")
        if not isinstance(authority, dict):
            raise Unavailable("authority")
    except Exception:
        authority = {"available": False}
    write(out / "authority.json", authority)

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
        monitors_available = True
    except Exception:
        monitors = []
        monitors_available = False
    try:
        feeds = []
        for row in d1_rows(source.read("vendor.json")):
            feeds.append(
                {
                    "id": row.get("monitor_id"),
                    "coverage": row.get("coverage"),
                    "error": classify_error(row.get("error_code")),
                    "reason": row.get("error_code") or "",
                }
            )
        feeds_available = True
    except Exception:
        feeds = []
        feeds_available = False
    observation = {
        "monitors": monitors,
        "monitorsAvailable": monitors_available,
        "vendorFeeds": feeds,
        "vendorFeedsAvailable": feeds_available,
        "available": monitors_available and feeds_available,
    }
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

    cache = {}
    resolved = {"host": workers}

    def fetch(url):
        if url not in cache:
            cache[url] = fetch_public(url)
        return cache[url]

    def workers_url():
        if not resolved["host"]:
            resolved["host"] = workers_host(account, token)
        return resolved["host"]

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
                host = workers_url()
                return choose_document(
                    document_from(*fetch(f"{base}/healthz")),
                    document_from(*fetch(f"{host}/healthz")) if host else None,
                )
            if name == "readyz.json":
                host = workers_url()
                return choose_document(
                    document_from(*fetch(f"{base}/readyz")),
                    document_from(*fetch(f"{host}/readyz")) if host else None,
                )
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
            if name == "authority.json":
                settings_body = api(account, token, "/workers/scripts/watchdog/settings")
                bindings = (settings_body.get("result") or {}).get("bindings") or []
                database = ""
                durable = ""
                for item in bindings:
                    if item.get("name") == "DB":
                        database = item.get("id") or item.get("database_id") or "bound"
                    if item.get("name") == "MARMOT_SENDER":
                        durable = "MARMOT_SENDER"
                pending_age = None
                try:
                    rows = d1_rows(
                        d1(
                            "SELECT MIN(created_at) AS oldest FROM alert_outbox WHERE state IN ('queued','retrying','claimed')"
                        )
                    )
                    oldest = rows[0].get("oldest") if rows else None
                    now_ms = int(os.environ.get("NOW_MS", "0") or 0)
                    if oldest in (None, ""):
                        pending_age = 0
                    elif now_ms:
                        pending_age = max(0, now_ms - int(oldest))
                    else:
                        pending_age = 0
                except Exception:
                    pending_age = None
                ready = {}
                try:
                    ready = self.read("readyz.json")
                except Exception:
                    ready = {}
                revision = ""
                try:
                    revision = (self.read("deployment.json") or {}).get("sha") or ""
                except Exception:
                    revision = ""
                capacity = None
                if isinstance(pending_age, int) and pending_age > 86_400_000:
                    capacity = "pending operations are older than a day"
                present = (
                    bool(database)
                    and durable == "MARMOT_SENDER"
                    and bool(revision)
                    and pending_age is not None
                    and "conversationReady" in ready
                    and "recipientTokenReady" in ready
                    and "storageIntegrity" in ready
                )
                return {
                    "available": present,
                    "databaseId": database,
                    "durableObject": durable,
                    "revision": revision,
                    "pendingAgeMs": pending_age,
                    "conversationReady": ready.get("conversationReady"),
                    "recipientTokenReady": ready.get("recipientTokenReady"),
                    "storageIntegrity": ready.get("storageIntegrity"),
                    "capacityWarning": capacity,
                }
            raise Unavailable(name)

        def text(self, name):
            if name == "canonical.txt":
                return fetch(base + "/healthz")[0]
            if name == "workers_dev.txt":
                host = workers_url()
                if not host:
                    raise Unavailable("workers.dev")
                return fetch(host + "/healthz")[0]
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


CHALLENGE_MARKERS = (
    b"just a moment",
    b"cf-challenge",
    b"challenge-platform",
    b"attention required",
)


def looks_like_challenge(status, headers, body):
    """A Cloudflare interstitial is not the Worker answering."""
    if headers is not None and headers.get("cf-mitigated"):
        return True
    sample = (body or b"")[:800].lower()
    if any(marker in sample for marker in CHALLENGE_MARKERS):
        return True
    return False


def classify_http(status, headers, body):
    if looks_like_challenge(status, headers, body):
        return "challenge"
    if status == 200:
        return "ok"
    return "fail"


def fetch_public(url):
    request = urllib.request.Request(url, headers={"User-Agent": "watchdog-deploy-verify"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read()
            return classify_http(response.status, response.headers, body), body
    except urllib.error.HTTPError as error:
        body = b""
        if error.fp is not None:
            try:
                body = error.read()
            except Exception:
                body = b""
        return classify_http(error.code, error.headers, body), body
    except urllib.error.URLError:
        return "fail", b""


def document_from(kind, body):
    if kind == "challenge":
        return {"available": False, "observation": "challenge"}
    parsed = None
    if body:
        try:
            text = body.decode() if isinstance(body, bytes) else body
            parsed = json.loads(text)
        except Exception:
            parsed = None
    # A non-2xx body, including JSON that repeats a healthy shape, is not a
    # pass and is not a challenge. An HTTP 403 stays a failure.
    if kind == "fail":
        if isinstance(parsed, dict):
            rejected = dict(parsed)
            rejected["available"] = False
            rejected["observation"] = "fail"
            return rejected
        return {"available": False, "observation": "fail"}
    if isinstance(parsed, dict) and kind == "ok":
        return parsed
    return {"available": False, "observation": "fail"}


def document_observed(document):
    if not isinstance(document, dict):
        return False
    if document.get("observation") in {"challenge", "fail"}:
        return False
    if document.get("available") is False and "live" not in document and "database" not in document:
        return False
    return True


def choose_document(primary, origin):
    """Prefer a real Worker document. Use workers.dev when the public name is challenged."""
    if document_observed(primary):
        return primary
    if origin is not None and document_observed(origin):
        return origin
    primary_challenge = isinstance(primary, dict) and primary.get("observation") == "challenge"
    origin_challenge = isinstance(origin, dict) and origin.get("observation") == "challenge"
    if primary_challenge and (origin is None or origin_challenge):
        return {"available": False, "observation": "challenge"}
    return {"available": False, "observation": "fail"}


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
