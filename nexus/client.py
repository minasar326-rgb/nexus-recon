"""Remote CLI: talks to the NEXUS API (`nexus login`, `scope list`, `scan create|status|stop`, ...)."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

import httpx

CONF = Path(os.environ.get("NEXUS_CONFIG", str(Path.home() / ".nexus" / "config.json")))


def _load() -> dict:
    try:
        return json.loads(CONF.read_text())
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    CONF.parent.mkdir(parents=True, exist_ok=True)
    CONF.write_text(json.dumps(d))
    try:
        CONF.chmod(0o600)
    except OSError:
        pass


def _client() -> httpx.Client:
    c = _load()
    url = os.environ.get("NEXUS_URL") or c.get("url")
    if not url:
        sys.exit("not logged in: run `nexus login --url http://127.0.0.1:8000 --username NAME` or set NEXUS_URL/NEXUS_API_KEY")
    h = {}
    if os.environ.get("NEXUS_API_KEY"):
        h["X-API-Key"] = os.environ["NEXUS_API_KEY"]
    elif c.get("token"):
        h["Authorization"] = "Bearer " + c["token"]
    return httpx.Client(base_url=url.rstrip("/") + "/api/v1", headers=h, timeout=60)


def _call(method, path, **kw):
    with _client() as c:
        r = c.request(method, path, **kw)
    if r.status_code >= 400:
        try:
            msg = r.json().get("detail", r.text)
        except ValueError:
            msg = r.text
        sys.exit(f"error {r.status_code}: {msg}")
    return r


def _table(rows, cols):
    if not rows:
        print("(none)")
        return
    w = [max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols]
    print("  ".join(c.upper().ljust(n) for c, n in zip(cols, w)))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(n) for c, n in zip(cols, w)))


def login(a) -> int:
    url = (a.url or os.environ.get("NEXUS_URL") or "http://127.0.0.1:8000").rstrip("/")
    pw = os.environ.get("NEXUS_PASSWORD") or getpass.getpass("password: ")
    body = {"username": a.username, "password": pw}
    if a.totp:
        body["totp"] = a.totp
    r = httpx.post(url + "/api/v1/auth/login", json=body, timeout=30)
    if r.status_code != 200:
        print(f"login failed: {r.status_code} {r.json().get('detail', '')}", file=sys.stderr)
        return 1
    _save({"url": url, "token": r.json()["access_token"]})
    print(f"logged in to {url} as {a.username}")
    return 0


def scope_list(a):
    projects = _call("GET", "/projects").json()
    rows = []
    for p in projects:
        for s in _call("GET", f"/projects/{p['id']}/scopes").json():
            rows.append({"project": p["name"], "id": s["id"], "name": s["name"], "status": s["status"],
                         "include": ",".join(s["include"])})
    _table(rows, ["project", "id", "name", "status", "include"])


def assets_list(a):
    _table(_call("GET", f"/projects/{a.project}/assets").json(), ["address", "hostnames", "vendor", "status", "risk_score", "open_findings", "last_seen"])


def scan_create(a):
    body = {"project_id": a.project, "scope_id": a.scope, "targets": a.targets, "policy": a.policy, "active": a.active}
    if a.ports:
        body["ports"] = a.ports
    s = _call("POST", "/scans", json=body).json()
    print(f"scan {s['id']} queued")
    if a.wait:
        while True:
            time.sleep(1.5)
            s = _call("GET", f"/scans/{s['id']}").json()
            if s["status"] not in ("queued", "running"):
                break
        print(f"status: {s['status']}  digest {s['digest']}  {s['summary'].get('findings_by_severity', '')}")
    return 0


def scan_status(a):
    s = _call("GET", f"/scans/{a.scan}").json()
    print(json.dumps({k: s[k] for k in ("id", "status", "progress", "summary", "digest", "error")}, indent=2))


def scan_stop(a):
    _call("POST", f"/scans/{a.scan}/stop")
    print("stop requested")


def results_show(a):
    if a.scan:
        d = _call("GET", f"/scans/{a.scan}/results").json()
        for x in d["assets"]:
            print(f"\n{x['address']}  risk {x['risk_score']}")
            for s in x["services"]:
                print(f"  {s['port']:>5}/tcp {s['name']:<12} {s['product']} {s['version']} ({s['confidence']})")
    rows = _call("GET", f"/projects/{a.project}/vulnerabilities", params={"status": a.status}).json() if a.project else []
    _table(rows, ["severity", "asset", "port", "title", "confidence", "verification", "status"])


def report_export(a):
    r = _call("GET", f"/projects/{a.project}/export", params={"fmt": a.format})
    out = a.output
    data = r.text if a.format == "csv" else json.dumps(r.json(), indent=2)
    if out:
        Path(out).write_text(data)
        print(f"wrote {out}")
    else:
        print(data)


def user_list(a):
    _table(_call("GET", "/users").json(), ["username", "roles", "active", "mfa_enabled", "locked", "last_login_at"])


def audit_show(a):
    rows = _call("GET", "/audit", params={"limit": a.limit}).json()
    _table(rows, ["seq", "at", "actor", "action", "target", "outcome", "ip"])
    if a.verify:
        print(json.dumps(_call("GET", "/audit/verify").json()))
