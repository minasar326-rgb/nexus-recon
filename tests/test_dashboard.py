import asyncio

import pytest
from fastapi.testclient import TestClient

from nexus import services as svc
from nexus.api.app import Settings, create_app
from nexus.db import Scan
from nexus.lab import Lab
from nexus.runner import ScanPolicy, run_scan
from nexus.scope import Scope

PW = "Correct-Horse-9battery"


@pytest.fixture
def env(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret="x" * 40)
    app = create_app(st)
    f = app.state.factory
    for n, r in [("admin", "admin"), ("alice", "analyst"), ("vic", "viewer")]:
        svc.bootstrap_user(f, n, PW, r)
    c = TestClient(app)
    return app, c


def H(c, user):
    r = c.post("/api/v1/auth/login", json={"username": user, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def seeded_project(c, adm, ali, pid):
    """Two service-layer scans of the lab so dashboard/graph/changes have data."""
    app = c.app
    sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=ali, json={"name": "l", "include": ["127.0.0.1"]}).json()
    c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=adm)

    async def scan_lab():
        async with Lab() as lab:
            r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), ScanPolicy(ports=lab.port_spec, dns=False, timeout=1.0))
            return r.to_dict(), r.digest()
    with app.state.factory() as s:
        for _ in range(2):
            d, dig = asyncio.run(scan_lab())
            scan = Scan(project_id=pid, scope_id=sc["id"], targets=["127.0.0.1"], policy={"name": "t"},
                        status="completed", created_by="x", digest=dig)
            s.add(scan)
            s.commit()
            svc.ingest(s, scan, d)
    return sc


def new_project(c):
    adm, ali = H(c, "admin"), H(c, "alice")
    pid = c.post("/api/v1/projects", headers=ali, json={"name": "dash-proj"}).json()["id"]
    return adm, ali, pid


def test_static_app_and_headers(env):
    _, c = env
    r = c.get("/")
    assert r.status_code in (200, 307) and "/app" in str(r.headers.get("location", "/app"))
    r = c.get("/app/")
    assert r.status_code == 200 and b"NEXUS" in r.content
    assert "content-security-policy" in r.headers and "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers.get("cache-control") == "no-cache"
    for asset in ("app.js", "i18n.js", "style.css", "favicon.svg", "fonts/ibm-plex-sans-arabic-arabic-400-normal.woff2"):
        r = c.get(f"/app/{asset}")
        assert r.status_code == 200 and "default-src 'self'" in r.headers.get("content-security-policy", ""), asset
    # SPA deep link falls back to index.html
    r = c.get("/app/projects")
    assert r.status_code == 200 and b"NEXUS" in r.content


def test_dashboard_requires_auth_and_rbac(env):
    _, c = env
    adm, ali, pid = new_project(c)
    assert c.get(f"/api/v1/projects/{pid}/dashboard").status_code == 401
    vic = H(c, "vic")
    assert c.get(f"/api/v1/projects/{pid}/dashboard", headers=vic).status_code == 200      # viewer has results.view
    assert c.get(f"/api/v1/projects/{pid}/graph", headers=vic).status_code == 200
    assert c.get(f"/api/v1/projects/{pid}/changes", headers=vic).status_code == 200
    assert c.get("/api/v1/projects/nope/dashboard", headers=vic).status_code == 404


def test_dashboard_empty_project(env):
    _, c = env
    adm, ali, pid = new_project(c)
    d = c.get(f"/api/v1/projects/{pid}/dashboard", headers=ali).json()
    assert d["assets_total"] == 0 and d["open_findings"] == 0
    assert all(v == 0 for v in d["severity"].values())
    assert d["recent_scans"] == [] and d["top_assets"] == []
    ch = c.get(f"/api/v1/projects/{pid}/changes", headers=ali).json()
    assert ch["available"] is False


def test_dashboard_graph_changes_with_data(env):
    _, c = env
    adm, ali, pid = new_project(c)
    seeded_project(c, adm, ali, pid)

    d = c.get(f"/api/v1/projects/{pid}/dashboard", headers=ali).json()
    assert d["assets_total"] == 1 and d["assets_active"] == 1
    assert d["open_findings"] > 0 and sum(d["severity"].values()) == d["open_findings"]
    assert len(d["recent_scans"]) == 2
    assert d["top_assets"][0]["address"] == "127.0.0.1" and d["top_assets"][0]["risk_score"] >= 0
    assert d["newest_findings"] and all(f["status"] == "open" for f in d["newest_findings"])

    g = c.get(f"/api/v1/projects/{pid}/graph", headers=ali).json()
    types = {n["type"] for n in g["nodes"]}
    assert "asset" in types and "service" in types
    assert len({n["id"] for n in g["nodes"]}) == len(g["nodes"])          # node ids unique
    assert all(e["from"] and e["to"] and e["type"] for e in g["edges"])
    node_ids = {n["id"] for n in g["nodes"]}
    assert all(e["from"] in node_ids and e["to"] in node_ids for e in g["edges"])   # no dangling edges
    assert any(n["type"] == "certificate" for n in g["nodes"])            # lab has TLS services
    assert any(n["type"] == "finding" for n in g["nodes"])                # lab produces critical findings

    ch = c.get(f"/api/v1/projects/{pid}/changes", headers=ali).json()
    assert ch["available"] is True and ch["old"] != ch["new"]
    assert "summary" in ch["diff"] and "new_findings" in ch["diff"]["summary"]
    # two scans of two different lab instances -> the surface moved
    assert ch["diff"]["summary"]["new_findings"] > 0 or ch["diff"]["summary"]["resolved_findings"] > 0
