import asyncio
import hashlib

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
    ali = H(c, "alice")
    pid = c.post("/api/v1/projects", headers=ali, json={"name": "rep-proj"}).json()["id"]
    sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=ali, json={"name": "l", "include": ["127.0.0.1"]}).json()
    c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=H(c, "admin"))

    async def scan_lab():
        async with Lab() as lab:
            r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), ScanPolicy(ports=lab.port_spec, dns=False, timeout=1.0))
            return r.to_dict(), r.digest()
    with f() as s:
        d, dig = asyncio.run(scan_lab())
        scan = Scan(project_id=pid, scope_id=sc["id"], targets=["127.0.0.1"], policy={"name": "t"},
                    status="completed", created_by="x", digest=dig)
        s.add(scan)
        s.commit()
        svc.ingest(s, scan, d)
    return app, c, pid


def H(c, user):
    r = c.post("/api/v1/auth/login", json={"username": user, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_report_html_ar_and_en(env):
    _, c, pid = env
    ali = H(c, "alice")
    r = c.get(f"/api/v1/projects/{pid}/report?kind=technical&fmt=html&lang=ar", headers=ali)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    body = r.content.decode()
    assert "dir=rtl" in body and "تقرير فني" in body and "127.0.0.1" in body
    assert r.headers["x-report-id"] and len(r.headers["x-report-sha256"]) == 64
    assert len(r.headers["x-report-signature"]) == 64
    r = c.get(f"/api/v1/projects/{pid}/report?kind=executive&fmt=html&lang=en", headers=ali)
    assert "Executive report" in r.content.decode() and "dir=ltr" in r.content.decode()


def test_report_pdf_valid(env):
    _, c, pid = env
    ali = H(c, "alice")
    for lang in ("ar", "en"):
        r = c.get(f"/api/v1/projects/{pid}/report?kind=technical&fmt=pdf&lang={lang}", headers=ali)
        assert r.status_code == 200, lang
        assert r.headers["content-type"] == "application/pdf"
        assert r.content.startswith(b"%PDF-") and b"%%EOF" in r.content[-64:]
        assert len(r.content) > 5000        # real content, not an empty shell


def test_report_json_csv_and_record(env):
    _, c, pid = env
    ali = H(c, "alice")
    r = c.get(f"/api/v1/projects/{pid}/report?kind=technical&fmt=json", headers=ali)
    assert r.status_code == 200 and r.json()["report_id"] and r.json()["findings"]
    r = c.get(f"/api/v1/projects/{pid}/report?fmt=csv", headers=ali)
    assert r.text.splitlines()[0].startswith("asset,port,severity")
    lst = c.get(f"/api/v1/projects/{pid}/reports", headers=ali).json()
    assert len(lst) >= 2 and all(x["sha256"] for x in lst)
    kinds = {(x["kind"], x["fmt"]) for x in lst}
    assert ("technical", "json") in kinds and ("technical", "csv") in kinds


def test_report_signature_verification(env):
    _, c, pid = env
    ali = H(c, "alice")
    r = c.get(f"/api/v1/projects/{pid}/report?fmt=pdf&lang=ar", headers=ali)
    rid, sha = r.headers["x-report-id"], r.headers["x-report-sha256"]
    assert hashlib.sha256(r.content).hexdigest() == sha
    ok = c.post("/api/v1/reports/verify", headers=ali, json={"report_id": rid, "sha256": sha}).json()
    assert ok["found"] and ok["authentic"] and ok["kind"] == "technical"
    bad = c.post("/api/v1/reports/verify", headers=ali, json={"report_id": rid, "sha256": "0" * 64}).json()
    assert bad["found"] and not bad["authentic"]
    missing = c.post("/api/v1/reports/verify", headers=ali, json={"report_id": "nope", "sha256": sha}).json()
    assert not missing["found"] and not missing["authentic"]


def test_report_rbac_and_validation(env):
    _, c, pid = env
    vic = H(c, "vic")
    assert c.get(f"/api/v1/projects/{pid}/report", headers=vic).status_code == 403      # viewer lacks report.export
    assert c.get(f"/api/v1/projects/{pid}/reports", headers=vic).status_code == 200     # but can list records
    ali = H(c, "alice")
    assert c.get(f"/api/v1/projects/{pid}/report?kind=nope", headers=ali).status_code == 422
    assert c.get(f"/api/v1/projects/{pid}/report?fmt=exe", headers=ali).status_code == 422
    assert c.get(f"/api/v1/projects/{pid}/report?lang=fr", headers=ali).status_code == 422
    assert c.get(f"/api/v1/projects/{pid}/report").status_code == 401
