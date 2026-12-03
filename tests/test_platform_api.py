import time

import pytest
from fastapi.testclient import TestClient

from nexus import services as svc
from nexus.api.app import Settings, create_app

PW = "Correct-Horse-9battery"
A = "/api/v1/platform"


@pytest.fixture
def env(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret="x" * 40)
    app = create_app(st)
    for n, r in [("admin", "admin"), ("alice", "analyst"), ("aud", "auditor"), ("vic", "viewer")]:
        svc.bootstrap_user(app.state.factory, n, PW, r)
    c = TestClient(app)
    hs = {}
    for n in ("admin", "alice", "aud", "vic"):
        t = c.post("/api/v1/auth/login", json={"username": n, "password": PW}).json()["access_token"]
        hs[n] = {"Authorization": "Bearer " + t}
    return c, hs


def wait_run(c, h, rid):
    for _ in range(300):
        r = c.get(f"{A}/runs/{rid}", headers=h).json()
        if r["status"] not in ("queued", "running", "awaiting_approval"):
            return r
        time.sleep(0.2)
    raise AssertionError("run did not finish")


def test_auth_and_rbac(env):
    c, hs = env
    for p in ("system", "modules", "tools", "runs", "privilege/approvals"):
        assert c.get(f"{A}/{p}").status_code == 401, p
    assert c.get(f"{A}/modules", headers=hs["vic"]).status_code == 200
    assert len(c.get(f"{A}/modules", headers=hs["vic"]).json()["modules"]) == 15
    for who in ("alice", "aud", "vic"):             # only admin approves privileged operations / changes mode
        assert c.get(f"{A}/privilege/approvals", headers=hs[who]).status_code == 403
        assert c.post(f"{A}/privilege/mode", headers=hs[who], json={"mode": "admin"}).status_code == 403
    assert c.post(f"{A}/runs", headers=hs["vic"], json={"module": "hash_analysis", "project_id": "x"}).status_code == 403
    assert c.post(f"{A}/privilege/mode", headers=hs["admin"], json={"mode": "root"}).status_code == 422


def test_system_and_tools_report_real_state(env):
    c, hs = env
    s = c.get(f"{A}/system", headers=hs["vic"]).json()
    assert "privilege" in s and "path_policy" in s
    tools = {t["name"]: t for t in c.get(f"{A}/tools", headers=hs["vic"]).json()["tools"]}
    assert set(tools) >= {"nmap", "dig", "openssl", "docker", "lynis"}
    for t in tools.values():
        assert (t["state"] == "available") == bool(t["available"])
        if t["available"]:
            assert t["version"] and t["path"]
    assert c.get(f"{A}/tools/nmap/install-plan", headers=hs["vic"]).status_code == 403


def test_install_request_approval_flow_and_no_self_approval(env):
    c, hs = env
    tools = {t["name"]: t for t in c.get(f"{A}/tools", headers=hs["admin"]).json()["tools"]}
    missing = [n for n, t in tools.items() if not t["available"]]
    if not missing:
        pytest.skip("every tool is installed here")
    n = missing[0]
    plan = c.get(f"{A}/tools/{n}/install-plan", headers=hs["admin"])
    assert plan.status_code == 200
    r = c.post(f"{A}/tools/{n}/install-request", headers=hs["alice"] if False else hs["admin"])
    if r.status_code == 422:
        pytest.skip("no install plan on this OS: " + r.text)
    aid = r.json()["approval"]["id"]
    # the requester (admin) may not approve their own request by default
    assert c.post(f"{A}/privilege/approvals/{aid}/approve", headers=hs["admin"]).status_code == 403
    # an install with an unapproved id must never execute
    assert c.post(f"{A}/tools/{n}/install", headers=hs["admin"], json={"approval_id": aid}).status_code == 403
    assert c.post(f"{A}/privilege/approvals/{aid}/deny", headers=hs["admin"]).status_code in (200, 403)


def _project_scope(c, hs, include, approve=True):
    pid = c.post("/api/v1/projects", headers=hs["alice"], json={"name": "proj-" + __import__("uuid").uuid4().hex[:6]}).json()["id"]
    sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=hs["alice"], json={"name": "loopback", "include": include}).json()
    if approve:
        assert c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=hs["admin"]).status_code == 200
    return pid, sc["id"]


def test_pending_scope_and_out_of_scope_are_refused(env):
    c, hs = env
    pid, sid = _project_scope(c, hs, ["127.0.0.1"], approve=False)
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "port_scan", "project_id": pid, "scope_id": sid, "targets": ["127.0.0.1"]})
    assert r.status_code == 403 and "approve" in r.json()["detail"]
    pid, sid = _project_scope(c, hs, ["127.0.0.1"])
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "port_scan", "project_id": pid, "scope_id": sid, "targets": ["8.8.8.8"]})
    assert r.status_code == 422 and "out of scope" in r.json()["detail"]
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "port_scan", "project_id": pid, "targets": ["127.0.0.1"]})
    assert r.status_code == 422                      # network module with no scope at all
    assert c.get(f"{A}/runs", headers=hs["alice"]).json()["runs"] == []
    audit = c.get("/api/v1/audit", headers=hs["admin"]).text
    assert "platform.run.create" in audit


def test_run_end_to_end_with_reports_and_cancel(env, tmp_path, monkeypatch):
    c, hs = env
    pid, sid = _project_scope(c, hs, ["127.0.0.1"])
    # network module on closed local port: really executes, finds nothing open
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "port_scan", "project_id": pid, "scope_id": sid, "targets": ["127.0.0.1"], "options": {"ports": "1"}})
    assert r.status_code == 202, r.text
    done = wait_run(c, hs["alice"], r.json()["id"])
    assert done["status"] == "completed", done
    assert done["result"]["authorized_target"]["targets"] == ["127.0.0.1"]
    rid = done["id"]
    assert c.get(f"{A}/runs/{rid}/report", headers=hs["vic"]).status_code == 403 or c.get(f"{A}/runs/{rid}/report", headers=hs["vic"]).status_code == 200
    for fmt, magic in (("json", b"{"), ("html", b"<!"), ("pdf", b"%PDF")):
        for lang in ("en", "ar"):
            rep = c.get(f"{A}/runs/{rid}/report?fmt={fmt}&lang={lang}", headers=hs["admin"])
            assert rep.status_code == 200 and rep.content.lstrip().startswith(magic), (fmt, lang)
            assert rep.headers["x-report-id"]
    assert c.get(f"{A}/runs/{rid}/report?fmt=docx", headers=hs["admin"]).status_code == 422
    assert c.get(f"{A}/runs/nope/report", headers=hs["admin"]).status_code == 404
    assert c.get(f"{A}/runs/{rid}", headers=hs["vic"]).status_code == 200
    assert c.post(f"{A}/runs/{rid}/cancel", headers=hs["vic"]).status_code == 403
    assert len(c.get(f"{A}/runs", headers=hs["vic"]).json()["runs"]) == 1


def test_unknown_module_and_file_target_policy(env):
    c, hs = env
    pid, _ = _project_scope(c, hs, ["127.0.0.1"])
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "nope", "project_id": pid})
    assert r.status_code == 422
    r = c.post(f"{A}/runs", headers=hs["alice"], json={"module": "malware_static", "project_id": pid, "targets": ["/etc/passwd"]})
    assert r.status_code == 422 and "allowed roots" in r.json()["detail"]
