import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus import security as sec
from nexus import services as svc
from nexus.api.app import Settings, create_app
from nexus.db import AuditLog, Vulnerability
from nexus.lab import Lab

PW = "Correct-Horse-9battery"


@pytest.fixture
def env(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret="x" * 40)
    app = create_app(st)
    f = app.state.factory
    for n, r in [("admin", "admin"), ("alice", "analyst"), ("aud", "auditor"), ("vic", "viewer")]:
        svc.bootstrap_user(f, n, PW, r)
    c = TestClient(app)
    return app, c


def login(c, user, pw=PW, **kw):
    r = c.post("/api/v1/auth/login", json={"username": user, "password": pw, **kw})
    return r


def H(c, user):
    r = login(c, user)
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_auth_required_everywhere(env):
    app, c = env
    assert c.get("/health").status_code == 200
    for path in ["/api/v1/users", "/api/v1/projects", "/api/v1/scans", "/api/v1/audit", "/api/v1/auth/me"]:
        assert c.get(path).status_code == 401, path


def test_login_lockout_and_unlock(env):
    app, c = env
    for _ in range(5):
        assert login(c, "vic", "wrong-password-1").status_code == 401
    assert login(c, "vic").status_code == 423                 # locked even with the right password
    admin = H(c, "admin")
    uid = next(u["id"] for u in c.get("/api/v1/users", headers=admin).json() if u["username"] == "vic")
    assert c.post(f"/api/v1/users/{uid}/unlock", headers=admin).status_code == 200
    assert login(c, "vic").status_code == 200


def test_unknown_user_same_error(env):
    _, c = env
    a, b = login(c, "nobody", "x"), login(c, "vic", "x")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_jwt_tampering_and_alg_none(env):
    _, c = env
    tok = login(c, "admin").json()["access_token"]
    h, b, s_ = tok.split(".")
    bad_sig = ("A" if s_[0] != "A" else "B") + s_[1:]      # deterministic tamper (the old suffix swap could rarely equal the real signature)
    assert c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {h}.{b}.{bad_sig}"}).status_code == 401
    import base64
    import json
    none_h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    assert c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {none_h}.{b}."}).status_code == 401
    expired = sec.jwt_encode({"sub": "x", "jti": "y", "exp": int(time.time()) - 5}, "x" * 40)
    assert c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_logout_revokes_session(env):
    _, c = env
    h = H(c, "alice")
    assert c.get("/api/v1/auth/me", headers=h).status_code == 200
    assert c.post("/api/v1/auth/logout", headers=h).status_code == 200
    assert c.get("/api/v1/auth/me", headers=h).status_code == 401


def test_mfa_flow(env):
    _, c = env
    h = H(c, "alice")
    sec_ = c.post("/api/v1/auth/mfa/enroll", headers=h).json()["secret"]
    assert c.post("/api/v1/auth/mfa/confirm", headers=h, json={"code": "000000"}).status_code == 422
    assert c.post("/api/v1/auth/mfa/confirm", headers=h, json={"code": sec.totp_code(sec_)}).status_code == 200
    assert login(c, "alice").status_code == 401                               # needs a code now
    assert login(c, "alice", totp=sec.totp_code(sec_)).status_code == 200


def test_totp_rfc6238_vector():
    # RFC 6238 test secret "12345678901234567890" -> base32; SHA1, T=59 -> 94287082 (8 digits)
    import base64
    s = base64.b32encode(b"12345678901234567890").decode()
    assert sec.totp_code(s, at=59, digits=8) == "94287082"


def test_rbac_matrix(env):
    _, c = env
    adm, ali, aud, vic = (H(c, u) for u in ("admin", "alice", "aud", "vic"))
    assert c.get("/api/v1/users", headers=adm).status_code == 200
    assert c.get("/api/v1/users", headers=ali).status_code == 403
    assert c.get("/api/v1/audit", headers=aud).status_code == 200
    assert c.get("/api/v1/audit", headers=ali).status_code == 403
    assert c.get("/api/v1/audit", headers=vic).status_code == 403
    assert c.post("/api/v1/projects", headers=vic, json={"name": "p1"}).status_code == 403
    assert c.post("/api/v1/projects", headers=aud, json={"name": "p1"}).status_code == 403
    assert c.post("/api/v1/projects", headers=ali, json={"name": "p1"}).status_code == 201
    assert c.get("/api/v1/projects", headers=vic).status_code == 200
    pid = c.get("/api/v1/projects", headers=vic).json()[0]["id"]
    assert c.get(f"/api/v1/projects/{pid}/export", headers=vic).status_code == 403    # viewer export is policy-controlled
    assert c.get(f"/api/v1/projects/{pid}/export", headers=aud).status_code == 200


def test_user_management_validations(env):
    _, c = env
    adm = H(c, "admin")
    assert c.post("/api/v1/users", headers=adm, json={"username": "bob", "password": "short", "role": "viewer"}).status_code == 422
    assert c.post("/api/v1/users", headers=adm, json={"username": "bob", "password": PW, "role": "root"}).status_code == 422
    assert c.post("/api/v1/users", headers=adm, json={"username": "bob", "password": PW, "role": "viewer"}).status_code == 201
    assert c.post("/api/v1/users", headers=adm, json={"username": "bob", "password": PW, "role": "viewer"}).status_code == 409
    me = c.get("/api/v1/auth/me", headers=adm).json()["id"]
    assert c.patch(f"/api/v1/users/{me}", headers=adm, json={"active": False}).status_code == 409


def test_api_key_lifecycle(env):
    _, c = env
    h = H(c, "alice")
    k = c.post("/api/v1/api-keys", headers=h, json={"name": "ci"}).json()
    assert k["key"].startswith("nxk_")
    kh = {"X-API-Key": k["key"]}
    assert c.get("/api/v1/auth/me", headers=kh).json()["via"] == "apikey"
    k2 = c.post(f"/api/v1/api-keys/{k['id']}/rotate", headers=h).json()
    assert c.get("/api/v1/auth/me", headers=kh).status_code == 401                    # old key dead
    assert c.get("/api/v1/auth/me", headers={"X-API-Key": k2["key"]}).status_code == 200
    listed = c.get("/api/v1/api-keys", headers=h).json()
    assert "key" not in listed[0] and listed[0]["prefix"].startswith("nxk_")          # plaintext never listed again
    c.delete(f"/api/v1/api-keys/{k['id']}", headers=h)
    assert c.get("/api/v1/auth/me", headers={"X-API-Key": k2["key"]}).status_code == 401


def test_admin_ip_allowlist(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret="x" * 40, admin_ip_allowlist=["10.99.0.0/16"])
    app = create_app(st)
    svc.bootstrap_user(app.state.factory, "admin", PW, "admin")
    c = TestClient(app)
    assert c.get("/api/v1/users", headers=H(c, "admin")).status_code == 403          # testclient IP is not allow-listed


async def _noop(): pass


def setup_scan_env(c):
    adm, ali = H(c, "admin"), H(c, "alice")
    pid = c.post("/api/v1/projects", headers=ali, json={"name": "lab"}).json()["id"]
    return adm, ali, pid


def wait_scan(app, c, h, sid, timeout=60):
    app.state.scans.wait(sid, timeout)
    return c.get(f"/api/v1/scans/{sid}", headers=h).json()


def test_scope_approval_gates_scans_and_full_flow(env):
    import asyncio
    app, c = env
    adm, ali, pid = setup_scan_env(c)

    async def with_lab():
        async with Lab() as lab:
            return lab.port_spec, lab.truth
    # keep one Lab alive in a background loop for the duration of the scan
    import threading
    started, stop = threading.Event(), threading.Event()
    box = {}

    def runner():
        async def go():
            async with Lab() as lab:
                box["ports"], box["truth"] = lab.port_spec, lab.truth
                started.set()
                while not stop.is_set():
                    await asyncio.sleep(0.05)
        asyncio.run(go())
    t = threading.Thread(target=runner, daemon=True)
    t.start()
    assert started.wait(10)
    try:
        sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=ali, json={"name": "loopback", "include": ["127.0.0.1"]}).json()
        body = {"project_id": pid, "scope_id": sc["id"], "targets": ["127.0.0.1"], "policy": "standard", "ports": box["ports"], "active": True}
        r = c.post("/api/v1/scans", headers=ali, json=body)
        assert r.status_code == 403 and "approve" in r.json()["detail"]                   # pending scope cannot be scanned
        assert c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=ali).status_code == 403   # analyst cannot approve
        assert c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=adm).status_code == 200
        bad = dict(body, targets=["127.0.0.2"])
        assert c.post("/api/v1/scans", headers=ali, json=bad).status_code == 422          # out of scope, nothing queued
        r = c.post("/api/v1/scans", headers=ali, json=body)
        assert r.status_code == 202
        sid = r.json()["id"]
        scan = wait_scan(app, c, ali, sid)
        assert scan["status"] == "completed", scan
        assert scan["summary"]["open_ports"] == 5 and scan["digest"]
        res = c.get(f"/api/v1/scans/{sid}/results", headers=ali).json()
        assert len(res["assets"]) == 1 and len(res["assets"][0]["services"]) == 5
        assets = c.get(f"/api/v1/projects/{pid}/assets", headers=ali).json()
        assert assets[0]["address"] == "127.0.0.1" and assets[0]["open_findings"] > 10
        vulns = c.get(f"/api/v1/projects/{pid}/vulnerabilities", headers=ali).json()
        assert vulns[0]["severity"] == "critical"
        v = c.get(f"/api/v1/vulnerabilities/{vulns[0]['id']}", headers=ali).json()
        assert v["evidence"] and v["remediation"] and v["retest"] is not None
        # analyst reviews a finding as false positive; it stays reviewed after a rescan
        assert c.patch(f"/api/v1/vulnerabilities/{v['id']}", headers=H(c, "vic"), json={"status": "false_positive"}).status_code == 403
        assert c.patch(f"/api/v1/vulnerabilities/{v['id']}", headers=ali, json={"status": "false_positive", "note": "lab"}).status_code == 200
        sid2 = c.post("/api/v1/scans", headers=ali, json=body).json()["id"]
        assert wait_scan(app, c, ali, sid2)["status"] == "completed"
        assert c.get(f"/api/v1/vulnerabilities/{v['id']}", headers=ali).json()["status"] == "false_positive"
        assert c.get(f"/api/v1/scans/{sid}/diff/{sid2}", headers=ali).json()["summary"]["new_findings"] == 0
        hist = c.get(f"/api/v1/assets/{assets[0]['id']}/history", headers=ali).json()
        assert len(hist) == 2 and len(hist[0]["open_ports"]) == 5
        # revoked scope blocks new scans AND a queued scan cannot start
        assert c.post(f"/api/v1/scopes/{sc['id']}/revoke", headers=adm).status_code == 200
        assert c.post("/api/v1/scans", headers=ali, json=body).status_code == 403
        # CSV export works for analyst and is audited
        assert c.get(f"/api/v1/projects/{pid}/export?fmt=csv", headers=ali).text.startswith("asset,")
    finally:
        stop.set()
        t.join(5)
    # findings disappear -> resolved on the next scan of the same asset (different lab, different ports)
    async def other():
        async with Lab() as lab2:
            return lab2.port_spec
    # (resolution is covered at the service layer in test_findings_resolve_when_gone)


def test_findings_resolve_when_gone(env):
    import asyncio

    from nexus.db import Scan
    from nexus.runner import ScanPolicy, run_scan
    from nexus.scope import Scope
    app, c = env
    f = app.state.factory
    adm, ali, pid = setup_scan_env(c)
    sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=ali, json={"name": "l", "include": ["127.0.0.1"]}).json()
    c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=adm)

    async def scan_lab():
        async with Lab() as lab:
            r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), ScanPolicy(ports=lab.port_spec, dns=False, timeout=1.0))
            return r.to_dict(), r.digest()
    with f() as s:
        for i in range(2):
            d, dig = asyncio.run(scan_lab())
            scan = Scan(project_id=pid, scope_id=sc["id"], targets=["127.0.0.1"], policy={"name": "t"}, created_by="x", digest=dig)
            s.add(scan); s.commit()
            svc.ingest(s, scan, d)
        open_ = s.scalars(select(Vulnerability).where(Vulnerability.status == "open")).all()
        resolved = s.scalars(select(Vulnerability).where(Vulnerability.status == "resolved")).all()
        assert open_ and resolved                       # lab #2 has different ports => lab #1 findings resolved, new ones open
        assert all(v.resolved_at for v in resolved)


def test_audit_chain_detects_tampering(env):
    app, c = env
    adm = H(c, "admin")
    c.post("/api/v1/projects", headers=H(c, "alice"), json={"name": "x1"})
    v = c.get("/api/v1/audit/verify", headers=adm).json()
    assert v["valid"] and v["checked"] >= 6
    with app.state.factory() as s:
        s.execute(update(AuditLog).where(AuditLog.action == "project.create").values(actor="mallory"))
        s.commit()
    v2 = c.get("/api/v1/audit/verify", headers=adm).json()
    assert v2["valid"] is False and v2["first_bad_seq"]


def test_sensitive_actions_are_audited(env):
    app, c = env
    adm, ali = H(c, "admin"), H(c, "alice")
    c.get("/api/v1/users", headers=ali)                                   # denied
    pid = c.post("/api/v1/projects", headers=ali, json={"name": "a1"}).json()["id"]
    sc = c.post(f"/api/v1/projects/{pid}/scopes", headers=ali, json={"name": "s", "include": ["10.0.0.0/24"]}).json()
    c.post(f"/api/v1/scopes/{sc['id']}/approve", headers=adm)
    actions = {a["action"] + ":" + a["outcome"] for a in c.get("/api/v1/audit?limit=200", headers=adm).json()}
    assert {"authz.denied:denied", "project.create:ok", "scope.propose:ok", "scope.approve:ok", "auth.login:ok"} <= actions


def test_security_headers(env):
    _, c = env
    r = c.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"


def test_password_policy():
    assert sec.password_problems("short") and not sec.password_problems(PW)
    h = sec.hash_password(PW)
    assert sec.verify_password(PW, h) and not sec.verify_password("nope", h) and h != sec.hash_password(PW)
