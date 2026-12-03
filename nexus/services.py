"""Service layer: RBAC seeding, audit chain, result ingestion, scan manager."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from .db import (
    Asset,
    AuditLog,
    CertificateRow,
    DnsRecordRow,
    EvidenceRow,
    Permission,
    Role,
    Scan,
    ScanJob,
    ScanResultRow,
    ScopeRow,
    ServiceRow,
    User,
    Vulnerability,
    utcnow,
)
from .models import now_iso
from .runner import ScanPolicy, run_scan
from .scope import Scope

PERMISSIONS = {
    "users.manage": "Create, disable and unlock users",
    "scope.approve": "Approve or revoke scan scopes",
    "scan.run": "Create and stop scans",
    "results.view": "View assets, findings and results",
    "policy.edit": "Edit scan policies and system settings",
    "audit.view": "Read audit logs",
    "report.export": "Export reports",
    "findings.review": "Review findings (false positive / accepted risk)",
    "privilege.approve": "Approve or deny elevated (root/sudo) operations",
}
# Matrix from the specification (Admin / Analyst / Auditor / Viewer)
ROLES = {
    "admin": list(PERMISSIONS),
    "analyst": ["scan.run", "results.view", "report.export", "findings.review"],
    "auditor": ["results.view", "audit.view", "report.export"],
    "viewer": ["results.view"],          # report.export for viewers is a policy switch (NEXUS_VIEWER_EXPORT)
}


def seed_rbac(s: Session) -> None:
    perms = {p.name: p for p in s.scalars(select(Permission))}
    for name, desc in PERMISSIONS.items():
        if name not in perms:
            perms[name] = Permission(name=name, description=desc)
            s.add(perms[name])
    s.flush()
    roles = {r.name: r for r in s.scalars(select(Role))}
    for rname, plist in ROLES.items():
        r = roles.get(rname) or Role(name=rname)
        r.permissions = [perms[p] for p in plist]
        s.add(r)
    s.commit()


# ---------------------------------------------------------------- audit (hash chain)
_audit_lock = threading.Lock()
GENESIS = "0" * 64


def _row_digest(prev: str, at, actor, action, target, detail, ip, outcome) -> str:
    blob = json.dumps([prev, at, actor, action, target, detail, ip, outcome], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def audit(s: Session, actor: str, action: str, target: str = "", detail: dict | None = None, ip: str = "",
          outcome: str = "ok") -> AuditLog:
    detail = detail or {}
    with _audit_lock:
        last = s.scalars(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)).first()
        prev = last.row_hash if last else GENESIS
        at = now_iso()
        row = AuditLog(at=at, actor=actor, action=action, target=target, detail=detail, ip=ip, outcome=outcome,
                       prev_hash=prev, row_hash=_row_digest(prev, at, actor, action, target, detail, ip, outcome))
        s.add(row)
        s.commit()
    return row


def verify_audit_chain(s: Session) -> dict[str, Any]:
    prev, n = GENESIS, 0
    for r in s.scalars(select(AuditLog).order_by(AuditLog.seq)):
        n += 1
        if r.prev_hash != prev or r.row_hash != _row_digest(prev, r.at, r.actor, r.action, r.target, r.detail, r.ip, r.outcome):
            return {"valid": False, "checked": n, "first_bad_seq": r.seq}
        prev = r.row_hash
    return {"valid": True, "checked": n, "head": prev}


# ---------------------------------------------------------------- ingestion
def _asset(s: Session, project_id: str, address: str) -> Asset:
    a = s.scalars(select(Asset).where(Asset.project_id == project_id, Asset.address == address)).first()
    if not a:
        a = Asset(project_id=project_id, address=address)
        s.add(a)
        s.flush()
    return a


def ingest(s: Session, scan: Scan, result: dict[str, Any]) -> None:
    """Persist a ScanResult dict: assets (first/last seen), services, certs, DNS, findings lifecycle, evidence."""
    pid = scan.project_id
    now = utcnow()
    seen_assets: dict[str, Asset] = {}
    new_fps: dict[str, set] = {}
    for h in result["hosts"]:
        s.add(ScanJob(scan_id=scan.id, address=h["address"], status="done" if h["alive"] else "no-response",
                      detail=h["discovery_reason"][:250]))
        if not h["alive"]:
            continue
        a = _asset(s, pid, h["address"])
        a.hostnames, a.mac, a.vendor, a.alive = h["hostnames"], h["mac"], h["vendor"], True
        a.risk_score, a.last_seen, a.status = h["risk_score"], now, "active"
        seen_assets[h["address"]] = a
        s.add(ScanResultRow(scan_id=scan.id, asset_id=a.id, data={"ports": h["ports"], "http": h["http"],
                                                                    "discovery": h["discovery_reason"]}))
        for sv in h["services"]:
            s.add(ServiceRow(asset_id=a.id, scan_id=scan.id, port=sv["port"], proto=sv["proto"], name=sv["name"],
                             product=sv["product"], version=sv["version"], tls=sv["tls"], confidence=sv["confidence"],
                             method=sv["method"], banner=sv["banner"][:2000]))
        for c in h["certificates"]:
            s.add(CertificateRow(asset_id=a.id, scan_id=scan.id, port=c["port"], sha256=c["sha256"], data=c))
        new_fps[a.id] = set()
        _store_findings(s, scan, a, h["address"], h["findings"], new_fps[a.id], now)
    for d in result["domains"]:
        for r in d["records"]:
            s.add(DnsRecordRow(project_id=pid, scan_id=scan.id, name=r["name"], rtype=r["rtype"], value=r["value"], ttl=r["ttl"]))
        _store_findings(s, scan, None, d["domain"], d["findings"], set(), now)
    # resolve findings that disappeared for assets scanned in this run (never touches reviewed states)
    for aid, fps in new_fps.items():
        for v in s.scalars(select(Vulnerability).where(Vulnerability.project_id == pid, Vulnerability.asset_id == aid,
                                                       Vulnerability.status == "open")):
            if v.fingerprint not in fps:
                v.status, v.resolved_at = "resolved", now
    # assets in the scanned scope that did not answer this time are marked disappeared
    for h in result["hosts"]:
        if not h["alive"]:
            a = s.scalars(select(Asset).where(Asset.project_id == pid, Asset.address == h["address"])).first()
            if a:
                a.alive, a.status = False, "disappeared"
    s.commit()


def _store_findings(s, scan, asset, label, findings, fps: set, now):
    for f in findings:
        fps.add(f["fingerprint"])
        v = s.scalars(select(Vulnerability).where(Vulnerability.project_id == scan.project_id,
                                                  Vulnerability.fingerprint == f["fingerprint"])).first()
        if v is None:
            v = Vulnerability(project_id=scan.project_id, asset_id=asset.id if asset else None, asset_label=label,
                              fingerprint=f["fingerprint"], rule_id=f["rule_id"], title=f["title"], severity=f["severity"],
                              confidence=f["confidence"], verification=f["verification"], category=f["category"], port=f["port"],
                              description=f["description"], remediation=f["remediation"], retest=f["retest"], refs=f["refs"],
                              risk_score=f["risk_score"], first_seen_scan=scan.id, last_seen_scan=scan.id,
                              first_seen=now, last_seen=now)
            s.add(v)
            s.flush()
        else:
            v.last_seen_scan, v.last_seen = scan.id, now
            v.severity, v.confidence, v.risk_score, v.title = f["severity"], f["confidence"], f["risk_score"], f["title"]
            if v.status == "resolved":      # came back
                v.status, v.resolved_at = "open", None
        for e in f["evidence"]:
            s.add(EvidenceRow(vulnerability_id=v.id, scan_id=scan.id, kind=e["kind"], data=e["data"],
                              source=e["source"], collected_at=e["collected_at"]))


# ---------------------------------------------------------------- scan manager
class ScanManager:
    """Runs scans in background threads (each with its own event loop). Supports stop."""

    def __init__(self, factory: sessionmaker):
        self.factory = factory
        self._tasks: dict[str, "tuple[asyncio.AbstractEventLoop, asyncio.Task]"] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()

    def submit(self, scan_id: str) -> None:
        t = threading.Thread(target=self._run, args=(scan_id,), name=f"scan-{scan_id}", daemon=True)
        with self._lock:
            self._threads[scan_id] = t
        t.start()

    def wait(self, scan_id: str, timeout: float = 60) -> None:
        t = self._threads.get(scan_id)
        if t:
            t.join(timeout)

    def stop(self, scan_id: str) -> bool:
        with self._lock:
            item = self._tasks.get(scan_id)
        if not item:
            return False
        loop, task = item
        loop.call_soon_threadsafe(task.cancel)
        return True

    def _run(self, scan_id: str) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self.factory() as s:
            scan = s.get(Scan, scan_id)
            sc = s.get(ScopeRow, scan.scope_id)
            # Defence in depth: the scope must STILL be approved at execution time
            if sc.status != "approved":
                scan.status, scan.error = "failed", f"scope is {sc.status}"
                s.commit()
                return
            scope = Scope.from_rules(sc.include, sc.exclude, sc.name, sc.allow_public)
            policy = ScanPolicy(**{k: v for k, v in scan.policy.items() if k in ScanPolicy.__dataclass_fields__})
            scan.status, scan.started_at = "running", utcnow()
            s.commit()
            prog = {"hosts": 0, "alive": 0, "done": 0}

            def on(e):
                if e["event"] == "start":
                    prog["hosts"] = e["hosts"]
                elif e["event"] == "host" and e["alive"]:
                    prog["alive"] += 1
                elif e["event"] == "done":
                    prog["done"] += 1
                else:
                    return
                scan.progress = dict(prog)
                try:
                    s.commit()
                except Exception:
                    s.rollback()

            async def go():
                task = asyncio.ensure_future(run_scan(scan.targets, scope, policy, on))
                with self._lock:
                    self._tasks[scan_id] = (loop, task)
                return await task
            try:
                res = loop.run_until_complete(go())
                d = res.to_dict()
                scan.digest, scan.summary = res.digest(), d["summary"]
                ingest(s, scan, d)
                scan.status = "completed"
            except asyncio.CancelledError:
                s.rollback()
                scan = s.get(Scan, scan_id)
                scan.status = "stopped"
            except Exception as e:     # scope violations etc.
                s.rollback()
                scan = s.get(Scan, scan_id)
                scan.status, scan.error = "failed", f"{type(e).__name__}: {e}"[:500]
            scan.finished_at = utcnow()
            s.commit()
            audit(s, "system", "scan.finished", scan_id, {"status": scan.status, "digest": scan.digest})
        with self._lock:
            self._tasks.pop(scan_id, None)
        loop.close()


def bootstrap_user(factory, username: str, password: str, role: str = "admin") -> User:
    """Create a user directly in the database (first-admin bootstrap, used by `nexus admin create-user`)."""
    from .security import hash_password, password_problems
    bad = password_problems(password)
    if bad:
        raise ValueError("weak password: " + ", ".join(bad))
    with factory() as s:
        seed_rbac(s)
        if s.scalars(select(User).where(User.username == username)).first():
            raise ValueError("user exists")
        r = s.scalars(select(Role).where(Role.name == role)).first()
        if not r:
            raise ValueError(f"unknown role {role!r}")
        u = User(username=username, password_hash=hash_password(password), roles=[r])
        s.add(u)
        s.commit()
        audit(s, "system", "user.bootstrap", username, {"role": role})
        return u
