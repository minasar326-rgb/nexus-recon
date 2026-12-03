"""REST routes for the platform layer (/api/v1/platform/...). Mounted by create_app; reuses its auth, RBAC and audit chain."""
from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import reports as base_reports
from .. import services as svc
from ..db import ModuleRunRow, Project, ScopeRow, utcnow
from ..platform import report as prep
from ..platform.engine import AuthorizationError, PlatformEngine, Run
from ..platform.plugin import PathPolicy
from ..platform.privilege import PrivilegeError, PrivilegeManager
from ..platform.registry import ToolRegistry
from ..scope import Scope


class RunIn(BaseModel):
    module: str
    project_id: str
    scope_id: str | None = None
    targets: list[str] = Field(default=[], max_length=64)
    options: dict[str, Any] = {}


class ModeIn(BaseModel):
    mode: str = Field(pattern="^(normal|admin)$")


class InstallIn(BaseModel):
    approval_id: str


def mount_platform(app, st, factory, api: str, require, authenticate, get_db, client_ip) -> PlatformEngine:
    def audit(action: str, target: str, detail: dict) -> None:
        with factory() as s:
            svc.audit(s, str(detail.get("by", "system")), action, target, detail)

    priv = PrivilegeManager(audit)
    tools = ToolRegistry(priv)
    persist_lock = __import__("threading").Lock()

    def persist(run: Run) -> None:
        with persist_lock, factory() as s:
            row = s.get(ModuleRunRow, run.id)
            if row is None:
                row = ModuleRunRow(id=run.id, project_id=run.project_id, module=run.module, targets=run.targets, options=run.options,
                                   scope=run.scope, actor=run.actor)
                s.add(row)
            row.status, row.error, row.updated_at = run.status, run.error[:2000], utcnow()
            if run.result is not None:
                row.result, row.digest = run.result, run.result.get("digest", "")
            s.commit()

    engine = PlatformEngine(tools, priv, policy=PathPolicy(), audit=audit, on_update=persist)
    app.state.platform = engine

    def run_out(row: ModuleRunRow, full: bool = True) -> dict:
        d = {"id": row.id, "module": row.module, "status": row.status, "targets": row.targets, "project_id": row.project_id, "actor": row.actor,
             "error": row.error, "digest": row.digest, "created_at": row.created_at.isoformat() + "Z", "updated_at": row.updated_at.isoformat() + "Z",
             "scope": row.scope}
        live = engine.get(row.id)
        d["pending_approvals"] = list(live.pending_approvals) if live and live.status == "awaiting_approval" else []
        if full:
            d["result"] = row.result
        return d

    @app.get(f"{api}/platform/system", tags=["platform"])
    def system(p=Depends(require("results.view"))):
        return {"privilege": {**priv.info(), "mode": priv.mode}, "engine": engine.stats(), "path_policy": engine.policy.to_dict(),
                "module_load_errors": engine.modules.load_errors}

    @app.get(f"{api}/platform/modules", tags=["platform"])
    def modules(p=Depends(require("results.view"))):
        return {"modules": engine.modules.describe_all()}

    @app.get(f"{api}/platform/tools", tags=["platform"])
    def tool_list(refresh: bool = False, p=Depends(require("results.view"))):
        return {"tools": [t.to_dict() for t in tools.verify_all(force=refresh)]}

    @app.get(f"{api}/platform/tools/{{name}}/install-plan", tags=["platform"])
    def install_plan(name: str, p=Depends(require("policy.edit"))):
        try:
            return tools.install_plan(name)
        except KeyError:
            raise HTTPException(404, "unknown tool")

    @app.post(f"{api}/platform/tools/{{name}}/install-request", status_code=201, tags=["platform"])
    def install_request(name: str, p=Depends(require("policy.edit"))):
        try:
            plan = tools.install_plan(name)
        except KeyError:
            raise HTTPException(404, "unknown tool")
        if plan["already_available"]:
            raise HTTPException(409, "tool is already available")
        if not plan["argv"]:
            raise HTTPException(422, plan["note"])
        try:
            a = priv.request(name, plan["argv"], f"install {name} requested by {p.name}", p.name)
        except PrivilegeError as e:
            raise HTTPException(422, str(e))
        return {"approval": a.public(), "plan": plan}

    @app.post(f"{api}/platform/tools/{{name}}/install", tags=["platform"])
    def install_run(name: str, body: InstallIn, p=Depends(require("policy.edit"))):
        try:
            return tools.install(name, body.approval_id)
        except PrivilegeError as e:
            raise HTTPException(403, str(e))

    @app.post(f"{api}/platform/privilege/mode", tags=["platform"])
    def set_mode(body: ModeIn, p=Depends(require("privilege.approve"))):
        return {"mode": priv.set_mode(body.mode, p.name)}

    @app.get(f"{api}/platform/privilege/approvals", tags=["platform"])
    def approvals(p=Depends(require("privilege.approve"))):
        return {"approvals": priv.all()}

    def _decide(aid: str, ok: bool, p):
        try:
            return priv.decide(aid, ok, p.name, "privilege.approve" in p.user.permissions).public()
        except PrivilegeError as e:
            raise HTTPException(403 if "permission" in str(e) or "self-approval" in str(e) else 409, str(e))

    @app.post(f"{api}/platform/privilege/approvals/{{aid}}/approve", tags=["platform"])
    def approve(aid: str, p=Depends(require("privilege.approve"))):
        return _decide(aid, True, p)

    @app.post(f"{api}/platform/privilege/approvals/{{aid}}/deny", tags=["platform"])
    def deny(aid: str, p=Depends(require("privilege.approve"))):
        return _decide(aid, False, p)

    @app.post(f"{api}/platform/runs", status_code=202, tags=["platform"])
    def create_run(body: RunIn, p=Depends(require("scan.run")), s: Session = Depends(get_db)):
        if s.get(Project, body.project_id) is None:
            raise HTTPException(404, "project not found")
        scope = None
        if body.scope_id:
            sc = s.get(ScopeRow, body.scope_id)
            if sc is None or sc.project_id != body.project_id:
                raise HTTPException(404, "scope not found in this project")
            if sc.status != "approved":
                svc.audit(s, p.name, "platform.run.create", sc.id, {"reason": f"scope {sc.status}"}, p.ip, "denied")
                raise HTTPException(403, f"scope is {sc.status}: an admin must approve it first")
            scope = Scope.from_rules(sc.include, sc.exclude, sc.name, sc.allow_public)
        try:
            run = engine.submit(body.module, body.targets, scope, body.options, p.name, body.project_id)
        except AuthorizationError as e:
            svc.audit(s, p.name, "platform.run.create", body.module, {"targets": body.targets, "error": str(e)}, p.ip, "denied")
            raise HTTPException(422, str(e))
        return run.public(with_result=False)

    @app.get(f"{api}/platform/runs", tags=["platform"])
    def list_runs(project_id: str | None = None, p=Depends(require("results.view")), s: Session = Depends(get_db)):
        q = select(ModuleRunRow).order_by(ModuleRunRow.created_at.desc()).limit(200)
        if project_id:
            q = q.where(ModuleRunRow.project_id == project_id)
        return {"runs": [run_out(r, False) for r in s.scalars(q)]}

    def _row(rid, s):
        r = s.get(ModuleRunRow, rid)
        if not r:
            raise HTTPException(404, "run not found")
        return r

    @app.get(f"{api}/platform/runs/{{rid}}", tags=["platform"])
    def get_run(rid: str, p=Depends(require("results.view")), s: Session = Depends(get_db)):
        return run_out(_row(rid, s))

    @app.post(f"{api}/platform/runs/{{rid}}/cancel", tags=["platform"])
    def cancel_run(rid: str, p=Depends(require("scan.run")), s: Session = Depends(get_db)):
        _row(rid, s)
        return {"cancelled": engine.cancel(rid, p.name)}

    @app.get(f"{api}/platform/runs/{{rid}}/report", tags=["platform"])
    def run_report(rid: str, fmt: str = "json", lang: str = "ar", p=Depends(authenticate), s: Session = Depends(get_db)):
        if "report.export" not in p.user.permissions:
            svc.audit(s, p.name, "report.export", rid, {}, p.ip, "denied")
            raise HTTPException(403, "missing permission: report.export")
        if fmt not in ("json", "html", "pdf") or lang not in ("ar", "en"):
            raise HTTPException(422, "fmt: json|html|pdf, lang: ar|en")
        row = _row(rid, s)
        if row.status != "completed" or not row.result:
            raise HTTPException(409, f"run is {row.status}: no report yet")
        import uuid
        rid_report = uuid.uuid4().hex[:16]
        content, mime = prep.render(row.result, fmt, lang, rid_report)
        base_reports.issue(s, st.secret, row.project_id, "module", fmt, lang, p.name, content, len(row.result["findings"]), rid_report)
        svc.audit(s, p.name, "report.export", rid, {"fmt": fmt, "lang": lang, "report_id": rid_report})
        return Response(content, media_type=mime, headers={"X-Report-Id": rid_report,
                                                           "Content-Disposition": f'attachment; filename="nexus-{row.module}-{rid}.{fmt}"'})

    return engine
