"""REST API (FastAPI). Versioned under /api/v1. Bearer JWT or X-API-Key. Every sensitive action is audited."""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import __version__, db
from .. import security as sec
from .. import services as svc
from ..db import (
    ApiKey,
    Asset,
    AuditLog,
    CertificateRow,
    EvidenceRow,
    Project,
    Role,
    Scan,
    ScanJob,
    ScanResultRow,
    ScopeRow,
    ServiceRow,
    Session_,
    User,
    Vulnerability,
    utcnow,
)
from ..engines.correlate import diff_scans
from ..models import SEVERITY_RANK
from ..ports import PortSpecError, parse_ports
from ..scope import Scope, ScopeError

MAX_FAILED = 5
LOCK_MINUTES = 15


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.environ.get("NEXUS_DATABASE_URL", "sqlite:///nexus.db"))
    secret: str = field(default_factory=lambda: os.environ.get("NEXUS_SECRET", ""))
    token_ttl_min: int = field(default_factory=lambda: int(os.environ.get("NEXUS_TOKEN_TTL_MIN", "60")))
    admin_ip_allowlist: list[str] = field(default_factory=lambda: [x for x in os.environ.get("NEXUS_ADMIN_IPS", "").split(",") if x])
    viewer_export: bool = field(default_factory=lambda: os.environ.get("NEXUS_VIEWER_EXPORT", "0") == "1")
    cors_origins: list[str] = field(default_factory=lambda: [x for x in os.environ.get("NEXUS_CORS_ORIGINS", "").split(",") if x])

    def ensure_secret(self) -> None:
        if self.secret:
            return
        p = Path(os.environ.get("NEXUS_SECRET_FILE", ".nexus_secret"))
        if p.exists():
            self.secret = p.read_text().strip()
        else:
            self.secret = secrets.token_urlsafe(48)
            p.write_text(self.secret)
            try:
                p.chmod(0o600)
            except OSError:
                pass
        if len(self.secret) < 32:
            raise RuntimeError("NEXUS_SECRET must be at least 32 characters")


# ------------------------------------------------------------------ schemas
class LoginIn(BaseModel):
    username: str
    password: str
    totp: str | None = None


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str
    role: str


class UserPatch(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = None


class ApiKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    expires_days: int | None = Field(default=90, ge=1, le=730)


class ProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str = ""
    tenant: str = "default"


class ScopeIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    include: list[str] = Field(min_length=1)
    exclude: list[str] = []
    allow_public: bool = False
    justification: str = ""


class ScanIn(BaseModel):
    project_id: str
    scope_id: str
    targets: list[str] = Field(min_length=1)
    policy: str = "standard"
    ports: str | None = None
    active: bool = False
    rate: float = Field(default=0, ge=0, le=100000)


class ReviewIn(BaseModel):
    status: str = Field(pattern="^(open|false_positive|accepted)$")
    note: str = Field(default="", max_length=2000)


class MfaIn(BaseModel):
    code: str


class VerifyBody(BaseModel):
    report_id: str = Field(min_length=1, max_length=32)
    sha256: str = Field(min_length=64, max_length=64)


def create_app(settings: Settings | None = None, start_workers: bool = True) -> FastAPI:
    st = settings or Settings()
    st.ensure_secret()
    factory = db.init_db(st.database_url)
    with factory() as s:
        svc.seed_rbac(s)
    mgr = svc.ScanManager(factory)

    app = FastAPI(title="NEXUS Recon API", version=__version__,
                  description="Authorized-targets-only recon platform. All routes except /health and /auth/login need authentication.")
    app.state.settings, app.state.factory, app.state.scans = st, factory, mgr

    if st.cors_origins:
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(CORSMiddleware, allow_origins=st.cors_origins, allow_methods=["*"], allow_headers=["*"])

    @app.middleware("http")
    async def sec_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cache-Control", "no-store")
        if request.url.path.startswith("/app"):
            resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            resp.headers["Cache-Control"] = "no-cache"
        elif not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
            resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        return resp

    # ------------------------------------------------------------ deps
    def get_db():
        with factory() as s:
            yield s

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else ""

    @dataclass
    class Principal:
        user: User
        via: str
        ip: str

        @property
        def name(self) -> str:
            return self.user.username

    def authenticate(request: Request, s: Session = Depends(get_db)) -> Principal:
        ip = client_ip(request)
        key = request.headers.get("x-api-key")
        if key:
            k = s.scalars(select(ApiKey).where(ApiKey.key_hash == sec.hash_api_key(key))).first()
            if not k or k.revoked or (k.expires_at and k.expires_at < utcnow()):
                svc.audit(s, "anonymous", "auth.apikey", "", {}, ip, "denied")
                raise HTTPException(401, "invalid API key")
            u = s.get(User, k.user_id)
            if not u or not u.active:
                raise HTTPException(401, "user disabled")
            k.last_used_at = utcnow()
            s.commit()
            return Principal(u, "apikey", ip)
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "authentication required")
        try:
            claims = sec.jwt_decode(auth[7:], st.secret)
        except sec.TokenError as e:
            raise HTTPException(401, f"invalid token: {e}")
        sess = s.get(Session_, claims.get("jti", ""))
        if not sess or sess.revoked or sess.expires_at < utcnow():
            raise HTTPException(401, "session ended")
        u = s.get(User, claims["sub"])
        if not u or not u.active:
            raise HTTPException(401, "user disabled")
        return Principal(u, "jwt", ip)

    def require(perm: str):
        def dep(request: Request, p: Principal = Depends(authenticate), s: Session = Depends(get_db)) -> Principal:
            if perm not in p.user.permissions:
                svc.audit(s, p.name, "authz.denied", request.url.path, {"needs": perm}, p.ip, "denied")
                raise HTTPException(403, f"missing permission: {perm}")
            if perm in ("users.manage", "scope.approve", "policy.edit") and st.admin_ip_allowlist and not _ip_allowed(p.ip, st.admin_ip_allowlist):
                    svc.audit(s, p.name, "authz.ip_denied", request.url.path, {}, p.ip, "denied")
                    raise HTTPException(403, "administrative actions are restricted to allow-listed IPs")
            return p
        return dep

    def can_export(p: Principal) -> bool:
        return "report.export" in p.user.permissions or (st.viewer_export and "results.view" in p.user.permissions)

    def get_or_404(s, model, id_, what):
        o = s.get(model, id_)
        if o is None:
            raise HTTPException(404, f"{what} not found")
        return o

    # ------------------------------------------------------------ health
    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "version": __version__}

    api = "/api/v1"

    # ------------------------------------------------------------ auth
    @app.post(f"{api}/auth/login", tags=["auth"])
    def login(body: LoginIn, request: Request, s: Session = Depends(get_db)):
        ip = client_ip(request)
        u = s.scalars(select(User).where(User.username == body.username)).first()
        generic = HTTPException(401, "invalid credentials")
        if not u:
            sec.verify_password(body.password, "scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")  # equalise timing
            svc.audit(s, body.username[:64], "auth.login", "", {}, ip, "denied")
            raise generic
        if u.locked_until and u.locked_until > utcnow():
            svc.audit(s, u.username, "auth.login", "", {"reason": "locked"}, ip, "denied")
            raise HTTPException(423, "account temporarily locked")
        ok = u.active and sec.verify_password(body.password, u.password_hash)
        if ok and u.mfa_enabled and not sec.totp_verify(u.mfa_secret, body.totp or ""):
            ok = False
        if not ok:
            u.failed_logins += 1
            if u.failed_logins >= MAX_FAILED:
                u.locked_until = utcnow() + dt.timedelta(minutes=LOCK_MINUTES)
                u.failed_logins = 0
                svc.audit(s, u.username, "auth.lockout", "", {}, ip, "denied")
            s.commit()
            svc.audit(s, u.username, "auth.login", "", {}, ip, "denied")
            raise generic
        u.failed_logins, u.locked_until, u.last_login_at = 0, None, utcnow()
        exp = utcnow() + dt.timedelta(minutes=st.token_ttl_min)
        sess = Session_(user_id=u.id, expires_at=exp, ip=ip)
        s.add(sess)
        s.commit()
        token = sec.jwt_encode({"sub": u.id, "jti": sess.id, "exp": int(time.time()) + st.token_ttl_min * 60,
                                "iat": int(time.time())}, st.secret)
        svc.audit(s, u.username, "auth.login", "", {}, ip)
        return {"access_token": token, "token_type": "bearer",  # nosec B105 - standard auth scheme name, not a password "expires_in": st.token_ttl_min * 60,
                "must_change_password": u.must_change_password}

    @app.post(f"{api}/auth/logout", tags=["auth"])
    def logout(request: Request, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        claims = sec.jwt_decode(request.headers["authorization"][7:], st.secret) if p.via == "jwt" else {}
        sess = s.get(Session_, claims.get("jti", ""))
        if sess:
            sess.revoked = True
            s.commit()
        svc.audit(s, p.name, "auth.logout", "", {}, p.ip)
        return {"ok": True}

    @app.get(f"{api}/auth/me", tags=["auth"])
    def me(p: Principal = Depends(authenticate)):
        u = p.user
        return {"id": u.id, "username": u.username, "roles": [r.name for r in u.roles],
                "permissions": sorted(u.permissions), "mfa_enabled": u.mfa_enabled, "via": p.via}

    @app.post(f"{api}/auth/password", tags=["auth"])
    def change_password(body: dict[str, str], p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        if not sec.verify_password(body.get("current", ""), p.user.password_hash):
            raise HTTPException(403, "current password is wrong")
        bad = sec.password_problems(body.get("new", ""))
        if bad:
            raise HTTPException(422, "weak password: " + ", ".join(bad))
        u = s.get(User, p.user.id)
        u.password_hash, u.must_change_password = sec.hash_password(body["new"]), False
        for sess in s.scalars(select(Session_).where(Session_.user_id == u.id)):
            sess.revoked = True
        s.commit()
        svc.audit(s, p.name, "auth.password_change", "", {}, p.ip)
        return {"ok": True, "note": "all sessions revoked; log in again"}

    @app.post(f"{api}/auth/mfa/enroll", tags=["auth"])
    def mfa_enroll(p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        u = s.get(User, p.user.id)
        u.mfa_secret, u.mfa_enabled = sec.totp_secret(), False
        s.commit()
        svc.audit(s, p.name, "auth.mfa_enroll", "", {}, p.ip)
        return {"secret": u.mfa_secret, "otpauth_uri": sec.totp_uri(u.mfa_secret, u.username)}

    @app.post(f"{api}/auth/mfa/confirm", tags=["auth"])
    def mfa_confirm(body: MfaIn, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        u = s.get(User, p.user.id)
        if not u.mfa_secret or not sec.totp_verify(u.mfa_secret, body.code):
            raise HTTPException(422, "invalid code")
        u.mfa_enabled = True
        s.commit()
        svc.audit(s, p.name, "auth.mfa_enabled", "", {}, p.ip)
        return {"mfa_enabled": True}

    # ------------------------------------------------------------ users
    def user_out(u: User):
        return {"id": u.id, "username": u.username, "roles": [r.name for r in u.roles], "active": u.active,
                "mfa_enabled": u.mfa_enabled, "locked": bool(u.locked_until and u.locked_until > utcnow()),
                "created_at": u.created_at.isoformat(), "last_login_at": u.last_login_at and u.last_login_at.isoformat()}

    @app.get(f"{api}/users", tags=["users"])
    def list_users(p: Principal = Depends(require("users.manage")), s: Session = Depends(get_db)):
        return [user_out(u) for u in s.scalars(select(User).order_by(User.username))]

    @app.post(f"{api}/users", status_code=201, tags=["users"])
    def create_user(body: UserIn, p: Principal = Depends(require("users.manage")), s: Session = Depends(get_db)):
        role = s.scalars(select(Role).where(Role.name == body.role)).first()
        if not role:
            raise HTTPException(422, f"unknown role {body.role!r}")
        bad = sec.password_problems(body.password)
        if bad:
            raise HTTPException(422, "weak password: " + ", ".join(bad))
        if s.scalars(select(User).where(User.username == body.username)).first():
            raise HTTPException(409, "username exists")
        u = User(username=body.username, password_hash=sec.hash_password(body.password), roles=[role])
        s.add(u)
        s.commit()
        svc.audit(s, p.name, "user.create", u.username, {"role": body.role}, p.ip)
        return user_out(u)

    @app.patch(f"{api}/users/{{user_id}}", tags=["users"])
    def patch_user(user_id: str, body: UserPatch, p: Principal = Depends(require("users.manage")), s: Session = Depends(get_db)):
        u = get_or_404(s, User, user_id, "user")
        changes = {}
        if body.role:
            role = s.scalars(select(Role).where(Role.name == body.role)).first()
            if not role:
                raise HTTPException(422, "unknown role")
            u.roles, changes["role"] = [role], body.role
        if body.active is not None:
            if u.id == p.user.id and not body.active:
                raise HTTPException(409, "you cannot disable yourself")
            u.active, changes["active"] = body.active, body.active
        if body.password:
            bad = sec.password_problems(body.password)
            if bad:
                raise HTTPException(422, "weak password: " + ", ".join(bad))
            u.password_hash, u.must_change_password, changes["password"] = sec.hash_password(body.password), True, "reset"
        s.commit()
        svc.audit(s, p.name, "user.update", u.username, changes, p.ip)
        return user_out(u)

    @app.post(f"{api}/users/{{user_id}}/unlock", tags=["users"])
    def unlock(user_id: str, p: Principal = Depends(require("users.manage")), s: Session = Depends(get_db)):
        u = get_or_404(s, User, user_id, "user")
        u.locked_until, u.failed_logins = None, 0
        s.commit()
        svc.audit(s, p.name, "user.unlock", u.username, {}, p.ip)
        return user_out(u)

    # ------------------------------------------------------------ api keys
    @app.post(f"{api}/api-keys", status_code=201, tags=["api-keys"])
    def create_key(body: ApiKeyIn, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        raw, prefix, h = sec.new_api_key()
        exp = utcnow() + dt.timedelta(days=body.expires_days) if body.expires_days else None
        k = ApiKey(user_id=p.user.id, name=body.name, prefix=prefix, key_hash=h, expires_at=exp)
        s.add(k)
        s.commit()
        svc.audit(s, p.name, "apikey.create", k.id, {"name": body.name}, p.ip)
        return {"id": k.id, "key": raw, "prefix": prefix, "expires_at": exp and exp.isoformat(),
                "note": "store this key now; it cannot be shown again"}

    @app.get(f"{api}/api-keys", tags=["api-keys"])
    def list_keys(p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        return [{"id": k.id, "name": k.name, "prefix": k.prefix, "revoked": k.revoked,
                 "expires_at": k.expires_at and k.expires_at.isoformat(),
                 "last_used_at": k.last_used_at and k.last_used_at.isoformat()}
                for k in s.scalars(select(ApiKey).where(ApiKey.user_id == p.user.id))]

    @app.post(f"{api}/api-keys/{{key_id}}/rotate", tags=["api-keys"])
    def rotate_key(key_id: str, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        k = s.get(ApiKey, key_id)
        if not k or k.user_id != p.user.id:
            raise HTTPException(404, "key not found")
        raw, prefix, h = sec.new_api_key()
        k.prefix, k.key_hash, k.revoked = prefix, h, False
        s.commit()
        svc.audit(s, p.name, "apikey.rotate", k.id, {}, p.ip)
        return {"id": k.id, "key": raw, "prefix": prefix, "note": "old key no longer works"}

    @app.delete(f"{api}/api-keys/{{key_id}}", tags=["api-keys"])
    def revoke_key(key_id: str, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        k = s.get(ApiKey, key_id)
        if not k or k.user_id != p.user.id:
            raise HTTPException(404, "key not found")
        k.revoked = True
        s.commit()
        svc.audit(s, p.name, "apikey.revoke", k.id, {}, p.ip)
        return {"revoked": True}

    # ------------------------------------------------------------ projects & scopes
    def project_out(pr: Project):
        return {"id": pr.id, "name": pr.name, "description": pr.description, "tenant": pr.tenant, "created_at": pr.created_at.isoformat()}

    @app.get(f"{api}/projects", tags=["projects"])
    def list_projects(p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        return [project_out(x) for x in s.scalars(select(Project).order_by(Project.name))]

    @app.post(f"{api}/projects", status_code=201, tags=["projects"])
    def create_project(body: ProjectIn, p: Principal = Depends(require("scan.run")), s: Session = Depends(get_db)):
        if s.scalars(select(Project).where(Project.name == body.name)).first():
            raise HTTPException(409, "project exists")
        pr = Project(name=body.name, description=body.description, tenant=body.tenant, created_by=p.user.id)
        s.add(pr)
        s.commit()
        svc.audit(s, p.name, "project.create", pr.id, {"name": pr.name}, p.ip)
        return project_out(pr)

    def scope_out(sc: ScopeRow):
        return {"id": sc.id, "project_id": sc.project_id, "name": sc.name, "include": sc.include, "exclude": sc.exclude,
                "allow_public": sc.allow_public, "status": sc.status, "justification": sc.justification,
                "approved_by": sc.approved_by, "approved_at": sc.approved_at and sc.approved_at.isoformat()}

    @app.get(f"{api}/projects/{{project_id}}/scopes", tags=["scopes"])
    def list_scopes(project_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        return [scope_out(x) for x in s.scalars(select(ScopeRow).where(ScopeRow.project_id == project_id))]

    @app.post(f"{api}/projects/{{project_id}}/scopes", status_code=201, tags=["scopes"])
    def propose_scope(project_id: str, body: ScopeIn, p: Principal = Depends(require("scan.run")), s: Session = Depends(get_db)):
        get_or_404(s, Project, project_id, "project")
        try:
            Scope.from_rules(body.include, body.exclude)            # validate syntax
        except ScopeError as e:
            raise HTTPException(422, str(e))
        sc = ScopeRow(project_id=project_id, name=body.name, include=body.include, exclude=body.exclude,
                      allow_public=body.allow_public, justification=body.justification, created_by=p.user.id)
        s.add(sc)
        s.commit()
        svc.audit(s, p.name, "scope.propose", sc.id, {"include": body.include, "allow_public": body.allow_public}, p.ip)
        return scope_out(sc)

    @app.post(f"{api}/scopes/{{scope_id}}/approve", tags=["scopes"])
    def approve_scope(scope_id: str, p: Principal = Depends(require("scope.approve")), s: Session = Depends(get_db)):
        sc = get_or_404(s, ScopeRow, scope_id, "scope")
        if sc.status == "revoked":
            raise HTTPException(409, "scope was revoked; propose a new one")
        if sc.created_by == p.user.id and os.environ.get("NEXUS_FOUR_EYES", "0") == "1":
            raise HTTPException(403, "four-eyes policy: another admin must approve your scope")
        sc.status, sc.approved_by, sc.approved_at = "approved", p.user.id, utcnow()
        s.commit()
        svc.audit(s, p.name, "scope.approve", sc.id, {"include": sc.include, "allow_public": sc.allow_public}, p.ip)
        return scope_out(sc)

    @app.post(f"{api}/scopes/{{scope_id}}/revoke", tags=["scopes"])
    def revoke_scope(scope_id: str, p: Principal = Depends(require("scope.approve")), s: Session = Depends(get_db)):
        sc = get_or_404(s, ScopeRow, scope_id, "scope")
        sc.status = "revoked"
        s.commit()
        svc.audit(s, p.name, "scope.revoke", sc.id, {}, p.ip)
        return scope_out(sc)

    @app.post(f"{api}/scopes/{{scope_id}}/validate", tags=["scopes"])
    def validate_targets(scope_id: str, body: dict[str, list[str]], p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        sc = get_or_404(s, ScopeRow, scope_id, "scope")
        scope = Scope.from_rules(sc.include, sc.exclude, sc.name, sc.allow_public)
        out = []
        for t in body.get("targets", []):
            ok, why = scope.check(t)
            out.append({"target": t, "allowed": ok, "reason": why})
        return {"scope_status": sc.status, "results": out}

    # ------------------------------------------------------------ scans
    def scan_out(x: Scan):
        return {"id": x.id, "project_id": x.project_id, "scope_id": x.scope_id, "targets": x.targets,
                "policy": x.policy.get("name"), "status": x.status, "error": x.error, "digest": x.digest, "summary": x.summary,
                "progress": x.progress, "created_at": x.created_at.isoformat(),
                "started_at": x.started_at and x.started_at.isoformat(), "finished_at": x.finished_at and x.finished_at.isoformat()}

    @app.post(f"{api}/scans", status_code=202, tags=["scans"])
    def create_scan(body: ScanIn, p: Principal = Depends(require("scan.run")), s: Session = Depends(get_db)):
        get_or_404(s, Project, body.project_id, "project")
        sc = get_or_404(s, ScopeRow, body.scope_id, "scope")
        if sc.project_id != body.project_id:
            raise HTTPException(422, "scope belongs to a different project")
        if sc.status != "approved":
            svc.audit(s, p.name, "scan.create", sc.id, {"reason": f"scope {sc.status}"}, p.ip, "denied")
            raise HTTPException(403, f"scope is {sc.status}: an admin must approve it before scanning")
        scope = Scope.from_rules(sc.include, sc.exclude, sc.name, sc.allow_public)
        try:
            from ..runner import ScanPolicy, expand_targets
            pol = ScanPolicy.profile(body.policy)
            if body.ports:
                parse_ports(body.ports)
                pol.ports = body.ports
            pol.active, pol.rate = body.active, body.rate
            expand_targets(body.targets, scope)             # raises ScopeError before anything is queued
        except (ScopeError, PortSpecError, ValueError) as e:
            svc.audit(s, p.name, "scan.create", sc.id, {"targets": body.targets, "error": str(e)}, p.ip, "denied")
            raise HTTPException(422, str(e))
        from dataclasses import asdict
        scan = Scan(project_id=body.project_id, scope_id=sc.id, targets=body.targets, policy=asdict(pol), created_by=p.user.id)
        s.add(scan)
        s.commit()
        svc.audit(s, p.name, "scan.create", scan.id, {"targets": body.targets, "policy": pol.name, "active": pol.active, "scope": sc.id}, p.ip)
        if start_workers:
            mgr.submit(scan.id)
        return scan_out(scan)

    @app.get(f"{api}/scans", tags=["scans"])
    def list_scans(project_id: str | None = None, limit: int = 50, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        q = select(Scan).order_by(Scan.created_at.desc()).limit(min(limit, 200))
        if project_id:
            q = q.where(Scan.project_id == project_id)
        return [scan_out(x) for x in s.scalars(q)]

    @app.get(f"{api}/scans/{{scan_id}}", tags=["scans"])
    def get_scan(scan_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        x = get_or_404(s, Scan, scan_id, "scan")
        out = scan_out(x)
        out["jobs"] = [{"address": j.address, "status": j.status, "detail": j.detail} for j in s.scalars(select(ScanJob).where(ScanJob.scan_id == scan_id))]
        return out

    @app.post(f"{api}/scans/{{scan_id}}/stop", tags=["scans"])
    def stop_scan(scan_id: str, p: Principal = Depends(require("scan.run")), s: Session = Depends(get_db)):
        x = get_or_404(s, Scan, scan_id, "scan")
        if x.status not in ("queued", "running"):
            raise HTTPException(409, f"scan is {x.status}")
        stopped = mgr.stop(scan_id)
        if not stopped and x.status == "queued":
            x.status = "stopped"
            s.commit()
        svc.audit(s, p.name, "scan.stop", scan_id, {}, p.ip)
        return {"stopping": True}

    @app.get(f"{api}/scans/{{scan_id}}/results", tags=["scans"])
    def scan_results(scan_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        x = get_or_404(s, Scan, scan_id, "scan")
        out = []
        for a in s.scalars(select(Asset).join(ScanResultRow, ScanResultRow.asset_id == Asset.id).where(ScanResultRow.scan_id == scan_id)):
            out.append(_asset_detail(s, a, scan_id))
        return {"scan": scan_out(x), "assets": out}

    @app.get(f"{api}/scans/{{a}}/diff/{{b}}", tags=["scans"])
    def scan_diff(a: str, b: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        sa, sb = get_or_404(s, Scan, a, "scan"), get_or_404(s, Scan, b, "scan")
        if sa.project_id != sb.project_id:
            raise HTTPException(422, "scans belong to different projects")
        return diff_scans(_scan_dict(s, a), _scan_dict(s, b))

    def _scan_dict(s: Session, scan_id: str) -> dict[str, Any]:
        """Rebuild the minimal dict diff_scans needs from stored rows."""
        hosts: dict[str, dict[str, Any]] = {}
        for r in s.scalars(select(ScanResultRow).where(ScanResultRow.scan_id == scan_id)):
            a = s.get(Asset, r.asset_id)
            hosts[a.id] = {"address": a.address, "alive": True, "ports": r.data["ports"], "services": [], "certificates": [], "findings": []}
        for sv in s.scalars(select(ServiceRow).where(ServiceRow.scan_id == scan_id)):
            hosts[sv.asset_id]["services"].append({"port": sv.port, "name": sv.name, "product": sv.product, "version": sv.version})
        for c in s.scalars(select(CertificateRow).where(CertificateRow.scan_id == scan_id)):
            hosts[c.asset_id]["certificates"].append({"port": c.port, "sha256": c.sha256})
        for ev in s.execute(select(EvidenceRow.vulnerability_id).where(EvidenceRow.scan_id == scan_id).distinct()):
            v = s.get(Vulnerability, ev[0])
            if v and v.asset_id in hosts:
                hosts[v.asset_id]["findings"].append({"fingerprint": v.fingerprint, "port": v.port, "rule_id": v.rule_id,
                                                      "severity": v.severity, "title": v.title})
        return {"hosts": list(hosts.values())}

    # ------------------------------------------------------------ assets
    def _asset_detail(s: Session, a: Asset, scan_id: str | None = None):
        last = scan_id or s.scalars(select(ScanResultRow.scan_id).where(ScanResultRow.asset_id == a.id).order_by(ScanResultRow.created_at.desc()).limit(1)).first()
        svcs = s.scalars(select(ServiceRow).where(ServiceRow.asset_id == a.id, ServiceRow.scan_id == last)) if last else []
        certs = s.scalars(select(CertificateRow).where(CertificateRow.asset_id == a.id, CertificateRow.scan_id == last)) if last else []
        vulns = s.scalars(select(Vulnerability).where(Vulnerability.asset_id == a.id).order_by(Vulnerability.risk_score.desc()))
        return {"id": a.id, "address": a.address, "hostnames": a.hostnames, "mac": a.mac, "vendor": a.vendor, "alive": a.alive,
                "status": a.status, "risk_score": a.risk_score, "first_seen": a.first_seen.isoformat(), "last_seen": a.last_seen.isoformat(),
                "services": [{"port": x.port, "name": x.name, "product": x.product, "version": x.version, "tls": x.tls,
                              "confidence": x.confidence, "method": x.method} for x in sorted(svcs, key=lambda z: z.port)],
                "certificates": [c.data for c in certs],
                "findings": [_vuln_brief(v) for v in vulns]}

    @app.get(f"{api}/projects/{{project_id}}/assets", tags=["assets"])
    def list_assets(project_id: str, status: str | None = None, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        q = select(Asset).where(Asset.project_id == project_id).order_by(Asset.address)
        if status:
            q = q.where(Asset.status == status)
        out = []
        for a in s.scalars(q):
            n = s.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.asset_id == a.id, Vulnerability.status == "open"))
            out.append({"id": a.id, "address": a.address, "hostnames": a.hostnames, "vendor": a.vendor, "status": a.status,
                        "risk_score": a.risk_score, "open_findings": n, "last_seen": a.last_seen.isoformat()})
        return out

    @app.get(f"{api}/assets/{{asset_id}}", tags=["assets"])
    def get_asset(asset_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        return _asset_detail(s, get_or_404(s, Asset, asset_id, "asset"))

    @app.get(f"{api}/assets/{{asset_id}}/history", tags=["assets"])
    def asset_history(asset_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        """Timeline: for each scan the open ports and services seen (historical intelligence)."""
        get_or_404(s, Asset, asset_id, "asset")
        out = []
        for r in s.scalars(select(ScanResultRow).where(ScanResultRow.asset_id == asset_id).order_by(ScanResultRow.created_at)):
            svcs = s.scalars(select(ServiceRow).where(ServiceRow.asset_id == asset_id, ServiceRow.scan_id == r.scan_id))
            out.append({"scan_id": r.scan_id, "at": r.created_at.isoformat(),
                        "open_ports": [x["port"] for x in r.data["ports"] if x["state"] == "open"],
                        "services": [f"{x.port}/{x.name} {x.product} {x.version}".strip() for x in sorted(svcs, key=lambda z: z.port)]})
        return out

    # ------------------------------------------------------------ vulnerabilities
    def _vuln_brief(v: Vulnerability):
        return {"id": v.id, "asset": v.asset_label, "port": v.port, "rule_id": v.rule_id, "title": v.title, "severity": v.severity,
                "confidence": v.confidence, "verification": v.verification, "risk_score": v.risk_score, "status": v.status,
                "first_seen": v.first_seen.isoformat(), "last_seen": v.last_seen.isoformat()}

    @app.get(f"{api}/projects/{{project_id}}/vulnerabilities", tags=["vulnerabilities"])
    def list_vulns(project_id: str, severity: str | None = None, status: str | None = "open", asset: str | None = None,
                   p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        q = select(Vulnerability).where(Vulnerability.project_id == project_id)
        if severity:
            q = q.where(Vulnerability.severity == severity)
        if status and status != "all":
            q = q.where(Vulnerability.status == status)
        if asset:
            q = q.where(Vulnerability.asset_label == asset)
        rows = sorted(s.scalars(q), key=lambda v: (-SEVERITY_RANK[v.severity], -v.risk_score, v.asset_label))
        return [_vuln_brief(v) for v in rows]

    @app.get(f"{api}/vulnerabilities/{{vuln_id}}", tags=["vulnerabilities"])
    def get_vuln(vuln_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        v = get_or_404(s, Vulnerability, vuln_id, "vulnerability")
        ev = s.scalars(select(EvidenceRow).where(EvidenceRow.vulnerability_id == v.id).order_by(EvidenceRow.collected_at))
        out = _vuln_brief(v)
        out.update({"description": v.description, "remediation": v.remediation, "retest": v.retest, "refs": v.refs,
                    "category": v.category, "review_note": v.review_note, "resolved_at": v.resolved_at and v.resolved_at.isoformat(),
                    "evidence": [{"kind": e.kind, "data": e.data, "source": e.source, "collected_at": e.collected_at, "scan_id": e.scan_id} for e in ev]})
        return out

    @app.patch(f"{api}/vulnerabilities/{{vuln_id}}", tags=["vulnerabilities"])
    def review_vuln(vuln_id: str, body: ReviewIn, p: Principal = Depends(require("findings.review")), s: Session = Depends(get_db)):
        v = get_or_404(s, Vulnerability, vuln_id, "vulnerability")
        old = v.status
        v.status, v.review_note = body.status, body.note
        s.commit()
        svc.audit(s, p.name, "finding.review", v.id, {"from": old, "to": body.status, "rule": v.rule_id}, p.ip)
        return _vuln_brief(v)

    # ------------------------------------------------------------ dashboard & graph
    @app.get(f"{api}/projects/{{project_id}}/dashboard", tags=["assets"])
    def dashboard(project_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        get_or_404(s, Project, project_id, "project")
        sev = {k: 0 for k in reversed(list(SEVERITY_RANK))}
        for sv, n in s.execute(select(Vulnerability.severity, func.count()).where(
                Vulnerability.project_id == project_id, Vulnerability.status == "open").group_by(Vulnerability.severity)):
            sev[sv] = n
        assets = list(s.scalars(select(Asset).where(Asset.project_id == project_id)))
        recent = s.scalars(select(Scan).where(Scan.project_id == project_id).order_by(Scan.created_at.desc()).limit(8))
        newest = s.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id, Vulnerability.status == "open")
                           .order_by(Vulnerability.first_seen.desc()).limit(8))
        return {"severity": sev, "assets_total": len(assets), "assets_active": sum(a.status == "active" for a in assets),
                "assets_disappeared": sum(a.status == "disappeared" for a in assets),
                "open_findings": sum(sev.values()),
                "top_assets": [{"id": a.id, "address": a.address, "risk_score": a.risk_score} for a in sorted(assets, key=lambda a: -a.risk_score)[:8]],
                "recent_scans": [scan_out(x) for x in recent], "newest_findings": [_vuln_brief(v) for v in newest]}

    @app.get(f"{api}/projects/{{project_id}}/graph", tags=["assets"])
    def graph(project_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        """Asset relationship graph from the latest scan of each asset: asset -> service -> certificate / finding."""
        nodes, edges = [], []
        for a in s.scalars(select(Asset).where(Asset.project_id == project_id, Asset.status == "active").order_by(Asset.address)):
            last = s.scalars(select(ScanResultRow.scan_id).where(ScanResultRow.asset_id == a.id).order_by(ScanResultRow.created_at.desc()).limit(1)).first()
            nodes.append({"id": a.id, "type": "asset", "label": a.address, "risk": a.risk_score})
            for h in a.hostnames:
                nid = "dom:" + h
                nodes.append({"id": nid, "type": "domain", "label": h})
                edges.append({"from": nid, "to": a.id, "type": "resolves_to"})
            if not last:
                continue
            for sv in s.scalars(select(ServiceRow).where(ServiceRow.asset_id == a.id, ServiceRow.scan_id == last)):
                sid = f"{a.id}:{sv.port}"
                nodes.append({"id": sid, "type": "service", "label": f"{sv.name}/{sv.port}", "detail": f"{sv.product} {sv.version}".strip()})
                edges.append({"from": a.id, "to": sid, "type": "runs"})
            for c in s.scalars(select(CertificateRow).where(CertificateRow.asset_id == a.id, CertificateRow.scan_id == last)):
                cid = "cert:" + c.sha256[:16]
                nodes.append({"id": cid, "type": "certificate", "label": c.data.get("subject", "cert"), "detail": c.data.get("not_after", "")})
                edges.append({"from": f"{a.id}:{c.port}", "to": cid, "type": "presents"})
            for v in s.scalars(select(Vulnerability).where(Vulnerability.asset_id == a.id, Vulnerability.status == "open",
                                                           Vulnerability.severity.in_(["critical", "high"]))):
                nodes.append({"id": v.id, "type": "finding", "label": v.title, "severity": v.severity})
                edges.append({"from": f"{a.id}:{v.port}" if v.port else a.id, "to": v.id, "type": "has_finding"})
        seen, uniq = set(), []
        for n in nodes:
            if n["id"] not in seen:
                seen.add(n["id"])
                uniq.append(n)
        return {"nodes": uniq, "edges": edges}

    @app.get(f"{api}/projects/{{project_id}}/changes", tags=["assets"])
    def changes(project_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        """Attack-surface change monitor: diff of the two most recent completed scans."""
        scans = list(s.scalars(select(Scan).where(Scan.project_id == project_id, Scan.status == "completed")
                               .order_by(Scan.created_at.desc()).limit(2)))
        if len(scans) < 2:
            return {"available": False, "reason": "need at least two completed scans", "scans": [scan_out(x) for x in scans]}
        d = diff_scans(_scan_dict(s, scans[1].id), _scan_dict(s, scans[0].id))
        return {"available": True, "old": scans[1].id, "new": scans[0].id, "diff": d}

    # ------------------------------------------------------------ audit
    @app.get(f"{api}/audit", tags=["audit"])
    def audit_log(limit: int = 100, action: str | None = None, p: Principal = Depends(require("audit.view")), s: Session = Depends(get_db)):
        q = select(AuditLog).order_by(AuditLog.seq.desc()).limit(min(limit, 1000))
        if action:
            q = q.where(AuditLog.action == action)
        return [{"seq": r.seq, "at": r.at, "actor": r.actor, "action": r.action, "target": r.target, "detail": r.detail,
                 "ip": r.ip, "outcome": r.outcome, "hash": r.row_hash[:16]} for r in s.scalars(q)]

    @app.get(f"{api}/audit/verify", tags=["audit"])
    def audit_verify(p: Principal = Depends(require("audit.view")), s: Session = Depends(get_db)):
        return svc.verify_audit_chain(s)

    # ------------------------------------------------------------ export (stage 4 adds html/pdf)
    @app.get(f"{api}/projects/{{project_id}}/export", tags=["reports"])
    def export(project_id: str, fmt: str = "json", p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        if not can_export(p):
            svc.audit(s, p.name, "report.export", project_id, {}, p.ip, "denied")
            raise HTTPException(403, "missing permission: report.export")
        if fmt not in ("json", "csv"):
            raise HTTPException(422, "fmt must be json or csv (html/pdf arrive with the reporting stage)")
        get_or_404(s, Project, project_id, "project")
        vulns = [get_vuln(v.id, p, s) for v in s.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id))]
        svc.audit(s, p.name, "report.export", project_id, {"fmt": fmt, "findings": len(vulns)}, p.ip)
        if fmt == "json":
            return {"project_id": project_id, "generated_at": utcnow().isoformat() + "Z", "findings": vulns}
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["asset", "port", "severity", "confidence", "verification", "risk_score", "status", "rule_id", "title", "remediation"])
        for v in vulns:
            w.writerow([v["asset"], v["port"] or "", v["severity"], v["confidence"], v["verification"], v["risk_score"], v["status"],
                        v["rule_id"], v["title"], v["remediation"]])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")

    # ------------------------------------------------------------ reports (signed)
    @app.get(f"{api}/projects/{{project_id}}/report", tags=["reports"])
    def report(project_id: str, kind: str = "technical", fmt: str = "html", lang: str = "ar",
               p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        from .. import reports as rep
        if not can_export(p):
            svc.audit(s, p.name, "report.export", project_id, {}, p.ip, "denied")
            raise HTTPException(403, "missing permission: report.export")
        if kind not in ("technical", "executive"):
            raise HTTPException(422, "kind must be technical or executive")
        if fmt not in ("html", "pdf", "json", "csv"):
            raise HTTPException(422, "fmt must be html, pdf, json or csv")
        if lang not in ("ar", "en"):
            raise HTTPException(422, "lang must be ar or en")
        get_or_404(s, Project, project_id, "project")
        d = rep.report_data(s, project_id)
        rid = db.uid()
        if fmt == "html":
            content = rep.render_html(d, kind, lang, rid).encode()
            media, ext = "text/html", "html"
        elif fmt == "pdf":
            content = rep.render_pdf(d, kind, lang, rid)
            media, ext = "application/pdf", "pdf"
        elif fmt == "json":
            import json as _json
            content = _json.dumps({"report_id": rid, "kind": kind, **d}, ensure_ascii=False, indent=1).encode()
            media, ext = "application/json", "json"
        else:
            import csv as _csv
            import io as _io
            buf = _io.StringIO()
            w = _csv.writer(buf)
            w.writerow(["asset", "port", "severity", "confidence", "verification", "risk_score", "status", "title", "remediation"])
            for v in d["findings"]:
                w.writerow([v["asset"], v["port"] or "", v["severity"], v["confidence"], v["verification"], v["risk_score"],
                            v["status"], v["title"], v["remediation"]])
            content = buf.getvalue().encode()
            media, ext = "text/csv", "csv"
        r = rep.issue(s, st.secret, project_id, kind, fmt, lang, p.name, content, len(d["findings"]), report_id=rid)
        svc.audit(s, p.name, "report.export", project_id, {"kind": kind, "fmt": fmt, "lang": lang, "report_id": r.id}, p.ip)
        return Response(content, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="nexus-{kind}-{r.id}.{ext}"',
            "X-Report-Id": r.id, "X-Report-SHA256": r.sha256, "X-Report-Signature": r.signature})

    @app.get(f"{api}/projects/{{project_id}}/reports", tags=["reports"])
    def report_list(project_id: str, p: Principal = Depends(require("results.view")), s: Session = Depends(get_db)):
        get_or_404(s, Project, project_id, "project")
        return [{"id": r.id, "kind": r.kind, "fmt": r.fmt, "lang": r.lang, "sha256": r.sha256,
                 "findings": r.findings, "created_by": r.created_by, "created_at": r.created_at.isoformat()}
                for r in s.scalars(select(db.ReportRow).where(db.ReportRow.project_id == project_id).order_by(db.ReportRow.created_at.desc()))]

    @app.post(f"{api}/reports/verify", tags=["reports"])
    def report_verify(body: VerifyBody, p: Principal = Depends(authenticate), s: Session = Depends(get_db)):
        from .. import reports as rep
        return rep.verify(s, st.secret, body.report_id, body.sha256.lower())

    from .platform import mount_platform
    mount_platform(app, st, factory, api, require, authenticate, get_db, client_ip)

    from fastapi.responses import RedirectResponse
    from fastapi.staticfiles import StaticFiles
    from starlette.exceptions import HTTPException as StarletteHTTPException

    class SPAStaticFiles(StaticFiles):
        """Static files with SPA fallback: unknown paths under /app serve index.html."""

        async def get_response(self, path, scope):
            try:
                return await super().get_response(path, scope)
            except StarletteHTTPException as exc:
                if exc.status_code == 404:
                    return await super().get_response("index.html", scope)
                raise

    web = Path(__file__).resolve().parent.parent / "web"
    if web.is_dir():
        app.mount("/app", SPAStaticFiles(directory=str(web), html=True), name="dashboard")

        @app.get("/", include_in_schema=False)
        def root():
            return RedirectResponse("/app/")

    return app


def _ip_allowed(ip: str, allow: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in allow:
        try:
            if a in ipaddress.ip_network(r.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False
