"""`nexus platform ...` local commands (no server needed): info, tools, modules, run."""
from __future__ import annotations

import json
import os
import sys
import time

from ..scope import Scope
from .engine import AuthorizationError, PlatformEngine
from .plugin import PathPolicy
from .privilege import PrivilegeManager
from .registry import ToolRegistry


def _user() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return "operator"


def cmd_info(a) -> int:
    pm = PrivilegeManager()
    info = pm.info()
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


def cmd_tools(a) -> int:
    reg = ToolRegistry(PrivilegeManager(probe_sudo=False))
    rc = 0
    for s in reg.verify_all(force=True):
        mark = "OK " if s.available else "-- "
        print(f"{mark}{s.name:<9} {s.state:<20} {s.version or '-':<14} {s.detail[:80]}")
        if a.plan and not s.available:
            pl = reg.install_plan(s.name)
            print(f"      install plan: {' '.join(pl['argv']) or 'no supported package manager'}  (needs an approved elevated run; NOT executed)")
        if not s.available and not s.optional:
            rc = 1
    return rc


def cmd_modules(a) -> int:
    eng = PlatformEngine(workers=1)
    for m in eng.modules.describe_all():
        print(f"{m['id']:<18} {m['kind']:<8} {m['name']}  [{m['name_ar']}]  tools={','.join(m['tools']) or '-'}")
    eng.shutdown()
    return 0


def cmd_run(a) -> int:
    scope = None
    if a.scope:
        scope = Scope.from_file(a.scope)
    elif a.include:
        scope = Scope.from_rules(a.include, a.exclude or [], "cli", a.allow_public)
    user = _user()
    priv = PrivilegeManager(mode="admin" if a.admin else "normal")
    eng = PlatformEngine(ToolRegistry(priv), priv, policy=PathPolicy(a.root or [], a.host_audit), workers=1)
    opts = dict(kv.split("=", 1) for kv in a.opt or [])
    for k, v in list(opts.items()):
        if v.lower() in ("true", "false"):
            opts[k] = v.lower() == "true"
    try:
        run = eng.submit(a.module, a.targets, scope, opts, f"cli:{user}")
    except AuthorizationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 3
    seen = set()
    while run.status not in ("completed", "failed", "timeout", "cancelled", "refused"):
        for ap in priv.pending():
            if ap["id"] in seen:
                continue
            seen.add(ap["id"])
            print(f"\nELEVATION REQUEST {ap['id']}: {' '.join(ap['argv'])}\nreason: {ap['reason']}", file=sys.stderr)
            if not sys.stdin.isatty() or priv.mode != "admin":
                print("denied: needs --admin mode and an interactive terminal", file=sys.stderr)
                priv.decide(ap["id"], False, f"operator:{user}", True)
                continue
            ans = input("Approve this exact command with elevated privileges? [y/N] ").strip().lower()
            priv.decide(ap["id"], ans == "y", f"operator:{user}", True)
        time.sleep(0.2)
    eng.shutdown()
    res = run.result or {}
    if a.format and a.output:
        from .report import render
        content, _ = render(res, a.format, a.lang, run.id)
        with open(a.output, "wb") as f:
            f.write(content)
        print(f"report written: {a.output}")
    else:
        print(json.dumps(run.public(), indent=2, ensure_ascii=False, default=str) if a.json else
              f"{run.status}: {len(res.get('findings', []))} finding(s) in {res.get('duration_s', '?')}s {run.error}")
    return 0 if run.status == "completed" else 1


def add_parsers(sub) -> None:
    p = sub.add_parser("platform", help="privilege info, tool registry, modules, module runs").add_subparsers(dest="pcmd", required=True)
    p.add_parser("info", help="OS, user, root/sudo detection and Docker-root vs host-root explanation").set_defaults(fn=cmd_info)
    x = p.add_parser("tools", help="verify every tool (found, version, dependencies, real self-test)")
    x.add_argument("--plan", action="store_true", help="show (never run) the install command for missing tools")
    x.set_defaults(fn=cmd_tools)
    p.add_parser("modules", help="list modules").set_defaults(fn=cmd_modules)
    x = p.add_parser("run", help="run one module against an authorized target")
    x.add_argument("module")
    x.add_argument("targets", nargs="*")
    x.add_argument("--scope", help="scope file (JSON or text)")
    x.add_argument("--include", action="append", help="scope include rule (repeatable)")
    x.add_argument("--exclude", action="append")
    x.add_argument("--allow-public", action="store_true", help="confirm you are authorized to test public addresses")
    x.add_argument("--root", action="append", help="allowed root directory for file targets (repeatable)")
    x.add_argument("--host-audit", action="store_true", help="authorize auditing THIS host")
    x.add_argument("--admin", action="store_true", help="admin mode: elevated steps are possible after interactive approval")
    x.add_argument("--opt", action="append", help="module option key=value (repeatable)")
    x.add_argument("--format", choices=["json", "html", "pdf"])
    x.add_argument("--lang", choices=["ar", "en"], default="ar")
    x.add_argument("-o", "--output")
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=cmd_run)
