"""Isolated module worker. Runs ONE module in its own process (own session, rlimits, scrubbed environment, temp cwd).

Protocol (JSON lines): parent -> job on stdin. Worker -> parent on the original stdout: {"t":"progress"}, {"t":"elevate"}, {"t":"result"}.
Parent -> worker: {"t":"elevate_result"} answers. The worker re-checks scope and authorization itself (defence in depth) and
has no way to elevate on its own: elevation is a request the parent can approve, deny or ignore."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import sys
import time
import traceback


def _send(fd, obj) -> None:
    fd.write(json.dumps(obj, default=str) + "\n")
    fd.flush()


def main() -> int:
    chan = os.fdopen(os.dup(1), "w")          # private channel to the parent
    sys.stdout = sys.stderr                   # stray prints from modules must not corrupt the protocol
    job = json.loads(sys.stdin.readline())
    from ..scope import Scope, ScopeError
    from .plugin import FILE, HOST, NETWORK, ModuleContext, PathPolicy, default_registry
    from .registry import ToolRegistry

    t0 = time.time()
    res: dict = {"t": "result", "ok": False, "error": "", "findings": [], "data": {}, "notes": [], "warnings": [], "errors": [], "tools_used": []}
    try:
        mods = default_registry(job.get("plugin_dir"))
        cls = mods.get(job["module"])
        scope = Scope.from_rules(job["scope"]["include"], job["scope"].get("exclude", []), job["scope"].get("name", "scope"),
                                 bool(job["scope"].get("allow_public"))) if job.get("scope") else None
        policy = PathPolicy.from_dict(job.get("policy", {}))
        # authorization is enforced again here, independently of the parent
        if cls.kind == NETWORK:
            from ..runner import expand_targets
            if scope is None:
                raise ScopeError("network modules need a scope")
            if cls.id in ("dns_analysis", "subdomain_enum"):
                for t in job["targets"]:
                    scope.require(t)
            else:
                expand_targets(job["targets"], scope)
        elif cls.kind == FILE:
            for t in job["targets"]:
                ok, why, _ = policy.check_file(t)
                if not ok:
                    raise PermissionError(f"{t}: {why}")
        elif cls.kind == HOST:
            ok, why = policy.check_host()
            if not ok:
                raise PermissionError(why)
        reg = ToolRegistry(extra_paths=job.get("tool_paths", []))
        seq = [0]

        def elevate(tool: str, argv: list[str], reason: str) -> dict:
            seq[0] += 1
            _send(chan, {"t": "elevate", "id": seq[0], "tool": tool, "argv": argv, "reason": reason})
            line = sys.stdin.readline()
            if not line:
                return {"ok": False, "error": "parent closed the channel"}
            return json.loads(line)

        ctx = ModuleContext(job["targets"], job.get("options", {}), scope, reg, policy, elevate,
                            lambda e: _send(chan, {"t": "progress", "event": e}))

        async def go():
            return await asyncio.wait_for(cls().run(ctx), timeout=job.get("timeout", 300))
        out = asyncio.run(go())
        from ..models import SEVERITY_RANK
        fl = []
        for f in out.findings:
            d = dataclasses.asdict(f)
            d["fingerprint"] = f.fingerprint
            fl.append(d)
        fl.sort(key=lambda d: (-SEVERITY_RANK[d["severity"]], d["rule_id"], d["asset"], d["port"] or 0))
        res.update(ok=True, findings=fl, data=out.data, notes=out.notes, warnings=out.warnings, errors=out.errors, tools_used=sorted(set(out.tools_used)), suppressed=out.suppressed)
    except asyncio.TimeoutError:
        res["error"] = f"module timed out after {job.get('timeout', 300)}s"
        res["timeout"] = True
    except (ScopeError, PermissionError) as e:
        res["error"] = f"authorization refused: {e}"
        res["refused"] = True
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"[:400]
        res["trace"] = traceback.format_exc()[-1500:]
    res["duration_s"] = round(time.time() - t0, 3)
    _send(chan, res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
