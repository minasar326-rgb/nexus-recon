"""Platform engine: authorization, task queue, isolated execution, approvals for elevated steps, results and audit.

Order of every run: authorize (scope / path policy / host opt-in) -> queue -> spawn isolated worker (which re-checks) ->
module runs under a hard timeout -> result stored with tool versions, timings and a digest."""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import queue
import signal
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from ..models import SEVERITY_RANK, now_iso
from ..scope import Scope, ScopeError
from .plugin import FILE, HOST, NETWORK, ModuleRegistry, PathPolicy, default_registry
from .privilege import PrivilegeError, PrivilegeManager
from .registry import ToolRegistry
from .sandbox import GATE, scrub_env


class AuthorizationError(Exception):
    pass


TERMINAL = ("completed", "failed", "timeout", "cancelled", "refused")


@dataclass
class Run:
    id: str
    module: str
    targets: list[str]
    options: dict
    scope: dict | None
    actor: str
    project_id: str = ""
    status: str = "queued"
    created_at: str = field(default_factory=now_iso)
    started_at: str = ""
    finished_at: str = ""
    result: dict | None = None
    error: str = ""
    pending_approvals: list[str] = field(default_factory=list)
    priority: int = 5
    _proc: Any = None
    _cancel: bool = False
    _paused: float = 0.0

    def public(self, with_result: bool = True) -> dict:
        d = {"id": self.id, "module": self.module, "targets": self.targets, "status": self.status, "actor": self.actor, "project_id": self.project_id,
             "created_at": self.created_at, "started_at": self.started_at, "finished_at": self.finished_at, "error": self.error,
             "pending_approvals": list(self.pending_approvals), "options": self.options, "scope": self.scope}
        if with_result:
            d["result"] = self.result
        return d


def stable_digest(findings: list[dict], data: Any) -> str:
    """Digest of what was FOUND (not when): same target state -> same digest."""
    strip = lambda f: {k: f[k] for k in ("rule_id", "severity", "asset", "port", "title", "fingerprint")}
    blob = json.dumps({"f": sorted((strip(f) for f in findings), key=lambda x: (x["fingerprint"], x["rule_id"])), "d": data}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:32]


class PlatformEngine:
    def __init__(self, tools: ToolRegistry | None = None, privilege: PrivilegeManager | None = None, modules: ModuleRegistry | None = None,
                 policy: PathPolicy | None = None, audit: Callable[[str, str, dict], None] | None = None, workers: int = 2,
                 max_queue: int = 100, on_update: Callable[[Run], None] | None = None, plugin_dir: str | None = None,
                 isolation: bool = True):
        self.audit = audit or (lambda a, t, d: None)
        self.privilege = privilege or PrivilegeManager(self.audit)
        self.tools = tools or ToolRegistry(self.privilege)
        self.modules = modules or default_registry(plugin_dir)
        self.plugin_dir = plugin_dir if plugin_dir is not None else os.environ.get("NEXUS_PLUGIN_DIR", "")
        self.policy = policy or PathPolicy()
        self.on_update = on_update or (lambda r: None)
        self.runs: dict[str, Run] = {}
        self._q: queue.PriorityQueue = queue.PriorityQueue(maxsize=max_queue)
        self._seq = itertools.count()
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._lock = threading.Lock()
        for i in range(max(1, workers)):
            t = threading.Thread(target=self._worker_loop, name=f"nexus-worker-{i}", daemon=True)
            t.start()
            self._threads.append(t)

    # ---------------------------------------------------------------- authorization (before anything is queued)
    def authorize(self, module_id: str, targets: list[str], scope: Scope | None, options: dict | None = None) -> None:
        try:
            cls = self.modules.get(module_id)
        except KeyError:
            raise AuthorizationError(f"unknown module {module_id!r}")
        options = options or {}
        if cls.kind == NETWORK:
            if scope is None:
                raise AuthorizationError("network modules need an approved scope")
            if not targets:
                raise AuthorizationError("no targets given")
            from ..runner import expand_targets
            try:
                if module_id in ("dns_analysis", "subdomain_enum"):
                    for t in targets:
                        scope.require(t)
                else:
                    expand_targets(targets, scope)
            except ScopeError as e:
                raise AuthorizationError(str(e))
        elif cls.kind == FILE:
            if not targets and not (options.get("policy") or options.get("hashes")):
                raise AuthorizationError("no files or inputs given")
            for t in targets:
                ok, why, _ = self.policy.check_file(t)
                if not ok:
                    raise AuthorizationError(f"{t}: {why}")
            if module_id == "docker_audit" and options.get("live"):
                ok, why = self.policy.check_host()
                if not ok:
                    raise AuthorizationError(why)
        elif cls.kind == HOST:
            ok, why = self.policy.check_host()
            if not ok:
                raise AuthorizationError(why)
            rf = options.get("rootfs")
            if rf and str(rf) != "/":
                r = Path(rf).resolve()
                if not any(r == x or x in r.parents for x in self.policy.roots):
                    raise AuthorizationError("rootfs is outside the allowed roots")

    # ---------------------------------------------------------------- submit / cancel
    def submit(self, module_id: str, targets: list[str], scope: Scope | None = None, options: dict | None = None, actor: str = "system",
               project_id: str = "", priority: int = 5) -> Run:
        options = dict(options or {})
        try:
            self.authorize(module_id, targets, scope, options)
        except AuthorizationError as e:
            self.audit("platform.run.refused", module_id, {"targets": targets, "by": actor, "why": str(e)})
            raise
        run = Run(uuid.uuid4().hex[:16], module_id, list(targets), options, scope.to_dict() if scope else None, actor, project_id, priority=priority)
        with self._lock:
            self.runs[run.id] = run
        try:
            self._q.put_nowait((priority, next(self._seq), run.id))
        except queue.Full:
            run.status, run.error = "failed", "task queue is full"
            self.on_update(run)
            raise AuthorizationError("task queue is full, try again later")
        self.audit("platform.run.queued", run.id, {"module": module_id, "targets": targets, "by": actor, "scope": run.scope and run.scope.get("name")})
        self.on_update(run)
        return run

    def get(self, run_id: str) -> Run | None:
        return self.runs.get(run_id)

    def wait(self, run_id: str, timeout: float = 120.0) -> Run:
        r = self.runs[run_id]
        end = time.time() + timeout
        while r.status not in TERMINAL and time.time() < end:
            time.sleep(0.05)
        return r

    def cancel(self, run_id: str, actor: str = "system") -> bool:
        r = self.runs.get(run_id)
        if not r or r.status in TERMINAL:
            return False
        r._cancel = True
        if r._proc is not None:
            try:
                os.killpg(r._proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        self.audit("platform.run.cancel", run_id, {"by": actor})
        return True

    def stats(self) -> dict:
        c: dict[str, int] = {}
        for r in self.runs.values():
            c[r.status] = c.get(r.status, 0) + 1
        return {"runs": c, "queue_depth": self._q.qsize(), "workers": len(self._threads), **GATE.snapshot()}

    def shutdown(self) -> None:
        self._stop.set()
        for r in list(self.runs.values()):
            if r.status not in TERMINAL:
                self.cancel(r.id, "shutdown")

    # ---------------------------------------------------------------- execution
    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                _, _, rid = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            run = self.runs.get(rid)
            if not run or run._cancel:
                if run:
                    self._finish(run, "cancelled", error="cancelled before start")
                continue
            try:
                self._execute(run)
            except Exception as e:      # the worker thread never dies
                self._finish(run, "failed", error=f"internal error: {type(e).__name__}: {e}"[:300])

    def _finish(self, run: Run, status: str, error: str = "", result: dict | None = None) -> None:
        run.status, run.error, run.finished_at = status, error or run.error, now_iso()
        if result is not None:
            run.result = result
        self.audit("platform.run.finished", run.id, {"module": run.module, "status": status, "error": run.error[:200],
                                                    "digest": (run.result or {}).get("digest", "")})
        self.on_update(run)

    def _execute(self, run: Run) -> None:
        cls = self.modules.get(run.module)
        timeout = int(run.options.get("timeout_total", cls.default_timeout))
        run.status, run.started_at = "running", now_iso()
        self.on_update(run)
        job = {"module": run.module, "targets": run.targets, "options": run.options, "scope": run.scope, "policy": self.policy.to_dict(),
               "timeout": timeout, "tool_paths": self.tools.extra_paths, "plugin_dir": self.plugin_dir}
        env = scrub_env({k: os.environ[k] for k in ("NEXUS_TOOL_PATH", "NMAPDIR", "PYTHONPATH") if k in os.environ})
        pkg_root = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        tmp = tempfile.mkdtemp(prefix="nexus-run-")
        env["HOME"] = tmp
        why = GATE.acquire(wait=60)
        if why:
            return self._finish(run, "failed", error=f"resource limit: {why}")
        t0 = time.monotonic()
        started = time.time()
        proc = None
        try:
            import resource

            def lim():
                for k, v in ((resource.RLIMIT_AS, 3 * 1024 ** 3), (resource.RLIMIT_CPU, timeout + 60), (resource.RLIMIT_NOFILE, 2048),
                             (resource.RLIMIT_FSIZE, 256 * 1024 ** 2), (resource.RLIMIT_CORE, 0)):
                    try:
                        resource.setrlimit(k, (v, v))
                    except (ValueError, OSError):
                        pass
            proc = subprocess.Popen([sys.executable, "-m", "nexus.platform.worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,  # nosec B603
                                    stderr=subprocess.PIPE, cwd=tmp, env=env, start_new_session=True, preexec_fn=lim, text=True, bufsize=1)
            run._proc = proc
            proc.stdin.write(json.dumps(job) + "\n")
            proc.stdin.flush()
            errbuf: list[str] = []
            threading.Thread(target=lambda: errbuf.append(proc.stderr.read()[-2000:]), daemon=True).start()
            result: dict | None = None
            deadline = time.monotonic() + timeout + 15

            def watchdog():
                while proc.poll() is None:
                    if run._cancel or time.monotonic() > deadline + run._paused:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError):
                            pass
                        return
                    time.sleep(0.2)
            threading.Thread(target=watchdog, daemon=True).start()
            for line in proc.stdout:
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if msg.get("t") == "result":
                    result = msg
                elif msg.get("t") == "elevate":
                    ans = self._handle_elevation(run, msg)
                    try:
                        proc.stdin.write(json.dumps(ans) + "\n")
                        proc.stdin.flush()
                    except OSError:
                        pass
            proc.wait()
            try:
                os.killpg(proc.pid, signal.SIGKILL)       # nothing the module started outlives the run
            except (ProcessLookupError, PermissionError):
                pass
            if run._cancel:
                return self._finish(run, "cancelled", error="cancelled by operator")
            if result is None:
                timed = time.monotonic() > deadline + run._paused
                return self._finish(run, "timeout" if timed else "failed",
                                    error="worker exceeded its time limit and was killed" if timed else
                                    f"worker died (exit {proc.returncode}): {(errbuf[0] if errbuf else '')[-300:]}")
            self._finish(run, *self._build(run, result, time.monotonic() - t0, started))
        finally:
            GATE.release()
            run._proc = None
            try:
                for f in Path(tmp).glob("*"):
                    f.unlink()
                os.rmdir(tmp)
            except OSError:
                pass

    def _build(self, run: Run, r: dict, elapsed: float, started: float):
        if not r.get("ok"):
            status = "timeout" if r.get("timeout") else "refused" if r.get("refused") else "failed"
            res = {"errors": [r["error"]], "duration_s": r.get("duration_s", elapsed), "findings": [], "warnings": r.get("warnings", [])}
            return status, r["error"], res
        cls = self.modules.get(run.module)
        used = sorted(set(cls.tools) | set(r.get("tools_used", [])))
        sev = {s: 0 for s in reversed(list(SEVERITY_RANK))}
        for f in r["findings"]:
            sev[f["severity"]] += 1
        res = {
            "test_name": cls.name, "module": run.module, "module_name_ar": cls.name_ar, "nexus_version": __version__,
            "authorized_target": {"targets": run.targets, "scope": run.scope, "kind": cls.kind},
            "tools": self.tools.versions_used(used), "tools_actually_used": r.get("tools_used", []),
            "started_at": run.started_at, "duration_s": round(elapsed, 3), "findings": r["findings"], "severity": sev, "data": r["data"],
            "notes": r["notes"], "warnings": r["warnings"], "errors": r["errors"], "backend": (r["data"] or {}).get("backend", ""),
            "digest": stable_digest(r["findings"], {k: v for k, v in (r["data"] or {}).items() if k != "summary"}),
            "executed_by": run.actor, "suppressed": r.get("suppressed", []),
        }
        return "completed", "", res

    # ---------------------------------------------------------------- elevation brokering
    def _handle_elevation(self, run: Run, msg: dict) -> dict:
        tool, argv, reason = msg["tool"], msg["argv"], msg.get("reason", "")
        st = self.tools.verify(tool)
        if not st.available or not argv or argv[0] != st.path:
            self.audit("privilege.refused", run.id, {"why": "not a verified registered tool binary", "tool": tool})
            return {"ok": False, "error": "elevation is only possible for verified registered tools"}
        try:
            a = self.privilege.request(tool, argv, reason, run.actor, run.id)
        except PrivilegeError as e:
            return {"ok": False, "error": str(e)}
        run.status = "awaiting_approval"
        run.pending_approvals.append(a.id)
        self.on_update(run)
        t0 = time.time()
        try:
            while True:
                cur = self.privilege.get(a.id)
                if cur.status != "pending" or run._cancel:
                    break
                time.sleep(0.3)
        finally:
            run._paused += time.time() - t0
            run.status = "running"
            self.on_update(run)
        cur = self.privilege.get(a.id)
        if cur.status != "approved":
            return {"ok": False, "error": f"elevation {cur.status}"}
        try:
            r = self.privilege.run_elevated(a.id, timeout=float(run.options.get("timeout", 300)), env=self.tools.tool_env(tool, st.path))
        except PrivilegeError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": r.ok, "error": r.error or ("" if r.ok else r.stderr[:300]), "stdout": r.stdout[:2_000_000], "returncode": r.returncode}
