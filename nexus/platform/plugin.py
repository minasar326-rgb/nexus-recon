"""Plugin architecture. A module is a class with a stable id, a declared target kind and a `run(ctx)` coroutine.
Modules are independent of each other: they share only this interface. Third-party modules are loaded from
`NEXUS_PLUGIN_DIR` (explicit opt-in; the directory must not be group/world writable) or the `nexus.modules`
entry-point group."""
from __future__ import annotations

import importlib
import importlib.util
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..engines import risk
from ..models import Evidence, Finding
from ..scope import Scope
from . import API_VERSION

NETWORK, HOST, FILE = "network", "host", "file"     # target kinds, each with its own authorization rule


@dataclass
class ModuleOutput:
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    suppressed: list[dict] = field(default_factory=list)   # findings filtered out, each with a written reason


def finding(rule: str, title: str, sev: str, asset: str, desc: str, fix: str, category: str, *, port: int | None = None,
            conf: str = "high", verification: str = "observed", evidence: list[tuple[str, str]] | None = None,
            source: str = "", refs: list[str] | None = None, retest: str = "") -> Finding:
    f = Finding(rule, title, sev, conf, asset, port, category, desc, fix,
                [Evidence(k, str(v)[:1500], source or category) for k, v in (evidence or [])], refs or [], verification, retest)
    risk.score_finding(f)
    return f


class Module:
    id: str = ""
    name: str = ""
    name_ar: str = ""
    description: str = ""
    kind: str = NETWORK
    tools: list[str] = []            # external tools used when available (reported with versions)
    api_version: int = API_VERSION
    privileged_ops: str = ""         # documented: what could need elevation
    default_timeout: int = 300

    async def run(self, ctx: "Any") -> ModuleOutput:       # pragma: no cover - interface
        raise NotImplementedError

    @classmethod
    def describe(cls) -> dict:
        return {"id": cls.id, "name": cls.name, "name_ar": cls.name_ar, "description": cls.description, "kind": cls.kind,
                "tools": list(cls.tools), "privileged_ops": cls.privileged_ops, "default_timeout": cls.default_timeout,
                "api_version": cls.api_version}


class ModuleRegistry:
    def __init__(self) -> None:
        self._m: dict[str, type[Module]] = {}
        self.load_errors: list[str] = []

    def register(self, cls: type[Module]) -> type[Module]:
        if not cls.id or not cls.id.replace("_", "").isalnum():
            raise ValueError(f"module {cls!r} needs an alphanumeric id")
        if cls.api_version != API_VERSION:
            raise ValueError(f"module {cls.id} targets plugin API {cls.api_version}, this platform is {API_VERSION}")
        if cls.kind not in (NETWORK, HOST, FILE):
            raise ValueError(f"module {cls.id}: unknown kind {cls.kind!r}")
        if cls.id in self._m and self._m[cls.id] is not cls:
            raise ValueError(f"duplicate module id {cls.id}")
        self._m[cls.id] = cls
        return cls

    def get(self, mid: str) -> type[Module]:
        if mid not in self._m:
            raise KeyError(mid)
        return self._m[mid]

    def ids(self) -> list[str]:
        return sorted(self._m)

    def describe_all(self) -> list[dict]:
        return [self._m[i].describe() for i in self.ids()]

    def load_builtin(self) -> None:
        from . import modules
        for cls in modules.ALL:
            self.register(cls)

    def load_plugin_dir(self, d: str) -> None:
        p = Path(d)
        try:
            mode = p.stat().st_mode
        except OSError as e:
            self.load_errors.append(f"{d}: {e}")
            return
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            self.load_errors.append(f"{d}: refused, directory is group/world writable (plugins run as this user)")
            return
        for f in sorted(p.glob("*.py")):
            try:
                spec = importlib.util.spec_from_file_location(f"nexus_plugin_{f.stem}", f)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)         # nosec B102 - explicit opt-in plugin directory
                for cls in getattr(mod, "MODULES", []):
                    self.register(cls)
            except Exception as e:
                self.load_errors.append(f"{f.name}: {type(e).__name__}: {e}"[:300])

    def load_entry_points(self) -> None:
        try:
            from importlib.metadata import entry_points
            eps = entry_points(group="nexus.modules") if sys.version_info >= (3, 10) else entry_points().get("nexus.modules", [])
            for ep in eps:
                try:
                    self.register(ep.load())
                except Exception as e:
                    self.load_errors.append(f"entry point {ep.name}: {type(e).__name__}: {e}"[:300])
        except Exception as e:
            self.load_errors.append(f"entry points: {e}")


def default_registry(plugin_dir: str | None = None) -> ModuleRegistry:
    r = ModuleRegistry()
    r.load_builtin()
    r.load_entry_points()
    d = plugin_dir if plugin_dir is not None else os.environ.get("NEXUS_PLUGIN_DIR", "")
    if d:
        r.load_plugin_dir(d)
    return r


class PathPolicy:
    """Authorization for local files/hosts. Files must live under an allowed root (symlinks resolved), be
    regular files and stay below a size cap. Auditing the local host itself needs an explicit opt-in."""

    def __init__(self, roots: list[str] | None = None, allow_host_audit: bool | None = None, max_bytes: int = 64 * 1024 * 1024):
        env_roots = [x for x in os.environ.get("NEXUS_LOCAL_ROOTS", "").split(os.pathsep) if x]
        self.roots = [Path(r).resolve() for r in (roots if roots is not None else env_roots)]
        self.allow_host_audit = allow_host_audit if allow_host_audit is not None else os.environ.get("NEXUS_ALLOW_HOST_AUDIT") == "1"
        self.max_bytes = max_bytes

    def check_file(self, path: str) -> "tuple[bool, str, Path | None]":
        try:
            p = Path(path).resolve(strict=True)
        except (OSError, RuntimeError):
            return False, "file does not exist", None
        if not any(p == r or r in p.parents for r in self.roots):
            return False, "path is outside the allowed roots (NEXUS_LOCAL_ROOTS)", None
        if not p.is_file():
            return False, "not a regular file", None
        if p.stat().st_size > self.max_bytes:
            return False, f"file is larger than {self.max_bytes} bytes", None
        return True, "allowed", p

    def check_host(self) -> "tuple[bool, str]":
        if self.allow_host_audit:
            return True, "local host audit enabled by the operator"
        return False, "auditing this host requires NEXUS_ALLOW_HOST_AUDIT=1 (explicit operator authorization)"

    def to_dict(self) -> dict:
        return {"roots": [str(r) for r in self.roots], "allow_host_audit": self.allow_host_audit, "max_bytes": self.max_bytes}

    @classmethod
    def from_dict(cls, d: dict) -> "PathPolicy":
        return cls(d.get("roots", []), d.get("allow_host_audit", False), d.get("max_bytes", 64 * 1024 * 1024))


class ModuleContext:
    """What a module sees. Network access goes through `scope`; tools through the verified registry."""

    def __init__(self, targets: list[str], options: dict, scope: Scope | None, registry, policy: PathPolicy,
                 elevate: Callable[[str, list[str], str], dict] | None = None, emit: Callable[[dict], None] | None = None):
        self.targets, self.options, self.scope, self.registry, self.policy = targets, options, scope, registry, policy
        self._elevate, self.emit = elevate, emit or (lambda e: None)

    def require_target(self, t: str) -> None:
        if self.scope is None:
            from ..scope import ScopeError
            raise ScopeError("no scope: network modules always need an approved scope")
        self.scope.require(t)

    def run_tool(self, name: str, args: list[str], timeout: float = 60.0):
        return self.registry.run(name, args, timeout=timeout)

    def elevated(self, name: str, args: list[str], reason: str) -> dict:
        """Ask for an elevated run of a verified tool. Blocks until an administrator decides (or it times out)."""
        if not self._elevate:
            return {"ok": False, "error": "elevation is not available in this execution context"}
        st = self.registry.require(name)
        return self._elevate(name, [st.path] + args, reason)
