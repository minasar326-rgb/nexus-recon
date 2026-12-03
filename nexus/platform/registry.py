"""Tool registry. A tool is AVAILABLE only when all of these were verified by actually running it:
found -> version parsed and >= minimum -> dependencies present -> self-test executed and its output checked.
Anything else gets a specific non-available state and a reason. Nothing is simulated."""
from __future__ import annotations

import hashlib
import http.server
import os
import re
import shutil
import socket
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .privilege import PrivilegeError, PrivilegeManager
from .sandbox import ProcResult, run_process, scrub_env

AVAILABLE = "available"
NOT_INSTALLED = "not_installed"
VERSION_UNSUPPORTED = "version_unsupported"
DEPENDENCY_MISSING = "dependency_missing"
SELFTEST_FAILED = "selftest_failed"
NOT_RUNNABLE = "not_runnable"


class ToolUnavailable(Exception):
    def __init__(self, name: str, status: "ToolStatus"):
        super().__init__(f"tool {name!r} is {status.state}: {status.detail}")
        self.tool, self.status = name, status


@dataclass
class ToolSpec:
    name: str
    binaries: list[str]
    version_args: list[str]
    version_re: str
    min_version: tuple[int, ...] = (0,)
    purpose: str = ""
    purpose_ar: str = ""
    deps: list[tuple[str, str]] = field(default_factory=list)           # ("binary"|"python"|"file", value)
    selftest: Callable[[str, dict[str, str]], tuple[bool, str]] | None = None
    privileged_ops: str = ""        # what needs elevation, if anything (documentation + UI)
    install: dict[str, list[str]] = field(default_factory=dict)          # package manager -> package list
    optional: bool = False


@dataclass
class ToolStatus:
    name: str
    state: str
    detail: str = ""
    path: str = ""
    version: str = ""
    verified_at: float = 0.0
    selftest_ms: int = 0
    deps: list[dict] = field(default_factory=list)
    purpose: str = ""
    purpose_ar: str = ""
    privileged_ops: str = ""
    optional: bool = False

    @property
    def available(self) -> bool:
        return self.state == AVAILABLE

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["available"] = self.available
        return d


def vtuple(v: str) -> tuple[int, ...]:
    out = []
    for p in re.split(r"[.\-_+p]", v):
        m = re.match(r"\d+", p)
        if not m:
            break
        out.append(int(m.group()))
    return tuple(out) or (0,)


# ---------------------------------------------------------------- self tests (each one really runs the tool)
def _t_openssl(path, env):
    r = run_process([path, "dgst", "-sha256"], timeout=10, env=env, stdin_data=b"nexus-selftest")
    want = hashlib.sha256(b"nexus-selftest").hexdigest()
    return (want in r.stdout, f"openssl dgst output {'matches' if want in r.stdout else 'DOES NOT match'} hashlib")


def _t_curl(path, env):
    body = b"nexus-curl-selftest"

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = run_process([path, "-sS", "--max-time", "5", f"http://127.0.0.1:{srv.server_port}/"], timeout=10, env=env)
    finally:
        srv.shutdown()
        srv.server_close()
    return (r.ok and r.stdout.encode() == body, "fetched a local HTTP server and compared the body" if r.ok else r.stderr[:150])


def _t_ss(path, env):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        r = run_process([path, "-ltn"], timeout=10, env=env)
    finally:
        s.close()
    return (r.ok and f":{port}" in r.stdout, f"listening test socket {'found' if f':{port}' in r.stdout else 'NOT found'} in ss output")


def _t_file(path, env):
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
        f.write(b"#!/bin/sh\necho hello\n")
        name = f.name
    try:
        r = run_process([path, "-b", name], timeout=10, env=env)
    finally:
        os.unlink(name)
    return (r.ok and "script" in r.stdout.lower(), f"identified a test script as: {r.stdout.strip()[:60]}")


def _t_strings(path, env):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"\x00\x01\x02NEXUS_STRINGS_SELFTEST\x00\xff")
        name = f.name
    try:
        r = run_process([path, "-n", "8", name], timeout=10, env=env)
    finally:
        os.unlink(name)
    return (r.ok and "NEXUS_STRINGS_SELFTEST" in r.stdout, "extracted a known string from a binary blob")


def _t_dig(path, env):
    """Real run: dig queries a tiny local UDP DNS responder that answers A 127.0.0.77."""
    import struct
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(8)
    port = sock.getsockname()[1]

    def serve():
        try:
            data, addr = sock.recvfrom(512)
            i = 12
            while data[i]:
                i += data[i] + 1
            q = data[12:i + 5]
            hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([127, 0, 0, 77])
            sock.sendto(hdr + q + ans, addr)
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    try:
        r = run_process([path, "+short", "+time=3", "+tries=1", f"-p{port}", "@127.0.0.1", "selftest.nexus.invalid", "A"], timeout=12, env=env)
    finally:
        sock.close()
    return (r.ok and "127.0.0.77" in r.stdout, "queried a local responder and got the expected A record" if "127.0.0.77" in r.stdout else (r.stderr or r.stdout)[:150])


def _t_nmap(path, env):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        r = run_process([path, "-sT", "-n", "-Pn", "-p", str(port), "127.0.0.1", "-oX", "-"], timeout=40, env=env)
    finally:
        s.close()
    ok = r.ok and f'portid="{port}"' in r.stdout and 'state="open"' in r.stdout
    return (ok, f"nmap connect-scanned a local listener on port {port}: {'open' if ok else (r.stderr or 'not reported open')[:150]}")


def _t_docker(path, env):
    r = run_process([path, "info", "--format", "{{.ServerVersion}}"], timeout=15, env=env)
    return (r.ok and bool(r.stdout.strip()), f"docker daemon answered (server {r.stdout.strip()})" if r.ok else
            f"docker CLI is installed but the daemon is not reachable: {(r.stderr or r.error)[:150]}")


def _t_lynis(path, env):
    r = run_process([path, "show", "version"], timeout=15, env=env)
    return (r.ok and bool(re.search(r"\d+\.\d+", r.stdout)), f"lynis reported version {r.stdout.strip()[:20]}")


SPECS: dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("nmap", ["nmap"], ["--version"], r"Nmap version (\S+)", (7, 0), "Port scanning and service detection",
             "فحص المنافذ وتحديد الخدمات", [("binary", "nmap")], _t_nmap,
             "SYN scan (-sS), OS detection (-O) need root or CAP_NET_RAW; connect scan (-sT) and -sV do not",
             {"apt": ["nmap"], "dnf": ["nmap"], "pacman": ["nmap"], "apk": ["nmap"], "brew": ["nmap"]}),
    ToolSpec("dig", ["dig"], ["-v"], r"DiG (\S+)", (9, 0), "DNS queries", "استعلامات DNS", [], _t_dig, "",
             {"apt": ["dnsutils"], "dnf": ["bind-utils"], "pacman": ["bind"], "apk": ["bind-tools"], "brew": ["bind"]}),
    ToolSpec("openssl", ["openssl"], ["version"], r"OpenSSL (\S+)", (1, 1), "TLS and certificate inspection, digests", "فحص TLS والشهادات",
             [], _t_openssl, "", {"apt": ["openssl"], "dnf": ["openssl"], "pacman": ["openssl"], "apk": ["openssl"], "brew": ["openssl"]}),
    ToolSpec("curl", ["curl"], ["--version"], r"curl (\S+)", (7, 50), "HTTP requests", "طلبات HTTP", [], _t_curl, "",
             {"apt": ["curl"], "dnf": ["curl"], "pacman": ["curl"], "apk": ["curl"], "brew": ["curl"]}),
    ToolSpec("ss", ["ss"], ["-V"], r"iproute2[-_](\S+)", (4, 0), "Local listening sockets (Linux audit)", "فحص المنافذ المحلية", [], _t_ss,
             "Process names for other users' sockets need root", {"apt": ["iproute2"], "dnf": ["iproute"], "pacman": ["iproute2"], "apk": ["iproute2"]}),
    ToolSpec("file", ["file"], ["--version"], r"file-(\S+)", (5, 0), "File type identification (malware static analysis)", "تحديد نوع الملف",
             [], _t_file, "", {"apt": ["file"], "dnf": ["file"], "pacman": ["file"], "apk": ["file"], "brew": ["libmagic"]}),
    ToolSpec("strings", ["strings"], ["--version"], r"GNU strings .*? (\d[\d.]*)", (2, 0), "Printable string extraction (static analysis)",
             "استخراج النصوص من الملفات", [], _t_strings, "", {"apt": ["binutils"], "dnf": ["binutils"], "pacman": ["binutils"], "apk": ["binutils"]}),
    ToolSpec("docker", ["docker"], ["--version"], r"Docker version (\S+?),", (20, 10), "Docker daemon audit (live checks)", "تدقيق Docker الحي",
             [], _t_docker, "Talking to the Docker daemon needs membership of the docker group, which is root-equivalent",
             {"apt": ["docker.io"], "dnf": ["docker"], "pacman": ["docker"], "apk": ["docker"]}, optional=True),
    ToolSpec("lynis", ["lynis"], ["show", "version"], r"(\d+\.\d+\.\d+)", (3, 0), "Third-party Linux hardening audit (optional)",
             "تدقيق تقوية لينكس (اختياري)", [], _t_lynis, "Most checks need root", {"apt": ["lynis"], "dnf": ["lynis"], "pacman": ["lynis"]}, optional=True),
]}


class ToolRegistry:
    def __init__(self, privilege: PrivilegeManager | None = None, extra_paths: list[str] | None = None, ttl: float = 300.0,
                 specs: dict[str, ToolSpec] | None = None):
        self.specs = specs if specs is not None else dict(SPECS)
        envp = os.environ.get("NEXUS_TOOL_PATH", "")
        self.extra_paths = [p for p in (extra_paths or []) + envp.split(os.pathsep) if p]
        self.privilege = privilege
        self.ttl = ttl
        self._cache: dict[str, ToolStatus] = {}
        self._lock = threading.Lock()

    # ---- resolution
    def _find(self, spec: ToolSpec) -> str:
        for b in spec.binaries:
            for d in self.extra_paths:
                p = Path(d) / b
                if p.is_file() and os.access(p, os.X_OK):
                    return str(p.resolve())
            w = shutil.which(b)
            if w:
                return str(Path(w).resolve())
        return ""

    def tool_env(self, name: str, path: str = "") -> dict[str, str]:
        env = scrub_env()
        if name == "nmap":
            if os.environ.get("NMAPDIR"):
                env["NMAPDIR"] = os.environ["NMAPDIR"]
            elif path:
                for cand in (Path(path).parent / "data", Path(path).parent.parent / "data"):
                    if (cand / "nmap-services").is_file():
                        env["NMAPDIR"] = str(cand)
                        break
        return env

    # ---- verification
    def verify(self, name: str, force: bool = False) -> ToolStatus:
        spec = self.specs.get(name)
        if spec is None:
            return ToolStatus(name, NOT_INSTALLED, "unknown tool: not in the registry")
        with self._lock:
            c = self._cache.get(name)
            if c and not force and time.time() - c.verified_at < self.ttl:
                return c
        st = self._verify(spec)
        with self._lock:
            self._cache[name] = st
        return st

    def _verify(self, spec: ToolSpec) -> ToolStatus:
        base = dict(name=spec.name, verified_at=time.time(), purpose=spec.purpose, purpose_ar=spec.purpose_ar,
                    privileged_ops=spec.privileged_ops, optional=spec.optional)
        path = self._find(spec)
        if not path:
            return ToolStatus(state=NOT_INSTALLED, detail=f"{spec.binaries[0]} was not found on PATH or NEXUS_TOOL_PATH", **base)
        env = self.tool_env(spec.name, path)
        r = run_process([path] + spec.version_args, timeout=15, env=env)
        out = (r.stdout + "\n" + r.stderr)
        m = re.search(spec.version_re, out)
        if not m:
            return ToolStatus(state=NOT_RUNNABLE, path=path, detail=f"could not run or parse its version: {(r.error or out)[:160].strip()}", **base)
        version = m.group(1)
        if vtuple(version) < spec.min_version:
            return ToolStatus(state=VERSION_UNSUPPORTED, path=path, version=version,
                              detail=f"version {version} is older than the minimum {'.'.join(map(str, spec.min_version))}", **base)
        deps, missing = [], []
        for kind, val in spec.deps:
            if kind == "binary":
                ok = bool(shutil.which(val) or any((Path(d) / val).exists() for d in self.extra_paths))
            elif kind == "python":
                try:
                    __import__(val)
                    ok = True
                except ImportError:
                    ok = False
            else:
                ok = Path(val).exists()
            deps.append({"kind": kind, "name": val, "ok": ok})
            if not ok:
                missing.append(val)
        if missing:
            return ToolStatus(state=DEPENDENCY_MISSING, path=path, version=version, deps=deps, detail="missing: " + ", ".join(missing), **base)
        t0 = time.monotonic()
        if spec.selftest:
            try:
                ok, why = spec.selftest(path, env)
            except Exception as e:     # a broken self-test never makes a tool look available
                ok, why = False, f"self-test crashed: {type(e).__name__}: {e}"[:200]
        else:
            ok, why = False, "no self-test defined"
        ms = int((time.monotonic() - t0) * 1000)
        if not ok:
            return ToolStatus(state=SELFTEST_FAILED, path=path, version=version, deps=deps, selftest_ms=ms, detail=why, **base)
        return ToolStatus(state=AVAILABLE, path=path, version=version, deps=deps, selftest_ms=ms, detail=why, **base)

    def verify_all(self, force: bool = False) -> list[ToolStatus]:
        return [self.verify(n, force) for n in sorted(self.specs)]

    def require(self, name: str) -> ToolStatus:
        st = self.verify(name)
        if not st.available:
            raise ToolUnavailable(name, st)
        return st

    def versions_used(self, names: list[str]) -> list[dict]:
        out = []
        for n in names:
            st = self.verify(n)
            out.append({"name": n, "version": st.version, "path": st.path, "state": st.state})
        return out

    # ---- running a verified tool
    def run(self, name: str, args: list[str], timeout: float = 60.0, **kw) -> ProcResult:
        st = self.require(name)
        return run_process([st.path] + args, timeout=timeout, env=self.tool_env(name, st.path), **kw)

    # ---- installation (never automatic)
    def install_plan(self, name: str) -> dict:
        spec = self.specs.get(name)
        if not spec:
            raise KeyError(name)
        st = self.verify(name)
        for pm, bin_ in (("apt", "apt-get"), ("dnf", "dnf"), ("pacman", "pacman"), ("apk", "apk"), ("brew", "brew")):
            if shutil.which(bin_) and pm in spec.install:
                pkgs = spec.install[pm]
                argv = {"apt": ["apt-get", "install", "-y", "--no-install-recommends"], "dnf": ["dnf", "install", "-y"],
                        "pacman": ["pacman", "-S", "--noconfirm"], "apk": ["apk", "add"], "brew": ["brew", "install"]}[pm] + pkgs
                full = [shutil.which(argv[0])] + argv[1:]
                return {"tool": name, "already_available": st.available, "package_manager": pm, "packages": pkgs, "argv": full,
                        "needs_root": pm != "brew", "note": "Installing needs an approved elevated operation (admin mode + approval)."}
        return {"tool": name, "already_available": st.available, "package_manager": None, "packages": [], "argv": [],
                "needs_root": True, "note": "No supported package manager found; install it manually, then re-verify."}

    def install(self, name: str, approval_id: str) -> dict:
        """Run an approved install. The approval must have been requested for exactly the plan argv."""
        if not self.privilege:
            raise PrivilegeError("no privilege manager configured")
        plan = self.install_plan(name)
        if not plan["argv"]:
            raise PrivilegeError(plan["note"])
        a = self.privilege.get(approval_id)
        if not a or a.argv != plan["argv"]:
            raise PrivilegeError("approval does not match the install command for this tool")
        r = self.privilege.run_elevated(approval_id, timeout=600)
        st = self.verify(name, force=True)
        return {"tool": name, "install_ok": r.ok, "returncode": r.returncode, "error": r.error, "output_tail": (r.stdout + r.stderr)[-600:],
                "status": st.to_dict()}
