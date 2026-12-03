"""Process execution with isolation: no shell, scrubbed environment, own session/process group,
hard timeout (the whole group is killed), POSIX resource limits and a cap on captured output.
Standard output and error go to private temp files, so a chatty tool cannot block us or fill memory."""
from __future__ import annotations

import os
import signal
import subprocess  # nosec B404 - argv-list execution only, shell=False everywhere
import tempfile
import threading
import time
from dataclasses import dataclass, field

try:
    import resource
except ImportError:          # non-POSIX
    resource = None          # type: ignore[assignment]

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TZ")


@dataclass
class Limits:
    cpu_seconds: int = 120
    address_space_mb: int = 2048
    max_file_mb: int = 64
    max_open_files: int = 1024
    max_output_bytes: int = 4 * 1024 * 1024


@dataclass
class ProcResult:
    argv: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    timed_out: bool = False
    truncated: bool = False
    error: str = ""
    elevated: str = ""            # "" | "already-root" | "sudo"
    pid: int = 0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.error


def scrub_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    if extra:
        env.update(extra)
    return env


def _preexec(limits: Limits):
    def fn():
        if resource is None:
            return
        def setl(which, soft, hard=None):
            try:
                resource.setrlimit(which, (soft, hard if hard is not None else soft))
            except (ValueError, OSError):
                pass
        setl(resource.RLIMIT_CPU, limits.cpu_seconds, limits.cpu_seconds + 5)
        setl(resource.RLIMIT_AS, limits.address_space_mb * 1024 * 1024)
        setl(resource.RLIMIT_FSIZE, limits.max_file_mb * 1024 * 1024)
        setl(resource.RLIMIT_NOFILE, limits.max_open_files)
        setl(resource.RLIMIT_CORE, 0)
    return fn


class ResourceGate:
    """Caps concurrent child processes and refuses to start new ones when the host is short of memory."""

    def __init__(self, max_procs: int = 4, min_free_mb: int = 128):
        self.sem = threading.BoundedSemaphore(max_procs)
        self.max_procs, self.min_free_mb = max_procs, min_free_mb
        self.active = 0
        self._lock = threading.Lock()

    @staticmethod
    def free_mb() -> int | None:
        try:
            with open("/proc/meminfo") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        return int(line.split()[1]) // 1024
        except OSError:
            pass
        return None

    def acquire(self, wait: float = 30.0) -> str:
        """-> "" when granted, else the reason it was refused."""
        free = self.free_mb()
        if free is not None and free < self.min_free_mb:
            return f"only {free} MB of memory available (minimum {self.min_free_mb} MB)"
        if not self.sem.acquire(timeout=wait):
            return f"process limit reached ({self.max_procs} concurrent)"
        with self._lock:
            self.active += 1
        return ""

    def release(self) -> None:
        with self._lock:
            self.active -= 1
        self.sem.release()

    def snapshot(self) -> dict:
        return {"active_processes": self.active, "max_processes": self.max_procs, "free_memory_mb": self.free_mb(),
                "load_avg": os.getloadavg() if hasattr(os, "getloadavg") else None}


GATE = ResourceGate()


def _kill_group(pid: int) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        time.sleep(0.2)


def run_process(argv: list[str], timeout: float = 60.0, env: dict[str, str] | None = None, cwd: str | None = None,
                limits: Limits | None = None, gate: ResourceGate | None = None, stdin_data: bytes | None = None,
                cancel: threading.Event | None = None) -> ProcResult:
    if not argv or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        return ProcResult(list(map(str, argv or [])), None, error="argv must be a non-empty list of strings (no shell)")
    if any("\x00" in a for a in argv):
        return ProcResult(argv, None, error="NUL byte in argument")
    limits = limits or Limits(cpu_seconds=int(timeout) + 10)
    g = gate or GATE
    why = g.acquire()
    if why:
        return ProcResult(argv, None, error=f"resource limit: {why}")
    t0 = time.monotonic()
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    try:
        try:
            p = subprocess.Popen(argv, shell=False, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,  # nosec B603
                                 stdout=out, stderr=err, cwd=cwd, env=env if env is not None else scrub_env(),
                                 start_new_session=True, preexec_fn=_preexec(limits), close_fds=True)  # nosec B603
        except (OSError, ValueError) as e:
            return ProcResult(argv, None, error=f"cannot start: {type(e).__name__}: {e}"[:300], duration_s=time.monotonic() - t0)
        if stdin_data is not None:
            try:
                p.stdin.write(stdin_data)
                p.stdin.close()
            except OSError:
                pass
        timed_out = False
        deadline = t0 + timeout
        while True:
            try:
                p.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                if cancel is not None and cancel.is_set():
                    _kill_group(p.pid)
                    p.wait()
                    timed_out = False
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    _kill_group(p.pid)
                    p.wait()
                    break
        else:
            pass
        # reap stragglers left in the group
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        cap = limits.max_output_bytes
        res = []
        trunc = False
        for f in (out, err):
            f.seek(0, 2)
            size = f.tell()
            f.seek(0)
            data = f.read(cap)
            trunc = trunc or size > cap
            res.append(data.decode("utf-8", "replace"))
        return ProcResult(argv, p.returncode, res[0], res[1], time.monotonic() - t0, timed_out, trunc, pid=p.pid,
                          error="timeout" if timed_out else ("cancelled" if cancel is not None and cancel.is_set() else ""))
    finally:
        out.close()
        err.close()
        g.release()
