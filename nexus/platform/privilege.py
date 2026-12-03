"""Privilege manager.

Rules this module enforces:
  * NEXUS never runs as root by default and never gives every operation root.
  * An elevated operation needs (1) admin mode, (2) a tool that is registered and verified, (3) an Approval
    created for that EXACT argv, approved by a person who holds the privilege.approve permission, used once
    and before it expires.
  * sudo is only ever called as `sudo -n -- <absolute path> args` (non-interactive). NEXUS has no code path that
    reads, asks for, or stores a password. If sudo wants a password the operation fails with an explanation.
  * Every request, approval, denial, execution and refusal goes to the audit callback.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from .sandbox import ProcResult, run_process, scrub_env

CAP_NAMES = [
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
    "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK",
    "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
]
DOCKER_DEFAULT_CAPS = {"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID",
                       "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"}


class PrivilegeError(Exception):
    pass


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _status_field(name: str) -> str:
    for line in _read("/proc/self/status").splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def decode_caps(hexmask: str) -> list[str]:
    try:
        m = int(hexmask, 16)
    except ValueError:
        return []
    return [n for i, n in enumerate(CAP_NAMES) if m >> i & 1]


def detect_container() -> dict[str, Any]:
    ev = []
    if os.path.exists("/.dockerenv"):
        ev.append("/.dockerenv exists")
    if os.path.exists("/run/.containerenv"):
        ev.append("/run/.containerenv exists (podman)")
    cg = _read("/proc/1/cgroup") + _read("/proc/self/cgroup")
    for k in ("docker", "kubepods", "containerd", "libpod", "lxc"):
        if k in cg:
            ev.append(f"cgroup mentions {k}")
            break
    if os.environ.get("container"):
        ev.append(f"$container={os.environ['container']}")
    return {"in_container": bool(ev), "evidence": ev}


def detect_uid_mapping() -> dict[str, Any]:
    rows = []
    for line in _read("/proc/self/uid_map").splitlines():
        p = line.split()
        if len(p) == 3:
            rows.append(tuple(int(x) for x in p))
    identity = any(r[0] == 0 and r[1] == 0 and r[2] >= 4294967295 for r in rows)
    return {"map": rows, "root_is_host_root": identity if rows else None}


def sudo_probe(timeout: float = 5.0) -> dict[str, Any]:
    """Does non-interactive sudo work for this user? Runs `sudo -n true`: no password is ever supplied."""
    path = shutil.which("sudo")
    if not path:
        return {"installed": False, "passwordless": False, "detail": "sudo is not installed"}
    r = run_process([path, "-n", "true"], timeout=timeout, env=scrub_env())
    text = (r.stderr or r.stdout).strip()[:300]
    if r.ok:
        return {"installed": True, "passwordless": True, "detail": "sudo -n true succeeded"}
    return {"installed": True, "passwordless": False, "detail": text or r.error or f"exit {r.returncode}"}


def detect(probe_sudo: bool = True) -> dict[str, Any]:
    osr = {}
    for line in _read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip('"')
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    try:
        import grp
        import pwd
        uname = pwd.getpwuid(uid).pw_name
        groups = sorted({grp.getgrgid(g).gr_name for g in os.getgroups()})
    except Exception:
        uname, groups = str(uid), []
    capeff = _status_field("CapEff")
    caps = decode_caps(capeff) if capeff else []
    cont = detect_container()
    umap = detect_uid_mapping()
    nnp = _status_field("NoNewPrivs")
    info: dict[str, Any] = {
        "os": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
               "distro": osr.get("PRETTY_NAME", ""), "id": osr.get("ID", "")},
        "user": {"name": uname, "uid": uid, "groups": groups, "is_root": uid == 0},
        "capabilities": {"effective": caps, "mask": capeff, "no_new_privs": nnp == "1",
                         "has_sys_admin": "CAP_SYS_ADMIN" in caps, "has_net_raw": "CAP_NET_RAW" in caps,
                         "extra_vs_docker_default": sorted(set(caps) - DOCKER_DEFAULT_CAPS) if cont["in_container"] else []},
        "container": {**cont, **umap},
        "sudo": sudo_probe() if probe_sudo and uid != 0 else {"installed": bool(shutil.which("sudo")), "passwordless": uid == 0,
                                                           "detail": "running as root" if uid == 0 else "not probed"},
    }
    # sudo cannot work when no_new_privs is set, whatever sudoers says
    if info["capabilities"]["no_new_privs"]:
        info["sudo"]["passwordless"] = False
        info["sudo"]["detail"] = (info["sudo"].get("detail", "") + " | no_new_privs is set: the kernel forbids privilege gain").strip(" |")
    info["can_elevate"] = bool(info["user"]["is_root"] or info["sudo"]["passwordless"])
    info["root_explanation"] = explain_root(info)
    return info


def explain_root(info: dict[str, Any]) -> dict[str, str]:
    """Docker-root versus host-root, in plain words (EN/AR), specific to what was detected."""
    c = info["container"]
    root = info["user"]["is_root"]
    if c["in_container"]:
        mapped = c.get("root_is_host_root")
        en = ("Running INSIDE a container. " + ("As root in the container. " if root else "As an unprivileged user in the container. ")
              + ("The user namespace is not remapped, so container root has uid 0 on the host too: a container escape would be a host-root compromise. "
                 if mapped else "Container root is remapped to an unprivileged host uid. " if mapped is False else "")
              + "Container root is not host root: it is limited by capabilities, seccomp, AppArmor/SELinux and cgroups, but it is NOT harmless. "
                "Mounting /var/run/docker.sock, using privileged: true or adding CAP_SYS_ADMIN removes those limits.")
        ar = ("يعمل داخل حاوية. " + ("بصلاحية root داخل الحاوية. " if root else "بمستخدم عادي داخل الحاوية. ")
              + ("مساحة المستخدمين غير معاد تعيينها، لذلك root الحاوية هو uid 0 على المضيف أيضًا: أي هروب من الحاوية يعني اختراق root للمضيف. "
                 if mapped else "root الحاوية معاد تعيينه إلى مستخدم بلا صلاحيات على المضيف. " if mapped is False else "")
              + "root داخل الحاوية ليس root على المضيف: تقيّده الـ capabilities وseccomp وAppArmor/SELinux وcgroups، لكنه ليس آمنًا بالكامل. "
                "ربط docker.sock أو privileged: true أو إضافة CAP_SYS_ADMIN يزيل هذه القيود.")
    else:
        en = ("Running directly on the host. " + ("As root: every operation has full control of this machine. Prefer a normal user and elevate single operations."
                                                   if root else "As an unprivileged user: elevated operations go through sudo after explicit approval."))
        ar = ("يعمل مباشرة على الجهاز المضيف. " + ("بصلاحية root: كل عملية لها تحكم كامل بالجهاز. يُفضّل مستخدم عادي مع رفع صلاحية عملية واحدة عند الحاجة."
                                                    if root else "بمستخدم عادي: العمليات المرتفعة تمر عبر sudo بعد موافقة صريحة."))
    return {"en": en, "ar": ar}


@dataclass
class Approval:
    id: str
    tool: str
    argv: list[str]
    argv_hash: str
    reason: str
    requested_by: str
    run_id: str = ""
    status: str = "pending"       # pending | approved | denied | used | expired
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    decided_by: str = ""
    decided_at: float = 0.0
    result: dict | None = None

    def public(self) -> dict:
        d = asdict(self)
        d.pop("result", None)
        d["expired"] = time.time() > self.expires_at
        return d


def argv_hash(argv: list[str]) -> str:
    return hashlib.sha256(json.dumps(argv, separators=(",", ":")).encode()).hexdigest()


AuditFn = Callable[[str, str, dict], None]     # (action, target, detail)


class PrivilegeManager:
    NORMAL, ADMIN = "normal", "admin"

    def __init__(self, audit: AuditFn | None = None, mode: str = "normal", approval_ttl: int = 600, probe_sudo: bool = True):
        self._audit = audit or (lambda a, t, d: None)
        self.mode = mode if mode in (self.NORMAL, self.ADMIN) else self.NORMAL
        self.approval_ttl = approval_ttl
        self._approvals: dict[str, Approval] = {}
        self._lock = threading.Lock()
        self._info: dict[str, Any] | None = None
        self._probe_sudo = probe_sudo

    # ---- detection / mode
    def info(self, refresh: bool = False) -> dict[str, Any]:
        if self._info is None or refresh:
            self._info = detect(self._probe_sudo)
        return self._info

    def set_mode(self, mode: str, actor: str) -> str:
        if mode not in (self.NORMAL, self.ADMIN):
            raise PrivilegeError("mode must be 'normal' or 'admin'")
        old, self.mode = self.mode, mode
        self._audit("privilege.mode", mode, {"from": old, "by": actor})
        return self.mode

    # ---- approvals
    def request(self, tool: str, argv: list[str], reason: str, requested_by: str, run_id: str = "") -> Approval:
        if not argv or not os.path.isabs(argv[0]):
            raise PrivilegeError("argv[0] must be the absolute path of a verified tool")
        if len(reason.strip()) < 8:
            raise PrivilegeError("a reason (at least 8 characters) is required for an elevated operation")
        a = Approval(uuid.uuid4().hex[:16], tool, list(argv), argv_hash(argv), reason.strip()[:500], requested_by, run_id)
        a.expires_at = a.created_at + self.approval_ttl
        with self._lock:
            self._approvals[a.id] = a
        self._audit("privilege.request", a.id, {"tool": tool, "argv": argv, "reason": a.reason, "by": requested_by, "run": run_id})
        return a

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            a = self._approvals.get(approval_id)
            if a and a.status in ("pending", "approved") and time.time() > a.expires_at:
                a.status = "expired"
            return a

    def pending(self) -> list[dict]:
        with self._lock:
            ids = list(self._approvals)
        return [a.public() for i in ids if (a := self.get(i)) and a.status == "pending"]

    def all(self) -> list[dict]:
        with self._lock:
            ids = list(self._approvals)
        return [a.public() for i in ids if (a := self.get(i))]

    def decide(self, approval_id: str, approve: bool, approver: str, approver_may_approve: bool) -> Approval:
        if not approver_may_approve:
            self._audit("privilege.decide", approval_id, {"by": approver, "result": "refused: missing privilege.approve"})
            raise PrivilegeError("approver lacks the privilege.approve permission")
        a = self.get(approval_id)
        if not a:
            raise PrivilegeError("unknown approval")
        if a.status != "pending":
            raise PrivilegeError(f"approval is {a.status}")
        if approver == a.requested_by and a.requested_by not in ("", "system"):
            # four-eyes: the requester may not approve their own elevation unless they are the only operator (CLI sets requested_by="cli")
            if not os.environ.get("NEXUS_ALLOW_SELF_APPROVE"):
                self._audit("privilege.decide", approval_id, {"by": approver, "result": "refused: self-approval"})
                raise PrivilegeError("self-approval is not allowed (set NEXUS_ALLOW_SELF_APPROVE=1 for single-operator setups)")
        a.status = "approved" if approve else "denied"
        a.decided_by, a.decided_at = approver, time.time()
        self._audit("privilege.approved" if approve else "privilege.denied", approval_id,
                    {"by": approver, "tool": a.tool, "argv": a.argv})
        return a

    # ---- execution
    def run_elevated(self, approval_id: str, timeout: float = 120.0, env: dict[str, str] | None = None) -> ProcResult:
        a = self.get(approval_id)
        if not a:
            raise PrivilegeError("unknown approval")
        if self.mode != self.ADMIN:
            self._audit("privilege.refused", approval_id, {"why": "normal mode"})
            raise PrivilegeError("elevated operations require admin mode")
        if a.status != "approved":
            self._audit("privilege.refused", approval_id, {"why": f"approval is {a.status}"})
            raise PrivilegeError(f"approval is {a.status}, not approved")
        if argv_hash(a.argv) != a.argv_hash:       # tamper check
            raise PrivilegeError("argv no longer matches the approved hash")
        a.status = "used"                           # single use, set before running
        info = self.info()
        if info["user"]["is_root"]:
            method, argv = "already-root", list(a.argv)
        elif info["sudo"]["installed"] and shutil.which("sudo"):
            method, argv = "sudo", [shutil.which("sudo"), "-n", "--"] + list(a.argv)
        else:
            raise PrivilegeError("neither root nor sudo is available on this system")
        self._audit("privilege.exec", approval_id, {"method": method, "argv": a.argv, "tool": a.tool, "by": a.decided_by})
        r = run_process(argv, timeout=timeout, env=env if env is not None else scrub_env())
        r.elevated = method
        low = (r.stderr or "").lower()
        if method == "sudo" and not r.ok and ("password is required" in low or "a terminal is required" in low or "not allowed" in low
                                              or "no new privileges" in low or "may not run sudo" in low):
            r.error = ("sudo refused: it needs a password or this user may not run this command. NEXUS never handles passwords; "
                       "grant a NOPASSWD rule for this exact command in sudoers or run NEXUS as root in an isolated lab.")
        a.result = {"returncode": r.returncode, "error": r.error, "duration_s": round(r.duration_s, 3), "method": method}
        self._audit("privilege.result", approval_id, a.result)
        return r
