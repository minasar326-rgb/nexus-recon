"""Linux security audit (host kind). Reads the local system read-only. Needs NEXUS_ALLOW_HOST_AUDIT=1.
`rootfs` option lets an operator audit a mounted/copy root inside the allowed roots (also used by tests)."""
from __future__ import annotations

import os
import re
import stat
import time
from pathlib import Path

from ..plugin import HOST, Module, ModuleOutput, finding

STD_SUID = {"su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount", "pkexec", "fusermount", "fusermount3",
            "ping", "ping6", "chage", "expiry", "unix_chkpwd", "ssh-keysign", "dbus-daemon-launch-helper", "newuidmap", "newgidmap",
            "at", "crontab", "wall", "write", "mount.nfs", "polkit-agent-helper-1", "Xorg.wrap", "traceroute6.iputils"}
SYSCTL = [("kernel/randomize_va_space", "2", "ASLR is not fully enabled", "medium"),
          ("kernel/kptr_restrict", "1", "kernel pointers are exposed (kptr_restrict=0)", "low"),
          ("net/ipv4/conf/all/accept_redirects", "0", "ICMP redirects are accepted", "low"),
          ("net/ipv4/tcp_syncookies", "1", "SYN cookies are disabled", "low")]


def _read(p: Path) -> str | None:
    try:
        return p.read_text(errors="replace")
    except OSError:
        return None


def parse_sshd(text: str) -> dict[str, str]:
    """Global section only, first value wins (OpenSSH semantics). Kept for callers that pass a single string."""
    return effective_sshd(text, None)["config"]


def effective_sshd(text: str, root: Path | None, _depth: int = 0) -> dict:
    """sshd_config as sshd reads it: first value wins, `Include` files are expanded in place (Ubuntu/Debian ship
    sshd_config.d/*.conf, which usually override the main file), and `Match` blocks are recorded as conditional
    overrides instead of being ignored or mistaken for global settings.
    -> {"config": {key: value}, "source": {key: "file:line"}, "match_blocks": [{"criteria", "settings"}]}"""
    cfg: dict[str, str] = {}
    src: dict[str, str] = {}
    matches: list[dict] = []
    cur: dict | None = None
    for ln, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        mm = re.match(r"(\S+?)(?:\s*=\s*|\s+)(.*)", line)
        k, v = (mm.group(1), mm.group(2)) if mm else (line, "")
        k, v = k.lower(), v.strip().strip('"')
        if k == "match":
            cur = {"criteria": v, "settings": {}}
            matches.append(cur)
            continue
        if cur is not None:
            cur["settings"].setdefault(k, v)
            continue
        if k == "include" and root is not None and _depth < 3:
            import glob
            for pat in v.split():
                full = str(root / pat.lstrip("/")) if pat.startswith("/") else str(root / "etc/ssh" / pat)
                for fp in sorted(glob.glob(full)):
                    try:
                        sub = effective_sshd(Path(fp).read_text(errors="replace"), root, _depth + 1)
                    except OSError:
                        continue
                    for kk, vv in sub["config"].items():
                        if kk not in cfg:
                            cfg[kk] = vv
                            src[kk] = f"{Path(fp).name}:{sub['source'].get(kk, '?').split(':')[-1]}"
                    matches += sub["match_blocks"]
            continue
        if k not in cfg:
            cfg[k] = v
            src[k] = f"sshd_config:{ln}"
    return {"config": cfg, "source": src, "match_blocks": matches}


class LinuxAudit(Module):
    id, name, name_ar = "linux_audit", "Linux Security Audit", "تدقيق أمان لينكس"
    description = "Read-only checks of SSH config, accounts, file permissions, SUID files, kernel settings and listening sockets."
    kind, tools = HOST, ["ss", "lynis"]
    privileged_ops = "/etc/shadow and other root-only files are read only when NEXUS already runs with that access; otherwise the check is reported as skipped"
    default_timeout = 300

    async def run(self, ctx):
        out = ModuleOutput()
        ok, why = ctx.policy.check_host()
        if not ok:
            raise PermissionError(why)
        root = Path(ctx.options.get("rootfs", "/"))
        if str(root) != "/":
            r = root.resolve()
            if not any(r == x or x in r.parents for x in ctx.policy.roots):
                raise PermissionError("rootfs is outside the allowed roots")
            root = r
        host = ctx.options.get("label") or "localhost"
        P = lambda s: root / s.lstrip("/")
        skipped = []

        osr = _read(P("/etc/os-release")) or ""
        out.data["os"] = dict(l.split("=", 1) for l in osr.replace('"', "").splitlines() if "=" in l)

        # ---- SSH
        sshd = _read(P("/etc/ssh/sshd_config"))
        if sshd is None:
            skipped.append("sshd_config not present or unreadable")
        else:
            eff = effective_sshd(sshd, root)
            c, srcmap, matches = eff["config"], eff["source"], eff["match_blocks"]
            out.data["sshd"] = c
            out.data["sshd_match_blocks"] = matches
            where = lambda k: srcmap.get(k, "default")
            ev = lambda k, dflt="(default)": [("config", f"sshd effective {k} = {c.get(k, dflt)} (from {where(k)})")]
            low = lambda k, d="": c.get(k, d).lower()
            if low("permitrootlogin") == "yes":
                out.findings.append(finding("LIN-SSH-ROOT", "SSH allows direct root login with a password", "high", host,
                                            "PermitRootLogin is yes (the OpenSSH default is prohibit-password, so this was set on purpose).",
                                            "Set PermitRootLogin no (or prohibit-password) and use a normal user with sudo.", "linux", evidence=ev("permitrootlogin")))
            elif "permitrootlogin" in c:
                out.suppressed.append({"kind": "false_positive", "rule_id": "LIN-SSH-ROOT", "title": "root login over SSH", "asset": host, "port": None, "severity": "info",
                                       "reason": f"PermitRootLogin is '{c.get('permitrootlogin', '(default: prohibit-password)')}': root cannot log in with a password"})
            if low("permitemptypasswords") == "yes":
                out.findings.append(finding("LIN-SSH-EMPTYPW", "SSH allows empty passwords", "critical", host, "PermitEmptyPasswords is yes.",
                                            "Set PermitEmptyPasswords no.", "linux", evidence=ev("permitemptypasswords")))
            pw = low("passwordauthentication", "yes") == "yes"
            kbd = low("kbdinteractiveauthentication", low("challengeresponseauthentication", "no")) == "yes" and low("usepam", "yes") == "yes"
            if pw:
                f = finding("LIN-SSH-PWAUTH", "SSH password authentication is enabled", "medium", host,
                            "Password logins are exposed to brute force.", "Use key-based authentication and set PasswordAuthentication no.",
                            "linux", conf="high", evidence=ev("passwordauthentication", "yes (default)"))
                if low("authenticationmethods"):
                    f.reasons.append(f"AuthenticationMethods={c['authenticationmethods']} may require a second factor in addition to the password")
                    f.confidence = "medium"
                out.findings.append(f)
            elif kbd:
                out.findings.append(finding("LIN-SSH-KBDPW", "Password login is still possible through keyboard-interactive/PAM", "medium", host,
                                            "PasswordAuthentication is no, but KbdInteractiveAuthentication and UsePAM are on, so PAM can still ask for a password.",
                                            "Set KbdInteractiveAuthentication no (or ChallengeResponseAuthentication no on older OpenSSH).", "linux", conf="medium",
                                            evidence=ev("kbdinteractiveauthentication")))
            for mb in matches:
                st = mb["settings"]
                risky = [k for k in ("permitrootlogin", "passwordauthentication", "permitemptypasswords") if st.get(k, "").lower() in ("yes",)]
                if risky:
                    out.findings.append(finding("LIN-SSH-MATCH", f"Match block re-enables {', '.join(risky)} for '{mb['criteria'][:60]}'", "medium", host,
                                                "A conditional Match block overrides the global SSH hardening for some users, hosts or addresses.",
                                                "Review the Match block and keep it as narrow as possible.", "linux", conf="high",
                                                evidence=[("config", f"Match {mb['criteria']}: " + ", ".join(f"{k} {st[k]}" for k in risky))]))
            if low("protocol", "2").strip() == "1":
                out.findings.append(finding("LIN-SSH-V1", "SSH protocol 1 enabled", "high", host, "Protocol 1 is obsolete and broken.", "Remove Protocol 1.",
                                            "linux", evidence=ev("protocol")))
            try:
                if int(c.get("maxauthtries", "6")) > 6:
                    out.findings.append(finding("LIN-SSH-TRIES", "SSH MaxAuthTries is high", "low", host, f"MaxAuthTries is {c['maxauthtries']}.",
                                                "Set MaxAuthTries 4 or lower.", "linux", evidence=ev("maxauthtries")))
            except ValueError:
                pass

        # ---- accounts
        passwd = _read(P("/etc/passwd"))
        if passwd:
            uid0 = [l.split(":")[0] for l in passwd.splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0"]
            if len(uid0) > 1 or (uid0 and uid0 != ["root"]):
                out.findings.append(finding("LIN-UID0", "More than one account has UID 0", "critical", host, f"UID 0 accounts: {', '.join(uid0)}.",
                                            "Only root should have UID 0; remove or fix other accounts.", "linux", evidence=[("passwd", ", ".join(uid0))]))
            out.data["accounts"] = len(passwd.splitlines())
        shadow = _read(P("/etc/shadow"))
        if shadow is None:
            skipped.append("/etc/shadow is not readable by this user (needs root): empty-password check skipped")
        else:
            empt = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
            if empt:
                out.findings.append(finding("LIN-EMPTYPW", "Accounts with an empty password", "critical", host, f"Accounts: {', '.join(empt)}.",
                                            "Lock or set a password: passwd -l <user>.", "linux", evidence=[("shadow", ", ".join(empt))]))

        # ---- permissions
        for path, maxmode, label in (("/etc/shadow", 0o640, "shadow file"), ("/etc/passwd", 0o644, "passwd file"), ("/etc/sudoers", 0o440, "sudoers file"),
                                     ("/etc/ssh/sshd_config", 0o644, "sshd_config")):
            try:
                m = P(path).stat().st_mode & 0o7777
            except OSError:
                continue
            if m & ~maxmode & 0o7777 or (path == "/etc/shadow" and m & 0o007):
                out.findings.append(finding("LIN-PERM", f"{path} has loose permissions ({oct(m)})", "high" if path in ("/etc/shadow", "/etc/sudoers") else "medium",
                                            host, f"The {label} should be at most {oct(maxmode)}.", f"chmod {oct(maxmode)[2:]} {path}", "linux",
                                            evidence=[("stat", f"{path} mode {oct(m)}")]))
        ww, t0 = [], time.monotonic()
        for dirpath, dirs, files in os.walk(P("/etc")):
            if time.monotonic() - t0 > 15 or len(ww) >= 25:
                break
            for fn in files:
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_IWOTH:
                    ww.append(fp)
        if ww:
            out.findings.append(finding("LIN-WW-ETC", f"{len(ww)} world-writable file(s) in /etc", "high", host,
                                        "Any local user can modify these configuration files.", "chmod o-w on each file.", "linux",
                                        evidence=[("find", "\n".join(ww[:15]))]))
        suid, t0 = [], time.monotonic()
        for top in ("usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin", "opt"):
            for dirpath, dirs, files in os.walk(P("/" + top)):
                if time.monotonic() - t0 > 20 or len(suid) >= 60:
                    break
                for fn in files:
                    fp = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID) and fn not in STD_SUID:
                        suid.append(fp)
        out.data["nonstandard_suid_sgid"] = suid
        if suid:
            out.findings.append(finding("LIN-SUID", f"{len(suid)} non-standard SUID/SGID file(s)", "medium", host,
                                        "SUID/SGID binaries run with their owner's privileges; unexpected ones are a common escalation path.",
                                        "Review each file; remove the bit with chmod u-s,g-s where it is not required.", "linux", conf="medium",
                                        verification="inferred", evidence=[("find", "\n".join(suid[:20]))]))

        # ---- kernel parameters
        for rel, want, msg, sev in SYSCTL:
            v = _read(P("/proc/sys/" + rel))
            if v is not None and v.strip() != want and (rel != "kernel/kptr_restrict" or v.strip() == "0"):
                out.findings.append(finding("LIN-SYSCTL", f"Kernel setting: {msg}", sev, host, f"/proc/sys/{rel} = {v.strip()} (expected {want}).",
                                            f"sysctl -w {rel.replace('/', '.')}={want} and persist it in /etc/sysctl.d/.", "linux", evidence=[("sysctl", f"{rel}={v.strip()}")]))

        # ---- listening sockets (live host only)
        if str(root) == "/" and ctx.registry.verify("ss").available:
            r = ctx.run_tool("ss", ["-ltnH"], timeout=15)
            out.tools_used.append("ss")
            listeners = []
            for line in r.stdout.splitlines():
                p = line.split()
                if len(p) >= 4:
                    listeners.append(p[3])
            out.data["listeners"] = listeners
            exposed = [l for l in listeners if l.startswith(("0.0.0.0:", "*:", "[::]:"))]
            risky = [l for l in exposed if l.rsplit(":", 1)[-1] in ("23", "21", "3306", "5432", "6379", "27017", "2375", "11211", "9200")]
            if risky:
                out.findings.append(finding("LIN-LISTEN", "Sensitive services listen on all interfaces", "high", host,
                                            "Listening on 0.0.0.0 exposes these to the whole network: " + ", ".join(risky),
                                            "Bind to 127.0.0.1 or a private interface, or firewall the port.", "linux", evidence=[("ss", "\n".join(risky))], source="ss"))
        elif str(root) == "/":
            skipped.append("ss is not available: listening-socket check skipped")
        if ctx.registry.verify("lynis").available:
            out.notes.append("lynis is available but is not run automatically (needs root and takes minutes); run it separately if wanted")
        out.data["skipped_checks"] = skipped
        out.warnings += skipped
        return out
