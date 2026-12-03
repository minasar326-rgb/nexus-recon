"""File-based modules: malware static analysis (never executes anything), hash analysis, password policy audit, log analysis."""
from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

from ..plugin import FILE, Module, ModuleOutput, finding

HASH_LEN = {32: ["MD5", "NTLM", "MD4"], 40: ["SHA-1"], 56: ["SHA-224"], 64: ["SHA-256", "SHA3-256", "BLAKE2s"], 96: ["SHA-384"],
            128: ["SHA-512", "SHA3-512", "BLAKE2b"]}
WEAK = {"MD5", "SHA-1", "NTLM", "MD4"}


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def identify_hash(s: str) -> dict:
    s = s.strip()
    if s.startswith("$2") and re.match(r"^\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}$", s):
        return {"type": ["bcrypt"], "weak": False, "kind": "password-hash"}
    if s.startswith("$argon2"):
        return {"type": ["Argon2"], "weak": False, "kind": "password-hash"}
    if s.startswith("$y$"):
        return {"type": ["yescrypt"], "weak": False, "kind": "password-hash"}
    m = re.match(r"^\$(1|5|6)\$", s)
    if m:
        t = {"1": "MD5-crypt", "5": "SHA-256-crypt", "6": "SHA-512-crypt"}[m.group(1)]
        return {"type": [t], "weak": m.group(1) == "1", "kind": "password-hash"}
    if s.startswith("pbkdf2") or s.startswith("scrypt$"):
        return {"type": [s.split("$")[0]], "weak": False, "kind": "password-hash"}
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) in HASH_LEN:
        t = HASH_LEN[len(s)]
        return {"type": t, "weak": all(x in WEAK for x in t), "kind": "digest"}
    return {"type": [], "weak": False, "kind": "unknown"}


# ---------------------------------------------------------------- malware static analysis
MAGIC = [(b"MZ", "PE (Windows executable)"), (b"\x7fELF", "ELF (Linux executable)"), (b"%PDF", "PDF document"), (b"PK\x03\x04", "ZIP/Office/JAR/APK archive"),
         (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"), (b"\xcf\xfa\xed\xfe", "Mach-O 64"), (b"#!", "Script with shebang"),
         (b"\xd0\xcf\x11\xe0", "OLE2 (legacy Office)"), (b"Rar!", "RAR archive"), (b"7z\xbc\xaf", "7-Zip archive"), (b"\x1f\x8b", "gzip")]
STR_RULES = [
    ("MAL-STR-SHELL", r"(?:/bin/(?:ba)?sh|cmd\.exe|powershell(?:\.exe)?)\b", "Shell/command interpreter reference", "low"),
    ("MAL-STR-DOWNLOAD", r"(?:URLDownloadToFile|DownloadString|DownloadFile|Invoke-WebRequest|wget\s+http|curl\s+-[a-zA-Z]*\s*http)", "Download-and-run capability indicators", "medium"),
    ("MAL-STR-INJECT", r"(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetWindowsHookEx)", "Process injection API names", "high"),
    ("MAL-STR-PERSIST", r"(?:CurrentVersion\\Run|schtasks\s+/create|crontab\s+-|/etc/rc\.local|systemctl\s+enable)", "Persistence mechanism indicators", "medium"),
    ("MAL-STR-KEYLOG", r"(?:GetAsyncKeyState|GetKeyboardState|keylog)", "Keyboard capture API names", "high"),
    ("MAL-STR-CRYPTO", r"(?:stratum\+tcp://|xmrig|cryptonight)", "Cryptocurrency-miner indicators", "high"),
    ("MAL-STR-OBFUSC", r"(?:FromBase64String|eval\s*\(\s*(?:base64_decode|atob)|-EncodedCommand|-enc\s+[A-Za-z0-9+/=]{20,})", "Obfuscated command execution", "medium"),
]
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
IP_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def ascii_strings(data: bytes, minlen: int = 6, cap: int = 20000) -> list[str]:
    out = [m.group().decode("ascii", "replace") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data)]
    return out[:cap]


def parse_pe(data: bytes) -> dict:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return {}
    off = struct.unpack_from("<I", data, 0x3C)[0]
    if off + 24 > len(data) or data[off:off + 4] != b"PE\0\0":
        return {"valid": False}
    machine, nsec, ts = struct.unpack_from("<HHI", data, off + 4)
    optsz = struct.unpack_from("<H", data, off + 20)[0]
    secs = []
    so = off + 24 + optsz
    for i in range(min(nsec, 96)):
        o = so + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsz, _, rsz, rptr = struct.unpack_from("<IIII", data, o + 8)
        secs.append({"name": name, "raw_size": rsz, "entropy": round(entropy(data[rptr:rptr + rsz]), 2) if rptr + rsz <= len(data) else None})
    return {"valid": True, "machine": hex(machine), "sections": secs, "timestamp": ts}


def parse_elf(data: bytes) -> dict:
    if data[:4] != b"\x7fELF" or len(data) < 20:
        return {}
    return {"valid": True, "class": "64-bit" if data[4] == 2 else "32-bit", "endian": "little" if data[5] == 1 else "big",
            "type": {1: "relocatable", 2: "executable", 3: "shared/PIE", 4: "core"}.get(struct.unpack_from("<H", data, 16)[0], "other")}


class MalwareStatic(Module):
    id, name, name_ar = "malware_static", "Malware Static Analysis", "التحليل الساكن للبرمجيات الخبيثة"
    description = ("STATIC ONLY: hashes, file type, entropy, PE/ELF header facts, strings and indicator patterns. The file is never executed, "
                   "opened by an interpreter or sent anywhere. Heuristics are indicators, not an antivirus verdict.")
    kind, tools = FILE, ["file", "strings"]
    default_timeout = 180

    async def run(self, ctx):
        out = ModuleOutput()
        reports = []
        for t in ctx.targets:
            ok, why, p = ctx.policy.check_file(t)
            if not ok:
                raise PermissionError(f"{t}: {why}")
            data = p.read_bytes()
            a = p.name
            rep = {"file": a, "size": len(data), "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),  # nosec B324
                   "sha256": hashlib.sha256(data).hexdigest(), "entropy": round(entropy(data), 3)}
            rep["type"] = next((n for m, n in MAGIC if data.startswith(m)), "unknown/data")
            if ctx.registry.verify("file").available:
                r = ctx.run_tool("file", ["-b", str(p)], timeout=15)
                rep["file_cmd"] = r.stdout.strip()[:200]
                out.tools_used.append("file")
            pe, elf = parse_pe(data), parse_elf(data)
            if pe:
                rep["pe"] = pe
            if elf:
                rep["elf"] = elf
            strs = ascii_strings(data)
            rep["string_count"] = len(strs)
            blob = "\n".join(strs)
            urls = sorted({m.group().decode("ascii", "replace") for m in URL_RE.finditer(data)})[:25]
            ips = sorted({m.group().decode() for m in IP_RE.finditer(data)})[:25]
            rep["urls"], rep["ips"] = urls, ips
            rep["hash_note"] = "Hashes can be looked up in a reputation service by the operator; NEXUS does not upload files or hashes."
            if len(data) > 4096 and rep["entropy"] > 7.2 and rep["type"] in ("PE (Windows executable)", "ELF (Linux executable)", "unknown/data"):
                out.findings.append(finding("MAL-ENTROPY", f"High entropy ({rep['entropy']}/8): packed or encrypted content", "medium", a,
                                            "Executables with near-random content are often packed or encrypted to evade analysis. Legitimate compressed data does this too.",
                                            "Analyse in an isolated sandbox or unpack with the right tool before trusting it.", "malware", conf="low", verification="inferred",
                                            evidence=[("entropy", f"{rep['entropy']} bits/byte over {len(data)} bytes"), ("sha256", rep["sha256"])], source="static"))
            for sec in pe.get("sections", []):
                if sec["entropy"] and sec["entropy"] > 7.4 and sec["raw_size"] > 2048:
                    out.findings.append(finding("MAL-PE-SECTION", f"PE section {sec['name']} is highly packed ({sec['entropy']})", "medium", a,
                                                "A high-entropy PE section suggests a packer.", "Unpack in a sandbox for deeper analysis.", "malware", conf="low",
                                                verification="inferred", evidence=[("pe-section", str(sec))], source="static"))
            for rid, rx, title, sev in STR_RULES:
                hits = sorted({m.group()[:80] for m in re.finditer(rx, blob, re.I)})
                if hits:
                    out.findings.append(finding(rid, title, sev, a, "Strings in the file match this indicator. Presence of a string does not prove behaviour.",
                                                "Review the file in an isolated environment; do not run it on a production system.", "malware", conf="low",
                                                verification="inferred", evidence=[("strings", "; ".join(hits[:8])), ("sha256", rep["sha256"])], source="static"))
            if len(urls) > 10:
                out.findings.append(finding("MAL-URLS", f"{len(urls)} embedded URLs", "info", a, "Many hard-coded URLs.", "Review the destinations.", "malware", conf="medium",
                                            evidence=[("urls", "\n".join(urls[:10]))], source="static"))
            reports.append(rep)
        out.data["files"] = reports
        out.warnings.append("Static heuristics only: a clean result does not prove a file is safe; a hit does not prove it is malicious.")
        return out


class HashAnalysis(Module):
    id, name, name_ar = "hash_analysis", "Hash Analysis", "تحليل الـ Hash"
    description = "Computes file digests, verifies an expected digest, identifies hash formats and flags weak algorithms. It does not crack hashes."
    kind = FILE

    async def run(self, ctx):
        out = ModuleOutput()
        res = {"files": [], "identified": []}
        expected = ctx.options.get("expected", {}) or {}           # {filename: "hex"}
        for t in ctx.targets:
            ok, why, p = ctx.policy.check_file(t)
            if not ok:
                raise PermissionError(f"{t}: {why}")
            h = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256", "sha512")}
            with open(p, "rb") as f:
                while chunk := f.read(1 << 20):
                    for x in h.values():
                        x.update(chunk)
            d = {k: v.hexdigest() for k, v in h.items()}
            res["files"].append({"file": p.name, **d})
            want = (expected.get(p.name) or "").lower()
            if want:
                match = next((k for k, v in d.items() if v == want), None)
                if match:
                    out.findings.append(finding("HASH-OK", f"{p.name}: digest matches ({match})", "info", p.name, "Integrity verified against the expected digest.",
                                                "None.", "hash", evidence=[("digest", f"{match}={want}")], source="hashlib"))
                else:
                    out.findings.append(finding("HASH-MISMATCH", f"{p.name}: digest does NOT match the expected value", "high", p.name,
                                                "The file differs from the reference: corrupted, modified or the wrong file.", "Re-download from the trusted source and compare again.",
                                                "hash", evidence=[("expected", want), ("sha256", d["sha256"])], source="hashlib"))
                if len(want) in (32, 40):
                    out.findings.append(finding("HASH-WEAKREF", f"{p.name}: reference digest uses a weak algorithm", "low", p.name,
                                                "MD5/SHA-1 do not resist deliberate collisions.", "Publish and verify SHA-256 or stronger.", "hash",
                                                evidence=[("expected", want)], source="hashlib"))
        for s in ctx.options.get("hashes", []) or []:
            info = identify_hash(str(s))
            res["identified"].append({"value": str(s)[:12] + "...", **info})
            if info["weak"]:
                out.findings.append(finding("HASH-WEAK", f"Weak hash format: {'/'.join(info['type'])}", "medium", str(s)[:12] + "...",
                                            "This format is fast to brute-force. If it protects passwords, they are at risk after a leak.",
                                            "Use Argon2id, scrypt, bcrypt or yescrypt for passwords.", "hash", conf="medium" if len(info["type"]) > 1 else "high",
                                            verification="inferred" if len(info["type"]) > 1 else "observed", evidence=[("format", ", ".join(info["type"]))], source="identify"))
            elif info["kind"] == "unknown":
                out.warnings.append(f"{str(s)[:12]}...: format not recognised")
        out.data = res
        return out


# ---------------------------------------------------------------- password policy
def audit_policy_dict(p: dict, asset: str):
    fs = []
    def add(rule, title, sev, desc, fix, k):
        fs.append(finding(rule, title, sev, asset, desc, fix, "password-policy", evidence=[("policy", f"{k} = {p.get(k, '(not set)')}")], source="NIST SP 800-63B", conf="high"))
    ml = p.get("min_length")
    if ml is None or int(ml) < 8:
        add("PWP-LEN", "Minimum password length below 8", "high", "Short passwords fall quickly to guessing.", "Require at least 12 characters (NIST minimum is 8).", "min_length")
    elif int(ml) < 12:
        add("PWP-LEN12", "Minimum password length below 12", "low", "8-11 characters is acceptable but weak for privileged accounts.", "Raise to 12 or more.", "min_length")
    if not p.get("blocklist"):
        add("PWP-BLOCK", "No check against breached/common passwords", "medium", "NIST 800-63B requires screening against known-compromised passwords.", "Enable a blocklist.", "blocklist")
    if p.get("mfa") is not True:
        add("PWP-MFA", "Multi-factor authentication not enforced", "medium", "A password alone is a single point of failure.", "Require MFA, at least for admin accounts.", "mfa")
    lt = p.get("lockout_threshold")
    if lt is None or int(lt) == 0 or int(lt) > 10:
        add("PWP-LOCK", "No effective lockout / throttling", "medium", "Unlimited guesses enable online brute force.", "Lock or throttle after 5-10 failures.", "lockout_threshold")
    ma = p.get("max_age_days")
    if ma and int(ma) < 90:
        add("PWP-ROTATE", "Forced frequent rotation", "info", "NIST advises against periodic forced changes; they lead to weaker, predictable passwords.", "Rotate on evidence of compromise only.", "max_age_days")
    if p.get("composition_rules") and int(ml or 0) < 12:
        add("PWP-COMPOSE", "Reliance on composition rules instead of length", "info", "Complexity rules push predictable substitutions.", "Prefer length plus blocklist.", "composition_rules")
    if p.get("storage") and str(p["storage"]).lower() in ("md5", "sha1", "plaintext", "sha256", "des", "md5-crypt"):
        add("PWP-STORE", f"Weak password storage: {p['storage']}", "critical" if str(p["storage"]).lower() == "plaintext" else "high",
            "Fast or reversible storage exposes passwords after a leak.", "Use Argon2id, scrypt, bcrypt or yescrypt.", "storage")
    return fs


def parse_login_defs(text: str) -> dict:
    out = {}
    for l in text.splitlines():
        l = l.split("#", 1)[0].strip()
        if l:
            parts = l.split(None, 1)
            out[parts[0]] = parts[1].strip() if len(parts) > 1 else ""
    return out


class PasswordPolicy(Module):
    id, name, name_ar = "password_policy", "Password Policy Audit", "تدقيق سياسة كلمات المرور"
    description = "Checks a password policy (JSON file or option) and Linux login.defs / pwquality.conf / PAM files against NIST SP 800-63B guidance. It never handles real passwords."
    kind = FILE

    async def run(self, ctx):
        out = ModuleOutput()
        audited = []
        if ctx.options.get("policy"):
            out.findings += audit_policy_dict(dict(ctx.options["policy"]), "inline-policy")
            audited.append("inline-policy")
        import json
        for t in ctx.targets:
            ok, why, p = ctx.policy.check_file(t)
            if not ok:
                raise PermissionError(f"{t}: {why}")
            text = p.read_text(errors="replace")
            n = p.name
            if n.endswith(".json"):
                out.findings += audit_policy_dict(json.loads(text), n)
            elif n == "login.defs":
                d = parse_login_defs(text)
                ev = lambda *ks: [("login.defs", "; ".join(f"{k}={d.get(k, '(unset)')}" for k in ks))]
                m = d.get("ENCRYPT_METHOD", "").upper()
                if m in ("MD5", "DES"):
                    out.findings.append(finding("PWP-LD-HASH", f"login.defs ENCRYPT_METHOD is {m}", "high", n, "Weak password hashing for local accounts.", "Use SHA512 or YESCRYPT.", "password-policy", evidence=ev("ENCRYPT_METHOD")))
                if d.get("PASS_MAX_DAYS", "99999").isdigit() and int(d.get("PASS_MAX_DAYS", "99999")) >= 99999:
                    out.findings.append(finding("PWP-LD-MAX", "Passwords never expire (PASS_MAX_DAYS)", "info", n, "Acceptable under NIST if compromise monitoring exists.", "Set an expiry for privileged/service accounts.", "password-policy", conf="medium", evidence=ev("PASS_MAX_DAYS")))
                if d.get("PASS_MIN_LEN") and d["PASS_MIN_LEN"].isdigit() and int(d["PASS_MIN_LEN"]) < 8:
                    out.findings.append(finding("PWP-LD-LEN", "PASS_MIN_LEN below 8", "medium", n, "Short passwords allowed.", "Enforce length via pam_pwquality.", "password-policy", evidence=ev("PASS_MIN_LEN")))
            elif n == "pwquality.conf":
                d = {k.strip(): v.strip() for k, _, v in (l.split("#", 1)[0].partition("=") for l in text.splitlines()) if k.strip()}
                if int(d.get("minlen", "9")) < 12:
                    out.findings.append(finding("PWP-PWQ-LEN", f"pwquality minlen is {d.get('minlen', '9 (default)')}", "low", n, "Below the recommended 12 characters.", "Set minlen = 12 or more.", "password-policy", evidence=[("pwquality.conf", f"minlen={d.get('minlen', 'default')}")]))
                if d.get("dictcheck", "1") == "0":
                    out.findings.append(finding("PWP-PWQ-DICT", "pwquality dictionary check disabled", "medium", n, "Common passwords are accepted.", "Remove dictcheck = 0.", "password-policy", evidence=[("pwquality.conf", "dictcheck=0")]))
            elif "pam" in str(p) or n.startswith("common-password") or n == "system-auth":
                for i, l in enumerate(text.splitlines(), 1):
                    if "pam_unix" in l and "nullok" in l and not l.strip().startswith("#"):
                        out.findings.append(finding("PWP-PAM-NULLOK", "pam_unix allows empty passwords (nullok)", "high", n, "Accounts with empty passwords can log in.", "Remove nullok.", "password-policy", evidence=[("pam", f"line {i}: {l.strip()[:140]}")]))
                    if "pam_unix" in l and re.search(r"\b(md5|sha256)\b", l) and not l.strip().startswith("#"):
                        out.findings.append(finding("PWP-PAM-HASH", "pam_unix uses a weak hash option", "medium", n, "MD5/SHA-256 crypt is weaker than sha512/yescrypt.", "Use sha512 or yescrypt.", "password-policy", evidence=[("pam", f"line {i}: {l.strip()[:140]}")]))
            else:
                out.warnings.append(f"{n}: unsupported file type for policy audit")
                continue
            audited.append(n)
        out.data["audited"] = audited
        if not audited:
            out.errors.append("nothing was audited: give a policy (option 'policy') or supported files (JSON policy, login.defs, pwquality.conf, PAM files)")
        return out


# ---------------------------------------------------------------- log analysis
SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
SSH_OK = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")
SUDO = re.compile(r"sudo:\s+(\S+) : .*COMMAND=(.*)")
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)')
ATTACK = [("LOG-WEB-SQLI", r"(?:union(?:%20|\+|\s)+select|information_schema|sleep\(\d+\)|' ?or ?'1'='1)", "SQL injection patterns"),
          ("LOG-WEB-TRAVERSAL", r"(?:\.\./|%2e%2e%2f|/etc/passwd)", "Path traversal patterns"),
          ("LOG-WEB-XSS", r"(?:<script|%3cscript|onerror=)", "XSS patterns"),
          ("LOG-WEB-SCANNER", r"(?:/wp-login\.php|/phpmyadmin|/\.env|/\.git/|/cgi-bin/|/manager/html|/actuator)", "Probing for common admin/secret paths")]


class LogAnalysis(Module):
    id, name, name_ar = "log_analysis", "Log Analysis", "تحليل السجلات"
    description = "Parses auth/syslog and web access logs: brute force, success-after-failure, sudo use, scanner and injection patterns. Read-only."
    kind = FILE

    async def run(self, ctx):
        out = ModuleOutput()
        thr = int(ctx.options.get("brute_threshold", 10))
        maxlines = int(ctx.options.get("max_lines", 500000))
        summary = []
        for t in ctx.targets:
            ok, why, p = ctx.policy.check_file(t)
            if not ok:
                raise PermissionError(f"{t}: {why}")
            a = p.name
            fails: dict[str, list[str]] = defaultdict(list)
            invalid: Counter = Counter()
            oks: dict[str, list[str]] = defaultdict(list)
            sudo, web_ip, web_status = Counter(), Counter(), Counter()
            ok401: dict[str, int] = Counter()
            atk: dict[str, list[str]] = defaultdict(list)
            n = 0
            with open(p, errors="replace") as f:
                for line in f:
                    n += 1
                    if n > maxlines:
                        out.warnings.append(f"{a}: stopped after {maxlines} lines")
                        break
                    m = SSH_FAIL.search(line)
                    if m:
                        fails[m.group(2)].append(m.group(1))
                        continue
                    m = SSH_INVALID.search(line)
                    if m:
                        invalid[m.group(2)] += 1
                        continue
                    m = SSH_OK.search(line)
                    if m:
                        oks[m.group(2)].append(m.group(1))
                        continue
                    m = SUDO.search(line)
                    if m:
                        sudo[m.group(1)] += 1
                        continue
                    m = WEB.match(line)
                    if m:
                        ip, _, _, path, st, _ = m.groups()
                        web_ip[ip] += 1
                        web_status[st] += 1
                        if st in ("401", "403"):
                            ok401[ip] += 1
                        for rid, rx, label in ATTACK:
                            if re.search(rx, path, re.I):
                                atk[rid].append(f"{ip} {path[:100]}")
            for ip, users in fails.items():
                cnt = len(users) + invalid.get(ip, 0)
                if cnt >= thr:
                    sev = "high"
                    out.findings.append(finding("LOG-SSH-BRUTE", f"SSH brute force from {ip} ({cnt} failures)", sev, a,
                                                f"{cnt} failed logins targeting {len(set(users))} account(s).", "Block the source, enable fail2ban or key-only SSH.", "log",
                                                evidence=[("log", f"{ip}: {cnt} failures; accounts: {', '.join(sorted(set(users))[:8])}")], source="auth-log"))
                    if ip in oks:
                        out.findings.append(finding("LOG-SSH-COMPROMISE", f"Successful SSH login from {ip} after {cnt} failures", "critical", a,
                                                    "A source that brute-forced the host later authenticated: treat the account as possibly compromised.",
                                                    "Investigate the session, rotate credentials for the account, review authorized_keys.", "log", conf="medium",
                                                    verification="inferred", evidence=[("log", f"{ip}: accepted for {', '.join(sorted(set(oks[ip])))}")], source="auth-log"))
            for ip, cnt in invalid.items():
                if ip not in fails and cnt >= thr:
                    out.findings.append(finding("LOG-SSH-ENUM", f"SSH user enumeration from {ip} ({cnt} invalid users)", "medium", a, "Probing for valid account names.",
                                                "Block the source; keep password auth off.", "log", evidence=[("log", f"{ip}: {cnt} invalid-user attempts")], source="auth-log"))
            for u, c in sudo.items():
                out.findings.append(finding("LOG-SUDO", f"sudo used by {u} ({c} commands)", "info", a, "Privileged command execution recorded.", "Review unusual commands.", "log",
                                            evidence=[("log", f"{u}: {c} sudo commands")], source="auth-log"))
            for ip, c in ok401.items():
                if c >= thr * 3:
                    out.findings.append(finding("LOG-WEB-AUTHFAIL", f"Repeated 401/403 from {ip} ({c})", "medium", a, "Possible credential guessing or forced browsing.", "Rate-limit or block.", "log",
                                                evidence=[("log", f"{ip}: {c} denied requests")], source="web-log"))
            for rid, rx, label in ATTACK:
                if atk.get(rid):
                    hits = atk[rid]
                    out.findings.append(finding(rid, f"{label} in requests ({len(hits)})", "medium" if rid != "LOG-WEB-SCANNER" else "low", a,
                                                "Requests matching this pattern were logged. Whether they succeeded depends on the response codes and the application.",
                                                "Check responses for these requests, deploy a WAF rule and keep software patched.", "log", conf="medium", verification="inferred",
                                                evidence=[("log", "\n".join(hits[:6]))], source="web-log"))
            summary.append({"file": a, "lines": min(n, maxlines), "ssh_failure_sources": len(fails), "ssh_success_sources": len(oks),
                            "web_requests": sum(web_ip.values()), "web_status": dict(web_status), "top_web_ips": web_ip.most_common(5)})
        out.data["files"] = summary
        return out
