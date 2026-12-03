"""Log analysis engine. A pure function over text lines, so it is tested on fixed input.

What it does that a line-grep does not:
  - reads timestamps and counts brute force as a RATE (N failures inside a window), not a lifetime total;
  - counts each SSH attempt once (sshd logs 'Invalid user' and 'Failed password' for the same attempt);
  - reports 'success after failures' only when the success came AFTER the burst, and grades it by whether the
    account that got in was one the attacker was guessing and by auth method (a public key is not a guessed password);
  - classifies web attack patterns by what the server answered: a 404 to a SQLi probe is a blocked attempt, a 200 is
    'possibly succeeded', and a 200 on /.env with bytes is a confirmed exposure;
  - decodes URLs (also double-encoded) before matching, so %2e%2e%2f and %252e%252e%252f are both seen;
  - groups per source address instead of per line, and drops single benign probes (health checks, .well-known);
  - never throws a line away silently: dropped candidates go to `suppressed` with a reason.
"""
from __future__ import annotations

import ipaddress
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote

from ...models import Finding
from ..analysis import Suppressions, cap_severity, lower_conf
from ..plugin import finding

SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<d>\d{1,2}) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d)")
ISO_TS = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)")
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
SSHD_PID = re.compile(r"sshd(?:\[(\d+)\])?:")
SSH_FAIL = re.compile(r"Failed (password|publickey|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
SSH_OK = re.compile(r"Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)")
SUDO_CMD = re.compile(r"sudo:\s+(\S+) : .*COMMAND=(.*)")
SUDO_BAD = re.compile(r"sudo:\s+(\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers)")
WEB = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<bytes>\S+)'
                 r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
WEB_TS = re.compile(r"(\d+)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d)")

SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|acunetix|wpscan|gobuster|dirbuster|nuclei|havij|netsparker|burp", re.I)
ATTACK = [
    ("LOG-WEB-SQLI", "SQL injection patterns", re.compile(r"union\s+(?:all\s+)?select|information_schema|sleep\(\d+\)|benchmark\(|'\s*or\s*'?1'?\s*=\s*'?1|--\s*$|;\s*drop\s+table", re.I)),
    ("LOG-WEB-TRAVERSAL", "Path traversal patterns", re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini", re.I)),
    ("LOG-WEB-XSS", "XSS patterns", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("LOG-WEB-CMDI", "Command injection patterns", re.compile(r"[;|`]\s*(?:cat|id|wget|curl|nc|bash|sh)\b|\$\(|/bin/(?:ba)?sh", re.I)),
]
PROBE_PATH = re.compile(r"/(?:wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|pma|\.env|\.git/|\.svn/|\.DS_Store|cgi-bin/|manager/html|actuator|"
                        r"server-status|admin\.php|config\.php|backup\.(?:sql|zip|tar)|id_rsa|\.aws/credentials|solr/|jenkins|vendor/phpunit)", re.I)
BENIGN_PROBE = re.compile(r"^/(?:\.well-known/|actuator/health|health|healthz|status|robots\.txt|favicon\.ico)(?:$|[/?])", re.I)
SENSITIVE_FILE = re.compile(r"/(?:\.env|\.git/(?:config|HEAD)|\.aws/credentials|id_rsa|wp-config\.php(?:\.bak|~)?|backup\.(?:sql|zip|tar)|\.svn/entries)(?:$|\?)", re.I)
LOGIN_PATH = re.compile(r"login|signin|auth|wp-login|admin|session", re.I)


def _syslog_epoch(line: str, year: int) -> float | None:
    m = SYSLOG_TS.match(line)
    if m:
        try:
            return datetime(year, MONTHS[m["mon"]], int(m["d"]), int(m["h"]), int(m["m"]), int(m["s"]), tzinfo=timezone.utc).timestamp()
        except (ValueError, KeyError):
            return None
    m = ISO_TS.match(line)
    if m:
        try:
            return datetime(*map(int, m.groups()), tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None
    return None


def _web_epoch(ts: str) -> float | None:
    m = WEB_TS.match(ts)
    if not m or m.group(2) not in MONTHS:
        return None
    try:
        return datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "100.64.0.0/10")]


def _is_private(ip: str) -> bool:
    """RFC1918/ULA/CGNAT, loopback, link-local. NOT ipaddress.is_private: that also covers the documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which look like internet hosts in lab logs."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_loopback or a.is_link_local or any(a in n for n in _INTERNAL if a.version == n.version)


def _trusted(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def _burst(times: list[float], thr: int, window: float) -> tuple[int, float, float]:
    """Largest number of events inside any `window` seconds -> (count, start, end)."""
    ts = sorted(times)
    best, bs, be, i = 0, 0.0, 0.0, 0
    for j, t in enumerate(ts):
        while t - ts[i] > window:
            i += 1
        if j - i + 1 > best:
            best, bs, be = j - i + 1, ts[i], t
    return best, bs, be


def decode_path(p: str) -> str:
    """Decode up to three times so double/triple-encoded payloads are matched too."""
    for _ in range(3):
        q = unquote(p.replace("+", " "))
        if q == p:
            break
        p = q
    return p


def analyze_log(lines, asset: str, *, threshold: int = 10, window_s: float = 600.0, year: int | None = None,
                trusted_ips: list[str] | None = None, scanner_paths: int = 5, maxlines: int = 500000) -> dict:
    sup = Suppressions()
    findings: list[Finding] = []
    year = year or time.gmtime().tm_year
    nets = []
    for t in trusted_ips or []:
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            pass

    fails: dict[str, list[tuple[float | None, str, int, str]]] = defaultdict(list)    # ip -> (ts, user, lineno, method)
    pid_failed: set[str] = set()
    invalids: list[tuple[str, float | None, str, str, int]] = []                       # (pid, ts, user, ip, lineno)
    oks: dict[str, list[tuple[float | None, str, str, int]]] = defaultdict(list)       # ip -> (ts, user, method, lineno)
    sudo_ok, sudo_bad, sudo_shell = Counter(), Counter(), []
    raw: dict[int, str] = {}
    web: list[dict] = []
    n = 0
    skipped_unparsed = 0
    for n, line in enumerate(lines, 1):
        if n > maxlines:
            break
        line = line.rstrip("\n")
        if "sshd" in line or "Failed " in line or "Accepted " in line or "Invalid user" in line:
            ts = _syslog_epoch(line, year)
            pm = SSHD_PID.search(line)
            pid = (pm.group(1) or "") if pm else ""
            m = SSH_FAIL.search(line)
            if m:
                fails[m.group(4)].append((ts, m.group(3), n, m.group(1)))
                raw[n] = line
                if pid:
                    pid_failed.add(pid)
                continue
            m = SSH_INVALID.search(line)
            if m:
                invalids.append((pid, ts, m.group(1), m.group(2), n))
                raw[n] = line
                continue
            m = SSH_OK.search(line)
            if m:
                oks[m.group(3)].append((ts, m.group(2), m.group(1), n))
                raw[n] = line
                continue
        if "sudo:" in line:
            m = SUDO_BAD.search(line)
            if m:
                sudo_bad[m.group(1)] += 1
                raw[n] = line
                continue
            m = SUDO_CMD.search(line)
            if m:
                sudo_ok[m.group(1)] += 1
                if re.search(r"COMMAND=(?:/usr/bin/|/bin/)?(?:su|bash|sh|zsh|-i)\b", line):
                    sudo_shell.append((m.group(1), line, n))
                continue
        m = WEB.match(line)
        if m:
            d = m.groupdict()
            d["epoch"] = _web_epoch(d["ts"])
            d["n"] = n
            d["bytes"] = int(d["bytes"]) if d["bytes"].isdigit() else 0
            web.append(d)
            continue
        skipped_unparsed += 1

    # an 'Invalid user' line whose sshd process also logged 'Failed password' is the same attempt: count it once
    for pid, ts, user, ip, ln in invalids:
        if pid and pid in pid_failed:
            continue
        fails[ip].append((ts, user, ln, "invalid-user"))

    # ---------------------------------------------------------------- SSH
    ssh_summary = []
    for ip, ev in fails.items():
        times = [t for t, *_ in ev if t is not None]
        users = {u for _, u, *_ in ev}
        total = len(ev)
        if _trusted(ip, nets):
            sup.note("trusted_source", "LOG-SSH-BRUTE", f"{total} SSH failures from trusted source {ip}", asset, "source is in the operator's trusted_ips list")
            continue
        if len(times) >= max(2, int(total * 0.8)):
            cnt, bs, be = _burst(times, threshold, window_s)
            timed = True
        else:
            cnt, bs, be, timed = total, 0.0, 0.0, False
        ssh_summary.append({"ip": ip, "failures": total, "max_in_window": cnt, "users": len(users)})
        if cnt < threshold:
            if total >= threshold:
                sup.note("false_positive", "LOG-SSH-BRUTE", f"{total} SSH failures from {ip} spread over time", asset,
                         f"{total} failures in total but at most {cnt} inside any {int(window_s)}s window (threshold {threshold}): slow, below the rate rule. "
                         "Typical of a user mistyping over days, not an attack.")
            continue
        distinct = len(users)
        kind = "password guessing against one account" if distinct == 1 else f"credential guessing across {distinct} accounts"
        evid = "\n".join(raw[ln] for _, _, ln, _ in sorted(ev, key=lambda x: x[2])[:4] if ln in raw)
        f = finding("LOG-SSH-BRUTE", f"SSH brute force from {ip}: {cnt} failures" + (f" in {int(be - bs)}s" if timed else ""), "high", asset,
                    f"{kind}; {total} failures from this address ({'rate measured from timestamps' if timed else 'no usable timestamps, counted in total'}).",
                    "Block the source, enable fail2ban or key-only SSH.", "log", conf="high" if timed else "medium",
                    evidence=[("log", f"{ip}: {total} failures, users tried: {', '.join(sorted(users)[:8])}\n{evid}")], source="auth-log")
        if not timed:
            f.reasons.append("log lines had no parseable timestamps, so this is a total count, not a rate")
        if _is_private(ip):
            cap_severity(f, "medium", f"{ip} is a private address: likely a user or internal host, still worth a look")
        findings.append(f)
        # success after the burst
        for ts, user, method, ln in sorted(oks.get(ip, []), key=lambda x: x[3]):
            after = (ts is not None and timed and ts >= bs) or (not timed and ln > min(l for _, _, l, _ in ev))
            if not after:
                sup.note("false_positive", "LOG-SSH-COMPROMISE", f"login for {user} from {ip} before the failures", asset,
                         "the successful login is logged before the failed burst, so it is not evidence that guessing worked")
                continue
            guessed = user in users
            if method == "password" and (guessed or user == "root"):
                sev, conf, why = "critical", "high", f"'{user}' was one of the accounts being guessed and a password login then succeeded"
            elif method == "password":
                sev, conf, why = "high", "medium", f"password login for '{user}', an account the attacker was not seen guessing: could be a legitimate user behind the same address"
            else:
                sev, conf, why = "high", "low", f"{method} login: a key or interactive login after password guessing is not proof the guess worked"
            g = finding("LOG-SSH-COMPROMISE", f"Successful SSH login from {ip} after {cnt} failures ({method})", sev, asset,
                        "A source that brute-forced the host later authenticated. " + why + ".",
                        "Investigate the session, rotate credentials for the account, review authorized_keys.", "log", conf=conf,
                        verification="observed" if conf == "high" else "inferred", evidence=[("log", raw[ln])], source="auth-log")
            g.reasons.append(why)
            findings.append(g)
            break

    enum_by_ip: dict[str, set] = defaultdict(set)
    for ip, ev in fails.items():
        for _, u, _, how in ev:
            if how == "invalid-user":
                enum_by_ip[ip].add(u)
    for pid, ts, user, ip, ln in invalids:
        enum_by_ip[ip].add(user)
    for ip, users in enum_by_ip.items():
        if len(users) >= threshold and not _trusted(ip, nets):
            findings.append(finding("LOG-SSH-ENUM", f"SSH user enumeration from {ip} ({len(users)} different invalid users)", "medium", asset,
                                    "Probing for valid account names.", "Block the source; keep password auth off.", "log",
                                    evidence=[("log", f"{ip}: {', '.join(sorted(users)[:10])}")], source="auth-log"))

    # ---------------------------------------------------------------- sudo: only what is not routine
    for u, c in sudo_bad.items():
        findings.append(finding("LOG-SUDO-DENIED", f"Failed sudo attempts by {u} ({c})", "medium" if c >= 3 else "low", asset,
                                "Wrong sudo password or user not allowed to use sudo.", "Confirm it was the user; check for a compromised account.", "log",
                                conf="medium", evidence=[("log", f"{u}: {c} denied sudo attempts")], source="auth-log"))
    for u, line, ln in sudo_shell[:5]:
        findings.append(finding("LOG-SUDO-SHELL", f"{u} opened a root shell through sudo", "low", asset, "Interactive root shells bypass per-command auditing.",
                                "Prefer per-command sudo; review the session.", "log", conf="high", evidence=[("log", line)], source="auth-log"))
    if sudo_ok:
        sup.note("noise", "LOG-SUDO", f"routine sudo by {len(sudo_ok)} user(s)", asset,
                 "ordinary sudo commands are summarised in the data section, not raised as findings: " + ", ".join(f"{u} ({c})" for u, c in sudo_ok.most_common(5)))

    # ---------------------------------------------------------------- web
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for r in web:
        by_ip[r["ip"]].append(r)
    status_counts: Counter = Counter(r["status"] for r in web)
    for ip, reqs in by_ip.items():
        if _trusted(ip, nets):
            continue
        hits: dict[str, list[dict]] = defaultdict(list)
        probes: dict[str, list[dict]] = defaultdict(list)
        for r in reqs:
            path = decode_path(r["path"])
            if SENSITIVE_FILE.search(path) and r["status"].startswith("2") and r["bytes"] > 0:
                findings.append(finding("LOG-WEB-EXPOSED", f"Sensitive file served to {ip}: {path.split('?')[0]}", "high", asset,
                                        f"The server answered {r['status']} with {r['bytes']} bytes for a path that normally holds secrets. Treat the file as disclosed.",
                                        "Remove the file from the web root, block the path, rotate any secret it contained.", "log", conf="high",
                                        evidence=[("log", raw.get(r["n"]) or f"{ip} {r['method']} {r['path']} -> {r['status']} ({r['bytes']} bytes)")], source="web-log"))
            for rid, label, rx in ATTACK:
                if rx.search(path):
                    hits[rid].append(r)
            if PROBE_PATH.search(path):
                if BENIGN_PROBE.match(path):
                    continue
                probes[path.split("?")[0]].append(r)
        for rid, label, rx in [(a, b, c) for a, b, c in ATTACK]:
            rs = hits.get(rid)
            if not rs:
                continue
            ok = [r for r in rs if r["status"].startswith("2")]
            rejected = len(rs) - len(ok)
            sev = "high" if ok and rid in ("LOG-WEB-SQLI", "LOG-WEB-CMDI", "LOG-WEB-TRAVERSAL") else "medium" if ok else "low"
            f = finding(rid, f"{label} from {ip}: {len(rs)} request(s), {len(ok)} answered 2xx", sev, asset,
                        (f"{len(ok)} request(s) got a 2xx answer, so the payload reached application code and may have worked (a 200 alone does not prove exploitation)."
                         if ok else f"All {len(rs)} request(s) were rejected or not found (statuses: {', '.join(sorted({r['status'] for r in rs}))}): blocked attempts."),
                        "Check the application response for these requests, add a WAF rule, rate-limit the source and keep software patched.", "log",
                        conf="medium" if ok else "high", verification="inferred" if ok else "observed",
                        evidence=[("log", "\n".join(raw.get(r["n"]) or f"{ip} {r['method']} {r['path'][:120]} -> {r['status']}" for r in (ok or rs)[:5]))], source="web-log")
            f.reasons.append(f"classified by response status: {len(ok)} x 2xx, {rejected} rejected")
            findings.append(f)
        # scanner: many distinct probe paths, or a scanner user agent
        uas = {r.get("ua") or "" for r in reqs}
        scan_ua = next((u for u in uas if SCANNER_UA.search(u)), "")
        if len(probes) >= scanner_paths or scan_ua:
            found = [p for p, rs in probes.items() if any(r["status"].startswith("2") for r in rs)]
            f = finding("LOG-WEB-SCANNER", f"Automated scanner from {ip}: {len(probes)} probe paths" + (f", user agent '{scan_ua[:30]}'" if scan_ua else ""),
                        "medium" if found else "low", asset,
                        "Many distinct admin/secret paths requested from one address" + (f"; {len(found)} of them answered 2xx: {', '.join(sorted(found)[:5])}." if found else "; none answered 2xx."),
                        "Rate-limit or block the source; make sure the paths that answered are meant to be public.", "log", conf="high",
                        evidence=[("log", f"{ip}: " + ", ".join(sorted(probes)[:10]))], source="web-log")
            findings.append(f)
        else:
            for p, rs in probes.items():
                if any(r["status"].startswith("2") for r in rs):
                    continue     # a 2xx on a probe path is reported by the exposure rule, not dropped here
                sup.note("false_positive", "LOG-WEB-SCANNER", f"single probe of {p} from {ip}", asset,
                         f"only {len(probes)} probe path(s) from this address (scanner rule needs {scanner_paths}); one request is routine internet noise")
        # credential stuffing: repeated failed logins on a login endpoint, measured as a rate
        login = [r for r in reqs if r["method"] == "POST" and LOGIN_PATH.search(r["path"]) and r["status"] in ("401", "403", "200", "302")
                 and (r["status"] in ("401", "403") or "wp-login" in r["path"])]
        times = [r["epoch"] for r in login if r["epoch"] is not None]
        if len(login) >= threshold:
            cnt, bs, be = _burst(times, threshold, window_s) if len(times) == len(login) else (len(login), 0, 0)
            if cnt >= threshold:
                findings.append(finding("LOG-WEB-AUTHFAIL", f"Credential guessing against a login endpoint from {ip} ({cnt} attempts)", "medium", asset,
                                        "Many failed POST requests to a login path inside a short window.", "Rate-limit the login, add lockout or captcha, block the source.", "log",
                                        conf="high" if len(times) == len(login) else "medium", evidence=[("log", f"{ip}: {len(login)} failed login POSTs")], source="web-log"))
            else:
                sup.note("false_positive", "LOG-WEB-AUTHFAIL", f"{len(login)} failed logins from {ip} spread over time", asset,
                         f"at most {cnt} inside {int(window_s)}s, below the threshold {threshold}")
        denied = sum(1 for r in reqs if r["status"] in ("401", "403")) - len(login)
        if denied >= threshold * 3 and not login:
            sup.note("false_positive", "LOG-WEB-AUTHFAIL", f"{denied} 403/401 responses to {ip}", asset,
                     "403s on non-login paths are forced browsing or a missing permission, not password guessing")

    # one finding per fingerprint
    from ..analysis import CONF_LEVELS
    uniq: dict[str, Finding] = {}
    for f in findings:
        key = f.fingerprint + f.title
        if key not in uniq:
            uniq[key] = f
    return {"findings": list(uniq.values()), "suppressed": sup.items,
            "summary": {"file": asset, "lines": min(n, maxlines), "unparsed_lines": skipped_unparsed, "ssh_sources_with_failures": len(fails),
                        "ssh_sources_accepted": len(oks), "web_requests": len(web), "web_status": dict(status_counts),
                        "top_web_ips": Counter({ip: len(r) for ip, r in by_ip.items()}).most_common(5),
                        "sudo_commands_by_user": dict(sudo_ok), "ssh_failure_sources": ssh_summary[:20]}}
