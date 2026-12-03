"""Risk assessment engine: turns raw observations into findings with severity, confidence,
evidence, reasons and a score. Rule ids are stable so findings can be diffed across scans.

Scoring (deterministic, documented in docs/risk-model.md):
  finding score = base(severity) * confidence_factor * exposure_factor
  host score    = max(finding scores) + 0.25 * sum(next 4 highest), capped at 100
"""
from __future__ import annotations

import re
from typing import Any

from ..models import SEVERITY_RANK, Certificate, Evidence, Finding, Host, Service

BASE = {"info": 0, "low": 15, "medium": 40, "high": 70, "critical": 90}
CONF = {"low": 0.55, "medium": 0.8, "high": 1.0}
EOL_NOTE = "End-of-life software no longer receives security fixes."


def vtuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v.split("p")[0] if re.match(r"^\d+\.\d+p\d", v) else v)
    return tuple(int(n) for n in nums[:4])


def vcmp(a: str, b: tuple[int, ...]) -> int:
    ta = vtuple(a)
    n = max(len(ta), len(b))
    ta2, tb2 = ta + (0,) * (n - len(ta)), b + (0,) * (n - len(b))
    return (ta2 > tb2) - (ta2 < tb2)


def score_finding(f: Finding, exposed_public: bool = False) -> int:
    s = BASE[f.severity] * CONF[f.confidence]
    if f.verification == "inferred":
        s *= 0.9
    if exposed_public:
        s *= 1.1
    f.risk_score = int(min(100, round(s)))
    f.reasons = [f"severity {f.severity}", f"confidence {f.confidence}", f"verification {f.verification}"]
    return f.risk_score


def host_score(findings: list[Finding]) -> int:
    scores = sorted((f.risk_score for f in findings), reverse=True)
    if not scores:
        return 0
    return int(min(100, round(scores[0] + 0.25 * sum(scores[1:5]))))


def _mk(rule, title, sev, conf, asset, port, cat, desc, fix, ev: list[Evidence], refs=None,
        verification="observed", retest=""):
    return Finding(rule, title, sev, conf, asset, port, cat, desc, fix, ev, refs or [], verification, retest)


def _ev(kind, data, src):
    return [Evidence(kind, str(data)[:500], src)]


# ---------------------------------------------------------------- service rules
CLEARTEXT = {"telnet": ("high", "Telnet sends credentials and data in clear text.",
                        "Disable telnet; use SSH.", ["https://attack.mitre.org/techniques/T1021/"]),
             "ftp": ("medium", "FTP sends credentials and data in clear text.",
                     "Use SFTP/FTPS and disable plain FTP.", [])}
REMOTE_ADMIN = {"rdp": "Remote Desktop", "vnc": "VNC", "winrm": "WinRM", "winrm-tls": "WinRM (TLS)",
                "smb": "SMB file sharing", "netbios-ssn": "NetBIOS session", "msrpc": "MS-RPC",
                "webmin": "Webmin", "rpcbind": "rpcbind/portmapper", "nfs": "NFS", "rsync": "rsync"}
DATABASES = {"mysql", "postgresql", "mssql", "oracle", "mongodb", "redis", "memcached", "elasticsearch",
             "couchdb", "db2", "zookeeper", "kafka", "amqp"}


def service_findings(host: str, s: Service) -> list[Finding]:
    out: list[Finding] = []
    n, p = s.name, s.port
    ev = s.evidence or _ev("connect", f"tcp/{p} open; service guess {n} ({s.method})", "portscan")
    conf = s.confidence
    if n in CLEARTEXT and not s.tls:
        sev, d, fix, refs = CLEARTEXT[n]
        out.append(_mk(f"svc.{n}.cleartext", f"Clear-text {n.upper()} service exposed", sev, conf, host, p, "service",
                       d, fix, ev, refs, retest=f"nc -v {host} {p}"))
    if n == "ftp" and s.info.get("anonymous") == "allowed":
        out.append(_mk("svc.ftp.anonymous", "Anonymous FTP login allowed", "high", "high", host, p, "service",
                       "The FTP server accepts the 'anonymous' account.", "Disable anonymous access unless it is intended.",
                       _ev("ftp", "USER anonymous -> 230 login ok", "fingerprint"), retest=f"ftp {host} {p}  (user: anonymous)"))
    if n in REMOTE_ADMIN:
        sev = "medium"  # exposed remote-admin service; raise to high when internet-facing context is added
        out.append(_mk(f"svc.{n}.exposed", f"{REMOTE_ADMIN[n]} reachable on the network", sev, conf, host, p, "exposure",
                       f"{REMOTE_ADMIN[n]} is reachable; these services are frequent targets and should not be exposed beyond management networks.",
                       "Restrict by firewall to management hosts / VPN; require strong authentication and patching.", ev,
                       verification="observed" if s.method != "port-guess" else "inferred", retest=f"nmap -Pn -p {p} {host}"))
    if n in DATABASES:
        noauth = s.info.get("auth") == "none"
        if noauth and n in ("redis", "memcached"):
            out.append(_mk(f"svc.{n}.noauth", f"{n.capitalize()} accepts unauthenticated commands", "critical", "high", host, p,
                           "service", f"{n.capitalize()} answered a command without authentication. Anyone who can reach the port can read or alter data"
                           + (" and often gain code execution." if n == "redis" else "."),
                           "Bind to localhost or a private interface, require authentication (requirepass/ACL), firewall the port.",
                           ev, ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"],
                           retest=f"redis-cli -h {host} -p {p} ping" if n == "redis" else f"printf 'version\\r\\n' | nc {host} {p}"))
        else:
            out.append(_mk(f"svc.{n}.exposed", f"Database/queue service {n} reachable over the network", "medium", conf, host, p,
                           "exposure", f"{n} is directly reachable. Data stores should only accept connections from application hosts.",
                           "Firewall the port to application servers only; enforce authentication and TLS.", ev,
                           verification="observed" if s.method != "port-guess" else "inferred", retest=f"nmap -Pn -p {p} {host}"))
    if n == "docker" or p == 2375:
        out.append(_mk("svc.docker.api", "Docker remote API port open", "high", "low" if s.method == "port-guess" else "medium", host, p,
                       "exposure", "Port 2375 is the unencrypted Docker API; if it is Docker, it grants root-equivalent control of the host.",
                       "Never expose the Docker socket over TCP without mutual TLS; firewall the port.", ev,
                       verification="inferred", retest=f"curl -s http://{host}:{p}/version"))
    out += version_findings(host, s, ev)
    return out


def version_findings(host: str, s: Service, ev: list[Evidence]) -> list[Finding]:
    out = []
    prod, ver, p = s.product.lower(), s.version, s.port
    if not ver:
        return out

    def add(rule, title, sev, desc, fix, refs, conf="medium"):
        out.append(_mk(rule, title, sev, conf, host, p, "version", desc, fix, ev, refs, verification="inferred",
                       retest="Check the vendor advisory for your exact build; banners can be patched or spoofed."))

    if prod == "vsftpd" and ver == "2.3.4":
        add("ver.vsftpd.2_3_4", "vsftpd 2.3.4 (backdoored release)", "critical",
            "vsftpd 2.3.4 downloads between 2011-06-30 and 07-03 contained a backdoor (CVE-2011-2523).",
            "Upgrade vsftpd from your distribution.", ["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"])
    if prod == "proftpd" and vtuple(ver) and vtuple(ver) <= (1, 3, 5):
        add("ver.proftpd.mod_copy", "ProFTPD <= 1.3.5 (mod_copy arbitrary file copy)", "high",
            "ProFTPD up to 1.3.5 is affected by CVE-2015-3306 when mod_copy is enabled.",
            "Upgrade ProFTPD or disable mod_copy.", ["https://nvd.nist.gov/vuln/detail/CVE-2015-3306"], "low")
    if prod == "apache" and ver in ("2.4.49", "2.4.50"):
        cve = "CVE-2021-41773" if ver == "2.4.49" else "CVE-2021-42013"
        add(f"ver.apache.{ver.replace('.', '_')}", f"Apache httpd {ver} path traversal / RCE", "critical",
            f"Apache {ver} is affected by {cve} (path traversal, remote code execution if CGI is enabled).",
            "Upgrade to the latest 2.4.x release.", [f"https://nvd.nist.gov/vuln/detail/{cve}"], "high")
    elif prod == "apache" and vcmp(ver, (2, 4)) < 0:
        add("ver.apache.eol", f"Apache httpd {ver} is end-of-life", "medium", EOL_NOTE + " Apache 2.2 and older are unsupported.",
            "Upgrade to a supported Apache 2.4.x release.", ["https://httpd.apache.org/"])
    if prod == "openssh":
        v = vtuple(ver)
        if v and v < (7, 8):
            add("ver.openssh.userenum", f"OpenSSH {ver}: username enumeration (CVE-2018-15473)", "low",
                "OpenSSH up to 7.7 reveals whether a username exists via timing/response differences.",
                "Upgrade OpenSSH.", ["https://nvd.nist.gov/vuln/detail/CVE-2018-15473"])
        if v and v < (7, 4):
            add("ver.openssh.old", f"OpenSSH {ver} is outdated", "medium",
                "This OpenSSH release is more than 8 years old and has multiple published vulnerabilities.",
                "Upgrade OpenSSH to a supported release.", ["https://www.openssh.com/security.html"])
    if prod == "exim":
        v = vtuple(ver)
        if (4, 87) <= v <= (4, 91):
            add("ver.exim.cve_2019_10149", f"Exim {ver}: remote command execution (CVE-2019-10149)", "critical",
                "Exim 4.87 to 4.91 allows remote command execution through crafted recipient addresses.",
                "Upgrade to Exim 4.92 or later.", ["https://nvd.nist.gov/vuln/detail/CVE-2019-10149"])
    if prod in ("mysql", "mariadb") and prod == "mysql" and vcmp(ver, (5, 6)) < 0:
        add("ver.mysql.eol", f"MySQL {ver} is end-of-life", "medium", EOL_NOTE, "Upgrade to a supported MySQL/MariaDB release.",
            ["https://www.mysql.com/support/eol-notice.html"])
    if prod in ("microsoft-iis",) and vcmp(ver, (8,)) < 0:
        add("ver.iis.eol", f"IIS {ver} is end-of-life", "high", EOL_NOTE, "Upgrade Windows Server / IIS.", [])
    return out


# ---------------------------------------------------------------- TLS rules
def tls_findings(host: str, c: Certificate, hostname_scan: bool) -> list[Finding]:
    out: list[Finding] = []
    p = c.port
    cev = _ev("tls-cert", f"subject={c.subject}; issuer={c.issuer}; not_after={c.not_after}; sha256={c.sha256[:16]}", "tls")
    if c.days_left < 0:
        out.append(_mk("tls.cert.expired", "TLS certificate has expired", "high", "high", host, p, "tls",
                       f"Certificate expired on {c.not_after}; clients will show security errors.",
                       "Renew and deploy a new certificate.", cev, retest=f"openssl s_client -connect {host}:{p} </dev/null | openssl x509 -noout -enddate"))
    elif c.days_left <= 14:
        out.append(_mk("tls.cert.expiring", "TLS certificate expires within 14 days", "medium", "high", host, p, "tls",
                       f"Certificate expires on {c.not_after}.", "Renew soon; automate renewal.", cev))
    elif c.days_left <= 30:
        out.append(_mk("tls.cert.expiring_soon", "TLS certificate expires within 30 days", "low", "high", host, p, "tls",
                       f"Certificate expires on {c.not_after}.", "Plan renewal; automate it.", cev))
    if c.self_signed:
        out.append(_mk("tls.cert.self_signed", "Self-signed certificate", "medium", "high", host, p, "tls",
                       "The certificate is signed by itself, so clients cannot verify the server identity.",
                       "Use a certificate from a trusted CA (or your internal CA distributed to clients).", cev))
    elif not c.chain_valid and c.chain_error and "hostname" not in c.chain_error.lower():
        out.append(_mk("tls.cert.untrusted", "Certificate chain is not trusted", "medium", "medium", host, p, "tls",
                       f"Validation against the system trust store failed: {c.chain_error}",
                       "Serve the full chain from a public CA; check intermediates.", cev))
    if c.hostname_match is False and hostname_scan:
        out.append(_mk("tls.cert.hostname_mismatch", "Certificate does not match the host name", "medium", "high", host, p, "tls",
                       f"The names in the certificate ({', '.join(c.sans) or c.subject}) do not cover the name scanned.",
                       "Issue a certificate that includes this host name.", cev))
    if c.key_type == "RSA" and c.key_bits < 2048:
        out.append(_mk("tls.key.weak", f"Weak RSA key ({c.key_bits} bits)", "high", "high", host, p, "tls",
                       "RSA keys below 2048 bits can be factored.", "Re-issue with RSA 2048+ or ECDSA P-256.", cev))
    if c.sig_algorithm.lower() in ("md5", "sha1"):
        out.append(_mk("tls.sig.weak", f"Weak certificate signature ({c.sig_algorithm})", "medium", "high", host, p, "tls",
                       "The certificate is signed with a broken or deprecated hash.", "Re-issue with SHA-256 or stronger.", cev))
    for v in ("TLSv1.0", "TLSv1.1"):
        if c.protocols.get(v) == "supported":
            out.append(_mk(f"tls.proto.{v.lower().replace('.', '_')}", f"Deprecated {v} accepted", "medium", "high", host, p, "tls",
                           f"The server completes a {v} handshake. TLS 1.0/1.1 were deprecated by RFC 8996.",
                           "Allow TLS 1.2 and 1.3 only.", _ev("tls-handshake", f"{v} handshake succeeded", "tls"),
                           ["https://www.rfc-editor.org/rfc/rfc8996"], retest=f"openssl s_client -connect {host}:{p} -{v.lower().replace('tlsv', 'tls').replace('.', '_')}"))
    if c.protocols.get("TLSv1.2") == "supported" and c.protocols.get("TLSv1.3") == "not-supported":
        out.append(_mk("tls.proto.no_tls13", "TLS 1.3 not supported", "info", "high", host, p, "tls",
                       "The server supports TLS 1.2 but not 1.3.", "Enable TLS 1.3.", _ev("tls-handshake", "TLSv1.3 rejected", "tls")))
    return out


# ---------------------------------------------------------------- HTTP rules
def http_findings(host: str, h: dict[str, Any], https_open: bool) -> list[Finding]:
    out: list[Finding] = []
    if h.get("error") or "status" not in h:
        return out
    p, hd, tls = h["port"], h["headers"], h["scheme"] == "https"
    url = h["url"]
    hev = lambda extra="": [Evidence("http-headers", f"GET {url} -> {h['status']}; " + (extra or "; ".join(
        f"{k}: {v[:60]}" for k, v in list(hd.items())[:6])), "http")]
    curl = f"curl -skI {url}"

    if tls:
        hs = h.get("hsts", {})
        if not hs.get("present"):
            out.append(_mk("http.hsts.missing", "HSTS header missing", "medium", "high", host, p, "http",
                           "Without Strict-Transport-Security browsers can be downgraded to HTTP by a network attacker.",
                           "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", hev(),
                           ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"], retest=curl))
        elif hs.get("max_age", 0) < 15552000:
            out.append(_mk("http.hsts.weak", "HSTS max-age is too short", "low", "high", host, p, "http",
                           f"max-age={hs.get('max_age')} is below 180 days.", "Use max-age of at least 31536000.", hev(hs.get("raw", "")), retest=curl))
    else:
        if not h.get("redirects_to_https"):
            sev, desc = ("medium", "This HTTP service does not redirect to HTTPS although HTTPS is available on the host.") \
                if https_open else ("low", "The service is only available over clear-text HTTP.")
            out.append(_mk("http.no_https_redirect", "HTTP does not redirect to HTTPS", sev, "high", host, p, "http", desc,
                           "Redirect all HTTP traffic to HTTPS (301) and enable HSTS.", hev(), retest=curl))
    if "content-security-policy" not in hd:
        out.append(_mk("http.csp.missing", "Content-Security-Policy missing", "low", "high", host, p, "http",
                       "No CSP is set, which removes a major defence against XSS.", "Define a restrictive Content-Security-Policy.",
                       hev(), ["https://developer.mozilla.org/docs/Web/HTTP/CSP"], retest=curl))
    else:
        csp = hd["content-security-policy"]
        if re.search(r"'unsafe-inline'|'unsafe-eval'", csp):
            out.append(_mk("http.csp.unsafe", "CSP allows unsafe-inline/unsafe-eval", "low", "high", host, p, "http",
                           "These directives largely cancel CSP's XSS protection.", "Use nonces or hashes.", hev(csp[:200]), retest=curl))
    if "x-content-type-options" not in hd or "nosniff" not in hd.get("x-content-type-options", "").lower():
        out.append(_mk("http.xcto.missing", "X-Content-Type-Options: nosniff missing", "low", "high", host, p, "http",
                       "Browsers may MIME-sniff responses.", "Send X-Content-Type-Options: nosniff.", hev(), retest=curl))
    if "x-frame-options" not in hd and "frame-ancestors" not in hd.get("content-security-policy", ""):
        out.append(_mk("http.clickjacking", "No clickjacking protection", "low", "high", host, p, "http",
                       "Neither X-Frame-Options nor CSP frame-ancestors is set.", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                       hev(), retest=curl))
    if "referrer-policy" not in hd:
        out.append(_mk("http.referrer.missing", "Referrer-Policy missing", "info", "high", host, p, "http",
                       "Full URLs may leak in the Referer header.", "Send Referrer-Policy: strict-origin-when-cross-origin.", hev(), retest=curl))
    for ck in h.get("cookies", []):
        sess = ck["session_like"]
        if tls and not ck["secure"]:
            out.append(_mk("http.cookie.secure", f"Cookie '{ck['name']}' lacks the Secure flag", "medium" if sess else "low", "high", host, p, "http",
                           "The cookie can be sent over unencrypted HTTP.", "Add the Secure attribute.",
                           _ev("http-headers", f"Set-Cookie: {ck['name']}=<redacted>; secure={ck['secure']} httponly={ck['httponly']} samesite={ck['samesite'] or '-'}", "http"),
                           retest=curl))
        if not ck["httponly"]:
            out.append(_mk("http.cookie.httponly", f"Cookie '{ck['name']}' lacks HttpOnly", "medium" if sess else "low", "high", host, p, "http",
                           "JavaScript can read the cookie, so XSS could steal it.", "Add the HttpOnly attribute.",
                           _ev("http-headers", f"Set-Cookie: {ck['name']}=<redacted>; httponly=False", "http"), retest=curl))
        if not ck["samesite"]:
            out.append(_mk("http.cookie.samesite", f"Cookie '{ck['name']}' lacks SameSite", "low", "high", host, p, "http",
                           "Without SameSite the cookie is sent on cross-site requests (CSRF risk).", "Add SameSite=Lax or Strict.",
                           _ev("http-headers", f"Set-Cookie: {ck['name']}=<redacted>; samesite=-", "http"), retest=curl))
    srv = h.get("server", "")
    if re.search(r"/\d", srv):
        out.append(_mk("http.server.version", "Web server discloses its version", "info", "high", host, p, "http",
                       f"Server header reveals '{srv}', helping attackers pick exploits.", "Hide version tokens (ServerTokens Prod / server_tokens off).",
                       hev(f"Server: {srv}"), retest=curl))
    pb = h.get("powered_by", "")
    if pb:
        out.append(_mk("http.powered_by", "X-Powered-By discloses technology", "info", "high", host, p, "http",
                       f"X-Powered-By: {pb}", "Remove the X-Powered-By header.", hev(f"X-Powered-By: {pb}"), retest=curl))
        m = re.match(r"PHP/(\d+)\.(\d+)", pb)
        if m and (int(m.group(1)), int(m.group(2))) < (8, 0):
            out.append(_mk("ver.php.eol", f"PHP {m.group(1)}.{m.group(2)} is end-of-life", "medium", "medium", host, p, "version",
                           EOL_NOTE, "Upgrade to a supported PHP version.", hev(f"X-Powered-By: {pb}"),
                           ["https://www.php.net/supported-versions.php"], verification="inferred"))
    if h.get("trace_enabled"):
        out.append(_mk("http.trace.enabled", "HTTP TRACE method enabled", "medium", "high", host, p, "http",
                       "The server echoes TRACE requests (cross-site tracing risk).", "Disable TRACE (TraceEnable off).",
                       _ev("http-headers", "TRACE / echoed marker header X-Nexus-Trace", "http"), retest=f"curl -sk -X TRACE {url} -H 'X-Test: 1'"))
    cors = h.get("cors") or {}
    acao, acac = cors.get("acao", ""), cors.get("acac", "").lower()
    if acao == "https://nexus-recon.invalid":
        sev = "high" if acac == "true" else "low"
        out.append(_mk("http.cors.reflect", "CORS reflects arbitrary Origin" + (" with credentials" if acac == "true" else ""),
                       sev, "high", host, p, "http", "The server echoes any Origin in Access-Control-Allow-Origin."
                       + (" Combined with credentials, any website can read authenticated responses." if acac == "true" else ""),
                       "Validate Origin against an allow-list.", _ev("http-headers", f"Origin: https://nexus-recon.invalid -> ACAO {acao}; ACAC {acac}", "http"),
                       retest=f"curl -skI {url} -H 'Origin: https://example.invalid'"))
    elif acao == "*":
        out.append(_mk("http.cors.wildcard", "CORS allows any origin (*)", "info", "high", host, p, "http",
                       "Any website may read unauthenticated responses. Fine for public APIs.", "Restrict if the data is not public.",
                       _ev("http-headers", "ACAO: *", "http"), retest=curl))
    for e in h.get("exposures", []):
        crit = e["path"] in ("/.git/HEAD", "/.env")
        out.append(_mk("http.exposed" + e["path"].replace("/", "_").replace(".", "_"), f"{e['label']} exposed at {e['path']}",
                       "critical" if crit else "high", "high", host, p, "exposure",
                       f"{e['path']} is publicly readable and its content was verified.", "Remove it from the web root or block it in server config.",
                       _ev("http-body", f"GET {e['path']} -> 200; {e['evidence']}", "http"), retest=f"curl -sk {url.rstrip('/')}{e['path']} | head -3"))
    return out


def assess_host(host: Host, hostname_scan: bool = False) -> list[Finding]:
    https_open = any(s.tls or s.name == "https" for s in host.services)
    fs: list[Finding] = []
    for s in host.services:
        fs += service_findings(host.address, s)
    for c in host.certificates:
        fs += tls_findings(host.address, c, hostname_scan)
    for h in host.http:
        fs += http_findings(host.address, h, https_open)
        if (h.get("server", "") or "").lower().startswith("docker"):
            fs.append(_mk("svc.docker.api.confirmed", "Docker API confirmed (Server: Docker)", "critical", "high", host.address,
                          h["port"], "exposure", "The HTTP service identifies itself as Docker; the API gives root-equivalent control.",
                          "Remove public exposure; require mutual TLS.", _ev("http-headers", f"Server: {h['server']}", "http")))
    for f in fs:
        score_finding(f)
    # stable order: severity desc, rule, port
    fs.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.port or 0))
    seen, uniq = set(), []
    for f in fs:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        uniq.append(f)
    return uniq
