"""Shared analysis helpers: turn raw tool output into findings that carry an honest confidence, and keep what was
filtered out visible. Nothing here invents data. A finding that is downgraded or dropped always gets a written reason
(`Finding.reasons` for downgrades, the module's `suppressed` list for drops), so a reviewer can disagree with it.

Confidence ladder used everywhere:
  high    the tool directly measured it (a header was absent in a 200 HTML response, a log line says "Accepted ...")
  medium  strong evidence but one step of inference (a version banner on a build with no distro suffix)
  low     plausible but easily wrong (a banner on a distro build that usually backports fixes, a bare port guess)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..models import SEVERITIES, Finding

CONF_LEVELS = ("low", "medium", "high")


def lower_conf(f: Finding, to: str, reason: str) -> None:
    """Only ever lowers confidence; records why."""
    if CONF_LEVELS.index(to) < CONF_LEVELS.index(f.confidence):
        f.confidence = to
    f.reasons.append(reason)


def cap_severity(f: Finding, cap: str, reason: str) -> None:
    if SEVERITIES.index(f.severity) > SEVERITIES.index(cap):
        f.reasons.append(f"severity capped from {f.severity} to {cap}: {reason}")
        f.severity = cap


@dataclass
class Suppressions:
    """What was filtered out and why. Serialised into the run result and shown in every report format."""
    items: list[dict[str, Any]] = field(default_factory=list)

    def drop(self, f: Finding, kind: str, reason: str) -> None:
        self.items.append({"kind": kind, "rule_id": f.rule_id, "title": f.title, "asset": f.asset, "port": f.port,
                           "severity": f.severity, "reason": reason})

    def note(self, kind: str, rule_id: str, title: str, asset: str, reason: str, severity: str = "info") -> None:
        self.items.append({"kind": kind, "rule_id": rule_id, "title": title, "asset": asset, "port": None,
                           "severity": severity, "reason": reason})


# ---------------------------------------------------------------- distro builds and version banners
_DISTRO = [
    (re.compile(r"ubuntu", re.I), "Ubuntu"),
    (re.compile(r"\bdeb(?:ian)?\d*u?\d*\b|\+deb\d+u\d+|debian", re.I), "Debian"),
    (re.compile(r"\.el\d+|el\d+_\d+|red ?hat|centos|rocky|alma|fedora|\.fc\d+", re.I), "Red Hat family"),
    (re.compile(r"\balpine\b", re.I), "Alpine"),
    (re.compile(r"\bsuse\b|\.lp\d+\.", re.I), "SUSE"),
    (re.compile(r"freebsd|openbsd|netbsd", re.I), "BSD"),
]


def detect_distro_build(*texts: str) -> str:
    """Returns the distro name when banner/version/extra-info show a distribution package build, else ''.
    Distribution builds backport security fixes without changing the upstream version number, so a bare
    version comparison over-reports on them."""
    blob = " ".join(t for t in texts if t)
    for rx, name in _DISTRO:
        if rx.search(blob):
            return name
    return ""


def refine_version_findings(findings: list[Finding], product: str, version: str, extrainfo: str, banner: str,
                            sup: Suppressions) -> list[Finding]:
    """Version-based findings (category 'version') come from banners. Rules:
      - distribution build -> confidence low, severity capped at medium, reason says why (backports);
      - confirmed-by-signature rules (exact backdoored releases) are left alone;
    Everything else is untouched."""
    distro = detect_distro_build(version, extrainfo, banner, product)
    for f in findings:
        if f.category != "version":
            continue
        if f.rule_id.startswith("ver.vsftpd.2_3_4"):
            continue
        f.verification = "inferred"
        if distro:
            lower_conf(f, "low", f"{distro} package build detected ('{(version + ' ' + extrainfo).strip()[:60]}'): the distribution backports "
                                 "security fixes without changing the upstream version, so this banner match may already be patched")
            cap_severity(f, "medium", f"{distro} build, backports likely")
        else:
            lower_conf(f, "medium", "matched on the version banner only; no probe confirmed the vulnerable code path")
    return findings


# ---------------------------------------------------------------- nmap service confidence
def service_confidence(p: dict) -> tuple[str, str]:
    """nmap reports `conf` (1-10) and `method` (probed|table). A 'table' result is a port-number guess."""
    method, conf = p.get("method", ""), int(p.get("conf") or 0)
    if p.get("service") == "tcpwrapped":
        return "low", "tcpwrapped: the connection was accepted then closed, so the real service is unknown"
    if method == "table":
        return "low", "service name comes from nmap's port table (a guess by port number), not from a response"
    if conf >= 8:
        return "high", f"nmap matched the service by probe response (conf {conf}/10)"
    if conf >= 5:
        return "medium", f"nmap matched the service by probe response (conf {conf}/10)"
    return "low", f"nmap match confidence is only {conf}/10"


# ---------------------------------------------------------------- HTTP context filtering
_NON_DOCUMENT = re.compile(r"json|xml|javascript|css|image/|font/|octet-stream|text/plain|event-stream", re.I)
DOCUMENT_RULES = {"http.csp.missing", "http.clickjacking", "http.referrer.missing", "http.xcto.missing"}


def refine_http_findings(findings: list[Finding], rec: dict, sup: Suppressions) -> list[Finding]:
    """Header findings only mean something on the response that carries the document. Drop them where they would be noise,
    and lower confidence where the response was an error page."""
    status = int(rec.get("status", 0))
    ctype = (rec.get("headers", {}).get("content-type") or "").lower()
    kept: list[Finding] = []
    for f in findings:
        if f.rule_id in DOCUMENT_RULES:
            if 300 <= status < 400:
                sup.drop(f, "false_positive", f"HTTP {status} redirect: the headers that matter are on the final document, not on the redirect")
                continue
            if ctype and _NON_DOCUMENT.search(ctype) and f.rule_id != "http.xcto.missing":
                sup.drop(f, "false_positive", f"response is {ctype.split(';')[0]}, not an HTML document: this header only matters for pages a browser renders")
                continue
            if status >= 400:
                lower_conf(f, "medium", f"measured on an HTTP {status} response; the application's normal pages may send different headers")
        if f.rule_id == "http.hsts.missing" and 300 <= status < 400 and rec.get("scheme") == "https":
            lower_conf(f, "medium", "measured on a redirect response")
        kept.append(f)
    return kept


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks:
            out.setdefault(toks[0].lower(), toks[1:])
    return out


def csp_weaknesses(value: str) -> list[tuple[str, str, str]]:
    """-> [(rule_suffix, severity, description)] from a real parse of the policy, not a substring match."""
    d = parse_csp(value)
    res: list[tuple[str, str, str]] = []
    script = d.get("script-src") or d.get("default-src")
    if script is not None:
        toks = [t.lower() for t in script]
        strict = any(t.startswith("'nonce-") or t.startswith("'sha") for t in toks) or "'strict-dynamic'" in toks
        if "'unsafe-inline'" in toks and not strict:       # with a nonce/hash/strict-dynamic, modern browsers ignore unsafe-inline
            res.append(("unsafe_inline", "low", "script-src allows 'unsafe-inline' and has no nonce/hash to override it"))
        if "'unsafe-eval'" in toks:
            res.append(("unsafe_eval", "low", "script-src allows 'unsafe-eval'"))
        if "*" in toks or (any(t in ("http:", "https:", "data:") for t in toks) and not strict):
            res.append(("wildcard", "low", "script-src allows scripts from any host or from data:/http: sources"))
    else:
        res.append(("no_script_src", "low", "no script-src or default-src: scripts are unrestricted"))
    if "object-src" not in d and "default-src" not in d:
        res.append(("no_object_src", "info", "object-src is not restricted (plugins)"))
    if "base-uri" not in d:
        res.append(("no_base_uri", "info", "base-uri is not set: an injected <base> tag can redirect relative script URLs"))
    return res


def hsts_notes(hs: dict) -> list[str]:
    raw = (hs.get("raw") or "").lower()
    notes = []
    if hs.get("present") and "includesubdomains" not in raw:
        notes.append("HSTS without includeSubDomains: sibling subdomains can still be downgraded")
    return notes


# ================================================================= pass 2 helpers
# ---------------------------------------------------------------- HTTP (shared by http_headers, web_assessment, vuln_assessment)
def deep_http(raw: list[Finding], rec: dict, name: str, port: int, sup: Suppressions) -> list[Finding]:
    """Replace substring CSP matching with a directive parse, add the HSTS-subdomain note, then apply response-context filtering."""
    from .plugin import finding
    fs = [f for f in raw if f.rule_id != "http.csp.unsafe"]
    csp = rec.get("headers", {}).get("content-security-policy", "")
    url = rec.get("url", "")
    if csp:
        weak = csp_weaknesses(csp)
        for suffix, sev, why in weak:
            fs.append(finding(f"http.csp.{suffix}", "CSP weakness: " + why.split(":")[0], sev, name,
                              f"The Content-Security-Policy was parsed directive by directive: {why}.", "Tighten the policy; use nonces or hashes instead of unsafe-inline.",
                              "http", port=port, conf="high", evidence=[("http-headers", "Content-Security-Policy: " + csp[:300])], source="http", retest=f"curl -skI {url}"))
        old = next((f for f in raw if f.rule_id == "http.csp.unsafe"), None)
        if old and not any(w[0] in ("unsafe_inline", "unsafe_eval") for w in weak):
            sup.drop(old, "false_positive", "'unsafe-inline' is present but a nonce/hash/'strict-dynamic' is also set; modern browsers ignore unsafe-inline then")
    for note in hsts_notes(rec.get("hsts", {})):
        fs.append(finding("http.hsts.subdomains", "HSTS does not cover subdomains", "info", name, note + ".",
                          "Add includeSubDomains once every subdomain serves HTTPS.", "http", port=port,
                          evidence=[("http-headers", rec.get("hsts", {}).get("raw", ""))], source="http", retest=f"curl -skI {url}"))
    return refine_http_findings(fs, rec, sup)


# ---------------------------------------------------------------- TLS
def _parse_ts(s: str):
    from datetime import datetime
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%b %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


WEAK_CIPHER = re.compile(r"RC4|3DES|DES-CBC|_DES_|NULL|EXPORT|anon|MD5|RC2|IDEA", re.I)


def refine_tls(findings: list[Finding], cert, host: str, sup: Suppressions) -> list[Finding]:
    """Adds checks the engine lacks (negotiated cipher, SAN, validity period) and removes contradictions."""
    from .plugin import finding
    p = cert.port
    ev = [("tls-cert", f"subject={cert.subject}; issuer={cert.issuer}; not_before={cert.not_before}; not_after={cert.not_after}; sans={', '.join(cert.sans[:6]) or '(none)'}")]
    out = list(findings)
    if cert.negotiated_cipher and WEAK_CIPHER.search(cert.negotiated_cipher):
        out.append(finding("tls.cipher.weak", f"Weak cipher negotiated: {cert.negotiated_cipher}", "high", host,
                           "The handshake settled on a cipher that is broken or too weak (RC4, 3DES, NULL, EXPORT, anonymous).", "Remove weak ciphers from the server configuration.",
                           "tls", port=p, conf="high", evidence=[("tls-handshake", f"{cert.negotiated_protocol} {cert.negotiated_cipher}")], source="tls"))
    if not cert.sans:
        out.append(finding("tls.cert.no_san", "Certificate has no Subject Alternative Name", "medium", host,
                           "Modern clients ignore the Common Name and need a SAN, so name checks can fail even though the CN looks right.",
                           "Re-issue the certificate with the host names in subjectAltName.", "tls", port=p, conf="high", evidence=ev, source="tls"))
    nb, na = _parse_ts(cert.not_before), _parse_ts(cert.not_after)
    if nb and na and cert.chain_valid and not cert.self_signed:
        days = (na - nb).days
        if days > 398:
            out.append(finding("tls.cert.long_validity", f"Publicly trusted certificate valid for {days} days", "low", host,
                               "Browsers reject publicly trusted certificates valid for more than 398 days; this one is accepted here only because the local trust store allows it.",
                               "Use certificates of 90 days or less with automated renewal.", "tls", port=p, conf="medium", evidence=ev, source="tls"))
    if cert.self_signed:
        for f in out:
            if f.rule_id == "tls.cert.untrusted":
                sup.drop(f, "duplicate", "self-signed certificate: already reported as tls.cert.self_signed, the untrusted-chain finding adds nothing")
        out = [f for f in out if f.rule_id != "tls.cert.untrusted"]
    untest = [v for v, s in cert.protocols.items() if s == "untestable"]
    if untest:
        for f in out:
            if f.rule_id.startswith("tls.proto."):
                continue
        sup.note("coverage", "tls.proto", "protocol test coverage", host, f"{', '.join(untest)} could not be tested from this client, so their absence in the results is not a pass", "info")
    return out


# ---------------------------------------------------------------- hashes
ALGO_BY_LEN = {32: ("md5",), 40: ("sha1",), 56: ("sha224",), 64: ("sha256",), 96: ("sha384",), 128: ("sha512",)}
_HEX = re.compile(r"^[0-9a-fA-F]+$")


def parse_expected(value: str) -> tuple[str, str]:
    """'sha256:ab..' or bare hex (also tolerates a trailing '  filename' from sha256sum) -> (algo or '', lowercase hex). '' hex when invalid."""
    v = (value or "").strip().split()[0] if (value or "").strip() else ""
    algo = ""
    if ":" in v:
        algo, _, v = v.partition(":")
        algo = algo.lower().replace("-", "")
    v = v.lower()
    return (algo, v) if _HEX.match(v or "x") else (algo, "")


def parse_checksum_file(text: str) -> dict[str, str]:
    """sha256sum/md5sum format: '<hex>  name' or '<hex> *name' (BSD 'SHA256 (name) = hex' also accepted)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^([0-9a-fA-F]{32,128})\s+\*?(.+)$", line) or None
        if m:
            out[m.group(2).strip()] = m.group(1).lower()
            continue
        m = re.match(r"^(?:MD5|SHA\d*|SHA-\d+)\s*\((.+)\)\s*=\s*([0-9a-fA-F]{32,128})$", line, re.I)
        if m:
            out[m.group(1)] = m.group(2).lower()
    return out


# ---------------------------------------------------------------- password policy
def to_int(v, name: str, problems: list[str]) -> int | None:
    if v is None or v == "":
        return None
    try:
        if isinstance(v, bool):
            raise ValueError
        return int(str(v).strip())
    except ValueError:
        problems.append(f"{name} = {v!r} is not a number, so the checks that need it were skipped (not guessed)")
        return None


# ---------------------------------------------------------------- malware indicators
CONTAINER_MAGIC = [(b"PK\x03\x04", "ZIP"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!", "RAR"),
                   (b"\x89PNG", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"%PDF", "PDF"), (b"OggS", "Ogg"), (b"\x1aE\xdf\xa3", "Matroska/WebM"),
                   (b"ID3", "MP3"), (b"RIFF", "RIFF media"), (b"\x00\x00\x00\x18ftyp", "MP4"), (b"\x00\x00\x00\x20ftyp", "MP4"), (b"wOFF", "WOFF font"), (b"wOF2", "WOFF2 font")]
PACKER_SECTIONS = {"upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".themida": "Themida", ".vmp0": "VMProtect",
                   ".vmp1": "VMProtect", ".petite": "Petite", ".mpress1": "MPRESS", ".nsp0": "NsPack", "pec1": "PECompact"}


def known_container(data: bytes) -> str:
    for m, n in CONTAINER_MAGIC:
        if data.startswith(m):
            return n
    return ""
