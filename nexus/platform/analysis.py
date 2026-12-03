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
