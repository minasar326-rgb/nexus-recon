"""HTTP security analysis (httpx, async). Redirects are followed manually so every hop is
re-checked against the scope (SSRF guard): a redirect to an out-of-scope host is NOT followed."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ..scope import Scope

UA = "NEXUS-Recon/0.1 (+authorized-security-assessment)"
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
MAX_BODY = 65536

# (path, regex proving the content is really what we claim, label). Content-verified => few false positives.
EXPOSURES = [
    ("/.git/HEAD", re.compile(r"^ref: refs/", re.MULTILINE), "Git repository metadata"),
    ("/.env", re.compile(r"^[A-Z][A-Z0-9_]{2,}=.+", re.MULTILINE), "Environment file with secrets"),
    ("/server-status", re.compile(r"Apache Server Status", re.IGNORECASE), "Apache server-status page"),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.IGNORECASE), "phpinfo() page"),
    ("/.DS_Store", re.compile(r"^\x00\x00\x00\x01Bud1"), "macOS .DS_Store file"),
    ("/actuator/env", re.compile(r'"propertySources"|"activeProfiles"'), "Spring Boot actuator env"),
]


def parse_cookie(raw: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw.split(";")]
    name, _, _ = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "secure": "secure" in attrs, "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite", "").lower(), "path": attrs.get("path", ""),
            "session_like": bool(re.search(r"sess|sid|auth|token|jwt|login", name, re.IGNORECASE))}


def parse_hsts(v: str) -> dict[str, Any]:
    m = re.search(r"max-age=(\d+)", v, re.IGNORECASE)
    return {"present": True, "max_age": int(m.group(1)) if m else 0,
            "include_subdomains": "includesubdomains" in v.lower(), "preload": "preload" in v.lower(),
            "raw": v[:200]}


def _client(timeout: float, sni_host: str | None) -> httpx.AsyncClient:
    # verify=False is deliberate: a scanner must reach services with self-signed/expired
    # certificates to analyze them; the TLS engine validates certificates separately.
    return httpx.AsyncClient(verify=False, timeout=timeout, follow_redirects=False,  # nosec B501
                             headers={"User-Agent": UA, "Accept": "*/*"},
                             limits=httpx.Limits(max_connections=4))


async def _get(client, url, scope: Scope | None, host_header: str | None, method="GET",
               headers=None, max_hops=5):
    hdrs = dict(headers or {})
    if host_header:
        hdrs["Host"] = host_header
    chain: list[str] = []
    cur = url
    for _ in range(max_hops + 1):
        r = await client.request(method, cur, headers=hdrs)
        if r.is_redirect and "location" in r.headers:
            nxt = urljoin(cur, r.headers["location"])
            chain.append(f"{r.status_code} {cur} -> {nxt}")
            host = urlsplit(nxt).hostname or ""
            if scope is not None and not scope.allows(host):
                chain.append(f"STOP: redirect target {host} is out of scope (not followed)")
                return r, chain, nxt
            if urlsplit(nxt).hostname != urlsplit(cur).hostname:
                hdrs.pop("Host", None)
            cur = nxt
            continue
        return r, chain, None
    return r, chain, None


async def analyze_http(host: str, port: int, tls: bool, scope: Scope | None = None,
                       sni: str | None = None, timeout: float = 6.0, active: bool = False,
                       ) -> dict[str, Any]:
    scheme = "https" if tls else "http"
    netloc = f"[{host}]" if ":" in host else host
    base = f"{scheme}://{netloc}:{port}"
    rec: dict[str, Any] = {"url": base + "/", "scheme": scheme, "port": port, "error": ""}
    async with _client(timeout, sni) as c:
        try:
            r, chain, blocked = await _get(c, base + "/", scope, sni)
        except (httpx.HTTPError, OSError) as e:
            rec["error"] = f"{type(e).__name__}: {e}"[:200]
            return rec
        h = {k.lower(): v for k, v in r.headers.items()}
        body = r.text[:MAX_BODY] if r.content else ""
        tm = TITLE_RE.search(body)
        rec.update({
            "status": r.status_code, "redirect_chain": chain, "redirect_blocked": blocked or "",
            "http_version": r.http_version,
            "headers": {k: h[k][:300] for k in sorted(h) if k in {
                "server", "x-powered-by", "strict-transport-security", "content-security-policy",
                "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy",
                "access-control-allow-origin", "access-control-allow-credentials", "location",
                "content-type", "x-aspnet-version", "x-generator", "cache-control",
                "cross-origin-opener-policy", "cross-origin-resource-policy", "x-xss-protection"}},
            "title": re.sub(r"\s+", " ", tm.group(1)).strip()[:120] if tm else "",
            "server": h.get("server", ""), "powered_by": h.get("x-powered-by", ""),
            "cookies": [parse_cookie(v) for v in r.headers.get_list("set-cookie")],
            "hsts": parse_hsts(h["strict-transport-security"]) if "strict-transport-security" in h else {"present": False},
            "body_bytes": len(r.content or b""),
        })
        # plain HTTP: does it upgrade to HTTPS?
        if scheme == "http":
            loc = h.get("location", "")
            rec["redirects_to_https"] = bool(r.is_redirect and loc.lower().startswith("https://")) or \
                any("-> https://" in x for x in chain)
        # CORS reflection probe (safe: one GET with a foreign Origin)
        try:
            cr, _, _ = await _get(c, base + "/", scope, sni, headers={"Origin": "https://nexus-recon.invalid"}, max_hops=0)
            rec["cors"] = {"acao": cr.headers.get("access-control-allow-origin", ""),
                           "acac": cr.headers.get("access-control-allow-credentials", "")}
        except (httpx.HTTPError, OSError):
            rec["cors"] = {}
        # Methods
        try:
            orr, _, _ = await _get(c, base + "/", scope, sni, method="OPTIONS", max_hops=0)
            rec["allow"] = orr.headers.get("allow", "")
            tr, _, _ = await _get(c, base + "/", scope, sni, method="TRACE",
                                  headers={"X-Nexus-Trace": "nexus-probe-7f3a"}, max_hops=0)
            rec["trace_enabled"] = tr.status_code == 200 and "nexus-probe-7f3a" in (tr.text or "")
        except (httpx.HTTPError, OSError):
            rec.setdefault("allow", "")
            rec["trace_enabled"] = False
        # Content-verified exposure checks (opt-in, read-only GETs)
        rec["exposures"] = []
        if active:
            for path, rx, label in EXPOSURES:
                try:
                    er, _, _ = await _get(c, base + path, scope, sni, max_hops=0)
                except (httpx.HTTPError, OSError):
                    continue
                if er.status_code == 200:
                    txt = er.text[:4096] if er.content else ""
                    if rx.search(txt):
                        rec["exposures"].append({"path": path, "label": label, "status": 200,
                                                 "evidence": re.sub(r"[A-Za-z0-9+/=_\-]{16,}", "<redacted>", txt[:120])})
    return rec
