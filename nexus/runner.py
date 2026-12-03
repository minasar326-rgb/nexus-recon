"""Scan orchestrator: discovery -> ports -> fingerprint -> TLS -> HTTP -> DNS -> risk -> correlation.

Every target is checked against the scope before ANY packet is sent and again for each
resolved address. Result ordering is deterministic, so identical targets give identical digests.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass

from . import __version__
from .engines import correlate, discovery, fingerprint, portscan, risk
from .engines import dns as dnseng
from .engines import http as httpeng
from .engines import tls as tlseng
from .engines.net import RateLimiter
from .models import SEVERITY_RANK, DomainResult, Host, ScanResult, now_iso
from .ports import HTTP_PORTS, TLS_PORTS, parse_ports
from .scope import Scope, ScopeError, parse_rule, resolved_allowed

Progress = Callable[[dict], None]


@dataclass
class ScanPolicy:
    name: str = "standard"
    ports: str = "top"
    timeout: float = 1.5
    retries: int = 1
    port_concurrency: int = 300
    host_concurrency: int = 16
    rate: float = 0.0            # probes per second per scan, 0 = unlimited
    discovery: bool = True
    fingerprint: bool = True
    tls: bool = True
    http: bool = True
    dns: bool = True
    active: bool = False         # active (read-only, content-verified) checks: exposures, AXFR, anonymous FTP
    dns_server: str = ""

    @classmethod
    def profile(cls, name: str) -> "ScanPolicy":
        if name == "quick":
            return cls(name="quick", ports="quick", timeout=1.0, retries=0)
        if name == "standard":
            return cls()
        if name == "full":
            return cls(name="full", ports="all", timeout=1.5, retries=1, active=False)
        if name == "stealth":
            return cls(name="stealth", ports="top", timeout=2.5, retries=1, port_concurrency=20, host_concurrency=2, rate=20)
        raise ValueError(f"unknown policy {name!r} (quick|standard|full|stealth)")


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


async def _resolve_host(name: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))


def expand_targets(targets: list[str], scope: Scope, limit: int = 65536) -> "tuple[list[str], dict[str,str], list[str]]":
    """-> (addresses/hostnames to resolve, notes). Raises ScopeError on out-of-scope literals."""
    out: list[str] = []
    notes: list[str] = []
    for t in targets:
        r = parse_rule(t)
        if r.kind in ("host",):
            scope.require(r.host)
            out.append(r.host)
        else:
            n = 0
            for a in scope.expand(t, limit):
                out.append(a)
                n += 1
            if n == 0:
                raise ScopeError(f"target {t} has no in-scope addresses")
            if n < r.size() - (2 if r.kind == "net" and r.size() > 2 else 0):
                notes.append(f"{t}: {r.size() - n} address(es) skipped by scope rules")
    seen, uniq = set(), []
    for a in out:
        if a not in seen:
            seen.add(a)
            uniq.append(a)
    return uniq, notes


async def scan_host(address: str, display: str | None, disc: dict, policy: ScanPolicy, scope: Scope,
                    ports: list[int], limiter: RateLimiter, emit: Progress) -> Host:
    h = Host(address=address, hostnames=sorted(set(disc.get("hostnames", []) + ([display] if display else []))),
             alive=disc["alive"], discovery_reason=disc["reason"], mac=disc.get("mac", ""), vendor=disc.get("vendor", ""))
    if not h.alive:
        emit({"event": "host", "address": address, "alive": False})
        return h
    emit({"event": "host", "address": address, "alive": True})
    sni = display if display and not _is_ip(display) else None
    res = await portscan.scan_ports(address, ports, policy.timeout, policy.retries, policy.port_concurrency, limiter,
                                    progress=lambda n: emit({"event": "ports", "address": address, "n": n}))
    h.ports = res
    openp = [p.port for p in res if p.state == "open"]
    if policy.fingerprint and openp:
        h.services = await fingerprint.fingerprint_many(address, openp, max(policy.timeout, 2.0), active=policy.active, sni=sni)
    else:
        from .models import Service
        from .ports import service_name
        h.services = [Service(p, "tcp", service_name(p)) for p in openp]
    tls_ports = [s.port for s in h.services if policy.tls and (s.tls or s.port in TLS_PORTS)]
    for s in h.services:
        if s.port in tls_ports:
            s.tls = True
    if tls_ports:
        certs = await asyncio.gather(*(tlseng.analyze_tls(address, p, sni, timeout=max(policy.timeout, 3.0)) for p in tls_ports))
        h.certificates = [c for c in certs if c]
        for c in h.certificates:   # drop tls flag if the port never completed a handshake
            pass
        have = {c.port for c in h.certificates}
        for s in h.services:
            if s.port in tls_ports and s.port not in have:
                s.tls = s.tls and s.method != "port-guess"
    if policy.http:
        web = [s for s in h.services if s.name in ("http", "https", "http-alt", "http-proxy", "https-alt") or s.port in HTTP_PORTS or
               (s.tls and s.name in ("https", "tls") and s.port in TLS_PORTS) or s.info.get("web")]
        web = [s for s in web if s.method != "port-guess" or s.port in HTTP_PORTS or s.port in TLS_PORTS]
        web = [s for s in web if s.name not in ("ssh", "ftp", "smtp", "pop3", "imap", "mysql", "redis", "postgresql", "telnet", "vnc")]
        recs = await asyncio.gather(*(httpeng.analyze_http(address, s.port, s.tls, scope, sni,
                                                           timeout=max(policy.timeout * 3, 5.0), active=policy.active) for s in web))
        h.http = [r for r in recs if r.get("status")]
        for s, r in zip(web, recs):
            if r.get("status") and s.name in ("unknown", "tls", "http-alt", "http-proxy", "https-alt", "http", "https"):
                s.name = "https" if s.tls else "http"
                if s.method == "port-guess":
                    s.method, s.confidence = "probe-match", "high"
                if not s.product and r.get("server"):
                    m = fingerprint.match_banner(b"HTTP/1.1 200 OK\r\nServer: " + r["server"].encode() + b"\r\n\r\n")
                    if m:
                        s.product, s.version = m[1], m[2]
    h.findings = correlate.dedupe_findings(risk.assess_host(h, hostname_scan=bool(sni)))
    h.risk_score = risk.host_score(h.findings)
    emit({"event": "done", "address": address, "open": len(openp), "findings": len(h.findings)})
    return h


async def run_scan(targets: list[str], scope: Scope, policy: ScanPolicy | None = None,
                   progress: Progress | None = None) -> ScanResult:
    policy = policy or ScanPolicy()
    emit = progress or (lambda e: None)
    scan_id = uuid.uuid4().hex[:12]
    started = now_iso()
    notes: list[str] = []
    ports = parse_ports(policy.ports)
    literal, n2 = expand_targets(targets, scope)
    notes += n2
    limiter = RateLimiter(policy.rate)

    # resolve names -> addresses (each resolved address is re-checked)
    units: list[tuple] = []     # (address, display_name)
    domains: list[str] = []
    for t in literal:
        if _is_ip(t):
            units.append((t, None))
            continue
        domains.append(t)
        ips = await _resolve_host(t)
        if not ips:
            notes.append(f"{t}: does not resolve to an address")
        for ip in ips:
            ok, why = resolved_allowed(scope, ip)
            if ok:
                units.append((ip, t))
            else:
                notes.append(f"{t} -> {ip}: skipped ({why})")
    # de-duplicate addresses (several names may share one IP)
    by_addr: dict[str, list[str]] = {}
    for a, n in units:
        by_addr.setdefault(a, [])
        if n:
            by_addr[a].append(n)

    addrs = sorted(by_addr, key=lambda a: discovery._sortkey(a))
    emit({"event": "start", "hosts": len(addrs), "ports": len(ports)})
    disc = await discovery.discover(addrs, timeout=min(policy.timeout, 1.5), limiter=limiter, trust_ips=not policy.discovery)
    dmap = {d["address"]: d for d in disc}
    sem = asyncio.Semaphore(policy.host_concurrency)

    async def one(a):
        async with sem:
            names = by_addr[a]
            return await scan_host(a, names[0] if names else None, dmap[a], policy, scope, ports, limiter, emit)

    hosts = list(await asyncio.gather(*(one(a) for a in addrs)))
    for h, a in zip(hosts, addrs):
        h.hostnames = sorted(set(h.hostnames) | set(by_addr[a]))

    # DNS intelligence for domain targets
    dom_results: list[DomainResult] = []
    if policy.dns and domains:
        resolver = dnseng.system_resolver(nameservers=[policy.dns_server] if policy.dns_server else None)
        dom_results = list(await asyncio.gather(*(dnseng.dns_intel(d, resolver, scope, policy.active) for d in sorted(set(domains)))))
        for d in dom_results:
            for f in d.findings:
                risk.score_finding(f)
            d.findings = correlate.dedupe_findings(d.findings)

    all_f = [f for h in hosts for f in h.findings] + [f for d in dom_results for f in d.findings]
    sev = {s: 0 for s in reversed(list(SEVERITY_RANK))}
    for f in all_f:
        sev[f.severity] += 1
    summary = {
        "targets_expanded": len(addrs), "hosts_alive": sum(h.alive for h in hosts),
        "open_ports": sum(1 for h in hosts for p in h.ports if p.state == "open"),
        "services": sum(len(h.services) for h in hosts), "certificates": sum(len(h.certificates) for h in hosts),
        "domains": len(dom_results), "findings": len(all_f), "findings_by_severity": sev,
        "max_risk": max([h.risk_score for h in hosts] or [0]),
    }
    res = ScanResult(tool_version=__version__, scan_id=scan_id, started_at=started, finished_at=now_iso(),
                     policy=asdict(policy), scope=scope.to_dict(), targets=list(targets), hosts=hosts,
                     domains=dom_results, summary=summary, notes=notes)
    res.graph = correlate.build_graph(hosts, dom_results)
    emit({"event": "finished", "summary": summary})
    return res
