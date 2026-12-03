"""Data model. Everything is a plain dataclass that serialises to JSON.

Every record carries: a stable id (content-derived), a timestamp, a source
(which engine produced it) and a verification status, as required by the spec.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def stable_id(*parts: Any, n: int = 16) -> str:
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:n]


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@dataclass
class Evidence:
    kind: str                 # banner | http-headers | tls-cert | dns-answer | connect | ...
    data: str                 # raw, truncated evidence text
    source: str               # engine name
    collected_at: str = field(default_factory=now_iso)


@dataclass
class PortResult:
    port: int
    proto: str                # tcp
    state: str                # open | closed | filtered
    reason: str               # syn-ack(connect-ok) | conn-refused | no-response | unreachable
    rtt_ms: float | None = None


@dataclass
class Service:
    port: int
    proto: str
    name: str                 # ssh, http, ...
    product: str = ""
    version: str = ""
    tls: bool = False
    banner: str = ""
    confidence: str = "low"   # low | medium | high
    method: str = "port-guess"  # banner-match | probe-match | port-guess
    info: dict[str, str] = field(default_factory=dict)   # e.g. {"auth": "none"}
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def id(self) -> str:
        return stable_id("svc", self.port, self.proto, self.name)


@dataclass
class Certificate:
    port: int
    subject: str
    issuer: str
    sans: list[str]
    not_before: str
    not_after: str
    days_left: int
    serial: str
    sig_algorithm: str
    key_type: str
    key_bits: int
    self_signed: bool
    chain_valid: bool
    chain_error: str
    hostname_match: bool | None
    sha256: str
    protocols: dict[str, str] = field(default_factory=dict)   # "TLSv1.2": "supported"|"not-supported"|"untestable"
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""


@dataclass
class DnsRecord:
    name: str
    rtype: str
    value: str
    ttl: int = 0


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str           # low | medium | high
    asset: str
    port: int | None
    category: str             # service | tls | http | dns | exposure | version
    description: str
    remediation: str
    evidence: list[Evidence] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    verification: str = "observed"   # observed (directly measured) | inferred (version/port based)
    retest: str = ""                 # safe retest instruction
    risk_score: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stable across scans: same rule on same asset+port is the same finding."""
        return stable_id("finding", self.rule_id, self.asset, self.port)


@dataclass
class Host:
    address: str
    hostnames: list[str] = field(default_factory=list)
    alive: bool = False
    discovery_reason: str = ""
    mac: str = ""
    vendor: str = ""
    os_hint: str = ""
    ports: list[PortResult] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    certificates: list[Certificate] = field(default_factory=list)
    http: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0

    @property
    def id(self) -> str:
        return stable_id("asset", self.address)


@dataclass
class DomainResult:
    domain: str
    records: list[DnsRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    tool_version: str
    scan_id: str
    started_at: str
    finished_at: str
    policy: dict[str, Any]
    scope: dict[str, Any]
    targets: list[str]
    hosts: list[Host] = field(default_factory=list)
    domains: list[DomainResult] = field(default_factory=list)
    graph: dict[str, Any] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # add computed ids
        for h, hd in zip(self.hosts, d["hosts"]):
            hd["id"] = h.id
            for s, sd in zip(h.services, hd["services"]):
                sd["id"] = s.id
            for f, fd in zip(h.findings, hd["findings"]):
                fd["fingerprint"] = f.fingerprint
        for dom, dd in zip(self.domains, d["domains"]):
            for f, fd in zip(dom.findings, dd["findings"]):
                fd["fingerprint"] = f.fingerprint
        return d

    def digest(self) -> str:
        """Reproducibility digest: hash of the result with all volatile fields removed.

        Two scans of an unchanged target with the same policy MUST have equal digests.
        """
        d = self.to_dict()
        return stable_id(json.dumps(_strip_volatile(d), sort_keys=True), n=32)


VOLATILE_KEYS = {"scan_id", "started_at", "finished_at", "collected_at", "rtt_ms",
                 "days_left", "duration_s", "digest"}


def _strip_volatile(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _strip_volatile(v) for k, v in o.items() if k not in VOLATILE_KEYS}
    if isinstance(o, list):
        return [_strip_volatile(v) for v in o]
    return o
