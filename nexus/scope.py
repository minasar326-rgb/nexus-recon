"""Scope management: the authorization gate. Nothing is scanned unless it is in scope.

A Scope is a set of include rules and exclude rules. Rules may be:
  * an IP address            192.168.1.10
  * a CIDR                   192.168.1.0/24
  * a dash range             192.168.1.10-192.168.1.20
  * a hostname               lab.example.com
  * a wildcard domain        *.example.com   (matches subdomains, not the apex)
Exclusions always win over inclusions. Targets are re-checked at every engine
call (defence in depth), including DNS answers and HTTP redirects (SSRF guard).
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Union

IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
MAX_EXPAND = 65536
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(ValueError):
    pass


@dataclass
class Rule:
    raw: str
    kind: str            # ip | net | range | host | wildcard
    net: Optional[ipaddress._BaseNetwork] = None
    lo: Optional[IP] = None
    hi: Optional[IP] = None
    host: str = ""

    def matches_ip(self, ip: IP) -> bool:
        if self.kind in ("ip", "net"):
            return ip.version == self.net.version and ip in self.net
        if self.kind == "range":
            return ip.version == self.lo.version and self.lo <= ip <= self.hi
        return False

    def matches_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if self.kind == "host":
            return host == self.host
        if self.kind == "wildcard":
            return host.endswith("." + self.host)
        return False

    def size(self) -> int:
        if self.kind in ("ip", "net"):
            return self.net.num_addresses
        if self.kind == "range":
            return int(self.hi) - int(self.lo) + 1
        return 1


def parse_rule(text: str) -> Rule:
    t = text.strip().lower()
    if not t:
        raise ScopeError("empty scope rule")
    if t.startswith("*."):
        h = t[2:]
        if not HOST_RE.match(h) or "." not in h:
            raise ScopeError(f"invalid wildcard domain: {text!r}")
        return Rule(t, "wildcard", host=h)
    if "-" in t and "/" not in t:
        a, _, b = t.partition("-")
        try:
            lo, hi = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
        except ValueError:
            lo = hi = None
        if lo is not None:
            if lo.version != hi.version or lo > hi:
                raise ScopeError(f"invalid range: {text!r}")
            return Rule(t, "range", lo=lo, hi=hi)
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            return Rule(t, "net", net=net)
        ip = ipaddress.ip_address(t)
        return Rule(t, "ip", net=ipaddress.ip_network(ip))
    except ValueError:
        pass
    if HOST_RE.match(t):
        return Rule(t, "host", host=t)
    raise ScopeError(f"cannot parse scope rule: {text!r}")


@dataclass
class Scope:
    name: str = "default"
    includes: List[Rule] = field(default_factory=list)
    excludes: List[Rule] = field(default_factory=list)
    allow_public: bool = False      # public (non-RFC1918/loopback) targets need an explicit opt-in

    # ---- construction -------------------------------------------------
    @classmethod
    def from_rules(cls, includes, excludes=(), name="adhoc", allow_public=False) -> "Scope":
        return cls(name, [parse_rule(r) for r in includes], [parse_rule(r) for r in excludes], allow_public)

    @classmethod
    def from_file(cls, path: str) -> "Scope":
        with open(path, encoding="utf-8") as f:
            raw = f.read()
        if path.endswith((".yml", ".yaml")):
            raise ScopeError("YAML scope files are not supported; use JSON or the plain text format")
        try:
            d = json.loads(raw)
            return cls.from_rules(d.get("include", []), d.get("exclude", []),
                                  d.get("name", path), bool(d.get("allow_public", False)))
        except json.JSONDecodeError:
            inc, exc, allow = [], [], False
            for line in raw.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if line == "allow_public":
                    allow = True
                elif line.startswith("!"):
                    exc.append(line[1:])
                else:
                    inc.append(line)
            return cls.from_rules(inc, exc, path, allow)

    # ---- checks -------------------------------------------------------
    def _in(self, rules: List[Rule], target: str) -> Optional[Rule]:
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            ip = None
        for r in rules:
            if ip is not None and r.matches_ip(ip):
                return r
            if ip is None and r.matches_host(target):
                return r
        return None

    def check(self, target: str) -> "tuple[bool, str]":
        target = target.strip().lower().rstrip(".")
        ex = self._in(self.excludes, target)
        if ex:
            return False, f"excluded by rule {ex.raw}"
        inc = self._in(self.includes, target)
        if not inc:
            return False, "not covered by any include rule"
        try:
            ip = ipaddress.ip_address(target)
            if not (ip.is_private or ip.is_loopback) and not self.allow_public:
                return False, "public address: scope needs allow_public (confirm you are authorized)"
            if ip.is_link_local or ip.is_multicast:
                # 169.254.169.254 etc: cloud metadata endpoints are never scanned implicitly
                return False, "link-local/multicast addresses are never scanned"
        except ValueError:
            pass
        return True, f"allowed by rule {inc.raw}"

    def allows(self, target: str) -> bool:
        return self.check(target)[0]

    def require(self, target: str) -> None:
        ok, why = self.check(target)
        if not ok:
            raise ScopeError(f"target {target} is out of scope: {why}")

    def expand(self, rule_text: str, limit: int = MAX_EXPAND) -> Iterator[str]:
        """Yield individual in-scope addresses for a target expression."""
        r = parse_rule(rule_text)
        if r.kind in ("host", "wildcard"):
            if r.kind == "wildcard":
                raise ScopeError("wildcards are scope rules, not scan targets")
            self.require(r.host)
            yield r.host
            return
        if r.kind == "ip":
            self.require(str(r.net.network_address))
            yield str(r.net.network_address)
            return
        if r.size() > limit:
            raise ScopeError(f"target expands to {r.size()} addresses (limit {limit})")
        if r.kind == "range":
            cur, n = int(r.lo), 0
            while cur <= int(r.hi):
                ip = ipaddress.ip_address(cur) if r.lo.version == 4 else ipaddress.IPv6Address(cur)
                if self.allows(str(ip)):
                    yield str(ip)
                cur += 1
            return
        hosts = r.net.hosts() if r.net.num_addresses > 2 else iter(r.net)
        for ip in hosts:
            if self.allows(str(ip)):
                yield str(ip)

    def to_dict(self) -> dict:
        return {"name": self.name, "include": [r.raw for r in self.includes],
                "exclude": [r.raw for r in self.excludes], "allow_public": self.allow_public}


def resolved_allowed(scope: Scope, ip: str) -> "tuple[bool, str]":
    """A host name that is in scope authorises the addresses it resolves to, but the same
    safety rules apply: excluded, link-local, multicast and (unless allow_public) public
    addresses are refused."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False, "not an IP address"
    if scope._in(scope.excludes, ip):
        return False, "excluded by scope"
    if a.is_link_local or a.is_multicast or a.is_unspecified:
        return False, "link-local/multicast/unspecified addresses are never scanned"
    if not (a.is_private or a.is_loopback) and not scope.allow_public:
        return False, "resolves to a public address; scope needs allow_public"
    return True, "resolved from in-scope host name"
