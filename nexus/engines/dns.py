"""DNS intelligence (dnspython). The resolver is injectable so analysis is testable offline."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone

from ..models import DnsRecord, DomainResult, Evidence, Finding
from ..scope import Scope

RTYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
# Resolver signature: (name, rtype) -> list of (text, ttl). Raise LookupError for NXDOMAIN/NoAnswer.
Resolver = Callable[[str, str], Awaitable[list[tuple[str, int]]]]


def system_resolver(timeout: float = 4.0, nameservers: list[str] | None = None) -> Resolver:
    res = dns.asyncresolver.Resolver()
    res.lifetime = timeout
    res.timeout = timeout
    if nameservers:
        res.nameservers = nameservers

    async def resolve(name: str, rtype: str):
        try:
            ans = await res.resolve(name, rtype, raise_on_no_answer=True)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers) as e:
            raise LookupError(type(e).__name__)
        except dns.exception.Timeout:
            raise LookupError("Timeout")
        except Exception as e:  # network down etc.
            raise LookupError(type(e).__name__)
        ttl = ans.rrset.ttl if ans.rrset else 0
        return [(r.to_text(), ttl) for r in ans]

    return resolve


def _f(rule, title, sev, conf, domain, desc, fix, ev, verification="observed", refs=None, retest=""):
    return Finding(rule_id=rule, title=title, severity=sev, confidence=conf, asset=domain, port=None,
                   category="dns", description=desc, remediation=fix,
                   evidence=[Evidence("dns-answer", ev[:500], "dns")], refs=refs or [],
                   verification=verification, retest=retest)


def txt_value(t: str) -> str:
    """A TXT answer is one or more quoted <=255-byte chunks that a reader must join: '"v=spf1 a " "-all"' -> 'v=spf1 a -all'."""
    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', t)
    return "".join(chunks) if chunks else t.strip()


def spf_lookups(rec: str) -> int:
    """DNS-lookup terms per RFC 7208 4.6.4 (include, a, mx, ptr, exists, redirect); ip4/ip6/all cost nothing."""
    n = 0
    for tok in rec.lower().split()[1:]:
        tok = tok.lstrip("+-~?")
        name = re.split(r"[:=/]", tok, 1)[0]
        if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
            n += 1
    return n


def analyze_spf(domain: str, txts: list[str]) -> list[Finding]:
    spf = [txt_value(t) for t in txts if txt_value(t).lower().startswith("v=spf1")]
    out = []
    if not spf:
        out.append(_f("dns.spf.missing", "No SPF record", "low", "high", domain,
                      "The domain publishes no SPF record, so receivers cannot verify which servers may send its mail.",
                      "Publish a TXT record starting with v=spf1 that lists your sending sources and ends with -all or ~all.",
                      "no TXT record starting with v=spf1", retest=f"dig +short TXT {domain}"))
        return out
    if len(spf) > 1:
        out.append(_f("dns.spf.multiple", "Multiple SPF records", "medium", "high", domain,
                      "More than one SPF record is published; RFC 7208 makes this a permanent error so SPF fails.",
                      "Merge into a single v=spf1 record.", " | ".join(spf)))
    s = spf[0].lower()
    if any(t in ("+all", "all") for t in s.split()):
        out.append(_f("dns.spf.permissive", "SPF allows any sender (+all)", "high", "high", domain,
                      "The SPF policy ends in +all (or bare all), authorising every server on the internet.",
                      "End the record with -all (or ~all while testing).", spf[0]))
    elif s.endswith("?all"):
        out.append(_f("dns.spf.neutral", "SPF policy is neutral (?all)", "low", "high", domain,
                      "?all gives receivers no guidance on unauthorised senders.", "Use -all or ~all.", spf[0]))
    n = spf_lookups(s)
    if re.search(r"(?:^|\s)[-+~?]?ptr\b", s):
        out.append(_f("dns.spf.ptr", "SPF uses the deprecated ptr mechanism", "low", "high", domain,
                      "RFC 7208 says ptr must not be used: it is slow and unreliable.", "Replace ptr with ip4/ip6/a/mx.", spf[0]))
    if n > 10:
        out.append(_f("dns.spf.lookups", "SPF may exceed the 10 DNS-lookup limit", "low", "medium", domain,
                      f"About {n} lookup-causing mechanisms found; more than 10 breaks SPF evaluation.",
                      "Flatten or reduce include: mechanisms.", spf[0], verification="inferred"))
    return out


def analyze_dmarc(domain: str, txts: list[str]) -> list[Finding]:
    d = [txt_value(t) for t in txts if txt_value(t).lower().startswith("v=dmarc1")]
    if not d:
        return [_f("dns.dmarc.missing", "No DMARC record", "medium", "high", domain,
                   "No DMARC policy at _dmarc." + domain + ", so spoofed mail from this domain is not told to be rejected.",
                   "Publish v=DMARC1; p=quarantine (then p=reject) with rua= reporting.",
                   "no v=DMARC1 TXT at _dmarc." + domain, retest=f"dig +short TXT _dmarc.{domain}")]
    tags = {k.strip().lower(): v.strip() for k, _, v in (x.partition("=") for x in d[0].split(";")) if k.strip()}
    pol = tags.get("p", "").lower()
    out = []
    if len(d) > 1:
        out.append(_f("dns.dmarc.multiple", "Multiple DMARC records", "medium", "high", domain,
                      "More than one DMARC record is published; receivers ignore DMARC entirely in that case.", "Keep exactly one.", " | ".join(d)))
    if pol not in ("none", "quarantine", "reject"):
        out.append(_f("dns.dmarc.invalid", "DMARC record has no valid p= policy", "medium", "high", domain,
                      "Without a p= tag of none, quarantine or reject the record is invalid and receivers ignore it.", "Add p=quarantine or p=reject.", d[0]))
        return out
    if pol == "none":
        out.append(_f("dns.dmarc.monitor_only", "DMARC policy is p=none", "low", "high", domain,
                      "DMARC is in monitoring mode only; spoofed mail is still delivered.",
                      "Move to p=quarantine, then p=reject, once reports look clean.", d[0]))
        if "rua" not in tags:
            out.append(_f("dns.dmarc.no_reports", "DMARC p=none with no rua= reporting address", "low", "high", domain,
                          "Monitoring mode is only useful if reports are collected; without rua= nobody sees the results.", "Add rua=mailto:...", d[0]))
        return out
    pct = tags.get("pct", "100")
    if pct.isdigit() and int(pct) < 100:
        out.append(_f("dns.dmarc.pct", f"DMARC enforced on only {pct}% of mail", "low", "high", domain,
                      "pct< 100 means the rest of failing mail is not subject to the policy.", "Raise pct to 100 when testing is complete.", d[0]))
    sp = tags.get("sp", "").lower()
    if sp == "none":
        out.append(_f("dns.dmarc.subdomain_none", "DMARC sp=none leaves subdomains unprotected", "low", "high", domain,
                      f"The domain policy is p={pol} but subdomains are set to monitoring only.", "Remove sp= or set it to quarantine/reject.", d[0]))
    return out


def analyze_caa(domain: str, caa: list[str]) -> list[Finding]:
    if caa:
        return []
    return [_f("dns.caa.missing", "No CAA record", "info", "high", domain,
               "No CAA record restricts which certificate authorities may issue certificates for this domain.",
               "Add CAA records naming your CA (e.g. 0 issue \"letsencrypt.org\").", "no CAA records",
               retest=f"dig +short CAA {domain}")]


async def dns_intel(domain: str, resolver: Resolver, scope: Scope | None = None, active: bool = False,
                    axfr_timeout: float = 5.0) -> DomainResult:
    domain = domain.lower().rstrip(".")
    res = DomainResult(domain=domain)

    async def q(name, rtype):
        try:
            return await resolver(name, rtype)
        except LookupError:
            return []

    results = await asyncio.gather(*(q(domain, t) for t in RTYPES))
    by: dict[str, list[tuple[str, int]]] = dict(zip(RTYPES, results))
    for t in RTYPES:
        for val, ttl in sorted(by[t]):
            res.records.append(DnsRecord(domain, t, val, ttl))
    res.addresses = sorted({v for v, _ in by["A"]} | {v for v, _ in by["AAAA"]})

    dmarc = await q("_dmarc." + domain, "TXT")
    for val, ttl in sorted(dmarc):
        res.records.append(DnsRecord("_dmarc." + domain, "TXT", val, ttl))

    has_mail = bool(by["MX"]) or any("v=spf1" in v.lower() for v, _ in by["TXT"])
    if has_mail:
        res.findings += analyze_spf(domain, [v for v, _ in by["TXT"]])
        res.findings += analyze_dmarc(domain, [v for v, _ in dmarc])
    if by["A"] or by["AAAA"]:
        res.findings += analyze_caa(domain, [v for v, _ in by["CAA"]])

    # Dangling CNAME: CNAME whose target does not resolve
    for val, _ in by["CNAME"]:
        tgt = val.rstrip(".")
        errs = []
        for rt in ("A", "AAAA"):
            try:
                if await resolver(tgt, rt):
                    errs = None
                    break
            except LookupError as e:
                errs.append(str(e))
        if errs is None:
            continue
        if errs and all(e == "NXDOMAIN" for e in errs):
            res.findings.append(_f("dns.cname.dangling", "CNAME points to a name that does not exist", "medium", "medium",
                                   domain, f"{domain} is a CNAME to {tgt}, which returns NXDOMAIN: possible subdomain takeover.",
                                   "Remove the stale CNAME or re-create the target.", f"{domain} CNAME {tgt}; {tgt} -> NXDOMAIN",
                                   verification="inferred"))
        else:
            res.notes.append(f"{domain} CNAME {tgt}: target gave {', '.join(errs) or 'no data'} (not NXDOMAIN), so it was not reported as dangling")
    # Wildcard detection
    rnd = "nexus-nx-7f3a91c2." + domain
    wild = await q(rnd, "A")
    if wild:
        res.records.append(DnsRecord("*." + domain, "A", ",".join(sorted(v for v, _ in wild)), wild[0][1]))
        res.findings.append(_f("dns.wildcard", "Wildcard DNS record present", "info", "high", domain,
                               "Random non-existent names resolve, so subdomain enumeration results are not reliable.",
                               "Confirm the wildcard is intentional.", f"{rnd} A {wild[0][0]}"))
    # Zone transfer (active, only against in-scope name servers)
    if active:
        for ns, _ in sorted(by["NS"]):
            nsname = ns.rstrip(".")
            for ip in sorted({v for v, _ in await q(nsname, "A")}):
                if scope is not None and not scope.allows(ip):
                    continue
                if await _try_axfr(ip, domain, axfr_timeout):
                    res.findings.append(_f("dns.axfr.open", "DNS zone transfer (AXFR) allowed", "high", "high", domain,
                                           f"Name server {nsname} ({ip}) hands the whole zone to anyone who asks.",
                                           "Restrict AXFR to authorised secondary servers (allow-transfer / TSIG).",
                                           f"AXFR {domain} from {ip} succeeded",
                                           retest=f"dig AXFR {domain} @{ip}"))
    res.findings.sort(key=lambda f: f.rule_id)
    return res


async def _try_axfr(ip: str, domain: str, timeout: float) -> bool:
    def run():
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=timeout, timeout=timeout))
            return len(z.nodes) > 0
        except Exception:
            return False
    return await asyncio.get_running_loop().run_in_executor(None, run)
