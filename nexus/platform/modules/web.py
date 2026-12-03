"""DNS, subdomain, web, TLS, header and vulnerability-assessment modules."""
from __future__ import annotations

import asyncio
import ipaddress
import secrets

from ...engines import correlate, risk
from ...engines import dns as dnseng
from ...engines import http as httpeng
from ...engines import tls as tlseng
from ...engines.net import RateLimiter, tcp_probe
from ...models import Evidence
from ...ports import parse_ports
from ...scope import ScopeError, parse_rule, resolved_allowed
from ..analysis import Suppressions, deep_http, refine_tls, refine_version_findings
from ..plugin import NETWORK, Module, ModuleOutput, finding
from ._net import is_ip, net_units

DEFAULT_WORDS = ("www mail smtp imap pop ftp ns1 ns2 ns3 mx api dev test staging stage prod admin portal vpn remote blog shop store app apps "
                 "cdn static assets img images media files download downloads docs doc help support status monitor grafana kibana jenkins git gitlab "
                 "ci build db sql mysql postgres redis mongo backup old new beta demo intranet internal corp office owa webmail autodiscover login sso auth "
                 "id accounts secure pay billing crm erp hr wiki confluence jira svn repo registry docker k8s kube cloud s3 vpn1 gw gateway proxy lb edge "
                 "m mobile web1 web2 app1 app2 host1 host2 lab labs sandbox uat qa preprod ext extranet partner partners dashboard metrics logs elk").split()


def _domain_targets(ctx) -> list[str]:
    out = []
    for t in ctx.targets:
        r = parse_rule(t)
        if r.kind != "host":
            raise ScopeError(f"{t}: this module needs domain names, not IP ranges")
        ctx.require_target(r.host)
        out.append(r.host)
    return out


class DnsAnalysis(Module):
    id, name, name_ar = "dns_analysis", "DNS Analysis", "تحليل DNS"
    description = "Records, SPF/DMARC/CAA analysis, optional zone-transfer check (active), DNSSEC presence via dig when verified."
    kind, tools = NETWORK, ["dig"]

    async def run(self, ctx):
        out = ModuleOutput()
        resolver = dnseng.system_resolver(nameservers=[ctx.options["dns_server"]] if ctx.options.get("dns_server") else None)
        domains = _domain_targets(ctx)
        res = await asyncio.gather(*(dnseng.dns_intel(d, resolver, ctx.scope, bool(ctx.options.get("active"))) for d in domains))
        dig_ok = ctx.registry.verify("dig").available
        out.data["domains"] = []
        for d in res:
            for f in d.findings:
                risk.score_finding(f)
            out.findings += correlate.dedupe_findings(d.findings)
            out.notes += d.notes
            entry = {"domain": d.domain, "records": [{"name": r.name, "rtype": r.rtype, "value": r.value, "ttl": r.ttl} for r in d.records],
                     "addresses": d.addresses}
            if dig_ok:
                r = ctx.run_tool("dig", ["+short", "+time=3", "+tries=1", "DNSKEY", d.domain]
                                 + (["@" + ctx.options["dns_server"]] if ctx.options.get("dns_server") else []), timeout=15)
                if r.ok:
                    entry["dnssec_dnskey"] = bool(r.stdout.strip())
                    if not r.stdout.strip() and d.records:
                        out.findings.append(finding("DNS-NODNSSEC", f"No DNSSEC DNSKEY published for {d.domain}", "low", d.domain,
                                                    "dig returned no DNSKEY record, so DNSSEC validation is not possible for this zone.",
                                                    "Enable DNSSEC at the registrar and DNS provider if the zone is public.", "dns",
                                                    conf="medium", evidence=[("dig", f"dig +short DNSKEY {d.domain} -> (empty)")], source="dig"))
                else:
                    out.warnings.append(f"{d.domain}: dig DNSKEY query failed: {(r.error or r.stderr)[:120]}")
            out.data["domains"].append(entry)
        if dig_ok:
            out.tools_used.append("dig")
        else:
            out.notes.append("dig is not available: DNSSEC check skipped")
        return out


class SubdomainEnum(Module):
    id, name, name_ar = "subdomain_enum", "Subdomain Enumeration", "تعداد النطاقات الفرعية"
    description = ("Active DNS enumeration with a wordlist, only for names the scope covers. Detects wildcard DNS and dangling CNAMEs. "
                   "Does not use third-party passive sources.")
    kind = NETWORK
    default_timeout = 600

    async def run(self, ctx):
        out = ModuleOutput()
        domains = _domain_targets(ctx)
        words = list(DEFAULT_WORDS)
        wl = ctx.options.get("wordlist_path")
        if wl:
            ok, why, p = ctx.policy.check_file(wl)
            if not ok:
                raise ScopeError(f"wordlist refused: {why}")
            words = [w.strip().lower() for w in p.read_text(errors="replace").splitlines() if w.strip() and not w.startswith("#")]
        words = words[: int(ctx.options.get("max_words", 2000))]
        resolver = dnseng.system_resolver(timeout=3.0, nameservers=[ctx.options["dns_server"]] if ctx.options.get("dns_server") else None)
        limiter = RateLimiter(float(ctx.options.get("rate", 50)))
        sem = asyncio.Semaphore(20)
        found: list[dict] = []
        sup = Suppressions()
        for dom in domains:
            # wildcard DNS detection: a random label that resolves means every guess would "exist"
            wild = []
            for _ in range(3):                      # several probes: round-robin wildcards answer with different IPs each time
                try:
                    wild += [v for v, _t in await resolver(f"{secrets.token_hex(8)}.{dom}", "A")]
                except LookupError:
                    pass
            wild = sorted(set(wild))
            if wild:
                out.warnings.append(f"{dom}: wildcard DNS detected ({', '.join(wild[:3])}); results filtered to names that differ from the wildcard")

            async def one(w):
                fq = f"{w}.{dom}"
                ok, _ = ctx.scope.check(fq)
                if not ok:
                    return None
                async with sem:
                    await limiter.wait()
                    rec = {"name": fq, "a": [], "cname": []}
                    for rt, key in (("A", "a"), ("AAAA", "a"), ("CNAME", "cname")):
                        try:
                            rec[key] += [v for v, _ in await resolver(fq, rt)]
                        except LookupError:
                            pass
                    if not rec["a"] and not rec["cname"]:
                        return None
                    if wild and rec["a"] and set(rec["a"]) <= set(wild) and not rec["cname"]:
                        sup.items.append({"kind": "false_positive", "rule_id": "SUB-FOUND", "title": f"Subdomain exists: {fq}", "asset": fq, "port": None,
                                          "severity": "info", "reason": "resolves only to the wildcard answer, so it exists for any label and proves nothing"})
                        return None
                    return rec
            found += [r for r in await asyncio.gather(*(one(w) for w in words)) if r]
            for rec in [r for r in found if r["name"].endswith("." + dom)]:
                for ip in rec["a"]:
                    ok, why = resolved_allowed(ctx.scope, ip)
                    if not ok:
                        rec.setdefault("notes", []).append(f"{ip}: not probed further ({why})")
                if rec["cname"] and not rec["a"]:
                    tgt = rec["cname"][0].rstrip(".")
                    reason = None
                    for rt in ("A", "AAAA"):
                        try:
                            await resolver(tgt, rt)
                            reason = ""
                            break
                        except LookupError as e:
                            reason = str(e) if reason is None or str(e) == "NXDOMAIN" else reason
                    if reason == "":
                        continue
                    if reason == "NXDOMAIN":
                        out.findings.append(finding("SUB-DANGLING", f"Dangling CNAME: {rec['name']} -> {tgt}", "medium", rec["name"],
                                                    "The CNAME target does not exist (NXDOMAIN for A and AAAA). If it points to a third-party service, the name may be claimable by someone else.",
                                                    "Remove the record or recreate the target resource.", "dns", conf="medium", verification="inferred",
                                                    evidence=[("dns", f"{rec['name']} CNAME {tgt}; {tgt} -> NXDOMAIN")], source="dns"))
                    else:
                        sup.note("false_positive", "SUB-DANGLING", f"Possible dangling CNAME: {rec['name']}", rec["name"],
                                 f"the target {tgt} gave '{reason}' rather than NXDOMAIN (no data or a timeout), which does not show it is unclaimed", "medium")
        out.data = {"wordlist_size": len(words), "found": found}
        by_dom: dict[str, list[dict]] = {}
        for r in found:
            d = next((x for x in domains if r["name"].endswith("." + x)), "")
            by_dom.setdefault(d, []).append(r)
        for d, rs in by_dom.items():
            out.findings.append(finding("SUB-FOUND", f"{len(rs)} subdomain(s) found under {d}", "info", d,
                                        "Names that resolve: " + ", ".join(r["name"] for r in rs[:30]) + (" ..." if len(rs) > 30 else ""),
                                        "Confirm each host is expected and maintained.", "dns",
                                        evidence=[("dns", "\n".join(f"{r['name']} -> {', '.join(r['a'] + r['cname'])}" for r in rs[:30]))], source="dns"))
        out.suppressed = sup.items
        return out


async def _open_ports(addr, ports, timeout=1.5):
    res = await asyncio.gather(*(tcp_probe(addr, p, timeout) for p in ports))
    return [p for p, r in zip(ports, res) if r[0] == "open"]


class WebAssessment(Module):
    id, name, name_ar = "web_assessment", "Web Security Assessment", "تقييم أمان الويب"
    description = ("HTTP/HTTPS analysis of web ports: security headers, cookies, CORS, TRACE, redirects (scope-checked), "
                   "and with active=true read-only content-verified exposure checks (.git, .env, ...).")
    kind, tools = NETWORK, ["curl"]

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        ports = parse_ports(str(ctx.options.get("ports", "80,443,8080,8443")))
        active = bool(ctx.options.get("active"))
        data = []
        sup = Suppressions()
        for addr, name in units:
            op = await _open_ports(addr, ports)
            https_open = any(p in (443, 8443) for p in op)
            sni = name if name and not is_ip(name) else None
            for p in op:
                tls = p in (443, 8443)
                rec = await httpeng.analyze_http(addr, p, tls, ctx.scope, sni, timeout=float(ctx.options.get("timeout", 8)), active=active)
                if rec.get("error") and tls is False:
                    continue
                data.append({"address": addr, "port": p, **{k: rec[k] for k in ("url", "status", "title", "server", "headers", "error") if k in rec}})
                allf = risk.http_findings(name or addr, rec, https_open)
                keep_other = [f for f in allf if not f.rule_id.startswith("http.")]
                out.findings += correlate.dedupe_findings(keep_other + deep_http([f for f in allf if f.rule_id.startswith("http.")], rec, name or addr, p, sup))
        out.suppressed = sup.items
        out.data = {"endpoints": data, "active_checks": active}
        if not data:
            out.notes.append("no open web ports found on the requested ports")
        return out


class TlsAnalysis(Module):
    id, name, name_ar = "tls_analysis", "SSL/TLS Analysis", "تحليل SSL/TLS"
    description = "Certificate validity/chain/hostname, protocol matrix, cipher; cross-checked with openssl s_client when verified."
    kind, tools = NETWORK, ["openssl"]

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        ports = parse_ports(str(ctx.options.get("ports", "443,8443")))
        data = []
        sup = Suppressions()
        ossl = ctx.registry.verify("openssl").available
        for addr, name in units:
            sni = name if name and not is_ip(name) else None
            for p in await _open_ports(addr, ports):
                cert = await tlseng.analyze_tls(addr, p, sni, timeout=float(ctx.options.get("timeout", 5)))
                if not cert:
                    continue
                out.findings += correlate.dedupe_findings(refine_tls(risk.tls_findings(name or addr, cert, bool(sni)), cert, name or addr, sup))
                entry = {"address": addr, "port": p, "subject": cert.subject, "issuer": cert.issuer, "not_after": cert.not_after,
                         "protocols": cert.protocols, "negotiated": [cert.negotiated_protocol, cert.negotiated_cipher],
                         "chain_valid": cert.chain_valid}
                if ossl:
                    args = ["s_client", "-connect", f"{addr}:{p}", "-brief"] + (["-servername", sni] if sni else [])
                    from ..sandbox import run_process
                    st = ctx.registry.verify("openssl")
                    r = run_process([st.path] + args, timeout=20, env=ctx.registry.tool_env("openssl", st.path), stdin_data=b"")
                    txt = r.stderr + r.stdout
                    for line in txt.splitlines():
                        if line.startswith(("Protocol version", "Ciphersuite", "Verification")):
                            entry.setdefault("openssl", []).append(line.strip()[:120])
                data.append(entry)
        if ossl:
            out.tools_used.append("openssl")
        out.data = {"endpoints": data}
        out.suppressed = sup.items
        if not data:
            out.notes.append("no TLS service answered on the requested ports")
        return out


GRADES = [("A", 0), ("B", 1), ("C", 3), ("D", 5), ("F", 99)]


class HttpHeaders(Module):
    id, name, name_ar = "http_headers", "HTTP Headers Analysis", "تحليل ترويسات HTTP"
    description = "Security-header audit of web endpoints with a letter grade. One GET plus OPTIONS/CORS probes; no attack traffic."
    kind = NETWORK

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        ports = parse_ports(str(ctx.options.get("ports", "80,443,8080,8443")))
        grades = []
        sup = Suppressions()
        for addr, name in units:
            sni = name if name and not is_ip(name) else None
            for p in await _open_ports(addr, ports):
                rec = await httpeng.analyze_http(addr, p, p in (443, 8443), ctx.scope, sni, timeout=float(ctx.options.get("timeout", 8)))
                if rec.get("error") or "status" not in rec:
                    continue
                raw = [f for f in risk.http_findings(name or addr, rec, True) if f.rule_id.startswith("http.")]
                fs = deep_http(raw, rec, name or addr, p, sup)
                out.findings += fs
                penalty = sum({"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[f.severity] for f in fs)
                g = next(l for l, t in GRADES if penalty <= t)
                grades.append({"url": rec["url"], "status": rec["status"], "grade": g, "penalty": penalty, "headers": rec["headers"]})
        out.data = {"endpoints": grades}
        out.suppressed = sup.items
        if not grades:
            out.notes.append("no HTTP endpoint answered")
        return out


class VulnAssessment(Module):
    id, name, name_ar = "vuln_assessment", "Vulnerability Assessment", "تقييم الثغرات"
    description = ("Runs the full NEXUS scan pipeline (discovery, ports, fingerprint, TLS, HTTP, DNS, rules). Findings marked inferred come from "
                   "version banners and are not exploited or confirmed.")
    kind = NETWORK
    default_timeout = 900

    async def run(self, ctx):
        from ...runner import ScanPolicy, run_scan
        out = ModuleOutput()
        pol = ScanPolicy.profile(str(ctx.options.get("policy", "standard")))
        pol.active = bool(ctx.options.get("active"))
        if ctx.options.get("ports"):
            pol.ports = str(ctx.options["ports"])
        res = await run_scan(ctx.targets, ctx.scope, pol, lambda e: ctx.emit(e))
        sup = Suppressions()
        for h in res.hosts:
            svcs = {x.port: x for x in h.services}
            for f in h.findings:
                x = svcs.get(f.port) if f.port else None
                if x is not None and f.category == "version":
                    for g in refine_version_findings([f], getattr(x, "product", ""), getattr(x, "version", ""), getattr(x, "info", {}).get("extra", ""), getattr(x, "banner", ""), sup):
                        out.findings.append(g)
                else:
                    out.findings.append(f)
        out.suppressed = sup.items
        for d in res.domains:
            out.findings += d.findings
        out.notes += res.notes
        out.data = {"summary": res.summary, "scan_digest": res.digest(), "policy": pol.name,
                    "hosts": [{"address": h.address, "alive": h.alive, "risk": h.risk_score, "open_ports": [p.port for p in h.ports if p.state == "open"]}
                              for h in res.hosts]}
        out.warnings.append("Version-based findings are inferred from banners; verify with the vendor advisory for the exact build.")
        return out
