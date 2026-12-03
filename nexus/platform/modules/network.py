"""Network modules: discovery, port scanning, service enumeration. Each prefers the verified nmap tool and falls back to
the built-in engine (which is real code, not a simulation). The result says which backend produced it."""
from __future__ import annotations
from collections import Counter

import asyncio

from ...engines import correlate, discovery, fingerprint, portscan, risk
from ...engines.net import RateLimiter
from ...models import Service
from ...ports import parse_ports, service_name
from ..analysis import Suppressions, lower_conf, refine_version_findings, service_confidence
from ..plugin import NETWORK, Module, ModuleOutput, finding
from ._net import net_units, parse_nmap_xml, port_spec_arg


def _nmap_ok(ctx) -> bool:
    return ctx.registry.verify("nmap").available


class NetworkDiscovery(Module):
    id, name, name_ar = "network_discovery", "Network Discovery", "اكتشاف الشبكة"
    description = "Finds which in-scope hosts are alive. nmap host discovery when verified, otherwise TCP-based liveness."
    kind, tools = NETWORK, ["nmap"]
    privileged_ops = "nmap ARP/ICMP discovery on a local segment is richer as root; unprivileged mode uses TCP probes"

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        addrs = sorted({a for a, _ in units}, key=discovery._sortkey)
        if not addrs:
            out.errors.append("no in-scope addresses to probe")
            return out
        hosts = []
        if _nmap_ok(ctx):
            r = ctx.run_tool("nmap", ["-sn", "-n", "--max-retries", "1", "--host-timeout", "30s", "-oX", "-"] + addrs,
                             timeout=float(ctx.options.get("timeout", 120)))
            out.tools_used.append("nmap")
            if not r.ok:
                out.errors.append(f"nmap failed: {(r.error or r.stderr)[:200]}")
            else:
                parsed = parse_nmap_xml(r.stdout)
                hosts = [{"address": h["address"], "alive": h["state"] == "up", "reason": h["reason"], "mac": h["mac"],
                          "vendor": h["vendor"], "hostnames": h["hostnames"]} for h in parsed["hosts"] if h["address"]]
                out.data["backend"] = f"nmap {parsed['version']}"
        if not hosts and "backend" not in out.data:
            d = await discovery.discover(addrs, timeout=float(ctx.options.get("probe_timeout", 1.0)), limiter=RateLimiter(0))
            hosts = [{"address": x["address"], "alive": x["alive"], "reason": x["reason"], "mac": x.get("mac", ""),
                      "vendor": x.get("vendor", ""), "hostnames": x.get("hostnames", [])} for x in d]
            out.data["backend"] = "builtin-tcp"
            if not _nmap_ok(ctx):
                out.notes.append("nmap is not available: used the built-in TCP liveness engine")
        out.data["hosts"] = hosts
        out.data["summary"] = {"probed": len(addrs), "alive": sum(h["alive"] for h in hosts)}
        for h in hosts:
            if h["alive"]:
                out.findings.append(finding("DISC-ALIVE", f"Host is alive: {h['address']}", "info", h["address"],
                                            f"Host answered discovery ({h['reason']}).", "Confirm that the host is expected on this network.",
                                            "discovery", evidence=[("discovery", h["reason"])], source=out.data["backend"]))
        return out


async def _ports_builtin(addr, ports, ctx):
    res = await portscan.scan_ports(addr, ports, float(ctx.options.get("timeout", 1.5)), 1, 200, RateLimiter(float(ctx.options.get("rate", 0))))
    return [{"port": p.port, "proto": "tcp", "state": p.state, "reason": p.reason, "service": service_name(p.port)} for p in res]


class PortScan(Module):
    id, name, name_ar = "port_scan", "Port Scanning", "فحص المنافذ"
    description = "TCP port scan with nmap (connect scan by default; SYN scan only with an approved elevated run) or the built-in scanner."
    kind, tools = NETWORK, ["nmap"]
    privileged_ops = "option syn=true runs nmap -sS, which needs root/CAP_NET_RAW: requested through the approval flow"

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        ports = parse_ports(str(ctx.options.get("ports", "top")))
        results: dict[str, list] = {}
        use_nmap = _nmap_ok(ctx)
        backend = "builtin-tcp"
        for addr, name in units:
            if use_nmap:
                args = ["-sT", "-n", "-Pn", "--open", "--max-retries", "1", "--host-timeout", "120s", "-p", port_spec_arg(ports), "-oX", "-"]
                if ctx.options.get("syn"):
                    args[0] = "-sS"
                    res = ctx.elevated("nmap", args + [addr], f"SYN scan of in-scope target {addr} requested by the operator")
                    if not res.get("ok"):
                        out.warnings.append(f"{addr}: elevated SYN scan not performed ({res.get('error', 'not approved')}); fell back to connect scan")
                        args[0] = "-sT"
                        r = ctx.run_tool("nmap", args + [addr], timeout=float(ctx.options.get("timeout", 180)))
                        stdout, rc_ok, err = r.stdout, r.ok, r.error or r.stderr
                    else:
                        stdout, rc_ok, err = res["stdout"], True, ""
                else:
                    r = ctx.run_tool("nmap", args + [addr], timeout=float(ctx.options.get("timeout", 180)))
                    stdout, rc_ok, err = r.stdout, r.ok, r.error or r.stderr
                if not rc_ok:
                    out.errors.append(f"{addr}: nmap failed: {err[:200]}")
                    continue
                parsed = parse_nmap_xml(stdout)
                backend = f"nmap {parsed['version']}"
                ports_found = [p for h in parsed["hosts"] for p in h["ports"]]
                results[addr] = ports_found
            else:
                results[addr] = await _ports_builtin(addr, ports, ctx)
        if use_nmap:
            out.tools_used.append("nmap")
        else:
            out.notes.append("nmap is not available: used the built-in TCP connect scanner")
        out.data = {"backend": backend, "ports_requested": len(ports), "results": results}
        for addr, plist in results.items():
            opens = [p for p in plist if p["state"] == "open"]
            for p in opens:
                svc = Service(p["port"], "tcp", p.get("service") or service_name(p["port"]))
                guess = not p.get("product")
                for f in risk.service_findings(addr, svc):
                    if guess and f.category != "version":
                        lower_conf(f, "low", f"service name '{svc.name}' is a guess from the port number; no banner was read (run service_enum to identify it)")
                    out.findings.append(f)
            cl = Counter(p["state"] for p in plist)
            out.data.setdefault("states", {})[addr] = dict(cl)
            if opens:
                out.findings.append(finding("PORT-OPEN", f"{len(opens)} open TCP port(s) on {addr}", "info", addr,
                                            "Open ports: " + ", ".join(str(p["port"]) for p in opens),
                                            "Close or firewall any port that is not required.", "service",
                                            evidence=[("portscan", ", ".join(f"{p['port']}/{p['service']}" for p in opens))], source=backend))
        return out


class ServiceEnum(Module):
    id, name, name_ar = "service_enum", "Service Enumeration", "تعداد الخدمات"
    description = "Identifies services and versions (nmap -sV when verified, else banner/probe fingerprinting) and applies version rules."
    kind, tools = NETWORK, ["nmap"]

    async def run(self, ctx):
        out = ModuleOutput()
        units, out.notes = await net_units(ctx)
        ports = parse_ports(str(ctx.options.get("ports", "top")))
        res: dict[str, list] = {}
        use_nmap = _nmap_ok(ctx)
        backend = "builtin-fingerprint"
        sup, tcpwrapped = Suppressions(), []
        for addr, name in units:
            services: list[Service] = []
            if use_nmap:
                r = ctx.run_tool("nmap", ["-sT", "-sV", "--version-intensity", "5", "-n", "-Pn", "--open", "--max-retries", "1",
                                          "--host-timeout", "180s", "-p", port_spec_arg(ports), "-oX", "-", addr],
                                 timeout=float(ctx.options.get("timeout", 240)))
                if not r.ok:
                    out.errors.append(f"{addr}: nmap failed: {(r.error or r.stderr)[:200]}")
                    continue
                parsed = parse_nmap_xml(r.stdout)
                backend = f"nmap {parsed['version']}"
                for h in parsed["hosts"]:
                    for p in h["ports"]:
                        if p["state"] != "open":
                            continue
                        conf, why = service_confidence(p)
                        banner = " ".join(x for x in (p["product"], p["version"], p["extrainfo"]) if x)
                        s = Service(p["port"], "tcp", p["service"] or service_name(p["port"]), p["product"], p["version"],
                                    tls=p["tunnel"] == "ssl", banner=banner, confidence=conf,
                                    method="probe-match" if p["method"] == "probed" else "port-guess")
                        s.info["extra"] = p["extrainfo"]
                        s.info["why_confidence"] = why
                        if p["service"] == "tcpwrapped":
                            sup.note("false_positive", "svc.tcpwrapped", f"tcp/{p['port']} tcpwrapped", addr,
                                     "the port accepted the connection and closed it (tcpwrapper or a firewall), so no service findings were derived from it")
                            tcpwrapped.append(p["port"])
                            continue
                        services.append(s)
            else:
                scan = await portscan.scan_ports(addr, ports, float(ctx.options.get("timeout", 1.5)), 1, 200, RateLimiter(0))
                openp = [p.port for p in scan if p.state == "open"]
                services = await fingerprint.fingerprint_many(addr, openp, 2.5, active=False) if openp else []
            res[addr] = [{"port": s.port, "name": s.name, "product": s.product, "version": s.version, "tls": s.tls,
                          "confidence": s.confidence, "method": s.method, "why": s.info.get("why_confidence", "")} for s in services]
            for s in services:
                fs = risk.service_findings(addr, s)
                fs = refine_version_findings(fs, s.product, s.version, s.info.get("extra", ""), s.banner, sup)
                for f in fs:
                    if s.confidence == "low" and f.category != "version":
                        lower_conf(f, "low", s.info.get("why_confidence", "service identity is a guess"))
                out.findings += fs
        out.findings = correlate.dedupe_findings(out.findings)
        out.suppressed = sup.items
        if use_nmap:
            out.tools_used.append("nmap")
        else:
            out.notes.append("nmap is not available: used the built-in fingerprint engine")
        out.data = {"backend": backend, "services": res, "tcpwrapped_ports": tcpwrapped}
        return out
