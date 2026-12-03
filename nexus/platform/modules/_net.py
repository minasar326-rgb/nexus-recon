"""Shared helpers for network modules: scope-checked target resolution and nmap XML parsing."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET  # nosec B405 - parsing our own nmap's output; DTD/entities are not resolved by ElementTree
from typing import Any

from ...runner import _resolve_host, expand_targets
from ...scope import resolved_allowed


def is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


async def net_units(ctx) -> "tuple[list[tuple[str, str | None]], list[str]]":
    """Targets -> [(address, hostname|None)], enforcing the scope on literals AND on every resolved address."""
    if ctx.scope is None:
        from ...scope import ScopeError
        raise ScopeError("network modules need an approved scope")
    literal, notes = expand_targets(ctx.targets, ctx.scope)
    units: list[tuple[str, str | None]] = []
    for t in literal:
        if is_ip(t):
            units.append((t, None))
            continue
        ips = await _resolve_host(t)
        if not ips:
            notes.append(f"{t}: does not resolve to an address")
        for ip in ips:
            ok, why = resolved_allowed(ctx.scope, ip)
            if ok:
                units.append((ip, t))
            else:
                notes.append(f"{t} -> {ip}: skipped ({why})")
    seen, out = set(), []
    for u in units:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out, notes


def parse_nmap_xml(xml: str) -> dict[str, Any]:
    """-> {"hosts": [{address, state, reason, mac, vendor, hostnames, ports:[{port,proto,state,reason,service,product,version,extrainfo,tunnel,cpe}], os:[...]}],
            "args","version","elapsed","summary"}. Raises ValueError on malformed output."""
    try:
        root = ET.fromstring(xml)  # nosec B314
    except ET.ParseError as e:
        raise ValueError(f"nmap produced invalid XML: {e}")
    if root.tag != "nmaprun":
        raise ValueError("not an nmap XML document")
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        rec: dict[str, Any] = {"address": "", "state": st.get("state") if st is not None else "unknown",
                               "reason": st.get("reason", "") if st is not None else "", "mac": "", "vendor": "", "hostnames": [],
                               "ports": [], "os": []}
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                rec["address"] = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                rec["mac"], rec["vendor"] = a.get("addr", "").lower(), a.get("vendor", "")
        rec["hostnames"] = [x.get("name", "") for x in h.findall("hostnames/hostname") if x.get("name")]
        for p in h.findall("ports/port"):
            s = p.find("state")
            sv = p.find("service")
            rec["ports"].append({
                "port": int(p.get("portid", "0")), "proto": p.get("protocol", "tcp"),
                "state": s.get("state", "") if s is not None else "", "reason": s.get("reason", "") if s is not None else "",
                "service": sv.get("name", "") if sv is not None else "", "product": sv.get("product", "") if sv is not None else "",
                "version": sv.get("version", "") if sv is not None else "", "extrainfo": sv.get("extrainfo", "") if sv is not None else "",
                "tunnel": sv.get("tunnel", "") if sv is not None else "", "method": sv.get("method", "") if sv is not None else "",
                "conf": int(sv.get("conf", "0") or 0) if sv is not None else 0, "ostype": sv.get("ostype", "") if sv is not None else "",
                "scripts": {sc.get("id", ""): (sc.get("output", "") or "")[:600] for sc in p.findall("script")},
                "cpe": [c.text for c in p.findall("service/cpe") if c.text]})
        rec["os"] = [{"name": m.get("name", ""), "accuracy": int(m.get("accuracy", "0"))} for m in h.findall("os/osmatch")][:3]
        hosts.append(rec)
    fin = root.find("runstats/finished")
    return {"hosts": hosts, "args": root.get("args", ""), "version": root.get("version", ""),
            "elapsed": float(fin.get("elapsed", "0")) if fin is not None else 0.0,
            "summary": fin.get("summary", "") if fin is not None else ""}


def port_spec_arg(ports: list[int]) -> str:
    from ...ports import format_ports
    return format_ports(ports)
