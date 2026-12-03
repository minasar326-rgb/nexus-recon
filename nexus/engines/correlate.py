"""Correlation: de-duplicate findings, build the asset relationship graph, diff two scans."""
from __future__ import annotations

from typing import Any, Dict, List

from ..models import SEVERITY_RANK, Finding, Host, ScanResult, stable_id

CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def dedupe_findings(findings: List[Finding]) -> List[Finding]:
    """Same rule + asset + port == same finding. Keep the most confident, merge evidence."""
    by: Dict[str, Finding] = {}
    for f in findings:
        cur = by.get(f.fingerprint)
        if cur is None:
            by[f.fingerprint] = f
            continue
        keep, other = (f, cur) if CONF_RANK[f.confidence] > CONF_RANK[cur.confidence] else (cur, f)
        seen = {(e.kind, e.data) for e in keep.evidence}
        keep.evidence += [e for e in other.evidence if (e.kind, e.data) not in seen]
        by[f.fingerprint] = keep
    return sorted(by.values(), key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.asset, f.port or 0))


def build_graph(hosts: List[Host], domains) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, str]] = []

    def node(i, typ, label, **kw):
        nodes.setdefault(i, {"id": i, "type": typ, "label": label, **kw})

    for d in domains:
        did = stable_id("domain", d.domain)
        node(did, "domain", d.domain)
    for h in hosts:
        node(h.id, "asset", h.address, alive=h.alive, risk=h.risk_score)
        for name in h.hostnames:
            did = stable_id("domain", name)
            node(did, "domain", name)
            edges.append({"from": did, "to": h.id, "type": "resolves_to"})
        for s in h.services:
            node(s.id + h.id, "service", f"{s.name}/{s.port}", product=s.product, version=s.version)
            edges.append({"from": h.id, "to": s.id + h.id, "type": "runs"})
        for c in h.certificates:
            cid = "cert-" + c.sha256[:16]
            node(cid, "certificate", c.subject, expires=c.not_after)
            for s in h.services:
                if s.port == c.port:
                    edges.append({"from": s.id + h.id, "to": cid, "type": "presents"})
        for f in h.findings:
            node(f.fingerprint, "finding", f.title, severity=f.severity)
            tgt = h.id
            for s in h.services:
                if s.port == f.port:
                    tgt = s.id + h.id
            edges.append({"from": tgt, "to": f.fingerprint, "type": "has_finding"})
    for d in domains:
        did = stable_id("domain", d.domain)
        for ip in d.addresses:
            for h in hosts:
                if h.address == ip:
                    edges.append({"from": did, "to": h.id, "type": "resolves_to"})
        for f in d.findings:
            node(f.fingerprint, "finding", f.title, severity=f.severity)
            edges.append({"from": did, "to": f.fingerprint, "type": "has_finding"})
    uniq = {(e["from"], e["to"], e["type"]): e for e in edges}
    return {"nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(uniq.values(), key=lambda e: (e["from"], e["to"], e["type"]))}


def diff_scans(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two ScanResult dicts (attack-surface change detection)."""
    oh = {h["address"]: h for h in old.get("hosts", []) if h["alive"]}
    nh = {h["address"]: h for h in new.get("hosts", []) if h["alive"]}
    out: Dict[str, Any] = {"new_assets": sorted(set(nh) - set(oh)), "disappeared_assets": sorted(set(oh) - set(nh)),
                           "assets": {}, "new_findings": [], "resolved_findings": [], "changed_certificates": []}
    ofind, nfind = {}, {}
    for h in old.get("hosts", []):
        for f in h["findings"]:
            ofind[f["fingerprint"]] = (h["address"], f)
    for h in new.get("hosts", []):
        for f in h["findings"]:
            nfind[f["fingerprint"]] = (h["address"], f)
    for k in sorted(set(nfind) - set(ofind)):
        a, f = nfind[k]
        out["new_findings"].append({"asset": a, "port": f["port"], "rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"]})
    for k in sorted(set(ofind) - set(nfind)):
        a, f = ofind[k]
        out["resolved_findings"].append({"asset": a, "port": f["port"], "rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"]})
    for addr in sorted(set(oh) & set(nh)):
        o, n = oh[addr], nh[addr]
        op = {p["port"] for p in o["ports"] if p["state"] == "open"}
        np_ = {p["port"] for p in n["ports"] if p["state"] == "open"}
        osv = {s["port"]: (s["name"], s["product"], s["version"]) for s in o["services"]}
        nsv = {s["port"]: (s["name"], s["product"], s["version"]) for s in n["services"]}
        changed = {p: {"from": osv[p], "to": nsv[p]} for p in sorted(set(osv) & set(nsv)) if osv[p] != nsv[p]}
        ocert = {c["port"]: c["sha256"] for c in o["certificates"]}
        for c in n["certificates"]:
            if c["port"] in ocert and ocert[c["port"]] != c["sha256"]:
                out["changed_certificates"].append({"asset": addr, "port": c["port"], "old": ocert[c["port"]][:16], "new": c["sha256"][:16]})
        if op != np_ or changed:
            out["assets"][addr] = {"opened": sorted(np_ - op), "closed": sorted(op - np_), "service_changes": changed}
    out["summary"] = {"new_assets": len(out["new_assets"]), "disappeared_assets": len(out["disappeared_assets"]),
                      "assets_changed": len(out["assets"]), "new_findings": len(out["new_findings"]),
                      "resolved_findings": len(out["resolved_findings"]),
                      "changed_certificates": len(out["changed_certificates"])}
    return out
