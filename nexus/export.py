"""Result exporters (stage 1: JSON + CSV; HTML/PDF come with the reporting stage)."""
from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict


def to_json(d: Dict[str, Any]) -> str:
    return json.dumps(d, indent=2, sort_keys=True, ensure_ascii=False)


def findings_csv(d: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["asset", "port", "severity", "confidence", "verification", "risk_score", "rule_id", "title",
                "category", "remediation", "retest", "fingerprint"])
    rows = []
    for h in d["hosts"]:
        rows += [(h["address"], f) for f in h["findings"]]
    for dom in d["domains"]:
        rows += [(dom["domain"], f) for f in dom["findings"]]
    for a, f in rows:
        w.writerow([a, f["port"] or "", f["severity"], f["confidence"], f["verification"], f["risk_score"],
                    f["rule_id"], f["title"], f["category"], f["remediation"], f["retest"], f["fingerprint"]])
    return buf.getvalue()


def services_csv(d: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["asset", "port", "proto", "service", "product", "version", "tls", "confidence", "method"])
    for h in d["hosts"]:
        for s in h["services"]:
            w.writerow([h["address"], s["port"], s["proto"], s["name"], s["product"], s["version"], s["tls"],
                        s["confidence"], s["method"]])
    return buf.getvalue()
