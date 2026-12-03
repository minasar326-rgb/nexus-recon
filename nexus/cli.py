"""NEXUS command line (stdlib argparse; no extra dependencies)."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import shutil
import ssl
import sys

from . import __version__
from .engines.correlate import diff_scans
from .export import findings_csv, services_csv, to_json
from .models import SEVERITY_RANK
from .ports import PortSpecError, format_ports, parse_ports
from .runner import ScanPolicy, run_scan
from .scope import Scope, ScopeError

LEGAL = ("NEXUS Recon performs active network probing. Use it ONLY on systems you own or have\n"
         "written authorization to test. Unauthorized scanning may be illegal.")
COL = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def c(sev, text):
    return f"{COL[sev]}{text}\033[0m" if sys.stdout.isatty() else text


def load_scope(a) -> Scope:
    if getattr(a, "scope", None):
        sc = Scope.from_file(a.scope)
    else:
        sc = Scope.from_rules(a.target)
    if getattr(a, "exclude", None):
        from .scope import parse_rule
        sc.excludes += [parse_rule(x) for x in a.exclude]
    if getattr(a, "allow_public", False):
        sc.allow_public = True
    return sc


def cmd_doctor(a):
    ok = True
    print(f"NEXUS Recon {__version__}")
    print(f"python      {platform.python_version()} ({platform.system()})")
    print(f"openssl     {ssl.OPENSSL_VERSION}")
    for mod in ("httpx", "dns", "cryptography"):
        try:
            m = __import__(mod)
            print(f"{mod:<11} OK {getattr(m, '__version__', '')}")
        except ImportError:
            print(f"{mod:<11} MISSING  (pip install -r requirements.txt)")
            ok = False
    print(f"running as  {'ROOT (not needed, do not run as root)' if hasattr(os, 'geteuid') and os.geteuid() == 0 else 'unprivileged user (good)'}")
    for tool in ("nmap", "tshark", "masscan"):
        print(f"{tool:<11} {'found (optional adapter)' if shutil.which(tool) else 'not installed (optional)'}")
    print("Core engine needs no root and no external tools.")
    return 0 if ok else 1


def cmd_scope(a):
    try:
        sc = load_scope(a)
    except ScopeError as e:
        print(f"INVALID: {e}", file=sys.stderr)
        return 2
    print(json.dumps(sc.to_dict(), indent=2))
    rc = 0
    for t in a.check or []:
        ok, why = sc.check(t)
        print(f"{'ALLOW' if ok else 'DENY '} {t}: {why}")
        rc |= 0 if ok else 1
    return rc


def cmd_ports(a):
    try:
        p = parse_ports(a.spec)
    except PortSpecError as e:
        print(e, file=sys.stderr)
        return 2
    print(f"{len(p)} ports: {format_ports(p)}")
    return 0


def print_result(d, verbose=False):
    s = d["summary"]
    print(f"\nScan {d['scan_id']}  policy={d['policy']['name']}  alive={s['hosts_alive']}/{s['targets_expanded']}  "
          f"open={s['open_ports']}  findings={s['findings']}  max risk={s['max_risk']}/100")
    for h in d["hosts"]:
        if not h["alive"]:
            continue
        names = f" ({', '.join(h['hostnames'])})" if h["hostnames"] else ""
        print(f"\n== {h['address']}{names}  risk {h['risk_score']}/100  [{h['discovery_reason']}]")
        if h["vendor"] or h["mac"]:
            print(f"   mac {h['mac']} {h['vendor']}")
        for sv in h["services"]:
            prod = f"{sv['product']} {sv['version']}".strip()
            print(f"   {sv['port']:>5}/tcp open  {sv['name']:<14} {prod:<26} conf={sv['confidence']} via {sv['method']}{' tls' if sv['tls'] else ''}")
        for cert in h["certificates"]:
            print(f"   cert {cert['port']}: {cert['subject']} issuer {cert['issuer']} expires {cert['not_after']} ({cert['days_left']}d) {cert['negotiated_protocol']}")
        for f in h["findings"]:
            if f["severity"] == "info" and not verbose:
                continue
            print(f"   {c(f['severity'], f['severity'].upper().ljust(9))} {f['title']}" + (f"  [:{f['port']}]" if f["port"] else "") + f"  ({f['confidence']}, {f['verification']})")
    for dom in d["domains"]:
        print(f"\n== domain {dom['domain']}: {len(dom['records'])} records, addresses {', '.join(dom['addresses']) or '-'}")
        for f in dom["findings"]:
            print(f"   {c(f['severity'], f['severity'].upper().ljust(9))} {f['title']}")
    for n in d["notes"]:
        print(f"note: {n}")


def cmd_scan(a):
    print(LEGAL, file=sys.stderr)
    if not a.yes and sys.stdin.isatty():
        if input("I am authorized to scan these targets [y/N]: ").strip().lower() != "y":
            return 3
    elif not a.yes:
        print("refusing: pass --yes to confirm authorization in non-interactive mode", file=sys.stderr)
        return 3
    try:
        sc = load_scope(a)
        pol = ScanPolicy.profile(a.policy)
        if a.ports:
            pol.ports = a.ports
            parse_ports(a.ports)
        if a.timeout:
            pol.timeout = a.timeout
        if a.rate is not None:
            pol.rate = a.rate
        pol.active = a.active
        pol.discovery = not a.no_discovery
        pol.dns = not a.no_dns
        pol.http = not a.no_http
        pol.tls = not a.no_tls
        pol.dns_server = a.dns_server or ""
        prog = None
        if not a.quiet:
            def prog(e):
                if e["event"] == "start":
                    print(f"scanning {e['hosts']} host(s), {e['ports']} port(s)...", file=sys.stderr)
                elif e["event"] == "host":
                    print(f"  {e['address']}: {'alive' if e['alive'] else 'no response'}", file=sys.stderr)
        res = asyncio.run(run_scan(a.target, sc, pol, prog))
    except (ScopeError, PortSpecError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    d = res.to_dict()
    d["digest"] = res.digest()
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            f.write(to_json(d))
    if a.csv:
        base = a.csv
        open(base + "-findings.csv", "w", encoding="utf-8").write(findings_csv(d))
        open(base + "-services.csv", "w", encoding="utf-8").write(services_csv(d))
    if a.format == "json":
        print(to_json(d))
    else:
        print_result(d, a.verbose)
        print(f"\nresult digest: {d['digest']}")
    worst = max([SEVERITY_RANK[f["severity"]] for h in d["hosts"] for f in h["findings"]] or [0])
    return 10 if (a.fail_on and worst >= SEVERITY_RANK[a.fail_on]) else 0


def cmd_diff(a):
    old, new = json.load(open(a.old)), json.load(open(a.new))
    d = diff_scans(old, new)
    if a.format == "json":
        print(to_json(d))
    else:
        print("Attack-surface changes:", json.dumps(d["summary"]))
        for k in ("new_assets", "disappeared_assets"):
            if d[k]:
                print(f"  {k}: {', '.join(d[k])}")
        for addr, ch in d["assets"].items():
            print(f"  {addr}: opened {ch['opened']} closed {ch['closed']} service changes {ch['service_changes']}")
        for f in d["new_findings"]:
            print(f"  NEW      {f['severity']:<8} {f['asset']}:{f['port'] or '-'} {f['title']}")
        for f in d["resolved_findings"]:
            print(f"  RESOLVED {f['severity']:<8} {f['asset']}:{f['port'] or '-'} {f['title']}")
        for ch in d["changed_certificates"]:
            print(f"  CERT CHANGED {ch}")
    return 0


def cmd_bench(a):
    from .lab import Lab, score

    async def go():
        runs = []
        async with Lab() as lab:
            sc = Scope.from_rules(["127.0.0.1"])
            pol = ScanPolicy(ports=lab.port_spec, active=True, dns=False, timeout=1.0)
            digs = []
            for i in range(a.runs):
                r = await run_scan(["127.0.0.1"], sc, pol)
                d = r.to_dict()
                runs.append(score(d["hosts"][0], lab.truth))
                digs.append(r.digest())
        return runs, digs
    runs, digs = asyncio.run(go())
    print("NEXUS accuracy benchmark against the built-in lab (known ground truth)")
    print(json.dumps(runs[0], indent=2))
    print(f"runs: {len(runs)}  reproducible: {len(set(digs)) == 1}  digest: {digs[0]}")
    return 0 if len(set(digs)) == 1 and runs[0]["open_f1"] == 1.0 else 1


def build_parser():
    p = argparse.ArgumentParser(prog="nexus", description="NEXUS Recon: authorized network reconnaissance.")
    p.add_argument("--version", action="version", version=f"nexus {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="check the environment").set_defaults(fn=cmd_doctor)
    s = sub.add_parser("scope", help="validate a scope and test targets against it")
    s.add_argument("--scope", help="scope file (JSON or text)")
    s.add_argument("--target", nargs="*", default=[], help="include rules (ad hoc scope)")
    s.add_argument("--exclude", nargs="*")
    s.add_argument("--allow-public", action="store_true")
    s.add_argument("--check", nargs="*", help="addresses/hosts to test against the scope")
    s.set_defaults(fn=cmd_scope)
    s = sub.add_parser("ports", help="expand a port spec")
    s.add_argument("spec")
    s.set_defaults(fn=cmd_ports)
    s = sub.add_parser("scan", help="run a scan")
    s.add_argument("target", nargs="+", help="IP, CIDR, range, hostname")
    s.add_argument("--scope", help="scope file; default scope = the targets themselves")
    s.add_argument("--exclude", nargs="*")
    s.add_argument("--allow-public", action="store_true", help="permit public (non-private) addresses")
    s.add_argument("--policy", default="standard", choices=["quick", "standard", "full", "stealth"])
    s.add_argument("-p", "--ports", help="override ports: 22,80,8000-8100 | top | quick | all")
    s.add_argument("--timeout", type=float)
    s.add_argument("--rate", type=float, help="max probes per second")
    s.add_argument("--active", action="store_true", help="enable active read-only checks (exposed files, AXFR, anonymous FTP)")
    s.add_argument("--no-discovery", action="store_true", help="skip host discovery, treat all as alive")
    s.add_argument("--no-dns", action="store_true")
    s.add_argument("--no-http", action="store_true")
    s.add_argument("--no-tls", action="store_true")
    s.add_argument("--dns-server")
    s.add_argument("--json", metavar="FILE", help="write full JSON result")
    s.add_argument("--csv", metavar="PREFIX", help="write PREFIX-findings.csv and PREFIX-services.csv")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--fail-on", choices=list(SEVERITY_RANK), help="exit 10 if a finding at/above this severity exists")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true")
    s.add_argument("-y", "--yes", action="store_true", help="confirm you are authorized to scan the targets")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("diff", help="compare two JSON scan results")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.set_defaults(fn=cmd_diff)
    s = sub.add_parser("login", help="log in to a NEXUS server (stores a token)")
    s.add_argument("--url"); s.add_argument("--username", required=True); s.add_argument("--totp")
    s.set_defaults(fn=lambda a: __import__("nexus.client", fromlist=["x"]).login(a))
    s = sub.add_parser("serve", help="run the API server")
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8000); s.add_argument("--database")
    s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("admin", help="administration on the local database")
    sa = s.add_subparsers(dest="act", required=True)
    x = sa.add_parser("create-user"); x.add_argument("username"); x.add_argument("--role", default="admin", choices=["admin", "analyst", "auditor", "viewer"])
    x.add_argument("--database"); x.set_defaults(fn=cmd_admin_create)
    from .platform.cli import add_parsers as _platform_parsers
    _platform_parsers(sub)
    s = sub.add_parser("bench", help="accuracy + reproducibility benchmark on the built-in lab")
    s.add_argument("--runs", type=int, default=3)
    s.set_defaults(fn=cmd_bench)
    return p


def cmd_serve(a):
    import uvicorn

    from .api.app import Settings, create_app
    st = Settings()
    if a.database:
        st.database_url = a.database
    uvicorn.run(create_app(st), host=a.host, port=a.port, log_level="info")
    return 0


def cmd_admin_create(a):
    import getpass

    from . import db, services
    from .api.app import Settings
    st = Settings()
    if a.database:
        st.database_url = a.database
    pw = os.environ.get("NEXUS_PASSWORD") or getpass.getpass("password: ")
    try:
        services.bootstrap_user(db.init_db(st.database_url), a.username, pw, a.role)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"created {a.role} {a.username}")
    return 0


REMOTE = {("scope", "list"), ("scan", "create"), ("scan", "status"), ("scan", "stop"), ("results", "show"),
          ("assets", "list"), ("report", "export"), ("user", "list"), ("audit", "show")}


def remote_parser():
    from . import client as cl
    p = argparse.ArgumentParser(prog="nexus")
    sub = p.add_subparsers(dest="cmd", required=True)

    def grp(name, action, fn, args):
        g = sub.choices.get(name) or sub.add_parser(name).add_subparsers(dest="act", required=True)
        if name not in sub.choices:
            pass
        s = g.add_parser(action)
        for flags, kw in args:
            s.add_argument(*flags, **kw)
        s.set_defaults(fn=fn)
    P = lambda: (("--project",), {"required": True})
    sc = sub.add_parser("scope").add_subparsers(dest="act", required=True)
    sc.add_parser("list").set_defaults(fn=cl.scope_list)
    sa = sub.add_parser("assets").add_subparsers(dest="act", required=True)
    x = sa.add_parser("list"); x.add_argument("--project", required=True); x.set_defaults(fn=cl.assets_list)
    ss = sub.add_parser("scan").add_subparsers(dest="act", required=True)
    x = ss.add_parser("create"); x.add_argument("targets", nargs="+"); x.add_argument("--project", required=True)
    x.add_argument("--scope", required=True); x.add_argument("--policy", default="standard"); x.add_argument("-p", "--ports")
    x.add_argument("--active", action="store_true"); x.add_argument("--wait", action="store_true"); x.set_defaults(fn=cl.scan_create)
    x = ss.add_parser("status"); x.add_argument("scan"); x.set_defaults(fn=cl.scan_status)
    x = ss.add_parser("stop"); x.add_argument("scan"); x.set_defaults(fn=cl.scan_stop)
    rs = sub.add_parser("results").add_subparsers(dest="act", required=True)
    x = rs.add_parser("show"); x.add_argument("--scan"); x.add_argument("--project"); x.add_argument("--status", default="open"); x.set_defaults(fn=cl.results_show)
    rp = sub.add_parser("report").add_subparsers(dest="act", required=True)
    x = rp.add_parser("export"); x.add_argument("--project", required=True); x.add_argument("--format", choices=["json", "csv"], default="json")
    x.add_argument("-o", "--output"); x.set_defaults(fn=cl.report_export)
    us = sub.add_parser("user").add_subparsers(dest="act", required=True)
    us.add_parser("list").set_defaults(fn=cl.user_list)
    au = sub.add_parser("audit").add_subparsers(dest="act", required=True)
    x = au.add_parser("show"); x.add_argument("--limit", type=int, default=50); x.add_argument("--verify", action="store_true"); x.set_defaults(fn=cl.audit_show)
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) >= 2 and (argv[0], argv[1]) in REMOTE:
        a = remote_parser().parse_args(argv)
        return a.fn(a) or 0
    if argv[:2] == ["scope", "validate"]:
        argv = ["scope"] + argv[2:]
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
