# NEXUS Recon

**Authorized-targets-only network reconnaissance platform.** NEXUS does not just list open ports: it ties each host to its services, certificates, DNS records, risks and historical changes, and every finding carries evidence, a confidence level, a safe retest command and a fix.

> ⚠️ Use only on systems you own or are explicitly authorized to test. Every scan is gated by a **scope** (what is allowed) and requires explicit confirmation (`--yes`).

**بالعربي:** منصة استطلاع أمني للشبكات: بتكتشف الأجهزة والمنافذ والخدمات، وتحلل DNS وشهادات TLS وأمان HTTP، وتربط النتائج ببعض وبتحسب درجة الخطورة، وتقارن الفحوصات عبر الزمن. كل نتيجة معاها دليل ودرجة ثقة وطريقة إعادة اختبار آمنة. بتشتغل بدون Root وبدون أي أدوات خارجية، ولا تفحص أي هدف خارج النطاق المصرح.

## Status

| Stage | Content | State |
|---|---|---|
| 1 | Recon engine + CLI | done |
| 2 | Storage + REST API (SQLite/PostgreSQL, auth, MFA, RBAC, API keys, hash-chained audit) | done |
| 3 | Web dashboard (Arabic RTL default / English toggle, 16 pages, SVG topology) | done |
| 4 | Signed reports (HTML/PDF/JSON/CSV, technical + executive, ar/en), Docker, hardening, full docs | done |

**127 tests, 90% coverage**, including property-based tests (hypothesis) and a full lab end-to-end. See `docs/` for the API reference, Arabic user guide, deployment and hardening.

## Engineering goals and how they are measured

| Goal | How it is verified |
|---|---|
| Accuracy | `nexus bench` scans a built-in lab with **known ground truth** and prints port-state accuracy, open-port precision/recall/F1, service and product/version identification accuracy. Current: 1.0 on all. |
| Reproducibility | Every result has a `digest` computed without volatile fields (timestamps, RTT). Repeated scans of an unchanged target give the same digest (tested). |
| Safety | Scope gate on every target, every resolved address and every HTTP redirect. Public addresses need `--allow-public`. Link-local (cloud metadata) never scanned. No root. Active checks are opt-in. |
| Honesty | Port-number guesses are labelled `confidence=low`; version-based findings are `verification=inferred`, directly observed facts are `observed`. Untestable TLS protocols are reported as `untestable`, not as "not supported". |

## Past exposure (purged)

Earlier commits once contained a `.nexus_secret` and a `nexus.db`. They were removed from the entire git history (rewritten with git-filter-repo) and both files are gitignored. A secret is never shipped: a fresh one is generated at first run (`.nexus_secret`, mode 0600) or taken from `NEXUS_SECRET`.

Because the old repo was public, treat the old secret as compromised anyway. If you ever cloned or deployed the pre-purge version:
1. Delete `.nexus_secret` and any `nexus.db` that came from it, then create users again.
2. Re-clone instead of pulling (history was rewritten, old clones still contain the old files).

## Quick start

```bash
git clone https://github.com/minasar326-rgb/nexus-recon && cd nexus-recon
./run.sh          # venv + install + doctor + bench
./run.sh serve    # same, then start the dashboard on :8000
```

## Install

```bash
git clone https://github.com/minasar326-rgb/nexus-recon && cd nexus-recon
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # httpx, dnspython, cryptography
python -m nexus doctor
```
Python 3.10+. No root, no Nmap, no raw sockets needed (Nmap/TShark/Masscan are optional future adapters).

## Quick start

```bash
python -m nexus bench                                   # prove accuracy + reproducibility on the local lab
python -m nexus scan 192.168.1.0/24 --yes               # your own LAN
python -m nexus scan lab.example.com -y --active --json out.json --csv out
python -m nexus diff old.json new.json                  # what changed?
```

## Commands

| Command | Purpose |
|---|---|
| `nexus doctor` | environment check (python, openssl, dependencies, privileges, optional tools) |
| `nexus scope --target R... [--exclude R...] [--scope FILE] [--allow-public] [--check X...]` | validate a scope and test addresses against it (exit 1 if any denied) |
| `nexus ports SPEC` | expand a port spec (`22,80,8000-8100`, `top`, `quick`, `all`) |
| `nexus scan TARGET...` | run a scan (below) |
| `nexus diff OLD.json NEW.json [--format json]` | attack-surface change detection |
| `nexus bench [--runs N]` | accuracy and reproducibility benchmark on the built-in lab |

### `nexus scan` options

| Option | Meaning |
|---|---|
| `TARGET...` | IP, CIDR, range `a-b`, or host name |
| `--scope FILE` | scope file (JSON or text, see below); default scope = the targets themselves |
| `--exclude R...` | never touch these |
| `--allow-public` | allow non-private addresses (you confirm authorization) |
| `--policy quick|standard|full|stealth` | quick = 24 ports; standard = ~80 common ports; full = all 65535; stealth = slow and low concurrency |
| `-p, --ports SPEC` | override ports |
| `--timeout S`, `--rate N` | connect timeout, max probes/second |
| `--active` | enable read-only active checks: exposed `.git/.env/...` (content-verified), anonymous FTP, DNS AXFR on in-scope name servers |
| `--no-discovery / --no-dns / --no-http / --no-tls` | disable a module |
| `--dns-server IP` | use a specific resolver |
| `--json FILE`, `--csv PREFIX`, `--format json` | outputs |
| `--fail-on SEVERITY` | exit 10 if a finding at/above that severity exists (CI use) |
| `-y/--yes`, `-v`, `-q` | confirm authorization, verbose, quiet |

Exit codes: `0` ok, `1` check failed, `2` invalid input/out of scope, `3` authorization not confirmed, `10` `--fail-on` hit.

### Scope file

```
# lab.scope  (text format)
10.0.0.0/24
lab.example.com
*.dev.example.com
!10.0.0.5          # exclusion always wins
allow_public       # only if you really are authorized for public addresses
```
JSON form: `{"name":"lab","include":["10.0.0.0/24"],"exclude":["10.0.0.5"],"allow_public":false}`.

## Platform mode (API + users)

```bash
export NEXUS_SECRET="$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')"   # or let NEXUS create .nexus_secret (0600)
python -m nexus admin create-user admin --role admin      # first admin (password prompt; 12+ chars, mixed case, digit)
python -m nexus serve --port 8000                          # API docs: http://127.0.0.1:8000/docs
python -m nexus login --url http://127.0.0.1:8000 --username admin
```
Workflow: create project → analyst proposes a **scope** → an **admin approves** it → scans may run only inside approved scopes (re-checked at execution; a revoked scope stops queued scans).

| Command (needs `nexus login` or `NEXUS_API_KEY`) | Purpose |
|---|---|
| `nexus scope list` / `nexus scope validate ...` | list API scopes / validate locally |
| `nexus scan create TARGET... --project P --scope S [--policy] [-p] [--active] [--wait]` | queue a scan |
| `nexus scan status ID` / `nexus scan stop ID` | progress / cooperative stop |
| `nexus results show [--scan ID] [--project P] [--status open]` | services and findings |
| `nexus assets list --project P` | asset inventory with risk |
| `nexus report export --project P --format json|csv [-o FILE]` | export findings |
| `nexus user list` | users (admin) |
| `nexus audit show [--limit N] [--verify]` | audit log and hash-chain verification |
| `nexus admin create-user NAME --role R [--database URL]` | bootstrap users locally |

**Settings (environment):** `NEXUS_DATABASE_URL` (default `sqlite:///nexus.db`; PostgreSQL: `postgresql+psycopg://user:pw@host/db`), `NEXUS_SECRET`, `NEXUS_TOKEN_TTL_MIN` (60), `NEXUS_ADMIN_IPS` (CIDR allow-list for admin actions), `NEXUS_VIEWER_EXPORT=1`, `NEXUS_FOUR_EYES=1` (a scope's creator cannot approve it), `NEXUS_CORS_ORIGINS`.

**Roles:** admin (all) · analyst (run scans, view, export, review findings) · auditor (view, audit logs, export) · viewer (view; export only if `NEXUS_VIEWER_EXPORT=1`).
**Security controls:** scrypt password hashing, 12+ char policy, lockout after 5 failures (15 min), TOTP MFA, revocable JWT sessions (HS256 only, `alg=none` rejected), hashed API keys with rotation/expiry, hash-chained audit log (`/api/v1/audit/verify` detects any edit), security headers, SQL injection safe by construction (ORM, bound parameters), every sensitive action audited including denials.

## What the engine does

1. **Asset discovery**: TCP liveness (any SYN/ACK *or* RST proves the host is up), ARP cache MAC + vendor, reverse DNS.
2. **Port scan**: asyncio TCP connect; `open` / `closed` (RST) / `filtered` (silence or ICMP unreachable) with the reason; ambiguous results are retried so repeated scans agree.
3. **Service fingerprinting**: banner match, then harmless protocol probes (HTTP, Redis PING, memcached, PostgreSQL SSLRequest, TLS-wrapped HTTP); confidence `high/medium/low` and method recorded.
4. **TLS analysis**: certificate subject/issuer/SAN/validity/key/signature, self-signed and chain trust check, hostname match, TLS 1.0–1.3 support matrix.
5. **HTTP analysis**: HSTS, CSP, X-Content-Type-Options, clickjacking, Referrer-Policy, cookie flags, version disclosure, HTTP→HTTPS redirect, TRACE, CORS reflection. Redirects are re-checked against scope (SSRF guard).
6. **DNS intelligence**: A/AAAA/MX/NS/TXT/CNAME/SOA/CAA, SPF/DMARC/CAA analysis, dangling CNAME, wildcard detection, AXFR (active, in-scope servers only).
7. **Risk engine**: curated rules → severity, confidence, verification, score 0–100 and reasons; see [docs/risk-model.md](docs/risk-model.md).
8. **Correlation**: finding de-duplication by stable fingerprint, asset/service/certificate/finding graph, scan-to-scan diff.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q            # 88 tests: unit, property-based (Hypothesis), integration against the lab
python -m pytest --cov=nexus   # coverage
```

## Platform (tools, privilege, modules)

See [docs/platform.md](docs/platform.md): 15 modules, real tool registry, privilege model, plugins, reports and an honest tested/untested matrix.

## Docs
[Architecture](docs/architecture.md) · [Risk model](docs/risk-model.md) · [Security & permissions](docs/security.md) · [API reference](docs/api.md) · [User guide (AR)](docs/user-guide.md) · [Deployment](docs/deployment.md) · [Hardening](docs/hardening.md)

## License
MIT
