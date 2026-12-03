# Architecture

```
CLI / (API, dashboard: later stages)
        │
   runner.run_scan ── scope gate (targets, resolved IPs, redirects)
        │
 discovery → portscan → fingerprint → tls → http        dns (domains)
        └───────────── risk (rules) ────────────────────────┘
                         │
                  correlate (dedupe, graph, diff)
                         │
                   ScanResult (JSON, digest) → export (JSON/CSV)
```
* `nexus/scope.py` authorization gate. `nexus/models.py` data model with stable ids. `nexus/engines/*` independent engines (no engine depends on another; the runner composes them), so external tools can later be added as adapters without touching the core.
* Everything is `asyncio`; concurrency is bounded by semaphores and an optional token-bucket rate limiter.
* Determinism: all outputs are sorted; volatile fields are excluded from `digest`.
* `nexus/lab.py` is a local lab with ground truth used by `bench` and the tests.

## Data model (stable ids)
Asset = sha256("asset"+address); Service = (port, proto, name); Finding fingerprint = (rule_id, asset, port). Same fingerprint across scans = same finding, which is what makes diff and history work.

## Roadmap
Stage 2: SQLAlchemy models for the spec's tables (users, roles, permissions, projects, scopes, assets, scans, scan_jobs, results, services, vulnerabilities, certificates, dns_records, evidence, audit_logs, api_keys, reports), FastAPI, JWT + API keys, RBAC (Admin/Analyst/Auditor/Viewer), hash-chained audit log. Stage 3: dashboard. Stage 4: reports, Docker.

## Stage 2 (implemented)
`nexus/db.py` 19 tables (spec's 18 + sessions). `nexus/services.py`: RBAC seed, hash-chained audit, `ingest()` (assets first/last seen, finding lifecycle open/resolved/false_positive/accepted, evidence), `ScanManager` (background thread per scan, cooperative stop, scope re-check at run time). `nexus/api/app.py`: REST API v1. The in-process worker replaces Redis; a Redis/Celery queue can be swapped in behind `ScanManager.submit` (documented extension point).
