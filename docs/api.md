# NEXUS Recon REST API (v1)

Base URL: `/api/v1`. All endpoints except `/health` require authentication.
Authenticate with `Authorization: Bearer <token>` (from `POST /auth/login`) or `X-API-Key: <key>`.
The interactive OpenAPI schema is at `/docs` when the server runs.

## Auth

| Endpoint | Description |
|---|---|
| `POST /auth/login` | `{username, password, totp?}` -> `{access_token, ...}`. Locks after 5 failed attempts (admin unlock). |
| `POST /auth/logout` | Revokes the current session. |
| `GET /auth/me` | Current principal, roles and permissions. |
| `POST /auth/mfa/setup` | Start TOTP enrollment -> otpauth URL + secret. |
| `POST /auth/mfa/verify` | `{code}` -> activates MFA for the account. |
| `POST /auth/password` | Change own password (sessions revoked). |

## Users & API keys (admin)

| Endpoint | Description |
|---|---|
| `GET/POST /users` | List / create users. Roles: `admin`, `analyst`, `auditor`, `viewer`. |
| `PATCH /users/{id}` | Change role, activate/deactivate, reset password. |
| `POST /users/{id}/unlock` | Clear a login lockout. |
| `GET/POST/DELETE /api-keys` | Scoped API keys (shown once at creation). |

## Projects, scopes, scans

| Endpoint | Description |
|---|---|
| `GET/POST /projects` | Projects group assets, scans and findings. |
| `GET/POST /projects/{id}/scopes` | Authorized scope (include/exclude rules). |
| `POST /scopes/{id}/approve` | Admin approves a scope. **No approved scope, no scan.** |
| `POST /scopes/{id}/revoke` | Revoke approval (queued scans stop). |
| `POST /scans` | `{project_id, scope_id, targets, policy, ports?, active?}` -> 202. Targets outside the approved scope are rejected 422. |
| `GET /scans/{id}` | Status, progress, summary, result digest. |
| `POST /scans/{id}/stop` | Request stop. |
| `GET /scans/{id}/results` | Assets, services, certificates, findings of one scan. |
| `GET /scans/{a}/diff/{b}` | Attack-surface diff between two scans. |

## Assets & findings

| Endpoint | Description |
|---|---|
| `GET /projects/{id}/assets` | Assets with risk scores. |
| `GET /assets/{id}/history` | Per-scan port/service timeline of one asset. |
| `GET /projects/{id}/vulnerabilities?status=open` | Findings (severity, confidence, observed/inferred, evidence, remediation, retest). |
| `GET /vulnerabilities/{id}` | One finding with evidence. |
| `PATCH /vulnerabilities/{id}` | Review: `{status: false_positive|accepted, note}` (analyst+). Survives rescans. |

## Dashboard data

| Endpoint | Description |
|---|---|
| `GET /projects/{id}/dashboard` | Severity rollup, asset counts, riskiest assets, recent scans, newest findings. |
| `GET /projects/{id}/graph` | Asset -> service -> certificate/finding relationship graph (nodes + edges). |
| `GET /projects/{id}/changes` | Diff of the two most recent completed scans. |

## Reports (signed)

| Endpoint | Description |
|---|---|
| `GET /projects/{id}/report?kind=technical\|executive&fmt=html\|pdf\|json\|csv&lang=ar\|en` | Generates a signed report. Headers: `X-Report-Id`, `X-Report-SHA256`, `X-Report-Signature`. |
| `GET /projects/{id}/reports` | Issued report records (id, kind, fmt, lang, sha256, findings). |
| `POST /reports/verify` | `{report_id, sha256}` -> `{authentic: true|false}`. Re-hash the file you hold and verify it matches what the platform issued. |
| `GET /projects/{id}/export?fmt=json\|csv` | Raw findings export (unsigned; use `/report` for signed output). |

Signature: `HMAC-SHA256(server_secret, report_id + ":" + sha256(content))`.

## Audit

| Endpoint | Description |
|---|---|
| `GET /audit?limit=&action=` | Hash-chained audit log (admin/auditor). |
| `GET /audit/verify` | Verifies the chain; detects any tampered or deleted row. |

## Error model

`401` unauthenticated, `403` missing permission (audit-logged), `404` unknown object,
`422` validation (including out-of-scope scan targets), `423` account locked.
Rate limits apply to auth endpoints.
