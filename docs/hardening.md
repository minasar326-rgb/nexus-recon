# Hardening & security model

## Privilege model

The scanner performs **unprivileged TCP connect() only**. There are no raw
sockets, no packet injection, no setuid helpers. Therefore:

- never run NEXUS as root (the CLI `doctor` command warns if you do);
- no `CAP_SYS_ADMIN`, no `CAP_NET_RAW`, no added capabilities of any kind;
- the Docker image drops ALL capabilities and sets `no-new-privileges`.

### Linux capabilities and privilege separation

| Concern | Approach |
|---|---|
| Network probing | Unprivileged `connect()` with rate limiting and per-host concurrency caps. |
| Filesystem | Container root FS read-only; writes confined to the data volume and `/tmp` tmpfs. |
| Secrets | `NEXUS_SECRET` via env/secret file (mode 0600); never logged. |
| Database | Runs as its own user; the app connects with least-privilege credentials. |
| Process | `no-new-privileges`, dedicated `nexus` user, PID 1 signal handling via uvicorn. |

## Authorized-targets-only, enforced in code

Every scan target passes the scope gate at three layers:

1. **CLI / API intake** - targets outside the approved scope are rejected before anything is queued (`422`).
2. **Resolution** - every IP a hostname resolves to is re-checked; out-of-scope resolutions are skipped with a note.
3. **Follow-through** - HTTP redirects and DNS zone-transfer attempts re-check the scope before connecting.

Public IP addresses additionally need an explicit `allow_public` flag. Link-local
addresses (cloud metadata endpoints) are never scanned. Active (intrusive) checks
are opt-in per scan. Queued scans cannot start if their scope's approval is revoked.

## Application security

- **Auth:** scrypt password hashing (stdlib), per-account lockout after 5 failures, optional TOTP MFA (RFC 6238), HS256 session tokens with expiry, revocable sessions, scoped API keys (hashed at rest).
- **RBAC:** admin / analyst / auditor / viewer. Every endpoint declares its permission; denials are audit-logged. Admin endpoints can be IP-restricted (`NEXUS_ADMIN_IPS`).
- **Audit:** append-only, hash-chained log (`row_hash = sha256(prev_hash + row)`). `GET /audit/verify` detects tampering or deletion.
- **Web:** strict self-only CSP on the dashboard, `no-cache`, security headers on every response, token in sessionStorage (not localStorage), SPA renders with `textContent` only (no HTML injection sink).
- **Rate limiting** on auth endpoints; uniform 401 for unknown user vs wrong password.
- **Reports:** sha256 + HMAC-SHA256 signature recorded per issue; `POST /reports/verify` proves a file matches what was issued.
- **Dependencies:** pinned minimum versions, stdlib-first design, no telemetry, no paid or third-party services.

## Honesty guarantees

- Findings carry `confidence` and are split into `observed` (directly verified) and `inferred` (version-based).
- TLS protocol versions that the local OpenSSL cannot test are reported `untestable`, never as "not supported".
- Every scan has a volatile-field-free digest: re-scanning an unchanged target reproduces it (tested).

## Tested guarantees (automated)

90%+ coverage over: scope parsing and denial paths, auth lockout, JWT tampering
and `alg=none`, TOTP RFC 6238 vectors, RBAC matrix, audit-chain tamper detection,
API key lifecycle, security headers, report signature verification, DNS/TLS/HTTP
engine edge cases, and a full end-to-end lab scan with known ground truth
(`nexus bench` accuracy 1.0).
