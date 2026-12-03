# NEXUS platform layer

Everything here sits behind the existing scope gate. **No operation runs before authorization**: network targets must be inside an approved scope; file targets must be inside `NEXUS_LOCAL_ROOTS`; host audits need `NEXUS_ALLOW_HOST_AUDIT=1`. The isolated worker re-checks authorization on its own.

## Privilege model
- Not root by default. `nexus platform info` / `GET /api/v1/platform/system` report OS, user, root, capabilities, container, sudo state.
- Modes: `normal` (default) and `admin`. Sensitive operations (tool install, privileged scan options) need a one-time, time-limited approval by a different admin (`privilege.approve`). Self-approval is off unless `NEXUS_ALLOW_SELF_APPROVE` is set.
- Elevation is only `sudo -n -- <verified registered tool>`. NEXUS never asks for, stores or logs a password. Every request, decision and execution goes to the hash-chained audit log.
- **Root inside Docker is not root on the host.** Container root is limited by namespaces and the capability set; it becomes dangerous with `--privileged`, the Docker socket, host mounts or host network. Root on the host owns the machine. NEXUS runs as an unprivileged user in the image and the docker audit module flags privileged containers and socket mounts.

## Tools
`nexus platform tools [--plan]`. A tool shows `available` only after a real self-test run succeeded (version captured). States: available, not_installed, old_version, missing_dependency, selftest_failed. Install is an approval-gated, OS-specific plan, never silent.
Tools: nmap, dig, openssl, curl, ss, file, strings, docker, lynis.

## Modules (15)
network_discovery, port_scan, service_enum, dns_analysis, subdomain_enum, web_assessment, tls_analysis, http_headers, vuln_assessment, linux_audit, docker_audit, malware_static, hash_analysis, password_policy, log_analysis. List: `nexus platform modules`.
Network modules use nmap when really available (backend recorded in the result) and fall back to the built-in engine. Vulnerability findings from version banners are labelled `inferred`, not confirmed. Malware analysis is static only (hashes, entropy, headers, strings); samples are never executed.

## Architecture
Plugin modules (`NEXUS_PLUGIN_DIR`, entry point group, refused if the directory is writable by others), priority task queue, one isolated subprocess per run (scrubbed env, own session, rlimits, timeout, process-group kill, cancel), output caps, result digest, results in `module_runs`, audit log entries.

## Reports
`GET /api/v1/platform/runs/{id}/report?fmt=json|html|pdf&lang=ar|en`: test name, authorized target, tools and versions actually used, time, findings, severity, evidence, recommendations, errors and warnings. HTML is escaped; unavailable tools are listed as not used.

## Tested vs not tested (honest matrix)
| Item | Status |
|---|---|
| Python tests (existing 127 + platform) | 210 passed in the dev sandbox, with a static nmap 7.94 |
| nmap-backed scans | Tested locally against the built-in lab with a third-party static nmap binary (not shipped). CI installs the apt package, untested by the author |
| dig, openssl, curl, ss, file, strings | Real self-tests and module runs executed in the sandbox |
| Docker image build, compose up | **NOT built or tested**: no Docker in the dev environment. Dockerfile only reviewed statically (apt tool install added) |
| Docker live container audit | **NOT tested live** (no daemon). Parser tested on hand-written inspect fixtures |
| lynis | **NOT tested**: not installed here |
| Real root / sudo elevation | **NOT tested**: sandbox has no root and sudo is blocked. Command shape and approval logic tested with fakes |
| Tool install | Plan and approval logic tested; no package was actually installed |
| Windows / macOS | Not tested |
| Dashboard pages (Tools, Modules, Module runs, Privilege) | Built; checked by headless Chrome screenshots (AR + EN), no automated UI tests |
