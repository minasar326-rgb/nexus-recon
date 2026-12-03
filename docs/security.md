# Security and permissions

* **No root.** Core uses TCP connect, DNS and HTTP only. `nexus doctor` warns if run as root.
* **Privilege separation (design for later stages).** API process: standard user. Network worker: only the capabilities a module needs (e.g. `CAP_NET_RAW` for a future SYN scanner, never `CAP_SYS_ADMIN` or `CAP_DAC_READ_SEARCH`). Packet capture: dedicated account. Database: dedicated limited roles (`nexus_api`, `nexus_worker`, `nexus_readonly`, `nexus_auditor`, `nexus_migrator`).
* **Scope gate.** Include/exclude rules (IP, CIDR, range, host, `*.domain`), exclusions win, public addresses opt-in, link-local/multicast never, names re-checked after DNS resolution, redirects re-checked (SSRF).
* **Authorization confirmation** required for every scan (`--yes` / prompt).
* **Active checks are opt-in** (`--active`) and read-only: GET of well-known paths verified by content, anonymous FTP login test, AXFR request. Nothing is exploited, nothing is modified, no passwords are guessed.
* **Evidence hygiene.** Cookie values are never stored; secrets seen in exposed files are redacted in evidence.
* **Rate control** with `--rate`, `stealth` policy.
* Report vulnerabilities in NEXUS itself via GitHub security advisories.
