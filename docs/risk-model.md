# Risk model

Finding score = `base(severity) × confidence_factor × (0.9 if inferred)`, capped at 100.

| severity | base | | confidence | factor |
|---|---|---|---|---|
| info | 0 | | low | 0.55 |
| low | 15 | | medium | 0.80 |
| medium | 40 | | high | 1.00 |
| high | 70 | | | |
| critical | 90 | | | |

Host score = highest finding score + 0.25 × sum of the next four, capped at 100.

**Confidence**: how sure we are the thing is true (banner/handshake seen = high; port-number guess = low).
**Verification**: `observed` (we measured it, e.g. Redis answered PING without auth) vs `inferred` (derived, e.g. vendor version from a banner). Version-based findings (CVE ids) are always `inferred`: banners can be patched or spoofed, so treat them as leads to confirm.
Every finding has: evidence (with collection time), remediation, references, a safe retest hint, and `reasons`.
Version rules cover only items we can cite (e.g. vsftpd 2.3.4 CVE-2011-2523, Apache 2.4.49/2.4.50 CVE-2021-41773/42013, Exim 4.87-4.91 CVE-2019-10149, OpenSSH ≤7.7 CVE-2018-15473, ProFTPD ≤1.3.5 CVE-2015-3306). CVSS import from NVD is planned (needs network + API; optional).
