"""Runs http_headers against LIVE local servers (real HTTP over 127.0.0.1) in the given checkout.
Servers are defined here: A redirects, B serves JSON, C serves HTML with a nonce-based CSP that also lists unsafe-inline, D serves bare HTML (real gap)."""
import json, os, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
root = Path(sys.argv[1]).resolve(); sys.path.insert(0, str(root)); os.chdir(root)
from nexus.platform.engine import PlatformEngine, PathPolicy, Scope
def mk(status, ctype, body, headers):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in headers.items(): self.send_header(k, v)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    s = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_address[1]
ports = {
 "A redirect (301 to /app)": mk(301, "text/html", b"", {"Location": "/app"}),
 "B JSON API": mk(200, "application/json", b'{"ok":true}', {"X-Content-Type-Options": "nosniff"}),
 "C HTML, CSP with nonce + unsafe-inline": mk(200, "text/html", b"<html>ok</html>", {"Content-Security-Policy": "default-src 'self'; script-src 'nonce-r4nd0m' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}),
 "D HTML, no security headers": mk(200, "text/html", b"<html>ok</html>", {}),
}
e = PlatformEngine(policy=PathPolicy([]), workers=1)
res = {}
for name, p in ports.items():
    r = e.submit("http_headers", ["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), {"ports": str(p)}, "demo"); e.wait(r.id, 60)
    x = r.result or {}
    res[name] = {"status": r.status, "findings": sorted(f["rule_id"] for f in x.get("findings", [])),
                 "filtered": [s["rule_id"] + ": " + s["reason"][:80] for s in x.get("suppressed", [])]}
e.shutdown(); print(json.dumps(res, indent=1))
