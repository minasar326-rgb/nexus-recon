"""Runs the log, service and sshd scenarios through the CURRENT checkout and prints a table. Run it in an older checkout
(git worktree of v2 commit b45073c) to get the 'before' column. Services use REAL nmap against local listeners."""
import json, os, socket, sys, tempfile, threading
from pathlib import Path
root = Path(sys.argv[1]).resolve(); sys.path.insert(0, str(root)); os.chdir(root)
from nexus.platform.engine import PlatformEngine, PathPolicy, Scope
out = {}
def run(e, mod, targets, scope, opts):
    r = e.submit(mod, targets, scope, opts, "demo"); e.wait(r.id, 180)
    res = r.result or {}
    return {"status": r.status, "findings": [(f["severity"], f["confidence"], f["title"]) for f in res.get("findings", [])],
            "suppressed": [(s["title"], s["reason"]) for s in res.get("suppressed", [])]}
fx = root / "tests" / "fixtures"
tmp = Path(tempfile.mkdtemp())
e = PlatformEngine(policy=PathPolicy([str(fx), str(tmp)], True), workers=1)
for f in ("auth_sample.log", "access_sample.log"):
    out[f] = run(e, "log_analysis", [str(fx / f)], None, {"year": 2026})
# sshd
rf = tmp / "rootfs"; (rf / "etc/ssh/sshd_config.d").mkdir(parents=True)
(rf / "etc/ssh/sshd_config.d/10.conf").write_text("PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
(rf / "etc/ssh/sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
out["sshd_config (Ubuntu-style drop-in)"] = run(e, "linux_audit", [], None, {"rootfs": str(rf)})
# real nmap on local listeners
def listener(banner):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8); stop = threading.Event()
    def loop():
        s.settimeout(0.2)
        while not stop.is_set():
            try: c, _ = s.accept()
            except OSError: continue
            try:
                c.sendall(banner); c.settimeout(3); c.recv(10)
            except OSError: pass
            finally: c.close()
    threading.Thread(target=loop, daemon=True).start(); return s.getsockname()[1]
pu = listener(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10\r\n"); pp = listener(b"SSH-2.0-OpenSSH_7.2p2\r\n")
dead = socket.socket(); dead.bind(("127.0.0.1", 0)); dead.listen(1); dp = dead.getsockname()[1]
threading.Thread(target=lambda: [dead.accept()[0].close() for _ in iter(int, 1)], daemon=True).start()
r = run(e, "service_enum", ["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), {"ports": f"{pu},{pp},{dp}"})
r["ports"] = {"ubuntu_build": pu, "upstream_build": pp, "closes_immediately": dp}
out["service_enum (real nmap, local listeners)"] = r
e.shutdown()
print(json.dumps(out, indent=1))
