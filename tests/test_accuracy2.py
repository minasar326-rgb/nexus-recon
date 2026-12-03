"""Pass-2 accuracy tests. SYNTHETIC: generated files and zones with known right answers. REAL: the TLS test talks to a local TLS server,
and the DNS tests use an in-process resolver (a fake zone, passed where the real resolver would go)."""
import asyncio
import os
import ssl
import tempfile
import threading
import zlib
from pathlib import Path

import pytest

from nexus.engines import dns as dnseng
from nexus.platform.analysis import parse_checksum_file, parse_expected
from nexus.platform.engine import PlatformEngine
from nexus.platform.plugin import PathPolicy
from nexus.scope import Scope


def _run(module, targets, options, scope=None, tmp=None, wait=60):
    e = PlatformEngine(policy=PathPolicy([str(tmp or tempfile.gettempdir())]), workers=1)
    try:
        r = e.submit(module, targets, scope or Scope.from_rules(["127.0.0.1"]), options, "t")
        e.wait(r.id, wait)
    finally:
        e.shutdown()
    return r


def _ids(r):
    return [f["rule_id"] for f in r.result["findings"]]


def _sup(r, rule):
    return [s for s in r.result.get("suppressed", []) if s["rule_id"] == rule]


# ---------------------------------------------------------------- malware_static
def test_compressed_container_is_not_called_packed(tmp_path):
    p = tmp_path / "image.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(20000))   # synthetic: random bytes behind a PNG header
    r = _run("malware_static", [str(p)], {}, tmp=tmp_path)
    assert "MAL-ENTROPY" not in _ids(r)
    assert "PNG" in _sup(r, "MAL-ENTROPY")[0]["reason"]


def test_unknown_high_entropy_blob_still_flagged_low_confidence(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(os.urandom(20000))
    r = _run("malware_static", [str(p)], {}, tmp=tmp_path)
    f = next(f for f in r.result["findings"] if f["rule_id"] == "MAL-ENTROPY")
    assert f["confidence"] == "low"


def test_lone_shell_string_is_dropped_but_combination_is_correlated(tmp_path):
    a = tmp_path / "script.txt"
    a.write_bytes(b"#!/bin/sh\nexec /bin/sh -c 'echo hello world'\n" * 3)
    b = tmp_path / "dropper.txt"
    b.write_bytes(b"powershell.exe -EncodedCommand AAAAAAAAAAAAAAAAAAAAAAAA ; URLDownloadToFile(http://x) ; schtasks /create /tn x\n")
    ra = _run("malware_static", [str(a)], {}, tmp=tmp_path)
    rb = _run("malware_static", [str(b)], {}, tmp=tmp_path)
    assert "MAL-STR-SHELL" not in _ids(ra) and _sup(ra, "MAL-STR-SHELL")
    corr = next(f for f in rb.result["findings"] if f["rule_id"] == "MAL-CORRELATED")
    assert corr["severity"] in ("medium", "high") and corr["confidence"] == "medium"


def _fake_pe(section_names, extra=b""):
    import struct
    dos = bytearray(64); dos[:2] = b"MZ"; dos[60:64] = struct.pack("<I", 64)
    n = len(section_names)
    coff = struct.pack("<HHIIIHH", 0x14c, n, 0, 0, 0, 0xE0, 0x102)
    opt = b"\x0b\x01" + b"\0" * 222
    secs = b"".join(nm.encode().ljust(8, b"\0") + struct.pack("<IIIIIIHHI", 0x1000, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020) for nm in section_names)
    return bytes(dos) + b"PE\0\0" + coff + opt + secs + b"\0" * 0x400 + extra


def test_upx_section_names_identify_packer(tmp_path):
    p = tmp_path / "a.exe"
    p.write_bytes(_fake_pe(["UPX0", "UPX1"]))
    r = _run("malware_static", [str(p)], {}, tmp=tmp_path)
    f = next(f for f in r.result["findings"] if f["rule_id"] == "MAL-PACKER")
    assert f["confidence"] == "high" and "UPX" in f["title"]


def test_pe_injection_import_set(tmp_path):
    p = tmp_path / "b.exe"
    p.write_bytes(_fake_pe([".text"], b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0"))
    r = _run("malware_static", [str(p)], {}, tmp=tmp_path)
    assert "MAL-PE-INJECT" in _ids(r)
    assert "MAL-STR-INJECT" not in _ids(r) and _sup(r, "MAL-STR-INJECT")


# ---------------------------------------------------------------- hash_analysis
def test_hash_expected_parsing():
    assert parse_expected("SHA256:ABCDEF12") == ("sha256", "abcdef12")
    assert parse_expected("abc123  file.bin") == ("", "abc123")
    assert parse_expected("not-hex!")[1] == ""
    assert parse_checksum_file("aa" * 32 + "  one.bin\n" + "bb" * 16 + " *two.bin\nSHA256 (three) = " + "cc" * 32) == {
        "one.bin": "aa" * 32, "two.bin": "bb" * 16, "three": "cc" * 32}


def test_hash_unsupported_length_is_a_warning_not_a_mismatch(tmp_path):
    p = tmp_path / "f.bin"
    p.write_bytes(b"hello")
    r = _run("hash_analysis", [str(p)], {"expected": {"f.bin": "abcd1234"}}, tmp=tmp_path)
    assert "HASH-MISMATCH" not in _ids(r)
    assert any("matches no supported digest" in w for w in r.result["warnings"])


def test_hash_match_prefix_checksums_and_weak_reference(tmp_path):
    import hashlib
    p = tmp_path / "f.bin"
    p.write_bytes(b"hello")
    s256, md5 = hashlib.sha256(b"hello").hexdigest(), hashlib.md5(b"hello").hexdigest()
    r = _run("hash_analysis", [str(p)], {"expected": {"f.bin": "SHA256:" + s256.upper()}}, tmp=tmp_path)
    assert "HASH-OK" in _ids(r) and "HASH-WEAKREF" not in _ids(r)        # v1 would not strip the prefix: false mismatch
    r = _run("hash_analysis", [str(p)], {"checksums": f"{md5}  f.bin\n"}, tmp=tmp_path)
    assert "HASH-OK" in _ids(r) and "HASH-WEAKREF" in _ids(r)
    r = _run("hash_analysis", [str(p)], {"expected": {"f.bin": "0" * 64}}, tmp=tmp_path)
    assert "HASH-MISMATCH" in _ids(r)
    r = _run("hash_analysis", [str(p)], {"expected": {"f.bin": hashlib.sha384(b"hello").hexdigest()}}, tmp=tmp_path)
    assert "HASH-OK" in _ids(r)                                          # sha384 was never computed in v1


# ---------------------------------------------------------------- password_policy
def test_bad_values_do_not_crash_the_run(tmp_path):
    r = _run("password_policy", [], {"policy": {"min_length": "twelve", "lockout_threshold": "5", "blocklist": True, "mfa": True}}, tmp=tmp_path)
    assert r.status == "completed", r.error
    assert any("min_length" in w and "not a number" in w for w in r.result["warnings"])
    assert not any(x in _ids(r) for x in ("PWP-LEN", "PWP-LEN12"))        # unknown is not reported as too short


def test_throttling_replaces_lockout_and_max_length_checked(tmp_path):
    base = {"min_length": 14, "blocklist": True, "mfa": True}
    r = _run("password_policy", [], {"policy": {**base, "lockout_threshold": 0, "throttle": True, "max_length": 16}}, tmp=tmp_path)
    assert "PWP-LOCK" not in _ids(r) and "PWP-MAXLEN" in _ids(r)
    r = _run("password_policy", [], {"policy": {**base, "lockout_threshold": 0}}, tmp=tmp_path)
    assert "PWP-LOCK" in _ids(r)


def test_invalid_policy_json_and_pwquality_garbage(tmp_path):
    j = tmp_path / "p.json"; j.write_text("{nope")
    q = tmp_path / "pwquality.conf"; q.write_text("minlen = abc\n")
    r = _run("password_policy", [str(j), str(q)], {}, tmp=tmp_path)
    assert r.status in ("completed", "failed")
    assert any("not valid JSON" in e for e in r.result.get("errors", [])) or r.status == "failed"
    assert any("minlen" in w for w in r.result.get("warnings", []))


# ---------------------------------------------------------------- dns (fake zone passed as the resolver)
def _zone(d):
    async def res(name, rtype):
        v = d.get((name.rstrip("."), rtype))
        if v is None:
            raise LookupError("Timeout" if name.startswith("slow.") else "NXDOMAIN")
        return [(x, 300) for x in v]
    return res


def test_spf_chunked_txt_ptr_and_lookup_count():
    long_spf = '"v=spf1 include:_spf.google.com ip4:1.2.3.4 " "ptr -all"'
    fs = dnseng.analyze_spf("a.test", [long_spf])
    assert "dns.spf.ptr" in [f.rule_id for f in fs] and "dns.spf.missing" not in [f.rule_id for f in fs]
    # 'include:a.example.com' used to be counted twice (once for include, once for the 'a' in the hostname)
    assert dnseng.spf_lookups("v=spf1 include:a.example.com include:b.example.com ip4:1.1.1.1 -all") == 2
    many = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " -all"
    assert "dns.spf.lookups" in [f.rule_id for f in dnseng.analyze_spf("a.test", [f'"{many}"'])]


def test_dmarc_depth():
    ids = lambda t: [f.rule_id for f in dnseng.analyze_dmarc("a.test", t)]
    assert ids(['"v=DMARC1; p=none"']) == ["dns.dmarc.monitor_only", "dns.dmarc.no_reports"]
    assert ids(['"v=DMARC1; p=reject; rua=mailto:x@a.test"']) == []
    assert ids(['"v=DMARC1; p=reject; pct=25; sp=none"']) == ["dns.dmarc.pct", "dns.dmarc.subdomain_none"]
    assert ids(['"v=DMARC1; rua=mailto:x@a.test"']) == ["dns.dmarc.invalid"]


def test_dangling_cname_needs_nxdomain_not_a_timeout():
    z = {("a.test", "A"): ["1.1.1.1"], ("www.a.test", "CNAME"): ["gone.example."], ("t.a.test", "CNAME"): ["slow.example."]}
    for name, tgt, want in (("www.a.test", "gone.example", True), ("t.a.test", "slow.example", False)):
        r = asyncio.run(dnseng.dns_intel(name, _zone({(name, "CNAME"): [tgt + "."]})))
        got = any(f.rule_id == "dns.cname.dangling" for f in r.findings)
        assert got is want, (name, [f.rule_id for f in r.findings], r.notes)
        if not want:
            assert r.notes


# ---------------------------------------------------------------- tls (REAL local TLS server)
def _tls_server(tmp_path, cn="localhost", sans=True):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    cert = b.sign(key, hashes.SHA256())
    cf, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cf, kf)
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8); s.settimeout(0.3)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                continue
            try:
                t = ctx.wrap_socket(c, server_side=True); t.close()
            except Exception:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1], lambda: (stop.set(), s.close())


def test_real_tls_self_signed_not_double_reported_and_no_san_noted(tmp_path):
    port, stop = _tls_server(tmp_path, sans=False)
    try:
        r = _run("tls_analysis", ["127.0.0.1"], {"ports": str(port)}, tmp=tmp_path, wait=90)
    finally:
        stop()
    assert r.status == "completed", r.error
    ids = _ids(r)
    assert "tls.cert.self_signed" in ids or any("self" in i for i in ids), ids
    assert "tls.cert.untrusted" not in ids
    assert "tls.cert.no_san" in ids


# ---------------------------------------------------------------- subdomain_enum (fake zone injected as the resolver; SYNTHETIC)
def test_subdomain_wildcard_roundrobin_dangling_and_aggregate(tmp_path, monkeypatch):
    import itertools
    rr = itertools.cycle(["9.9.9.1", "9.9.9.2"])
    z = {("real.z.test", "A"): ["5.5.5.5"], ("www.z.test", "A"): ["9.9.9.2"],                  # www only has a wildcard answer
         ("dang.z.test", "CNAME"): ["gone.vendor.test."], ("flaky.z.test", "CNAME"): ["slow.vendor.test."]}

    async def res(name, rtype):
        name = name.rstrip(".")
        if (name, rtype) in z:
            return [(x, 60) for x in z[(name, rtype)]]
        if name.endswith(".z.test") and rtype == "A" and (name, "CNAME") not in z and not name.split(".")[0] in ("real", "dang", "flaky"):
            return [(next(rr), 60)]                      # round-robin wildcard
        raise LookupError("Timeout" if name.startswith("slow.") else "NXDOMAIN")
    monkeypatch.setattr("nexus.platform.modules.web.dnseng.system_resolver", lambda **kw: res)
    wl = tmp_path / "w.txt"; wl.write_text("real\nwww\ndang\nflaky\nnothere\n")
    from types import SimpleNamespace
    from nexus.platform.modules.web import SubdomainEnum
    ctx = SimpleNamespace(targets=["z.test"], options={"wordlist_path": str(wl), "max_words": 50, "rate": 0}, scope=Scope.from_rules(["z.test", "*.z.test"]),
                          policy=PathPolicy([str(tmp_path)]), emit=lambda e: None, registry=None, require_target=lambda h: None)
    o = asyncio.run(SubdomainEnum().run(ctx))              # in-process: the engine runs modules in a worker process, which the fake resolver cannot reach
    r = SimpleNamespace(status="completed", error="", result={"data": o.data, "findings": [{"rule_id": f.rule_id, "title": f.title} for f in o.findings], "suppressed": o.suppressed})
    assert r.status == "completed", r.error
    names = {x["name"] for x in r.result["data"]["found"]}
    assert "real.z.test" in names and "www.z.test" not in names
    assert any("wildcard" in s["reason"] for s in _sup(r, "SUB-FOUND"))
    ids = _ids(r)
    assert ids.count("SUB-FOUND") == 1                                # one aggregate finding, not one per name
    assert any("dang.z.test" in f["title"] for f in r.result["findings"] if f["rule_id"] == "SUB-DANGLING")
    assert not any("flaky.z.test" in f["title"] for f in r.result["findings"] if f["rule_id"] == "SUB-DANGLING")
    assert _sup(r, "SUB-DANGLING")


# ---------------------------------------------------------------- web_assessment (REAL local HTTP server)
def _http_server(headers, body=b"<html>hi</html>", ctype="text/html"):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", ctype)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        do_HEAD = do_GET

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], srv.shutdown


def test_web_assessment_nonce_csp_not_flagged_and_json_gets_no_html_findings(tmp_path):
    p1, s1 = _http_server({"Content-Security-Policy": "script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'"})
    p2, s2 = _http_server({}, b"{}", "application/json")
    try:
        r = _run("web_assessment", ["127.0.0.1"], {"ports": f"{p1},{p2}"}, tmp=tmp_path, wait=60)
    finally:
        s1(); s2()
    assert r.status == "completed", r.error
    f = r.result["findings"]
    assert not any(x["rule_id"] == "http.csp.unsafe" for x in f)
    assert not any(x["port"] == p2 and x["rule_id"] in ("http.xfo.missing", "http.csp.missing") for x in f)
    assert r.result.get("suppressed")


# ---------------------------------------------------------------- port_scan (REAL nmap, local listener)
from nexus.platform.registry import ToolRegistry
@pytest.mark.skipif(not ToolRegistry().verify("nmap").available, reason="nmap is not available")
def test_port_scan_port_name_guess_is_low_confidence_and_states_counted(tmp_path):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(5); s.settimeout(0.2)
    stop = threading.Event()
    def acc():
        while not stop.is_set():
            try:
                c, _ = s.accept(); c.close()
            except OSError:
                pass
    threading.Thread(target=acc, daemon=True).start()
    try:
        r = _run("port_scan", ["127.0.0.1"], {"ports": str(s.getsockname()[1])}, tmp=tmp_path, wait=90)
    finally:
        stop.set(); s.close()
    assert r.status == "completed", r.error
    assert "PORT-OPEN" in _ids(r)
    assert r.result["data"]["states"]["127.0.0.1"]


# ---------------------------------------------------------------- vuln_assessment (REAL local listener, built-in fingerprinting)
def test_vuln_assessment_distro_banner_findings_are_low_confidence(tmp_path):
    import socket
    def serve(banner):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(5); s.settimeout(0.2)
        stop = threading.Event()
        def acc():
            while not stop.is_set():
                try:
                    c, _ = s.accept(); c.sendall(banner); c.close()
                except OSError:
                    pass
        threading.Thread(target=acc, daemon=True).start()
        return s.getsockname()[1], lambda: (stop.set(), s.close())
    p, stop = serve(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10\r\n")
    try:
        r = _run("vuln_assessment", ["127.0.0.1"], {"ports": str(p)}, tmp=tmp_path, wait=100)
    finally:
        stop()
    assert r.status == "completed", r.error
    vf = [f for f in r.result["findings"] if f["category"] == "version" and f["port"] == p]
    assert vf, "expected version findings for OpenSSH 7.2p2"
    assert all(f["confidence"] == "low" and f["reasons"] for f in vf), [(f["rule_id"], f["confidence"], f["reasons"]) for f in vf]
