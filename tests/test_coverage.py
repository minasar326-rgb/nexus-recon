"""Targeted coverage tests for pure helpers and error paths."""
import asyncio
import socket

import pytest

from nexus.engines import discovery, http as httpeng, net, tls
from nexus.engines import dns as dnseng
from nexus.runner import ScanPolicy, _is_ip, _resolve_host


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------- net
def test_rate_limiter():
    async def go():
        rl = net.RateLimiter(0)
        await rl.wait()                      # no rate -> returns at once
        rl = net.RateLimiter(500)
        await rl.wait()
        await rl.wait()                      # second call takes the pacing path
    run(go())


def test_tcp_probe_states():
    async def go():
        srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            state, reason, rtt = await net.tcp_probe("127.0.0.1", port, 1.0)
            assert state == "open" and rtt is not None
        finally:
            srv.close()
            await srv.wait_closed()
        state, reason, rtt = await net.tcp_probe("127.0.0.1", 1, 1.0)
        assert state == "closed" and reason == "conn-refused"
        state, reason, _ = await net.tcp_probe("10.255.255.1", 80, 0.3)
        assert state == "filtered"
    run(go())


# ---------------------------------------------------------------- discovery
def test_arp_table(tmp_path):
    f = tmp_path / "arp"
    f.write_text("IP address       HW type     Flags       HW address            Mask     Device\n"
                 "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
                 "192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0\n")
    t = discovery.arp_table(str(f))
    assert t == {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}
    assert discovery.arp_table(str(tmp_path / "missing")) == {}


def test_vendor_and_os_hints():
    assert discovery.vendor_for("") == ""
    assert discovery.vendor_for("02:11:22:33:44:55") == "randomized/private MAC"
    assert discovery.vendor_for("ff:ee:dd:cc:bb:aa") == "" or isinstance(discovery.vendor_for("ff:ee:dd:cc:bb:aa"), str)
    assert discovery.guess_os(None) == ""
    assert "Linux" in discovery.guess_os(64)
    assert "Windows" in discovery.guess_os(128)
    assert "network device" in discovery.guess_os(200)


def test_is_name_and_sortkey():
    assert discovery._is_name("example.com") is True
    assert discovery._is_name("192.168.0.1") is False
    assert discovery._is_name("::1") is False
    addrs = sorted(["example.com", "10.0.0.2", "10.0.0.1"], key=discovery._sortkey)
    assert addrs == ["10.0.0.1", "10.0.0.2", "example.com"]


def test_probe_host_closed_loopback():
    async def go():
        alive, why = await discovery.probe_host("127.0.0.1", timeout=0.4, ports=(1, 2, 3))
        return alive, why
    alive, why = run(go())
    assert alive is True and "refused" in why          # RST from loopback proves the host is up


# ---------------------------------------------------------------- http
def test_parse_cookie_and_hsts():
    c = httpeng.parse_cookie("sessionid=abc; Path=/; HttpOnly; Secure; SameSite=Lax")
    assert c["name"] == "sessionid" and c["httponly"] and c["secure"] and c["samesite"] == "lax" and c["session_like"]
    c2 = httpeng.parse_cookie("prefs=x; Path=/")
    assert not c2["session_like"] and not c2["httponly"]
    h = httpeng.parse_hsts("max-age=31536000; includeSubDomains; preload")
    assert h["max_age"] == 31536000 and h["include_subdomains"] and h["preload"]
    h2 = httpeng.parse_hsts("garbage")
    assert h2["max_age"] == 0


# ---------------------------------------------------------------- dns
def test_system_resolver_error_paths():
    res = dnseng.system_resolver(timeout=0.5, nameservers=["127.0.0.1"])
    with pytest.raises(LookupError):
        run(res("example.com", "A"))                    # nothing listens on 127.0.0.1:53


# ---------------------------------------------------------------- tls
def test_tls_helpers():
    assert tls._is_ip("1.2.3.4") and tls._is_ip("::1")
    assert not tls._is_ip("example.com")


def test_parse_certificate_lab():
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from nexus.lab import make_self_signed
    pem, _key = make_self_signed("test.local")
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    cert = tls.parse_certificate(der, 443, "test.local")
    assert "test.local" in cert.sans or "test.local" in cert.subject
    assert cert.key_type and cert.key_bits > 0
    assert cert.sig_algorithm and cert.sha256
    cert2 = tls.parse_certificate(der, 443, "other.host")
    assert cert2.hostname_match is False


# ---------------------------------------------------------------- runner
def test_policy_profiles():
    assert ScanPolicy.profile("quick").ports == "quick"
    assert ScanPolicy.profile("standard").name == "standard"
    assert ScanPolicy.profile("full").ports == "all"
    assert ScanPolicy.profile("stealth").rate == 20
    with pytest.raises(ValueError):
        ScanPolicy.profile("nope")


def test_runner_helpers():
    assert _is_ip("10.0.0.1") and not _is_ip("host")
    assert run(_resolve_host("localhost"))
    assert run(_resolve_host("nonexistent-host-nx.invalid")) == []


# ---------------------------------------------------------------- cli
class A:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _lab_dict():
    import asyncio
    from nexus.lab import Lab
    from nexus.runner import run_scan
    from nexus.scope import Scope

    async def go():
        async with Lab() as lab:
            r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]),
                               ScanPolicy(ports=lab.port_spec, dns=False, timeout=1.0))
            return r.to_dict()
    return asyncio.run(go())


def test_cli_doctor(capsys):
    from nexus import cli
    assert cli.cmd_doctor(A()) in (0, 1)
    out = capsys.readouterr().out
    assert "NEXUS Recon" in out and "openssl" in out


def test_cli_load_scope_excludes(tmp_path):
    from nexus import cli
    sc = cli.load_scope(A(target=["127.0.0.1"], exclude=["127.0.0.2"], allow_public=True, scope=None))
    assert sc.allow_public and len(sc.excludes) == 1
    f = tmp_path / "scope.txt"
    f.write_text("127.0.0.0/24\n")
    sc2 = cli.load_scope(A(target=[], exclude=None, allow_public=False, scope=str(f)))
    assert sc2.allows("127.0.0.9")


def test_cli_print_result_and_diff(tmp_path, capsys):
    import json
    from nexus import cli
    d = _lab_dict()
    cli.print_result(d, verbose=True)
    out = capsys.readouterr().out
    assert "127.0.0.1" in out and "open" in out
    old, new = tmp_path / "a.json", tmp_path / "b.json"
    old.write_text(json.dumps(d))
    d2 = _lab_dict()
    new.write_text(json.dumps(d2))
    assert cli.cmd_diff(A(old=str(old), new=str(new), format="text")) == 0
    out = capsys.readouterr().out
    assert "Attack-surface changes" in out
    assert cli.cmd_diff(A(old=str(old), new=str(new), format="json")) == 0
    assert '"summary"' in capsys.readouterr().out


def test_cli_scan_bad_policy(capsys):
    from nexus import cli
    rc = cli.cmd_scan(A(target=["127.0.0.1"], scope=None, exclude=None, allow_public=False, yes=True,
                        policy="nope", ports=None, timeout=None, rate=None, active=False,
                        no_discovery=False, no_dns=False, no_http=False, no_tls=False,
                        dns_server="", quiet=True, format="json", verbose=False, fail_on=None))
    assert rc == 2
    assert "unknown policy" in capsys.readouterr().err


def test_dns_intel_fake_resolver():
    from nexus.engines import dns as d

    async def fake(name, rtype):
        name = name.lower()
        if rtype == "A" and name == "corp.test":
            return [("10.0.0.5", 300)]
        if rtype == "A" and name.startswith("nexus-nx-"):          # wildcard answer
            return [("10.0.0.99", 60)]
        if rtype == "MX":
            return [("10 mail.corp.test.", 300)]
        if rtype == "TXT":
            return [("v=spf1 +all", 300)]                            # deliberately weak SPF
        if rtype == "CNAME":
            return [("gone.target.test.", 300)]                      # dangling
        raise LookupError("NoAnswer")

    r = run(d.dns_intel("corp.test", fake, None, active=False))
    rules = {f.rule_id for f in r.findings}
    assert "dns.wildcard" in rules and "dns.cname.dangling" in rules
    assert any("spf" in x for x in rules)
    assert r.addresses == ["10.0.0.5"]
    assert any(rec.rtype == "MX" for rec in r.records)


def test_tls_ec_certificate():
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    c = tls.parse_certificate(der, 443, "ec.test")
    assert c.key_type.startswith("EC-") and c.key_bits == 256
    assert c.self_signed and "ec.test" in c.subject


def test_cli_remote_parser_builds():
    from nexus import cli
    p = cli.remote_parser()
    a = p.parse_args(["scan", "status", "someid"])
    assert a.scan == "someid"



def test_client_config_and_table(tmp_path, monkeypatch, capsys):
    from nexus import client as cl
    conf = tmp_path / "conf.json"
    monkeypatch.setattr(cl, "CONF", conf)
    assert cl._load() == {}
    cl._save({"url": "http://x", "token": "t"})
    assert cl._load()["token"] == "t"
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    cl._table([], ["a", "b"])
    assert "(none)" in capsys.readouterr().out
    cl._table([{"sev": "high", "n": 3}], ["sev", "n"])
    out = capsys.readouterr().out
    assert "SEV" in out and "high" in out


def test_client_builder(monkeypatch):
    from nexus import client as cl
    monkeypatch.setattr(cl, "CONF", __import__("pathlib").Path("/nonexistent-dir-x/none.json"))
    monkeypatch.setenv("NEXUS_URL", "http://127.0.0.1:9000")
    monkeypatch.setenv("NEXUS_API_KEY", "k" * 32)
    c = cl._client()
    assert str(c.base_url).rstrip("/") == "http://127.0.0.1:9000/api/v1"
    assert c.headers["x-api-key"] == "k" * 32
    monkeypatch.delenv("NEXUS_URL")
    monkeypatch.delenv("NEXUS_API_KEY")
    import pytest as _p
    with _p.raises(SystemExit):
        cl._client()
