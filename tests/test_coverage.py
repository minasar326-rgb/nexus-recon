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
