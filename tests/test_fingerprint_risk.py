import pytest

from nexus.engines.fingerprint import match_banner, parse_mysql_handshake
from nexus.engines.risk import host_score, http_findings, score_finding, service_findings, tls_findings, vcmp, vtuple
from nexus.models import Certificate, Service


@pytest.mark.parametrize("raw,exp", [
    (b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n", ("ssh", "OpenSSH", "8.9p1")),
    (b"SSH-2.0-dropbear_2020.81\r\n", ("ssh", "Dropbear", "2020.81")),
    (b"220 (vsFTPd 3.0.5)\r\n", ("ftp", "vsftpd", "3.0.5")),
    (b"220 ProFTPD 1.3.5 Server ready\r\n", ("ftp", "ProFTPD", "1.3.5")),
    (b"220 mail.x ESMTP Postfix (Debian)\r\n", ("smtp", "Postfix", "")),
    (b"220 mx ESMTP Exim 4.90_1 Mon\r\n", ("smtp", "Exim", "4.90")),
    (b"+OK Dovecot ready.\r\n", ("pop3", "Dovecot", "")),
    (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", ("imap", "Dovecot", "")),
    (b"RFB 003.008\n", ("vnc", "VNC (RFB)", "003.008")),
    (b"+PONG\r\n", ("redis", "Redis", "")),
    (b"-NOAUTH Authentication required.\r\n", ("redis", "Redis", "")),
    (b"VERSION 1.6.21\r\n", ("memcached", "memcached", "1.6.21")),
    (b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n", ("http", "nginx", "1.18.0")),
    (b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n", ("http", "Apache", "2.4.49")),
    (b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n", ("http", "Microsoft-IIS", "10.0")),
])
def test_banner_matching(raw, exp):
    assert match_banner(raw) == exp


@pytest.mark.parametrize("raw", [b"", b"hello world", b"\x00\x01\x02", b"GET / HTTP/1.0", b"500 nope"])
def test_no_false_match(raw):
    assert match_banner(raw) is None


def test_mysql_handshake():
    pkt = b"\x4a\x00\x00\x00\x0a5.5.62-0ubuntu0.14.04.1\x00" + b"\x00" * 20
    assert parse_mysql_handshake(pkt) == ("MySQL", "5.5.62")


def test_version_compare():
    assert vtuple("7.2p2") == (7, 2, 2) or vtuple("7.2p2")[:2] == (7, 2)
    assert vcmp("2.4.49", (2, 4, 49)) == 0 and vcmp("2.2.22", (2, 4)) < 0 and vcmp("1.3.10", (1, 3, 5)) > 0


def _svc(name, port, prod="", ver="", conf="high", method="banner-match", **info):
    s = Service(port, "tcp", name, product=prod, version=ver, confidence=conf, method=method)
    s.info = info
    return s


def rules(fs):
    return {f.rule_id for f in fs}


def test_service_rules():
    assert "svc.telnet.cleartext" in rules(service_findings("h", _svc("telnet", 23)))
    assert "svc.redis.noauth" in rules(service_findings("h", _svc("redis", 6379, auth="none")))
    assert "svc.redis.noauth" not in rules(service_findings("h", _svc("redis", 6379, auth="required")))
    assert "ver.vsftpd.2_3_4" in rules(service_findings("h", _svc("ftp", 21, "vsftpd", "2.3.4")))
    assert "ver.vsftpd.2_3_4" not in rules(service_findings("h", _svc("ftp", 21, "vsftpd", "3.0.5")))
    assert "ver.apache.2_4_49" in rules(service_findings("h", _svc("http", 80, "Apache", "2.4.49")))
    assert "ver.apache.2_4_49" not in rules(service_findings("h", _svc("http", 80, "Apache", "2.4.58")))
    assert "svc.rdp.exposed" in rules(service_findings("h", _svc("rdp", 3389, conf="low", method="port-guess")))
    assert "ver.openssh.old" in rules(service_findings("h", _svc("ssh", 22, "OpenSSH", "6.6.1p1")))
    assert "ver.openssh.old" not in rules(service_findings("h", _svc("ssh", 22, "OpenSSH", "9.6p1")))
    assert "ver.exim.cve_2019_10149" in rules(service_findings("h", _svc("smtp", 25, "Exim", "4.89")))
    assert "ver.exim.cve_2019_10149" not in rules(service_findings("h", _svc("smtp", 25, "Exim", "4.94")))


def test_portguess_is_low_confidence_inferred():
    f = [x for x in service_findings("h", _svc("rdp", 3389, conf="low", method="port-guess")) if x.rule_id == "svc.rdp.exposed"][0]
    assert f.confidence == "low" and f.verification == "inferred"


def _http(**kw):
    base = {"url": "https://h:443/", "scheme": "https", "port": 443, "status": 200, "headers": {}, "cookies": [],
            "hsts": {"present": False}, "server": "", "powered_by": "", "cors": {}, "exposures": [], "trace_enabled": False}
    base.update(kw)
    return base


def test_http_rules():
    r = rules(http_findings("h", _http(), True))
    assert {"http.hsts.missing", "http.csp.missing", "http.xcto.missing", "http.clickjacking"} <= r
    good = _http(hsts={"present": True, "max_age": 31536000, "raw": ""}, headers={
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer"})
    assert rules(http_findings("h", good, True)) == set()
    ck = _http(cookies=[{"name": "sid", "secure": False, "httponly": False, "samesite": "", "session_like": True}])
    fs = http_findings("h", ck, True)
    assert {f.severity for f in fs if f.rule_id == "http.cookie.secure"} == {"medium"}
    plain = _http(scheme="http", port=80, url="http://h:80/", redirects_to_https=False)
    assert "http.no_https_redirect" in rules(http_findings("h", plain, True))
    plain["redirects_to_https"] = True
    assert "http.no_https_redirect" not in rules(http_findings("h", plain, True))
    assert "http.cors.reflect" in rules(http_findings("h", _http(cors={"acao": "https://nexus-recon.invalid", "acac": "true"}), True))
    assert rules(http_findings("h", {"error": "x", "port": 1}, False)) == set()


def _cert(**kw):
    b = dict(port=443, subject="CN=a", issuer="CN=ca", sans=["a"], not_before="", not_after="2030-01-01T00:00:00Z", days_left=300,
             serial="1", sig_algorithm="sha256", key_type="RSA", key_bits=2048, self_signed=False, chain_valid=True,
             chain_error="", hostname_match=True, sha256="ab" * 32, protocols={})
    b.update(kw)
    return Certificate(**b)


def test_tls_rules():
    assert rules(tls_findings("h", _cert(), True)) == set()
    assert "tls.cert.expired" in rules(tls_findings("h", _cert(days_left=-1), True))
    assert "tls.cert.expiring" in rules(tls_findings("h", _cert(days_left=7), True))
    assert "tls.cert.expiring_soon" in rules(tls_findings("h", _cert(days_left=20), True))
    assert "tls.cert.self_signed" in rules(tls_findings("h", _cert(self_signed=True), True))
    assert "tls.cert.hostname_mismatch" in rules(tls_findings("h", _cert(hostname_match=False), True))
    assert "tls.cert.hostname_mismatch" not in rules(tls_findings("h", _cert(hostname_match=False), False))
    assert "tls.key.weak" in rules(tls_findings("h", _cert(key_bits=1024), True))
    assert "tls.sig.weak" in rules(tls_findings("h", _cert(sig_algorithm="sha1"), True))
    assert "tls.proto.tlsv1_0" in rules(tls_findings("h", _cert(protocols={"TLSv1.0": "supported"}), True))
    assert "tls.proto.tlsv1_0" not in rules(tls_findings("h", _cert(protocols={"TLSv1.0": "untestable"}), True))


def test_scoring_monotonic_and_capped():
    from nexus.models import Finding
    def f(sev, conf):
        x = Finding("r", "t", sev, conf, "a", 1, "c", "", "", [])
        score_finding(x)
        return x
    assert f("critical", "high").risk_score > f("high", "high").risk_score > f("medium", "high").risk_score > f("low", "high").risk_score > f("info", "high").risk_score
    assert f("high", "high").risk_score > f("high", "low").risk_score
    assert host_score([f("critical", "high")] * 10) <= 100 and host_score([]) == 0
