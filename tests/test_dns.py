import pytest
from nexus.engines.dns import analyze_caa, analyze_dmarc, analyze_spf, dns_intel


def fake(zone):
    async def r(name, rtype):
        v = zone.get((name.rstrip("."), rtype))
        if not v:
            raise LookupError("NXDOMAIN")
        return [(x, 300) for x in v]
    return r


def ids(fs):
    return {f.rule_id for f in fs}


def test_spf():
    assert "dns.spf.missing" in ids(analyze_spf("x.com", ['"google-site-verification=1"']))
    assert "dns.spf.permissive" in ids(analyze_spf("x.com", ['"v=spf1 +all"']))
    assert "dns.spf.permissive" in ids(analyze_spf("x.com", ['"v=spf1 mx all"']))
    assert ids(analyze_spf("x.com", ['"v=spf1 mx -all"'])) == set()
    assert "dns.spf.neutral" in ids(analyze_spf("x.com", ['"v=spf1 mx ?all"']))
    assert "dns.spf.multiple" in ids(analyze_spf("x.com", ['"v=spf1 -all"', '"v=spf1 ~all"']))


def test_dmarc_caa():
    assert "dns.dmarc.missing" in ids(analyze_dmarc("x.com", []))
    assert "dns.dmarc.monitor_only" in ids(analyze_dmarc("x.com", ['"v=DMARC1; p=none"']))
    assert ids(analyze_dmarc("x.com", ['"v=DMARC1; p=reject; rua=mailto:a@x.com"'])) == set()
    assert "dns.caa.missing" in ids(analyze_caa("x.com", []))
    assert analyze_caa("x.com", ['0 issue "letsencrypt.org"']) == []


async def test_dns_intel_full():
    zone = {("x.com", "A"): ["10.0.0.1"], ("x.com", "MX"): ["10 mail.x.com."], ("x.com", "NS"): ["ns1.x.com."],
            ("x.com", "TXT"): ['"v=spf1 mx ~all"'], ("old.x.com", "CNAME"): ["gone.example.net."],
            ("www.x.com", "CNAME"): ["x.com."]}
    r = await dns_intel("x.com", fake(zone), None)
    assert r.addresses == ["10.0.0.1"]
    assert {"A", "MX", "NS", "TXT"} <= {x.rtype for x in r.records}
    assert ids(r.findings) == {"dns.dmarc.missing", "dns.caa.missing"}


async def test_dns_dangling_cname_and_wildcard():
    zone = {("a.x.com", "CNAME"): ["gone.example.net."], ("nexus-nx-7f3a91c2.a.x.com", "A"): ["10.0.0.9"]}
    r = await dns_intel("a.x.com", fake(zone), None)
    assert {"dns.cname.dangling", "dns.wildcard"} <= ids(r.findings)


async def test_dns_nxdomain_empty():
    r = await dns_intel("nothing.invalid", fake({}), None)
    assert r.records == [] and r.findings == []
