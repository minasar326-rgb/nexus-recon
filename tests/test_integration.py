import asyncio
import ssl

import pytest

from nexus.engines import http as httpeng
from nexus.engines import tls as tlseng
from nexus.engines.correlate import dedupe_findings, diff_scans
from nexus.engines.portscan import scan_ports
from nexus.lab import Lab, make_self_signed, score
from nexus.runner import ScanPolicy, run_scan
from nexus.scope import Scope, ScopeError


def pol(lab, **kw):
    return ScanPolicy(ports=lab.port_spec, dns=False, timeout=1.0, **kw)


async def test_accuracy_against_ground_truth():
    async with Lab() as lab:
        r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), pol(lab, active=True))
        m = score(r.to_dict()["hosts"][0], lab.truth)
        assert m["open_f1"] == 1.0 and m["port_state_accuracy"] == 1.0
        assert m["service_id_accuracy"] == 1.0 and m["product_version_accuracy"] == 1.0


async def test_reproducible_digest():
    async with Lab() as lab:
        sc = Scope.from_rules(["127.0.0.1"])
        ds = {(await run_scan(["127.0.0.1"], sc, pol(lab, active=True))).digest() for _ in range(3)}
        assert len(ds) == 1


async def test_expected_findings_and_evidence():
    async with Lab() as lab:
        r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), pol(lab, active=True))
        fs = r.hosts[0].findings
        ids = {f.rule_id for f in fs}
        assert {"svc.redis.noauth", "ver.vsftpd.2_3_4", "svc.ftp.anonymous", "tls.cert.self_signed", "http.trace.enabled",
                "http.exposed__git_HEAD", "http.cors.reflect", "ver.apache.2_4_49"} <= ids
        assert all(f.evidence and f.remediation for f in fs)
        assert len({f.fingerprint for f in fs}) == len(fs)          # de-duplicated
        redis = next(f for f in fs if f.rule_id == "svc.redis.noauth")
        assert redis.confidence == "high" and redis.verification == "observed"
        ver = next(f for f in fs if f.rule_id == "ver.vsftpd.2_3_4")
        assert ver.verification == "inferred"
        # no active checks => no exposure findings, no anonymous FTP probe
        r2 = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), pol(lab, active=False))
        ids2 = {f.rule_id for f in r2.hosts[0].findings}
        assert "http.exposed__env" not in ids2 and "svc.ftp.anonymous" not in ids2


async def test_closed_port_state_and_reason():
    async with Lab() as lab:
        res = await scan_ports("127.0.0.1", [lab.ports["closed"], lab.ports["ssh"]], timeout=1.0)
        d = {r.port: r for r in res}
        assert d[lab.ports["closed"]].state == "closed" and d[lab.ports["closed"]].reason == "conn-refused"
        assert d[lab.ports["ssh"]].state == "open"


async def test_scope_blocks_out_of_scope_target():
    with pytest.raises(ScopeError):
        await run_scan(["127.0.0.2"], Scope.from_rules(["127.0.0.1"]), ScanPolicy(ports="22", dns=False))
    with pytest.raises(ScopeError):
        await run_scan(["1.1.1.1"], Scope.from_rules(["1.1.1.1"]), ScanPolicy(ports="22", dns=False))


async def test_cidr_scope_exclusion_in_scan():
    async with Lab() as lab:
        sc = Scope.from_rules(["127.0.0.0/30"], ["127.0.0.2"])
        r = await run_scan(["127.0.0.0/30"], sc, pol(lab, discovery=False, tls=False, http=False))
        assert [h.address for h in r.hosts] == ["127.0.0.1"]


async def test_redirect_to_out_of_scope_not_followed():
    async def h(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.9:9/x\r\nContent-Length: 0\r\n\r\n")
        await writer.drain(); writer.close()
    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        rec = await httpeng.analyze_http("127.0.0.1", port, False, Scope.from_rules(["127.0.0.1"]))
        assert rec["status"] == 302 and "out of scope" in " ".join(rec["redirect_chain"])
        assert rec["redirect_blocked"].startswith("http://127.0.0.9")
    finally:
        srv.close()


async def test_tls_analysis_and_hostname_match():
    async with Lab() as lab:
        c = await tlseng.analyze_tls("127.0.0.1", lab.ports["https"], sni="lab.nexus.test")
        assert c and c.self_signed and not c.chain_valid and c.key_bits == 2048 and c.key_type == "RSA"
        assert c.hostname_match is True and c.sans == ["lab.nexus.test"] and c.days_left in (364, 365)
        assert c.protocols["TLSv1.2"] == "supported" and c.negotiated_protocol.startswith("TLSv1.")
        c2 = await tlseng.analyze_tls("127.0.0.1", lab.ports["https"], sni="other.test")
        assert c2.hostname_match is False
        assert await tlseng.analyze_tls("127.0.0.1", lab.ports["ssh"]) is None


async def test_expired_certificate_detected(tmp_path):
    cert, key = make_self_signed(days=-10)
    (tmp_path / "c").write_bytes(cert); (tmp_path / "k").write_bytes(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tmp_path / "c", tmp_path / "k")
    srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx)
    port = srv.sockets[0].getsockname()[1]
    try:
        c = await tlseng.analyze_tls("127.0.0.1", port)
        assert c.days_left < 0
    finally:
        srv.close()


async def test_diff_detects_changes():
    async with Lab() as lab:
        sc = Scope.from_rules(["127.0.0.1"])
        a = (await run_scan(["127.0.0.1"], sc, pol(lab))).to_dict()
        async with Lab() as lab2:     # a different lab = different ports: everything "moves"
            b = (await run_scan(["127.0.0.1"], sc, ScanPolicy(ports=lab2.port_spec, dns=False, timeout=1.0))).to_dict()
        same = diff_scans(a, a)
        assert same["summary"] == {k: 0 for k in same["summary"]}
        d = diff_scans(a, b)
        assert d["summary"]["new_findings"] > 0 and d["summary"]["resolved_findings"] > 0


async def test_graph_links_asset_service_cert_finding():
    async with Lab() as lab:
        r = await run_scan(["127.0.0.1"], Scope.from_rules(["127.0.0.1"]), pol(lab))
        types = {n["type"] for n in r.graph["nodes"]}
        assert {"asset", "service", "certificate", "finding"} <= types
        etypes = {e["type"] for e in r.graph["edges"]}
        assert {"runs", "presents", "has_finding"} <= etypes


def test_dedupe_merges_evidence():
    from nexus.models import Evidence, Finding
    a = Finding("r", "t", "low", "low", "h", 1, "c", "", "", [Evidence("k", "1", "s")])
    b = Finding("r", "t", "low", "high", "h", 1, "c", "", "", [Evidence("k", "2", "s")])
    out = dedupe_findings([a, b])
    assert len(out) == 1 and out[0].confidence == "high" and len(out[0].evidence) == 2
