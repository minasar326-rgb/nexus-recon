import ipaddress

import pytest
from hypothesis import given
from hypothesis import strategies as st

from nexus.ports import PortSpecError, format_ports, parse_ports
from nexus.scope import Scope, ScopeError, parse_rule, resolved_allowed


@given(st.sets(st.integers(1, 65535), min_size=1, max_size=300))
def test_port_roundtrip(ports):
    assert parse_ports(format_ports(sorted(ports))) == sorted(ports)


@pytest.mark.parametrize("bad", ["0", "65536", "abc", "10-5", "", "1-70000", "22,,x"])
def test_bad_port_specs(bad):
    with pytest.raises(PortSpecError):
        parse_ports(bad)


def test_port_presets():
    assert len(parse_ports("all")) == 65535 and 22 in parse_ports("top") and 443 in parse_ports("quick")
    assert parse_ports("80, 22,80,8000-8002") == [22, 80, 8000, 8001, 8002]


def test_scope_basics():
    s = Scope.from_rules(["10.0.0.0/24", "lab.example.com", "*.dev.example.com"], ["10.0.0.5"])
    assert s.allows("10.0.0.9") and not s.allows("10.0.0.5") and not s.allows("10.0.1.1")
    assert s.allows("lab.example.com") and s.allows("a.dev.example.com") and not s.allows("dev.example.com")
    assert not s.allows("evil.com")


def test_public_needs_optin_and_linklocal_never():
    s = Scope.from_rules(["8.8.8.8", "169.254.169.254"])
    assert not s.allows("8.8.8.8") and not s.allows("169.254.169.254")
    s.allow_public = True
    assert s.allows("8.8.8.8") and not s.allows("169.254.169.254")


def test_expand_respects_excludes_and_limit():
    s = Scope.from_rules(["192.168.1.0/29"], ["192.168.1.3"])
    assert list(s.expand("192.168.1.0/29")) == ["192.168.1.1", "192.168.1.2", "192.168.1.4", "192.168.1.5", "192.168.1.6"]
    with pytest.raises(ScopeError):
        list(Scope.from_rules(["10.0.0.0/8"]).expand("10.0.0.0/8", limit=1000))
    with pytest.raises(ScopeError):
        list(s.expand("10.9.9.9"))


@given(st.integers(0, 2**32 - 1))
def test_scope_membership_matches_ipaddress(n):
    ip = ipaddress.IPv4Address(n)
    s = Scope.from_rules(["10.0.0.0/8"], allow_public=True)
    ok = s.allows(str(ip))
    assert ok == (ip in ipaddress.ip_network("10.0.0.0/8") and not ip.is_link_local)


@pytest.mark.parametrize("bad", ["", "*.com", "10.0.0.0/33", "not a host!", "10.0.0.9-10.0.0.1"])
def test_bad_rules(bad):
    with pytest.raises(ScopeError):
        parse_rule(bad)


def test_range_rule_and_resolved():
    s = Scope.from_rules(["192.168.0.10-192.168.0.12"])
    assert s.allows("192.168.0.11") and not s.allows("192.168.0.13")
    ok, _ = resolved_allowed(Scope.from_rules(["a.example.com"]), "8.8.8.8")
    assert not ok
    ok, _ = resolved_allowed(Scope.from_rules(["a.example.com"]), "10.1.1.1")
    assert ok
    ok, _ = resolved_allowed(Scope.from_rules(["a.example.com"]), "169.254.169.254")
    assert not ok


def test_scope_file(tmp_path):
    f = tmp_path / "s.txt"
    f.write_text("# lab\n10.1.0.0/24\n!10.1.0.1\nallow_public\n")
    s = Scope.from_file(str(f))
    assert s.allow_public and s.allows("10.1.0.2") and not s.allows("10.1.0.1")
