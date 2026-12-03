"""Property-based tests (hypothesis): parsers never crash and invariants hold."""
import ipaddress

from hypothesis import given, settings
from hypothesis import strategies as st

from nexus.ports import PortSpecError, parse_ports
from nexus.scope import Scope, ScopeError, parse_rule


@given(st.text())
@settings(max_examples=200)
def test_parse_ports_never_crashes(s):
    try:
        out = parse_ports(s)
        assert isinstance(out, list) and all(1 <= p <= 65535 for p in out)
    except (PortSpecError, ValueError):
        pass


@given(st.from_regex(r"\A\d{1,3}(,\d{1,3})*(-\d{1,3})?\Z", fullmatch=True))
@settings(max_examples=200)
def test_parse_ports_grammar(s):
    try:
        out = parse_ports(s)
        assert out == sorted(set(out))                       # unique and sorted
        assert all(1 <= p <= 65535 for p in out)
    except (PortSpecError, ValueError):
        pass                                                # out-of-range grammar values are rejected cleanly


@given(st.text())
@settings(max_examples=200)
def test_parse_rule_never_crashes(s):
    try:
        r = parse_rule(s)
        assert r is not None
    except (ScopeError, ValueError, ipaddress.AddressValueError):
        pass


@given(st.ip_addresses(v=4))
@settings(max_examples=100)
def test_scope_membership_consistency(ip):
    sc = Scope.from_rules(["10.0.0.0/8"])
    assert sc.allows(str(ip)) == (ip in ipaddress.ip_network("10.0.0.0/8"))
