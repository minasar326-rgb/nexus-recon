"""Platform core: sandbox, privilege manager, tool registry. Real processes, no mocks of the thing under test."""
import os
import stat
import sys
import tempfile
import time

import pytest

from nexus.platform import privilege as pv
from nexus.platform.registry import (AVAILABLE, DEPENDENCY_MISSING, NOT_INSTALLED, SELFTEST_FAILED, VERSION_UNSUPPORTED, ToolRegistry, ToolSpec, ToolUnavailable,
                                      vtuple)
from nexus.platform.sandbox import Limits, ResourceGate, run_process, scrub_env

PY = sys.executable


# ------------------------------------------------------------------ sandbox
def test_run_process_captures_and_no_shell():
    r = run_process([PY, "-c", "print('hi'); import sys; sys.stderr.write('e')"])
    assert r.ok and r.stdout.strip() == "hi" and r.stderr == "e"
    r = run_process(["echo", "a;touch /tmp/nexus_should_not_exist"])           # no shell: the ; is a literal
    assert r.stdout.strip() == "a;touch /tmp/nexus_should_not_exist"
    assert not os.path.exists("/tmp/nexus_should_not_exist")


def test_run_process_rejects_bad_argv():
    assert "no shell" in run_process("ls -l").error
    assert "NUL" in run_process(["ls", "a\x00b"]).error
    assert "cannot start" in run_process(["/nonexistent/binary"]).error


def test_timeout_kills_whole_process_group():
    marker = tempfile.mktemp()
    code = f"import subprocess,time;subprocess.Popen(['sleep','30']);open('{marker}','w').write('x');time.sleep(30)"
    t0 = time.monotonic()
    r = run_process([PY, "-c", code], timeout=1.5)
    assert r.timed_out and r.error == "timeout" and time.monotonic() - t0 < 10
    time.sleep(0.5)
    out = run_process(["pgrep", "-f", "sleep 30"])
    assert out.stdout.strip() == "", "child of the killed process survived"
    os.path.exists(marker) and os.unlink(marker)


def test_environment_is_scrubbed():
    os.environ["NEXUS_SECRET_TEST"] = "leak-me"
    try:
        r = run_process([PY, "-c", "import os;print(os.environ.get('NEXUS_SECRET_TEST','absent'))"])
    finally:
        del os.environ["NEXUS_SECRET_TEST"]
    assert r.stdout.strip() == "absent"
    assert "PATH" in scrub_env()


def test_output_is_capped():
    r = run_process([PY, "-c", "print('A'*5000000)"], limits=Limits(max_output_bytes=1000, cpu_seconds=20))
    assert r.truncated and len(r.stdout) == 1000


def test_rlimit_memory_enforced():
    r = run_process([PY, "-c", "x=bytearray(900*1024*1024);print('allocated')"], limits=Limits(address_space_mb=300, cpu_seconds=20))
    assert "allocated" not in r.stdout and r.returncode != 0


def test_resource_gate_limits_concurrency():
    g = ResourceGate(max_procs=1, min_free_mb=0)
    assert g.acquire(0.1) == ""
    assert "process limit" in g.acquire(0.2)
    g.release()
    assert g.acquire(0.1) == ""
    g.release()
    low = ResourceGate(max_procs=1, min_free_mb=10 ** 9)
    assert "memory" in low.acquire(0.1)


# ------------------------------------------------------------------ privilege
def test_detect_reports_real_state():
    info = pv.detect(probe_sudo=False)
    assert info["user"]["uid"] == os.geteuid() and info["user"]["is_root"] == (os.geteuid() == 0)
    assert info["os"]["system"] == "Linux"
    assert set(info["root_explanation"]) == {"en", "ar"} and info["root_explanation"]["ar"]


def test_decode_caps():
    assert "CAP_NET_RAW" in pv.decode_caps("0000000000002000")
    assert pv.decode_caps("zz") == []


def test_explain_root_container_vs_host():
    base = {"user": {"is_root": True}, "container": {"in_container": True, "root_is_host_root": True}}
    assert "container escape would be a host-root compromise" in pv.explain_root(base)["en"]
    base["container"]["root_is_host_root"] = False
    assert "remapped" in pv.explain_root(base)["en"]
    host = pv.explain_root({"user": {"is_root": False}, "container": {"in_container": False}})
    assert "directly on the host" in host["en"]


def _mgr(mode="admin"):
    log = []
    return pv.PrivilegeManager(lambda a, t, d: log.append((a, t, d)), mode=mode, probe_sudo=False), log


def test_request_needs_absolute_path_and_reason():
    m, _ = _mgr()
    with pytest.raises(pv.PrivilegeError):
        m.request("x", ["nmap", "-sS"], "long enough reason", "u")
    with pytest.raises(pv.PrivilegeError):
        m.request("x", ["/bin/true"], "no", "u")


def test_cannot_run_without_approval_or_in_normal_mode():
    m, log = _mgr()
    a = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    with pytest.raises(pv.PrivilegeError, match="not approved"):
        m.run_elevated(a.id)
    m.decide(a.id, True, "bob", True)
    n, _ = _mgr("normal")
    b = n.request("true", ["/bin/true"], "unit test elevation", "alice")
    n.decide(b.id, True, "bob", True)
    with pytest.raises(pv.PrivilegeError, match="admin mode"):
        n.run_elevated(b.id)


def test_approver_needs_permission_and_no_self_approval():
    m, log = _mgr()
    a = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    with pytest.raises(pv.PrivilegeError, match="privilege.approve"):
        m.decide(a.id, True, "bob", False)
    with pytest.raises(pv.PrivilegeError, match="self-approval"):
        m.decide(a.id, True, "alice", True)
    assert m.decide(a.id, False, "bob", True).status == "denied"
    with pytest.raises(pv.PrivilegeError):
        m.decide(a.id, True, "bob", True)                      # already decided
    assert any(x[0] == "privilege.denied" for x in log)


def test_approval_expires_and_is_single_use():
    m, _ = _mgr()
    m.approval_ttl = 0
    a = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    time.sleep(0.05)
    assert m.get(a.id).status == "expired"
    m.approval_ttl = 60
    b = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    m.decide(b.id, True, "bob", True)
    # run with sudo missing/refusing: still consumed
    m._info = {"user": {"is_root": True}, "sudo": {"installed": False}}
    r = m.run_elevated(b.id)
    assert r.ok and r.elevated == "already-root"
    with pytest.raises(pv.PrivilegeError, match="used"):
        m.run_elevated(b.id)


def test_elevated_run_as_root_path_is_audited():
    m, log = _mgr()
    m._info = {"user": {"is_root": True}, "sudo": {"installed": False}}   # simulate "already root" to exercise the code path with a harmless command
    a = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    m.decide(a.id, True, "bob", True)
    r = m.run_elevated(a.id)
    assert r.ok and r.elevated == "already-root"
    acts = [x[0] for x in log]
    assert acts == ["privilege.request", "privilege.approved", "privilege.exec", "privilege.result"]


def test_sudo_refusal_is_explained_without_password_handling():
    m, log = _mgr()
    m._info = {"user": {"is_root": False}, "sudo": {"installed": True}}
    a = m.request("true", ["/bin/true"], "unit test elevation", "alice")
    m.decide(a.id, True, "bob", True)
    r = m.run_elevated(a.id)
    if os.geteuid() != 0 and not r.ok:      # this sandbox sets no_new_privs, a real failure of real sudo
        assert r.elevated == "sudo" and r.error
        exec_entry = [d for a_, t, d in log if a_ == "privilege.exec"][0]
        assert exec_entry["method"] == "sudo"
    src = open(pv.__file__).read()
    assert "getpass" not in src and "password=" not in src.lower().replace("passwordless", "")


def test_sudo_command_shape_is_non_interactive(monkeypatch):
    seen = {}

    def fake(argv, **kw):
        seen["argv"] = argv
        return pv.ProcResult(argv, 0)
    monkeypatch.setattr(pv, "run_process", fake)
    monkeypatch.setattr(pv.shutil, "which", lambda n: "/usr/bin/sudo" if n == "sudo" else None)
    m, _ = _mgr()
    m._info = {"user": {"is_root": False}, "sudo": {"installed": True}}
    a = m.request("nmap", ["/usr/bin/nmap", "-sS", "127.0.0.1"], "SYN scan of own lab host", "alice")
    m.decide(a.id, True, "bob", True)
    m.run_elevated(a.id)
    assert seen["argv"][:3] == ["/usr/bin/sudo", "-n", "--"] and seen["argv"][3:] == ["/usr/bin/nmap", "-sS", "127.0.0.1"]


# ------------------------------------------------------------------ registry
def test_vtuple():
    assert vtuple("7.94SVN") == (7, 94) and vtuple("3.0.2") == (3, 0, 2) and vtuple("abc") == (0,)


def test_missing_tool_is_not_available():
    spec = ToolSpec("ghost", ["definitely-not-a-binary-xyz"], ["--version"], r"(\d+)")
    r = ToolRegistry(specs={"ghost": spec})
    st = r.verify("ghost")
    assert st.state == NOT_INSTALLED and not st.available
    with pytest.raises(ToolUnavailable):
        r.require("ghost")


def _fake_tool(tmp_path, name="faketool", version="1.2.3", body=""):
    p = tmp_path / name
    p.write_text(f"#!/bin/sh\n{body}\necho 'faketool version {version}'\n")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return p


def test_old_version_rejected(tmp_path):
    _fake_tool(tmp_path, version="1.0.0")
    spec = ToolSpec("faketool", ["faketool"], ["--v"], r"version (\S+)", (2, 0), selftest=lambda p, e: (True, "ok"))
    st = ToolRegistry(extra_paths=[str(tmp_path)], specs={"faketool": spec}).verify("faketool")
    assert st.state == VERSION_UNSUPPORTED and st.version == "1.0.0"


def test_missing_dependency_rejected(tmp_path):
    _fake_tool(tmp_path)
    spec = ToolSpec("faketool", ["faketool"], ["--v"], r"version (\S+)", deps=[("binary", "no-such-dep-xyz")], selftest=lambda p, e: (True, "ok"))
    st = ToolRegistry(extra_paths=[str(tmp_path)], specs={"faketool": spec}).verify("faketool")
    assert st.state == DEPENDENCY_MISSING and "no-such-dep-xyz" in st.detail


def test_failing_selftest_is_not_available(tmp_path):
    _fake_tool(tmp_path)
    for fn in (lambda p, e: (False, "output wrong"), lambda p, e: 1 / 0, None):
        spec = ToolSpec("faketool", ["faketool"], ["--v"], r"version (\S+)", selftest=fn)
        st = ToolRegistry(extra_paths=[str(tmp_path)], specs={"faketool": spec}).verify("faketool")
        assert st.state == SELFTEST_FAILED and not st.available


def test_all_checks_passing_is_available(tmp_path):
    _fake_tool(tmp_path)
    spec = ToolSpec("faketool", ["faketool"], ["--v"], r"version (\S+)", (1, 0), selftest=lambda p, e: (True, "ok"))
    r = ToolRegistry(extra_paths=[str(tmp_path)], specs={"faketool": spec})
    st = r.verify("faketool")
    assert st.available and st.version == "1.2.3"
    assert r.run("faketool", ["--v"]).ok


@pytest.mark.parametrize("name", ["openssl", "curl", "ss", "file", "strings", "dig"])
def test_real_tools_pass_their_real_selftests_when_installed(name):
    st = ToolRegistry().verify(name)
    if st.state == NOT_INSTALLED:
        pytest.skip(f"{name} not installed on this machine")
    assert st.available, f"{name} installed but not available: {st.state} {st.detail}"
    assert st.version


def test_nmap_selftest_real_when_present():
    st = ToolRegistry().verify("nmap")
    if st.state == NOT_INSTALLED:
        pytest.skip("nmap not installed")
    assert st.available and "open" in st.detail


def test_docker_is_never_reported_available_without_daemon():
    st = ToolRegistry().verify("docker")
    if st.state == NOT_INSTALLED:
        assert not st.available
    else:
        assert st.available == ("daemon answered" in st.detail)


def test_install_requires_matching_approval(tmp_path):
    m, _ = _mgr()
    reg = ToolRegistry(m, specs={"ghost": ToolSpec("ghost", ["definitely-not-a-binary-xyz"], ["-v"], r"(\d+)", install={"apt": ["ghost"]})})
    plan = reg.install_plan("ghost")
    assert plan["already_available"] is False
    if not plan["argv"]:
        pytest.skip("no package manager here")
    other = m.request("x", ["/bin/true"], "unrelated approved command", "alice")
    m.decide(other.id, True, "bob", True)
    with pytest.raises(pv.PrivilegeError, match="does not match"):
        reg.install("ghost", other.id)
