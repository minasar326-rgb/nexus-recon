import json

from nexus.cli import main


def test_scan_requires_confirmation(capsys):
    assert main(["scan", "127.0.0.1", "-p", "1", "-q"]) == 3


def test_scan_refuses_public(capsys):
    assert main(["scan", "8.8.8.8", "-y", "-q"]) == 2


def test_scope_cli(capsys):
    assert main(["scope", "--target", "10.0.0.0/24", "--check", "10.0.0.1"]) == 0
    assert main(["scope", "--target", "10.0.0.0/24", "--check", "10.9.0.1"]) == 1
    assert main(["scope", "--target", "garbage!!"]) == 2


def test_ports_cli(capsys):
    assert main(["ports", "22,80,81,82"]) == 0
    assert "22,80-82" in capsys.readouterr().out
    assert main(["ports", "99999"]) == 2


def test_bench_and_json_and_diff(tmp_path, capsys):
    assert main(["bench", "--runs", "2"]) == 0
    f = tmp_path / "r.json"
    assert main(["scan", "127.0.0.1", "-p", "1-50", "-y", "-q", "--no-dns", "--json", str(f), "--csv", str(tmp_path / "o")]) == 0
    d = json.loads(f.read_text())
    assert d["digest"] and (tmp_path / "o-findings.csv").exists()
    assert main(["diff", str(f), str(f)]) == 0
