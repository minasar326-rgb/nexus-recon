import threading
import time

import pytest
import uvicorn

from nexus import services as svc
from nexus.api.app import Settings, create_app
from nexus.cli import main

PW = "Correct-Horse-9battery"


@pytest.fixture
def server(tmp_path, monkeypatch):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret="y" * 40)
    app = create_app(st)
    svc.bootstrap_user(app.state.factory, "admin", PW, "admin")
    cfg = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True); t.start()
    while not srv.started:
        time.sleep(0.05)
    port = srv.servers[0].sockets[0].getsockname()[1]
    monkeypatch.setenv("NEXUS_CONFIG", str(tmp_path / "cfg.json"))
    import nexus.client as cl
    monkeypatch.setattr(cl, "CONF", tmp_path / "cfg.json")
    yield f"http://127.0.0.1:{port}", app
    srv.should_exit = True
    t.join(5)


def test_remote_commands(server, capsys, monkeypatch):
    url, app = server
    monkeypatch.setenv("NEXUS_PASSWORD", PW)
    assert main(["login", "--url", url, "--username", "admin"]) == 0
    assert main(["user", "list"]) == 0
    assert "admin" in capsys.readouterr().out
    import nexus.client as cl
    pid = cl._call("POST", "/projects", json={"name": "proj1"}).json()["id"]
    sid = cl._call("POST", f"/projects/{pid}/scopes", json={"name": "s", "include": ["127.0.0.1"]}).json()["id"]
    cl._call("POST", f"/scopes/{sid}/approve")
    assert main(["scope", "list"]) == 0
    assert main(["scan", "create", "127.0.0.1", "--project", pid, "--scope", sid, "-p", "1-30", "--wait"]) == 0
    assert "completed" in capsys.readouterr().out
    assert main(["assets", "list", "--project", pid]) == 0
    assert main(["audit", "show", "--verify"]) == 0
    assert '"valid": true' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["scan", "create", "127.0.0.9", "--project", pid, "--scope", sid])      # out of scope refused by server


def test_admin_create_user(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_PASSWORD", PW)
    monkeypatch.setenv("NEXUS_SECRET_FILE", str(tmp_path / "s"))
    assert main(["admin", "create-user", "root1", "--role", "admin", "--database", f"sqlite:///{tmp_path}/x.db"]) == 0
    assert main(["admin", "create-user", "root1", "--database", f"sqlite:///{tmp_path}/x.db"]) == 2
    monkeypatch.setenv("NEXUS_PASSWORD", "weak")
    assert main(["admin", "create-user", "w", "--database", f"sqlite:///{tmp_path}/x.db"]) == 2
