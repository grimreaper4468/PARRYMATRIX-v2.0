"""Elastic discovery through the hub (login-only, one run per case) against tests/mock_es.py + tests/seed.py,
and the CLI pieces: init, purge-case, audit, TLS certificates, share-mode network watching."""
import asyncio
import importlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

HERE = Path(__file__).parent


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def es_url(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    subprocess.run([sys.executable, str(HERE / "seed.py")], cwd=d, check=True, capture_output=True)
    argv = sys.argv
    sys.argv = ["mock_es.py", str(d / "docs.json")]      # mock_es reads its docs path from argv at import
    try:
        sys.modules.pop("mock_es", None)
        mock_es = importlib.import_module("mock_es")
    finally:
        sys.argv = argv
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(mock_es.app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True


@pytest.fixture
def es_app(settings, transport, es_url):
    from hub.main import create_app
    settings.es_url = es_url
    return create_app(settings, octi_transport=transport)


def test_discover_needs_login_and_runs(es_app):
    from fastapi.testclient import TestClient

    from conftest import login
    anon = TestClient(es_app, base_url="https://testserver", headers={"X-Requested-With": "x"})
    assert anon.post("/api/discover", json={"case": "c1"}).status_code == 401
    c = login(es_app, "alice")
    r = c.post("/api/discover", json={"case": "c1", "from": "now-7d", "to": "now"})
    assert r.status_code == 200, r.text
    j = r.json()
    keys = {h["key"] for h in j["hosts"]}
    assert {"dc01", "ws-000", "fs01", "zeek01", "web01", "db01"} <= keys
    assert j["summary"]["agent_hosts"] > 10 and j["summary"]["unmanaged_ips"] > 0
    acts = [r["action"] for r in es_app.state.hub.store.audit_rows("c1")]
    assert acts[:2] == ["discover.done", "discover.start"]


def test_one_run_per_case(es_app):
    from conftest import login
    c = login(es_app, "alice")
    lock = asyncio.Lock()
    es_app.state.hub.discover_locks["c1"] = lock

    async def hold():
        await lock.acquire()
    asyncio.run(hold())
    r = c.post("/api/discover", json={"case": "c1"})
    assert r.status_code == 409 and r.json()["code"] == "BUSY"
    assert c.post("/api/discover", json={"case": "c2"}).status_code == 200   # another case is fine


# ------------------------------------------------------------------------------------------- CLI
@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PARRY_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("PARRY_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_init_purge_audit(cli_env, capsys):
    from hub.cli import main
    from hub.config import load_settings
    from hub.store import Store
    assert main(["--profile", "acme", "init", "--non-interactive", "--es-url", "https://es.example:9200",
                 "--octi-url", "https://octi.example"]) == 0
    cfg = json.loads((cli_env / "cfg" / "config.json").read_text())
    assert cfg["default_profile"] == "acme" and cfg["profiles"]["acme"]["octi_url"] == "https://octi.example"
    s = load_settings()
    assert s.profile == "acme" and s.cert_path.exists() and s.ca_path.exists()
    if os.name == "posix":
        assert oct(s.key_path.stat().st_mode & 0o777) == "0o600"
    st = Store(s.db_path)
    st.add_snapshot("c1", {"x": 1}, "alice")
    st.set_alias("c1", "host:a", "s", "auto", "alice")
    st.close()
    assert main(["purge-case", "c1"]) == 0
    assert "1 snapshots" in capsys.readouterr().out
    assert main(["audit", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["action"] == "case.purge"


def test_serve_refuses_without_tls_or_login(cli_env):
    from hub.cli import build_parser, _serve
    from hub.config import load_settings
    s = load_settings("nossl")
    a = build_parser().parse_args(["serve", "--share"])
    assert asyncio.run(_serve(s, a)) == 2              # no OpenCTI URL -> no login -> no sharing
    s.octi_url = "https://octi.example"
    assert asyncio.run(_serve(s, a)) == 2              # no certificate yet
    a = build_parser().parse_args(["serve", "--share", "--insecure-http"])
    assert asyncio.run(_serve(s, a)) == 2              # never share without TLS


def test_tls_certificates(tmp_path):
    from hub.tls import cert_sans, ensure_server_cert, fingerprint
    d = tmp_path / "tls"
    crt, key = d / "server.crt", d / "server.key"
    assert ensure_server_cert(d, crt, key) is True
    sans = cert_sans(crt)
    assert {"127.0.0.1", "::1", "localhost"} <= sans
    assert ensure_server_cert(d, crt, key) is False                 # still good
    assert ensure_server_cert(d, crt, key, need_ips=["192.168.50.7"]) is True
    assert "192.168.50.7" in cert_sans(crt)
    assert len(fingerprint(crt).split(":")) == 32


def test_network_change_turns_sharing_off():
    from hub import netwatch
    seen = []

    async def go():
        ips = iter(["192.168.1.20", "192.168.1.20", "10.8.0.4"])

        async def changed(old, new):
            seen.append((old, new))
        await asyncio.wait_for(netwatch.watch("192.168.1.20", changed, interval=0.01, probe=lambda: next(ips),
                                              assigned=lambda ip: True), timeout=2)
    asyncio.run(go())
    assert seen == [("192.168.1.20", "10.8.0.4")]
    assert netwatch.default_team_subnet("192.168.1.20") == "192.168.1.0/24"
