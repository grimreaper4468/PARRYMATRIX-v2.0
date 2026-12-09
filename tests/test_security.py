"""401 without a session, CSRF refused, XSS values stay data, tokens never on disk, headers, share allowlist."""
import pytest
from fastapi.testclient import TestClient

from conftest import ACME_PM_CASE, lab_assetmap
from octi_seed import TOKENS, XSS_NOTE

API = f"/api/cases/{ACME_PM_CASE}"
PROTECTED = [
    ("GET", "/api/me"), ("POST", "/api/discover"), ("GET", "/api/cases"), ("GET", f"{API}/binding"),
    ("PUT", f"{API}/binding"), ("PUT", f"{API}/assetmap"), ("GET", f"{API}/assetmap"),
    ("GET", f"{API}/hosts/host:dc01/intel"), ("POST", f"{API}/hosts/host:dc01/link"), ("POST", f"{API}/hosts/host:dc01/anchor"),
    ("PUT", f"{API}/hosts/host:dc01/status"), ("POST", f"{API}/notes"), ("POST", f"{API}/notes/x/refs"),
    ("GET", f"{API}/chains"), ("POST", f"{API}/chains/steps"), ("PATCH", f"{API}/chains/steps/x"),
    ("DELETE", f"{API}/chains/steps/x"), ("GET", f"{API}/layout/subnets"), ("PUT", f"{API}/layout/subnets"),
    ("GET", f"{API}/events"), ("GET", "/api/model"), ("POST", f"{API}/hosts/host:dc01/summary"), ("GET", "/api/openapi.json"),
]


@pytest.fixture
def anon(app):
    c = TestClient(app, base_url="https://testserver")
    c.headers.update({"X-Requested-With": "parry", "Origin": "https://testserver"})
    return c


@pytest.mark.parametrize("method,path", PROTECTED)
def test_401_without_session(anon, method, path):
    r = anon.request(method, path, json={})
    assert r.status_code == 401, (method, path, r.status_code)


def test_health_is_open_but_quiet(anon, alice):
    j = anon.get("/api/health").json()
    assert j["hub"] and "defaults" not in j and j["user"] is None
    assert "defaults" in alice.get("/api/health").json()


def test_csrf(app, alice):
    s = alice.cookies.get("parry_session")
    raw = TestClient(app, base_url="https://testserver")
    raw.cookies.set("parry_session", s)
    body = {"positions": {}}
    assert raw.put(f"{API}/layout/subnets", json=body).json()["code"] == "CSRF"                       # no header
    r = raw.put(f"{API}/layout/subnets", json=body, headers={"X-Requested-With": "x", "Origin": "https://evil.example"})
    assert r.status_code == 403
    r = raw.put(f"{API}/layout/subnets", json=body, headers={"X-Requested-With": "x", "Origin": "null"})
    assert r.status_code == 403
    r = raw.put(f"{API}/layout/subnets", json=body, headers={"X-Requested-With": "x", "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    r = raw.put(f"{API}/layout/subnets", json=body, headers={"X-Requested-With": "x", "Origin": "https://testserver"})
    assert r.status_code == 200
    # login itself is protected too (login CSRF)
    assert raw.post("/api/auth/login", json={"token": TOKENS["alice"]}).status_code == 403


def test_login_cookie_and_failures(app, anon):
    r = anon.post("/api/auth/login", json={"token": TOKENS["bob"]})
    sc = r.headers["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert flag.lower() in sc.lower(), flag
    assert anon.post("/api/auth/login", json={"token": "00000000-0000-4000-8000-00000000dead"}).status_code == 401
    assert anon.post("/api/auth/login", json={"token": "bad token with spaces"}).status_code == 400


def test_login_rate_limit(anon):
    codes = [anon.post("/api/auth/login", json={"token": "00000000-0000-4000-8000-00000000dead"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[-1] == 429


def test_logout_and_idle_timeout(app, alice):
    assert alice.post("/api/auth/logout").status_code == 200
    assert alice.get("/api/me").status_code == 401
    from conftest import login
    c = login(app, "alice")
    hub = app.state.hub
    for s in hub.sessions._s.values():
        s.last_seen -= 9 * 3600      # 8 h idle timeout
    assert c.get("/api/me").status_code == 401


def test_tokens_never_written_to_disk(app, alice, bob, bound, settings):
    alice.get(f"{API}/hosts/host:dc01/intel")
    alice.post(f"{API}/notes", json={"content": "x", "hosts": ["host:dc01"]})
    app.state.hub.store.db.execute("PRAGMA wal_checkpoint(FULL)")
    from pathlib import Path
    for p in Path(settings.data_dir).rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            for t in TOKENS.values():
                assert t.encode() not in data, p


def test_xss_values_are_returned_as_data(alice, bound, world):
    """The API returns note content verbatim as JSON; the viewer renders it through DOMPurify (see e2e)."""
    r = alice.get(f"{API}/hosts/host:dc01/intel")
    assert r.headers["content-type"].startswith("application/json")
    n = next(x for x in r.json()["intel"]["opnotes"] if x["id"] == world.refs["n_xss"]["id"])
    assert n["content"] == XSS_NOTE


def test_xss_in_hostname_published_as_data(alice, bound):
    m = lab_assetmap()
    m["nodes"][3]["label"] = "<img src=x onerror=alert(1)>"
    assert alice.put(f"{API}/assetmap", json=m).status_code == 200
    assert alice.get(f"{API}/assetmap").json()["nodes"][3]["label"] == "<img src=x onerror=alert(1)>"


def test_security_headers(anon):
    r = anon.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["content-security-policy"].startswith("default-src 'none'")
    for page in ("/", "/map"):
        r = anon.get(page)
        if r.status_code == 404:
            continue
        csp = r.headers["content-security-policy"]
        assert "script-src 'sha256-" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
        assert "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp


def test_share_allowlist(app, alice):
    from hub.security import parse_cidrs
    app.state.hub.allowed_nets = parse_cidrs(["192.168.50.0/24"])
    outsider = TestClient(app, base_url="https://testserver", client=("10.9.9.9", 5555))
    assert outsider.get("/api/health").status_code == 403
    teammate = TestClient(app, base_url="https://testserver", client=("192.168.50.23", 5555))
    assert teammate.get("/api/health").status_code == 200
    app.state.hub.allowed_nets = []
