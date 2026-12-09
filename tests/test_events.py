"""SSE fan-out against a real server: a teammate's write reaches every open map of the case, with presence."""
import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn

import octi_seed
from conftest import ACME_PM_CASE, lab_assetmap

API = f"/api/cases/{ACME_PM_CASE}"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def live(app):
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(5)


def client(base, who):
    c = httpx.Client(base_url=base, headers={"X-Requested-With": "parry", "Origin": base}, timeout=10)
    r = c.post("/api/auth/login", json={"token": octi_seed.TOKENS[who]})
    assert r.status_code == 200, r.text
    # the Secure cookie isn't sent over plain http by httpx's jar; carry it by hand for this test server
    c.headers["Cookie"] = f"parry_session={r.cookies.get('parry_session')}"
    return c


def read_events(base, cookie, out: list, stop: threading.Event, n: int):
    with httpx.Client(base_url=base, timeout=httpx.Timeout(10, read=20)) as c:
        with c.stream("GET", f"{API}/events", headers={"Cookie": cookie}) as r:
            ev = {}
            for line in r.iter_lines():
                if line.startswith("event:"):
                    ev["type"] = line[6:].strip()
                elif line.startswith("data:"):
                    ev["data"] = json.loads(line[5:])
                elif line == "" and ev:
                    out.append(ev)
                    ev = {}
                    if len(out) >= n or stop.is_set():
                        return


def test_step_reaches_other_map_with_presence(live, world):
    alice, bob = client(live, "alice"), client(live, "bob")
    assert alice.put(f"{API}/binding", json={"octiCase": world.refs["acme"]["id"], "customer": "acme"}).status_code == 200
    assert alice.put(f"{API}/assetmap", json=lab_assetmap()).status_code == 200
    got: list = []
    stop = threading.Event()
    t = threading.Thread(target=read_events, args=(live, bob.headers["Cookie"], got, stop, 4), daemon=True)
    t.start()
    time.sleep(0.5)
    t0 = time.time()
    r = alice.post(f"{API}/chains/steps", json={"chain": "initial access", "source": {"node": "host:ws-000"},
                                                "target": {"node": "host:fs01"}, "technique": "T1021.002",
                                                "startTime": "2026-11-26T03:30:00Z", "evidence": "RDP"})
    assert r.status_code == 200, r.text
    alice.put(f"{API}/hosts/host:dc01/status", json={"status": "compromised"})
    t.join(10)
    stop.set()
    types = [e["type"] for e in got]
    assert types[0] == "hello" and "presence" in types
    created = next(e for e in got if e["type"] == "step.created")
    assert created["data"]["by"] == "Alice Analyst" and created["data"]["stepId"] == r.json()["step"]["id"]
    assert time.time() - t0 < 5     # within 5 s (it is milliseconds here)
    assert "beacon" not in json.dumps(got).lower()    # events carry ids, not OpenCTI content
    status = next(e for e in got if e["type"] == "host.status")
    assert status["data"]["node"] == "host:dc01" and status["data"]["status"] == "compromised"


def test_events_need_a_session(live):
    r = httpx.get(f"{live}{API}/events")
    assert r.status_code == 401


def test_presence_lists_who_has_the_case_open(app):
    bus = app.state.hub.events
    a = bus.subscribe("c1", "u-a", "Alice")
    b1 = bus.subscribe("c1", "u-b", "Bob")
    b2 = bus.subscribe("c1", "u-b", "Bob")    # second tab
    assert [p["name"] for p in bus.presence("c1")] == ["Alice", "Bob"]
    bus.unsubscribe(b1)
    assert [p["name"] for p in bus.presence("c1")] == ["Alice", "Bob"]
    bus.unsubscribe(b2)
    bus.unsubscribe(a)
    assert bus.presence("c1") == [] and bus.subscriber_count() == 0
