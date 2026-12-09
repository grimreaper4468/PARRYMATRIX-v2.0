"""Scale: a 5,000-host asset map and a case with 2,000 notes; the host panel answers in under 2 s with a warm cache.

Timings include the mock OpenCTI (graphql-core executing against the real schema in this process), so they are an
upper bound for the hub's own work; a real OpenCTI answers these queries from Elasticsearch.
"""
import time

import pytest

import mock_octi
from conftest import ACME_PM_CASE, lab_assetmap

pytestmark = pytest.mark.scale
API = f"/api/cases/{ACME_PM_CASE}"


def big_map(octi_case_id: str, hosts: int = 5000) -> dict:
    m = lab_assetmap(octi_case_id=octi_case_id)
    for s in range(hosts // 250):
        cidr = f"10.{100 + s}.0.0/24"
        m["nodes"].append({"id": f"subnet:{cidr}", "type": "subnet", "label": cidr, "cidr": cidr,
                           "counts": {"ips": 250, "agent": 250, "forwarded": 0, "dark": 0, "conflict": 0, "onWire": 0},
                           "onWirePct": 0, "telemetry": [], "sensorIds": []})
    for i in range(hosts):
        hid, cidr = f"host:h-{i:05d}", f"10.{100 + i // 250}.0.0/24"
        m["nodes"].append({"id": hid, "type": "host", "label": f"h-{i:05d}", "names": [f"h-{i:05d}"],
                           "ips": [f"10.{100 + i // 250}.0.{i % 250}"], "ipSource": "host.ip", "os": "Windows 11",
                           "platform": "Windows", "coverage": "agent", "telemetry": ["edr"], "onWire": [], "roles": [],
                           "keyTerrain": None, "visibility": None})
        m["edges"].append({"source": hid, "target": f"subnet:{cidr}", "type": "in_subnet"})
    return m


def test_panel_under_two_seconds_warm(alice, world):
    b = mock_octi.MockBuilder(world)
    acme, dc01 = world.refs["acme"], world.refs["dc01_acme"]
    for i in range(2000):
        objs = [acme, dc01] if i % 40 == 0 else [acme]
        text = f"Finding {i}: h-{i:05d} talked to 10.{100 + i // 250}.0.{i % 250}." + (" Also seen on dc01." if i % 97 == 0 else "")
        b.note(f"Finding {i}", text, objs, labels=["cust:acme"], by="bob")
    assert alice.put(f"{API}/binding", json={"octiCase": acme["id"], "customer": "acme"}).status_code == 200
    r = alice.put(f"{API}/assetmap", json=big_map(acme["id"]))
    assert r.status_code == 200 and r.json()["nodes"] > 5000
    cold = time.perf_counter()
    j = alice.get(f"{API}/hosts/host:dc01/intel").json()
    cold = time.perf_counter() - cold
    assert j["status"] == "linked" and j["intel"]["counts"]["opnotes"] >= 50 and j["intel"]["counts"]["unlinked"] >= 20
    warm = []
    for nid in ("host:dc01", "host:fs01", "host:ws-000"):
        t = time.perf_counter()
        assert alice.get(f"{API}/hosts/{nid}/intel").json()["status"] in ("linked", "possible", "none")
        warm.append(time.perf_counter() - t)
    assert max(warm) < 2.0, f"warm panel took {max(warm):.2f}s (cold {cold:.2f}s)"
    t = time.perf_counter()
    assert alice.get(f"{API}/chains").json()["status"] == "ok" and alice.get(f"{API}/statuses").json()["status"] == "ok"
    assert time.perf_counter() - t < 2.0
