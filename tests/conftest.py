"""Shared fixtures: a seeded mock OpenCTI (real schema), a hub app wired to it, logged-in clients per analyst."""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

import httpx
import pytest

HERE = Path(__file__).parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")

import mock_octi  # noqa: E402
import octi_seed  # noqa: E402

OCTI_URL = "http://octi.test"
ACME_PM_CASE = "c-acme-114"
GLOBEX_PM_CASE = "c-globex-087"


class FlakyTransport(httpx.AsyncBaseTransport):
    """ASGI transport to the mock that can pretend OpenCTI is unreachable."""

    def __init__(self, app, world):
        self.inner = httpx.ASGITransport(app=app)
        self.world = world
        self.unreachable = False

    async def handle_async_request(self, request):
        if self.unreachable:
            raise httpx.ConnectError("connection refused", request=request)
        return await self.inner.handle_async_request(request)


def lab_assetmap(case_id: str = ACME_PM_CASE, octi_case_id: str | None = None, customer_slug: str | None = "acme") -> dict:
    """A small asset map shaped like PARRYMATRIX's export of the tests/seed.py lab."""
    nodes = [
        {"id": "subnet:10.10.1.0/24", "type": "subnet", "label": "10.10.1.0/24", "cidr": "10.10.1.0/24",
         "counts": {"ips": 40, "agent": 12, "forwarded": 10, "dark": 18, "conflict": 0, "onWire": 30}, "onWirePct": 75,
         "telemetry": ["flow", "dns"], "sensorIds": ["host:zeek01"]},
        {"id": "subnet:10.10.2.0/24", "type": "subnet", "label": "10.10.2.0/24", "cidr": "10.10.2.0/24",
         "counts": {"ips": 2, "agent": 2, "forwarded": 0, "dark": 0, "conflict": 0, "onWire": 2}, "onWirePct": 100,
         "telemetry": ["flow"], "sensorIds": ["host:zeek01"]},
        {"id": "subnet:10.10.3.0/24", "type": "subnet", "label": "10.10.3.0/24", "cidr": "10.10.3.0/24",
         "counts": {"ips": 15, "agent": 0, "forwarded": 0, "dark": 15, "conflict": 0, "onWire": 15}, "onWirePct": 100,
         "telemetry": ["fw"], "sensorIds": ["sensor:PA-FW01"]},
        {"id": "host:dc01", "type": "host", "label": "dc01.corp.local", "names": ["dc01.corp.local", "DC01.corp.local"],
         "ips": ["10.10.2.10"], "ipSource": "host.ip", "os": "Windows Server 2022", "platform": "Windows", "coverage": "agent",
         "telemetry": ["winsec", "winsys"], "onWire": ["flow", "dns"], "roles": ["log collector"], "agents": ["filebeat"],
         "datasets": ["system.security"], "keyTerrain": {"label": "Domain controller"}, "visibility": None},
        {"id": "host:ws-000", "type": "host", "label": "ws-000", "names": ["ws-000"], "ips": ["10.10.1.10"], "ipSource": "host.ip",
         "os": "Windows 11", "platform": "Windows", "coverage": "agent", "telemetry": ["edr", "sysmon"], "onWire": ["flow", "dns"],
         "roles": [], "agents": ["endpoint"], "datasets": ["endpoint.events.process"], "keyTerrain": None, "visibility": None},
        {"id": "host:ws-005", "type": "host", "label": "ws-005", "names": ["ws-005"], "ips": ["10.10.1.15"], "ipSource": "host.ip",
         "os": "Windows 11", "platform": "Windows", "coverage": "agent", "telemetry": ["edr", "sysmon"], "onWire": ["flow"],
         "roles": [], "keyTerrain": None, "visibility": None},
        {"id": "host:fs01", "type": "host", "label": "FS01", "names": ["FS01"], "ips": ["10.10.2.20"], "ipSource": "host.ip",
         "os": "Windows Server 2019", "platform": "Windows", "coverage": "agent", "telemetry": ["winsec"], "onWire": ["flow"],
         "roles": [], "keyTerrain": None, "visibility": None},
        {"id": "host:web01", "type": "host", "label": "web01", "names": ["web01"], "ips": ["10.20.0.11", "172.17.0.1"],
         "ipSource": "host.ip", "os": "Debian 12", "platform": "Linux", "coverage": "agent", "telemetry": ["auditd", "linsys"],
         "onWire": [], "roles": [], "keyTerrain": None, "visibility": None},
        {"id": "host:db01", "type": "host", "label": "db01", "names": ["db01"], "ips": ["10.20.0.13"], "ipSource": "host.ip",
         "os": "Debian 12", "platform": "Linux", "coverage": "agent", "telemetry": ["auditd"], "onWire": [], "roles": [],
         "keyTerrain": None, "visibility": None},
        {"id": "host:zeek01", "type": "host", "label": "zeek01", "names": ["zeek01"], "ips": ["10.10.9.5"], "ipSource": "host.ip",
         "os": "Ubuntu", "platform": "Linux", "coverage": "agent", "telemetry": ["flow", "dns", "linsys"], "onWire": [],
         "roles": ["sensor/collector"], "keyTerrain": None, "visibility": None},
        {"id": "ip:10.10.3.20", "type": "ip", "label": "10.10.3.20", "ip": "10.10.3.20", "names": [], "coverage": "dark",
         "telemetry": ["fw"], "onWire": ["fw"], "seenBy": ["sensor:PA-FW01"], "reportedBy": ["syslog01"], "networkDevice": None,
         "keyTerrain": None, "visibility": None},
        {"id": "sensor:PA-FW01", "type": "sensor", "label": "PA-FW01", "sensorType": "firewall", "vendor": "Palo Alto Networks PAN-OS",
         "ips": ["10.10.3.1"], "telemetry": ["fw"], "datasets": ["panw.panos"]},
    ]
    edges = [
        {"source": "host:dc01", "target": "subnet:10.10.2.0/24", "type": "in_subnet"},
        {"source": "host:fs01", "target": "subnet:10.10.2.0/24", "type": "in_subnet"},
        {"source": "host:ws-000", "target": "subnet:10.10.1.0/24", "type": "in_subnet"},
        {"source": "host:ws-005", "target": "subnet:10.10.1.0/24", "type": "in_subnet"},
        {"source": "ip:10.10.3.20", "target": "subnet:10.10.3.0/24", "type": "in_subnet"},
        {"source": "sensor:PA-FW01", "target": "subnet:10.10.3.0/24", "type": "in_subnet"},
        {"source": "host:zeek01", "target": "subnet:10.10.1.0/24", "type": "observes"},
        {"source": "host:zeek01", "target": "subnet:10.10.2.0/24", "type": "observes"},
        {"source": "sensor:PA-FW01", "target": "subnet:10.10.3.0/24", "type": "observes"},
    ]
    case = {"id": case_id, "name": "Acme ransomware precursor", "customer": "Acme Corp", "analyst": "alice"}
    if octi_case_id:
        case["octiCaseId"] = octi_case_id
    if customer_slug:
        case["customerSlug"] = customer_slug
    return {"schema": "parrymatrix.assetmap/1", "exported": "2026-12-01T10:00:00.000Z", "case": case,
            "source": {"cluster": "mock-lab", "fetched": "2026-12-01T09:59:00Z", "from": "now-7d", "to": "now",
                       "hostIndices": "logs-*", "netIndices": "logs-*", "cidrs": ["10.0.0.0/8"], "subnetV4": 24, "subnetV6": 64},
            "settings": {"dataSourceEquivalents": True, "networkPassthrough": True, "edrCoversNative": True,
                         "subtechniquesInherit": True, "environmentPlatforms": []},
            "summary": {"agent_hosts": 7}, "categories": [{"key": "winsec", "name": "Windows Security", "group": "Windows", "layer": "endpoint"}],
            "nodes": nodes, "edges": edges, "keyTerrain": [{"key": "h:dc01", "label": "Domain controller", "found": True, "nodeId": "host:dc01"}],
            "highValueTtps": [], "warnings": []}


@pytest.fixture
def world():
    w, refs = mock_octi.seeded_world()
    w.refs = refs
    return w


@pytest.fixture
def octi_app(world):
    return mock_octi.create_app(world)


@pytest.fixture
def transport(octi_app, world):
    return FlakyTransport(octi_app, world)


@pytest.fixture
def settings(tmp_path):
    from hub.config import Settings
    return Settings(profile="test", data_dir=str(tmp_path / "data"), config_dir=str(tmp_path / "cfg"), octi_url=OCTI_URL,
                    es_url="", model_url="http://127.0.0.1:9/v1")


@pytest.fixture
def app(settings, transport):
    from hub.main import create_app
    return create_app(settings, octi_transport=transport)


def login(app, who: str):
    from fastapi.testclient import TestClient
    c = TestClient(app, base_url="https://testserver")
    c.headers.update({"X-Requested-With": "parry", "Origin": "https://testserver"})
    r = c.post("/api/auth/login", json={"token": octi_seed.TOKENS[who]})
    assert r.status_code == 200, r.text
    return c


@pytest.fixture
def alice(app):
    return login(app, "alice")


@pytest.fixture
def bob(app):
    return login(app, "bob")


@pytest.fixture
def bound(app, alice, world):
    """Acme case bound and an asset map published, as alice."""
    acme = world.refs["acme"]["id"]
    r = alice.put(f"/api/cases/{ACME_PM_CASE}/binding", json={"octiCase": acme, "customer": "acme"})
    assert r.status_code == 200, r.text
    r = alice.put(f"/api/cases/{ACME_PM_CASE}/assetmap", json=lab_assetmap(octi_case_id=acme))
    assert r.status_code == 200, r.text
    return {"acme": acme}


@pytest.fixture
def lab_map():
    return copy.deepcopy(lab_assetmap())
