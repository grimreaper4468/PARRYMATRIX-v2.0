"""Manual nodes (v2 plan, section 3): hosts and external addresses an analyst adds because the logs do not show them.

Stored on the hub per case and layered over the published snapshot: they survive a re-publish, are scored on the
network sources of their subnet only, anchor in OpenCTI by the conventions, and work as chain-step endpoints.
"""
import json
from pathlib import Path

import jsonschema
import pytest

from conftest import ACME_PM_CASE as CASE
from conftest import GLOBEX_PM_CASE, lab_assetmap
from hub import manual as mn

API = f"/api/cases/{CASE}"
ROOT = Path(__file__).resolve().parent.parent
NOW = "2026-12-09T10:00:00.000Z"


def node(alice, nid):
    return next((n for n in alice.get(f"{API}/assetmap").json()["nodes"] if n["id"] == nid), None)


def add(c, **body):
    return c.post(f"{API}/manual-nodes", json=body)


# ------------------------------------------------------------------------------------------- the pure part
def test_build_internal_host_picks_the_subnet_from_its_ip():
    m = lab_assetmap()
    n = mn.build({"kind": "host", "name": "Lab-PC7.corp.local", "ips": ["10.10.1.77"], "os": "Windows 10", "note": "seen on site"},
                 m, "Alice Analyst", NOW)
    assert n["id"] == "host:lab-pc7" and n["label"] == "Lab-PC7.corp.local" and n["subnet"] == "10.10.1.0/24"
    assert n["manual"] is True and n["coverage"] == "manual" and n["telemetry"] == [] and n["platform"] == "Windows"
    assert n["addedBy"] == "Alice Analyst" and n["addedAt"] == NOW and n["roles"] == ["no endpoint telemetry"]


def test_build_creates_a_subnet_from_the_ip_when_none_holds_it():
    m = lab_assetmap()
    assert mn.build({"kind": "host", "name": "ot-plc1", "ips": ["192.168.50.9"]}, m, "a", NOW)["subnet"] == "192.168.50.0/24"
    m["source"]["subnetV4"] = 16
    assert mn.build({"kind": "host", "name": "ot-plc1", "ips": ["192.168.50.9"]}, m, "a", NOW)["subnet"] == "192.168.0.0/16"
    assert mn.build({"kind": "host", "name": "v6box", "ips": ["fd00:1::9"]}, m, "a", NOW)["subnet"] == "fd00:1::/64"
    assert mn.build({"kind": "host", "name": "picked", "ips": ["192.168.50.9"], "subnet": "192.168.50.0/26"}, m, "a", NOW)["subnet"] == "192.168.50.0/26"


def test_build_name_only_and_address_only():
    m = lab_assetmap()
    n = mn.build({"kind": "host", "name": "kiosk-3"}, m, "a", NOW)
    assert n["id"] == "host:kiosk-3" and n["ips"] == [] and n["subnet"] == ""
    n = mn.build({"kind": "host", "ips": ["10.10.3.44"]}, m, "a", NOW)
    assert n["id"] == "ip:10.10.3.44" and n["type"] == "ip" and n["subnet"] == "10.10.3.0/24" and n["coverage"] == "manual"


@pytest.mark.parametrize("req, code", [
    ({"kind": "host"}, "BAD_MANUAL"),                                              # nothing to go on
    ({"kind": "host", "name": "bad name"}, "BAD_MANUAL"),
    ({"kind": "host", "name": "<img src=x>"}, "BAD_MANUAL"),
    ({"kind": "host", "name": "h", "ips": ["10.10.1.999"]}, "BAD_MANUAL"),
    ({"kind": "host", "name": "h", "ips": ["10.9.9.9"], "subnet": "nonsense"}, "BAD_MANUAL"),
    ({"kind": "host", "name": "dc01"}, "EXISTS"),                                  # already on the map (from the logs)
    ({"kind": "host", "name": "new1", "ips": ["10.10.2.10"]}, "IP_TAKEN"),         # dc01's address
    ({"kind": "host", "name": "new2", "ips": ["10.10.3.20"]}, "IP_TAKEN"),         # a dark IP node's address
    ({"kind": "external", "value": "10.1.2.3"}, "BAD_MANUAL"),                     # private: belongs on the map
    ({"kind": "external", "value": "not a domain"}, "BAD_MANUAL"),
    ({"kind": "sensor", "name": "x"}, "BAD_MANUAL"),
    ({"kind": "host", "name": "h", "note": "x" * 2001}, "BAD_MANUAL"),
])
def test_build_refuses(req, code):
    with pytest.raises(mn.ManualError) as e:
        mn.build(req, lab_assetmap(), "a", NOW)
    assert e.value.code == code


def test_build_external():
    m = lab_assetmap()
    assert mn.build({"kind": "external", "value": "45.33.32.156"}, m, "a", NOW) | {"addedBy": 0, "addedAt": 0} == {
        "id": "ext:45.33.32.156", "type": "external", "label": "45.33.32.156", "value": "45.33.32.156", "kind": "IPv4-Addr",
        "manual": True, "note": "", "addedBy": 0, "addedAt": 0}
    d = mn.build({"kind": "external", "value": "Evil.Example"}, m, "a", NOW)
    assert d["id"] == "ext:evil.example" and d["kind"] == "Domain-Name"
    assert mn.build({"kind": "external", "value": "2001:4860:4860::8888"}, m, "a", NOW)["kind"] == "IPv6-Addr"


def test_layer_scores_a_manual_host_on_its_subnets_network_sources_only():
    m = lab_assetmap()
    m["categories"] = [{"key": "flow", "layer": "network"}, {"key": "dns", "layer": "network"}, {"key": "edr", "layer": "endpoint"}]
    m["nodes"][0]["telemetry"] = ["flow", "dns", "edr"]                # an endpoint key on a subnet must not leak in
    host = mn.build({"kind": "host", "name": "lab-pc7", "ips": ["10.10.1.77"]}, m, "a", NOW)
    new = mn.build({"kind": "host", "name": "ot-plc1", "ips": ["192.168.50.9"]}, m, "a", NOW)
    ext = mn.build({"kind": "external", "value": "45.33.32.156"}, m, "a", NOW)
    before = json.dumps(m, sort_keys=True)
    out = mn.layer(m, [host, new, ext])
    assert json.dumps(m, sort_keys=True) == before                     # the stored snapshot is never modified
    by = {n["id"]: n for n in out["nodes"]}
    assert by["host:lab-pc7"]["onWire"] == ["flow", "dns"] and by["host:lab-pc7"]["telemetry"] == []
    assert by["subnet:10.10.1.0/24"]["counts"]["manual"] == 1 and by["subnet:10.10.1.0/24"]["counts"]["agent"] == 12
    assert by["subnet:192.168.50.0/24"]["manual"] is True and by["host:ot-plc1"]["onWire"] == []
    assert {"source": "host:lab-pc7", "target": "subnet:10.10.1.0/24", "type": "in_subnet"} in out["edges"]
    assert not any(e["source"] == "ext:45.33.32.156" for e in out["edges"]) and by["ext:45.33.32.156"]["type"] == "external"
    schema = json.loads((ROOT / "assetmap-1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(out)             # what the map exports is still a valid assetmap/1


def test_layer_lets_a_published_node_win():
    m = lab_assetmap()
    stale = {"id": "host:db01", "type": "host", "label": "db01", "manual": True, "note": "no agent yet", "addedBy": "Bob", "subnet": ""}
    out = mn.layer(m, [stale])
    assert sum(1 for n in out["nodes"] if n["id"] == "host:db01") == 1 and not next(n for n in out["nodes"] if n["id"] == "host:db01").get("manual")
    assert out["manualSuperseded"] == [{"id": "host:db01", "note": "no agent yet", "addedBy": "Bob"}]


# ------------------------------------------------------------------------------------------- routes
def test_add_edit_remove_with_audit_and_events(app, alice, bob, bound):
    from hub.main import create_app  # noqa: F401  (the app fixture is the hub under test)
    sub = app.state.hub.events.subscribe(CASE, "u-test", "Watcher")
    r = add(alice, kind="host", name="lab-pc7", ips=["10.10.1.77"], os="Windows 10", note="seen on site, no agent")
    assert r.status_code == 201, r.text
    n = r.json()["node"]
    assert n["id"] == "host:lab-pc7" and n["addedBy"] == "Alice Analyst" and n["subnet"] == "10.10.1.0/24"
    got = node(bob, "host:lab-pc7")                                     # every analyst of the case sees it
    assert got["manual"] is True and got["onWire"] == ["flow", "dns"] and got["note"] == "seen on site, no agent"
    assert add(alice, kind="host", name="lab-pc7").json()["code"] == "EXISTS"
    # edit: the id stays, the rest follows
    r = bob.put(f"{API}/manual-nodes/host:lab-pc7", json={"name": "LAB-PC7", "ips": ["10.10.2.77"], "os": "Ubuntu 22.04", "note": "moved VLAN"})
    assert r.status_code == 200, r.text
    got = node(alice, "host:lab-pc7")
    assert got["label"] == "LAB-PC7" and got["subnet"] == "10.10.2.0/24" and got["onWire"] == ["flow"] and got["platform"] == "Linux"
    assert got["addedBy"] == "Alice Analyst" and got["updatedBy"] == "Bob Responder"
    assert bob.put(f"{API}/manual-nodes/host:nope", json={"name": "x"}).status_code == 404
    listing = alice.get(f"{API}/manual-nodes").json()
    assert [m["id"] for m in listing["nodes"]] == ["host:lab-pc7"] and listing["superseded"] == []
    # remove
    assert alice.delete(f"{API}/manual-nodes/host:lab-pc7").json() == {"ok": True}
    assert node(alice, "host:lab-pc7") is None and alice.delete(f"{API}/manual-nodes/host:lab-pc7").status_code == 404
    acts = [(a["action"], a["target"], a["user"].split(" <")[0]) for a in reversed(app.state.hub.store.audit_rows(f"{CASE}:host:lab-pc7"))]
    assert acts == [("manual.create", f"{CASE}:host:lab-pc7", "Alice Analyst"), ("manual.update", f"{CASE}:host:lab-pc7", "Bob Responder"),
                    ("manual.delete", f"{CASE}:host:lab-pc7", "Alice Analyst")]
    seen = []
    while not sub.queue.empty():
        seen.append(sub.queue.get_nowait())
    assert [(e["type"], e["node"], e["by"]) for e in seen if e["type"].startswith("manual.")] == [
        ("manual.created", "host:lab-pc7", "Alice Analyst"), ("manual.updated", "host:lab-pc7", "Bob Responder"),
        ("manual.deleted", "host:lab-pc7", "Alice Analyst")]


def test_manual_nodes_survive_a_republish(alice, bound):
    assert add(alice, kind="host", name="ot-plc1", ips=["192.168.50.9"], note="PLC on the plant floor").status_code == 201
    assert add(alice, kind="external", value="45.33.32.156", note="C2 from the proxy logs").status_code == 201
    m = lab_assetmap(octi_case_id=bound["acme"])
    m["nodes"] = [n for n in m["nodes"] if n["id"] != "host:db01"]      # a different estate this time
    assert alice.put(f"{API}/assetmap", json=m).status_code == 200
    ids = {n["id"] for n in alice.get(f"{API}/assetmap").json()["nodes"]}
    assert {"host:ot-plc1", "subnet:192.168.50.0/24", "ext:45.33.32.156"} <= ids and "host:db01" not in ids
    # the host starts shipping logs: the published node wins, the manual entry is reported, not drawn twice
    m["nodes"].append({"id": "host:ot-plc1", "type": "host", "label": "ot-plc1", "names": ["ot-plc1"], "ips": ["192.168.50.9"],
                       "coverage": "agent", "telemetry": ["edr"], "onWire": [], "roles": []})
    assert alice.put(f"{API}/assetmap", json=m).status_code == 200
    j = alice.get(f"{API}/assetmap").json()
    plc = [n for n in j["nodes"] if n["id"] == "host:ot-plc1"]
    assert len(plc) == 1 and plc[0]["coverage"] == "agent" and not plc[0].get("manual")
    assert [x["id"] for x in j["manualSuperseded"]] == ["host:ot-plc1"]
    assert alice.get(f"{API}/manual-nodes").json()["superseded"] == ["host:ot-plc1"]


def test_needs_a_session_a_published_map_and_stays_in_its_case(app, alice, bound, world):
    from fastapi.testclient import TestClient
    anon = TestClient(app, base_url="https://testserver")
    anon.headers.update({"X-Requested-With": "parry", "Origin": "https://testserver"})
    assert anon.post(f"{API}/manual-nodes", json={"kind": "host", "name": "x"}).status_code == 401
    assert anon.get(f"{API}/manual-nodes").status_code == 401
    assert alice.post("/api/cases/c-nothing-published/manual-nodes", json={"kind": "host", "name": "x"}).json()["code"] == "NO_SNAPSHOT"
    assert add(alice, kind="host", name="acme-only", ips=["10.10.1.80"]).status_code == 201
    g = world.refs["globex"]["id"]
    assert alice.put(f"/api/cases/{GLOBEX_PM_CASE}/binding", json={"octiCase": g, "customer": "globex"}).status_code == 200
    assert alice.put(f"/api/cases/{GLOBEX_PM_CASE}/assetmap", json=lab_assetmap(GLOBEX_PM_CASE, g, "globex")).status_code == 200
    other = alice.get(f"/api/cases/{GLOBEX_PM_CASE}/assetmap").json()
    assert not any(n.get("manual") for n in other["nodes"]) and alice.get(f"/api/cases/{GLOBEX_PM_CASE}/manual-nodes").json()["nodes"] == []
    assert add(alice, kind="external", value="192.168.1.1").status_code == 400      # private: not an External
    r = add(alice, kind="host", name="dup", ips=["10.10.1.80"])
    assert r.status_code == 409 and r.json()["code"] == "IP_TAKEN" and r.json()["node"] == "host:acme-only"


# ------------------------------------------------------------------------------------------- OpenCTI: anchoring and chains
def labels_of(world, oid):
    return sorted(world.objs[i]["value"] for i in world.objs[oid]["labels"])


def test_manual_host_anchors_as_a_system_by_the_conventions(alice, bound, world):
    assert add(alice, kind="host", name="lab-pc7", ips=["10.10.1.77"]).status_code == 201
    j = alice.get(f"{API}/hosts/host:lab-pc7/intel").json()
    assert j["status"] == "none" and j["resolution"]["anchorName"] == "lab-pc7 (acme)"
    r = alice.post(f"{API}/hosts/host:lab-pc7/anchor")
    assert r.status_code == 200 and r.json()["system"]["name"] == "lab-pc7 (acme)"
    system = next(o for o in world.objs.values() if o.get("entity_type") == "System" and o.get("name") == "lab-pc7 (acme)")
    assert system["description"].startswith("host:lab-pc7") and system["id"] in world.objs[bound["acme"]]["objects"]
    vals = {o.get("observable_value") for o in world.objs.values() if o["id"] in world.objs[bound["acme"]]["objects"]}
    assert {"lab-pc7", "10.10.1.77"} <= vals
    assert alice.get(f"{API}/hosts/host:lab-pc7/intel").json()["status"] == "linked"
    # like any host from here on: IR status, opnotes
    assert alice.put(f"{API}/hosts/host:lab-pc7/status", json={"status": "suspicious"}).status_code == 200
    assert "ir:suspicious" in labels_of(world, system["id"])
    assert alice.get(f"{API}/statuses").json()["statuses"]["host:lab-pc7"] == "suspicious"
    # removing the manual node deletes nothing in OpenCTI
    assert alice.delete(f"{API}/manual-nodes/host:lab-pc7").status_code == 200
    assert not world.objs[system["id"]].get("_deleted") and system["id"] in world.objs[bound["acme"]]["objects"]


def test_external_node_becomes_an_observable_in_the_case(alice, bound, world):
    assert add(alice, kind="external", value="evil.example", note="phish landing page").status_code == 201
    j = alice.get(f"{API}/hosts/ext:evil.example/intel").json()
    assert j["status"] == "none" and j["external"] is True and j["resolution"]["observableType"] == "Domain-Name"
    r = alice.post(f"{API}/hosts/ext:evil.example/anchor")
    assert r.status_code == 200 and r.json()["observable"]["type"] == "Domain-Name"
    obs = world.objs[r.json()["observable"]["id"]]
    assert obs["entity_type"] == "Domain-Name" and obs["observable_value"] == "evil.example" and obs["id"] in world.objs[bound["acme"]]["objects"]
    assert not any(o.get("entity_type") == "System" and "evil.example" in (o.get("name") or "") for o in world.objs.values())
    j = alice.get(f"{API}/hosts/ext:evil.example/intel?refresh=true").json()
    assert j["status"] == "linked" and j["resolution"]["observable"]["value"] == "evil.example" and j["intel"]["chainSteps"] == []
    # observables carry no IR status or opnotes (CONVENTIONS.md): refused, with the reason
    r = alice.put(f"{API}/hosts/ext:evil.example/status", json={"status": "compromised"})
    assert r.status_code == 400 and r.json()["code"] == "BAD_NODE"
    assert alice.post(f"{API}/notes", json={"content": "x", "hosts": ["ext:evil.example"]}).status_code == 400


def test_manual_nodes_are_chain_step_endpoints(alice, bound, world):
    assert add(alice, kind="host", name="lab-pc7", ips=["10.10.1.77"]).status_code == 201
    assert add(alice, kind="external", value="45.33.32.156").status_code == 201
    step = {"chain": "Plant intrusion", "technique": "T1190", "startTime": "2026-11-27T03:00:00Z", "evidence": "exploit from the C2"}
    r = alice.post(f"{API}/chains/steps", json={**step, "source": {"external": "45.33.32.156"}, "target": {"node": "host:lab-pc7"}})
    assert r.status_code == 200, r.text
    s1 = r.json()["step"]
    assert s1["source"]["nodeId"] == "ext:45.33.32.156" and s1["target"]["nodeId"] == "host:lab-pc7"   # both are real map nodes
    r = alice.post(f"{API}/chains/steps", json={**step, "technique": "T1021.002", "startTime": "2026-11-27T03:20:00Z",
                                               "source": {"node": "host:lab-pc7"}, "target": {"node": "host:fs01"}})
    assert r.status_code == 200, r.text
    chain = next(c for c in alice.get(f"{API}/chains").json()["chains"] if c["chain"] == "plant-intrusion")
    assert [(s["source"]["nodeId"], s["target"]["nodeId"]) for s in chain["steps"]] == [
        ("ext:45.33.32.156", "host:lab-pc7"), ("host:lab-pc7", "host:fs01")]
    assert any(o.get("name") == "lab-pc7 (acme)" for o in world.objs.values() if o.get("entity_type") == "System")
    # the external node's Intel shows the step it is in; the same address is reusable in another chain
    j = alice.get(f"{API}/hosts/ext:45.33.32.156/intel?refresh=true").json()
    assert j["status"] == "linked" and [s["id"] for s in j["intel"]["chainSteps"]] == [s1["id"]]
    r = alice.post(f"{API}/chains/steps", json={"chain": "exfil", "technique": "T1041", "startTime": "2026-11-28T01:00:00Z",
                                               "source": {"node": "host:fs01"}, "target": {"external": "45.33.32.156"}})
    assert r.status_code == 200 and r.json()["step"]["target"]["nodeId"] == "ext:45.33.32.156"


def test_layouts_can_be_pinned_per_drill_level(alice, bound):
    for view in ("overview", "subnet:10.10.1.0_24", "cluster:10.10.0.0_16", "cluster:site HQ", "chain:initial-access"):
        assert alice.put(f"{API}/layout/{view}", json={"positions": {"host:dc01": {"x": 1, "y": 2}}}).status_code == 200, view
        assert alice.get(f"{API}/layout/{view}").json()["positions"] == {"host:dc01": {"x": 1.0, "y": 2.0}}
    for view in ("nope", "subnet:", "subnet:<x>"):
        assert alice.put(f"{API}/layout/{view}", json={"positions": {}}).status_code == 400
