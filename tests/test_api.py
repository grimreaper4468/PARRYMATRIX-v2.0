"""Every API route against the seeded mock OpenCTI, as two different analysts (alice and bob)."""
import json

from conftest import ACME_PM_CASE as CASE
from conftest import lab_assetmap

API = f"/api/cases/{CASE}"


# ------------------------------------------------------------------------------------------- binding
def test_binding_reads_cust_label(alice, world):
    r = alice.put(f"{API}/binding", json={"octiCase": f"https://octi.example/dashboard/cases/incidents/{world.refs['acme']['id']}/knowledge",
                                         "customer": "acme"})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["customer"] == "acme" and b["octiCaseId"] == world.refs["acme"]["id"] and b["boundBy"] == "Alice Analyst"
    assert alice.get(f"{API}/binding").json()["octiCaseName"].startswith("ACME")
    assert alice.get("/api/cases/c-not-bound/binding").json() == {"bound": False, "pmCaseId": "c-not-bound"}


def test_binding_mismatch_is_an_error(alice, world):
    r = alice.put(f"{API}/binding", json={"octiCase": world.refs["acme"]["id"], "customer": "globex"})
    assert r.status_code == 409 and r.json()["code"] == "CUST_MISMATCH"


def test_binding_without_cust_label_offers_to_add(alice, world):
    case = world.container("Case-Incident", "Unlabelled case", world.user_by_key("alice"))
    r = alice.put(f"{API}/binding", json={"octiCase": case["id"], "customer": "initech"})
    assert r.status_code == 409 and r.json()["code"] == "NO_CUST_LABEL" and r.json()["label"] == "cust:initech"
    r = alice.put(f"{API}/binding", json={"octiCase": case["id"], "customer": "initech", "addLabel": True})
    assert r.status_code == 200 and r.json()["customer"] == "initech"
    assert "cust:initech" in [world.objs[i]["value"] for i in case["labels"]]


def test_binding_unknown_case(alice):
    r = alice.put(f"{API}/binding", json={"octiCase": "00000000-0000-4000-8000-000000000000"})
    assert r.status_code == 404


# ------------------------------------------------------------------------------------------- asset map
def test_publish_validates_and_keeps_latest(alice, bob, world):
    bad = lab_assetmap()
    bad["nodes"][0]["type"] = "router"
    r = alice.put(f"{API}/assetmap", content=json.dumps(bad), headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and r.json()["code"] == "BAD_ASSETMAP" and any("nodes/0/type" in e for e in r.json()["errors"])
    r = alice.put(f"/api/cases/other-case/assetmap", json=lab_assetmap())
    assert r.status_code == 409 and r.json()["code"] == "CASE_MISMATCH"
    for _ in range(7):
        assert alice.put(f"{API}/assetmap", json=lab_assetmap()).status_code == 200
    r = bob.get(f"{API}/assetmap")
    assert r.status_code == 200 and r.json()["schema"] == "parrymatrix.assetmap/1"
    assert r.headers["x-parry-published-by"] == "Alice Analyst"
    assert alice.get("/api/cases").json()["cases"][0]["id"] == CASE


def test_publish_refuses_other_bound_case(alice, bound):
    r = alice.put(f"{API}/assetmap", json=lab_assetmap(octi_case_id="00000000-0000-4000-8000-000000000000"))
    assert r.status_code == 409 and r.json()["code"] == "BINDING_MISMATCH"


def test_unbound_and_unpublished_cases(alice, world):
    assert alice.get(f"{API}/hosts/host:dc01/intel").json()["code"] == "UNBOUND"
    alice.put(f"{API}/binding", json={"octiCase": world.refs["acme"]["id"]})
    r = alice.get(f"{API}/hosts/host:dc01/intel")
    assert r.status_code == 404 and r.json()["code"] == "NO_SNAPSHOT"


# ------------------------------------------------------------------------------------------- intel + resolution
def test_intel_for_auto_linked_host(alice, bound):
    j = alice.get(f"{API}/hosts/host:dc01/intel").json()
    assert j["status"] == "linked" and j["resolution"]["method"] == "auto" and j["resolution"]["system"]["name"] == "dc01 (acme)"
    i = j["intel"]
    assert {n["abstract"] for n in i["opnotes"]} == {"Credential dumping on DC01", "Odd hostname value", "Restricted: insider lead"}
    assert {n["abstract"] for n in i["unlinked"]} == {"Lateral movement", "Beacon traffic"}
    assert [c["name"] for c in i["containers"]] == ["Weekly threat brief — Acme", "ACME IR-2026-114 ransomware precursor"]
    assert i["hidden"] == {"otherCustomer": 1, "unlabelled": 2}
    assert [s["technique"] for s in i["chainSteps"]] == ["T1021.002"]
    assert i["sightings"][0]["shared"] and i["indicators"][0]["name"] == "Beacon C2 address"
    # the alias was written, so the next click is instant
    j2 = alice.get(f"{API}/hosts/host:dc01/intel").json()
    assert j2["resolution"]["method"] == "auto"


def test_possible_matches_are_not_assumed(alice, bound):
    j = alice.get(f"{API}/hosts/host:ws-005/intel").json()
    assert j["status"] == "possible" and "intel" not in j
    assert [(c["name"], c["strength"]) for c in j["resolution"]["candidates"]] == [("Workstation 5", "weak")]
    j = alice.get(f"{API}/hosts/host:db01/intel").json()
    assert j["status"] == "none" and j["resolution"]["anchorName"] == "db01 (acme)"


def test_subnets_do_not_link(alice, bound):
    assert alice.get(f"{API}/hosts/subnet:10.10.1.0/24/intel").json()["code"] == "BAD_NODE"
    assert alice.get(f"{API}/hosts/host:nope/intel").status_code == 404


def test_offline_opencti_says_so(alice, bound, transport):
    transport.unreachable = True
    j = alice.get(f"{API}/hosts/host:dc01/intel?refresh=true").json()
    assert j["status"] == "offline" and "not reachable" in j["detail"]
    assert alice.get(f"{API}/assetmap").status_code == 200   # the map still opens from the last snapshot


# ------------------------------------------------------------------------------------------- write actions
def test_link_candidate_then_status_then_note(alice, bob, bound, world):
    ws5 = world.refs["ws005"]["id"]
    r = bob.post(f"{API}/hosts/host:ws-005/link", json={"octiId": ws5})
    assert r.status_code == 200
    assert alice.get(f"{API}/hosts/host:ws-005/intel").json()["resolution"]["method"] == "manual"
    # IR status: bob may use the existing ir:compromised label
    assert bob.put(f"{API}/hosts/host:ws-005/status", json={"status": "compromised"}).status_code == 200
    labs = [world.objs[i]["value"] for i in world.objs[ws5]["labels"]]
    assert labs == ["ir:compromised"]
    # ...but cannot create ir:contained (no SETTINGS_SETLABELS): a clear error, nothing half-written
    r = bob.put(f"{API}/hosts/host:ws-005/status", json={"status": "contained"})
    assert r.status_code == 409 and r.json()["code"] == "MISSING_LABELS" and r.json()["labels"] == ["ir:contained"]
    assert [world.objs[i]["value"] for i in world.objs[ws5]["labels"]] == ["ir:compromised"]
    # alice can create it; only one ir: label at a time
    assert alice.put(f"{API}/hosts/host:ws-005/status", json={"status": "contained"}).status_code == 200
    assert [world.objs[i]["value"] for i in world.objs[ws5]["labels"]] == ["ir:contained"]
    assert alice.put(f"{API}/hosts/host:ws-005/status", json={"status": None}).status_code == 200
    assert world.objs[ws5]["labels"] == []
    # opnote, as bob, attached to the case + host, labelled for the customer, authored by bob
    r = bob.post(f"{API}/notes", json={"abstract": "Beacon", "content": "Saw a beacon on **ws-005**.", "hosts": ["host:ws-005"]})
    assert r.status_code == 200, r.text
    note = world.objs[r.json()["note"]["id"]]
    assert set(note["objects"]) == {bound["acme"], ws5}
    assert [world.objs[i]["value"] for i in note["labels"]] == ["cust:acme"]
    assert note["creators"] == [world.user_by_key("bob")["id"]]


def test_statuses_for_rings_and_filter(alice, bob, bound, world, transport):
    j = alice.get(f"{API}/statuses").json()
    assert j["status"] == "ok" and j["statuses"] == {} and "host:dc01" in j["linked"]
    bob.post(f"{API}/hosts/host:ws-005/link", json={"octiId": world.refs["ws005"]["id"]})
    alice.put(f"{API}/hosts/host:ws-005/status", json={"status": "contained"})
    j = bob.get(f"{API}/statuses").json()
    assert j["statuses"] == {"host:ws-005": "contained"} and {"host:dc01", "host:ws-005"} <= set(j["linked"])
    transport.unreachable = True
    assert alice.get(f"{API}/statuses?refresh=true").json()["status"] == "offline"


def test_anchor_creates_system_observables_and_links(alice, bound, world):
    r = alice.post(f"{API}/hosts/host:db01/anchor")
    assert r.status_code == 200
    sid = r.json()["system"]["id"]
    s = world.objs[sid]
    assert s["name"] == "db01 (acme)" and s["description"].startswith("host:db01")
    acme = world.objs[bound["acme"]]
    assert sid in acme["objects"]
    linked = {world.objs[r["toId"]]["value"] for r in world.objs.values()
              if r["entity_type"] == "stix-core-relationship" and r["fromId"] == sid and not r.get("_deleted")}
    assert linked == {"db01", "10.20.0.13"}
    j = alice.get(f"{API}/hosts/host:db01/intel").json()
    assert j["status"] == "linked" and j["resolution"]["method"] == "anchor"
    # anchoring twice converges on the same System (deterministic id)
    assert alice.post(f"{API}/hosts/host:db01/anchor").json()["system"]["id"] == sid


def test_link_observable_anchors(alice, bound, world):
    obs = world.refs["web01_obs"]["id"]
    r = alice.post(f"{API}/hosts/host:web01/link", json={"octiId": obs})
    assert r.status_code == 200 and r.json()["created"]
    j = alice.get(f"{API}/hosts/host:web01/intel").json()
    assert j["resolution"]["system"]["name"] == "web01 (acme)"
    assert {o["observable_value"] for o in j["resolution"]["observables"]} >= {"web01", "10.20.0.11"}


def test_attach_unlinked_mention(alice, bound, world):
    n = world.refs["n_unlinked"]["id"]
    before = alice.get(f"{API}/hosts/host:dc01/intel").json()["intel"]
    assert n in [x["id"] for x in before["unlinked"]]
    r = alice.post(f"{API}/notes/{n}/refs", json={"node": "host:dc01"})
    assert r.status_code == 200
    after = alice.get(f"{API}/hosts/host:dc01/intel").json()["intel"]
    assert n not in [x["id"] for x in after["unlinked"]] and n in [x["id"] for x in after["opnotes"]]
    # a note from another case cannot be attached through this case
    r = alice.post(f"{API}/notes/{world.refs['g_note']['id']}/refs", json={"node": "host:dc01"})
    assert r.status_code in (404, 409)


def test_note_needs_linked_hosts(alice, bound):
    r = alice.post(f"{API}/notes", json={"content": "x", "hosts": ["host:db01"]})
    assert r.status_code == 409 and r.json()["code"] == "NEEDS_LINK" and r.json()["nodes"] == ["host:db01"]


def test_reader_cannot_write(app, bound):
    from conftest import login
    reader = login(app, "reader")
    assert reader.get(f"{API}/hosts/host:dc01/intel").status_code == 200    # read-only users still get the panel
    r = reader.post(f"{API}/hosts/host:db01/anchor")
    assert r.status_code == 403


# ------------------------------------------------------------------------------------------- chains
def step(chain="ransomware deploy", src="host:dc01", dst="host:fs01", tech="T1486", start="2026-11-27T04:00:00Z", **kw):
    b = {"chain": chain, "source": {"node": src} if not src.startswith("ext:") else {"external": src[4:]},
         "target": {"node": dst} if not dst.startswith("ext:") else {"external": dst[4:]},
         "technique": tech, "startTime": start, "evidence": "beacon.exe pushed with PsExec"}
    b.update(kw)
    return b


def test_chain_crud_and_attribution(alice, bob, bound, world):
    r = alice.post(f"{API}/chains/steps", json=step())
    assert r.status_code == 200, r.text
    s = r.json()["step"]
    assert s["chain"] == "ransomware-deploy" and s["technique"] == "T1486" and s["source"]["nodeId"] == "host:dc01"
    assert "T1486 is not in this OpenCTI" in r.json()["warning"]          # seed has no T1486 attack pattern
    rel = world.objs[s["id"]]
    assert rel["creators"] == [world.user_by_key("alice")["id"]] and s["id"] in world.objs[bound["acme"]]["objects"]
    # same minute -> seq:02 (needs a new label: bob is refused, alice allowed)
    objects_before = len(world.objs)
    r = bob.post(f"{API}/chains/steps", json=step(src="host:db01", dst="host:ws-000", start="2026-11-27T04:00:30Z", tech="T1021.002"))
    assert r.status_code == 409 and r.json()["code"] == "MISSING_LABELS" and r.json()["labels"] == ["seq:02"]
    assert len(world.objs) == objects_before          # refused before anything was written (db01 not anchored)
    r = alice.post(f"{API}/chains/steps", json=step(dst="host:ws-000", start="2026-11-27T04:00:30Z", tech="T1021.002"))
    assert r.json()["step"]["seq"] == 2
    chains = bob.get(f"{API}/chains").json()["chains"]
    rd = next(c for c in chains if c["chain"] == "ransomware-deploy")
    assert [x["n"] for x in rd["steps"]] == [1, 2] and rd["techniques"] == ["T1021.002", "T1486"]
    # edit: technique + evidence; the ttp label swaps, the attack pattern joins the case
    r = alice.patch(f"{API}/chains/steps/{s['id']}", json={"technique": "T1021.002", "evidence": "SMB copy"})
    assert r.status_code == 200 and r.json()["step"]["technique"] == "T1021.002" and r.json()["step"]["evidence"] == "SMB copy"
    assert world.refs["t1021"]["id"] in world.objs[bound["acme"]]["objects"]
    # delete needs KNOWLEDGE_KNUPDATE_KNDELETE: bob no, alice yes; the Systems stay
    assert bob.delete(f"{API}/chains/steps/{s['id']}").status_code == 403
    assert alice.delete(f"{API}/chains/steps/{s['id']}").status_code == 200
    assert world.objs[s["id"]].get("_deleted") and not world.objs[world.refs["dc01_acme"]["id"]].get("_deleted")
    hist = [h["user"] for h in world.history_of(s["id"])]
    assert hist[0] == "Alice Analyst" and hist[-1] == "Alice Analyst"


def test_external_node_step(alice, bound, world):
    r = alice.post(f"{API}/chains/steps", json=step(src="ext:evil.example.com", dst="host:ws-000", tech="T1566.001",
                                                    chain="initial access", start="2026-11-26T01:00:00Z"))
    assert r.status_code == 200, r.text
    st = r.json()["step"]
    assert st["source"]["external"] and st["source"]["type"] == "Domain-Name" and st["source"]["nodeId"] == "ext:evil.example.com"
    r = alice.post(f"{API}/chains/steps", json=step(src="ext:10.1.2.3", dst="host:ws-000"))
    assert r.status_code == 400   # private address can't be External
    r = alice.post(f"{API}/chains/steps", json=step(src="ext:1.2.3.4", dst="ext:5.6.7.8"))
    assert r.status_code == 400


def test_step_on_ambiguous_host_asks_for_link(alice, bound):
    r = alice.post(f"{API}/chains/steps", json=step(src="host:ws-005"))
    assert r.status_code == 409 and r.json()["code"] == "NEEDS_LINK" and r.json()["candidates"]


def test_step_creates_missing_system(alice, bound, world):
    r = alice.post(f"{API}/chains/steps", json=step(src="host:db01", dst="host:dc01", tech=None))
    assert r.status_code == 200
    assert r.json()["step"]["source"]["name"] == "db01 (acme)"


def test_chain_drawn_in_opencti_shows_up(alice, bound, world):
    """Two-way agreement: a relationship labelled by hand in OpenCTI is a step on the map after Refresh."""
    w = world
    u = w.user_by_key("bob")
    w.label("chain:exfil")
    r = w.relationship(w.refs["fs01"], w.refs["ext_ip"], "related-to", u, ["attack-chain", "chain:exfil", "ttp:t1566.001"],
                       "exfil over https", "2026-11-28T00:00:00.000Z")
    w.refs["acme"]["objects"].append(r["id"])
    chains = alice.get(f"{API}/chains?refresh=true").json()["chains"]
    ex = next(c for c in chains if c["chain"] == "exfil")
    assert ex["steps"][0]["source"]["nodeId"] == "host:fs01" and ex["steps"][0]["createdBy"] == "Bob Responder"


# ------------------------------------------------------------------------------------------- layouts + audit
def test_layouts(alice, bob, bound):
    assert alice.put(f"{API}/layout/subnets", json={"positions": {"host:dc01": {"x": 10, "y": 20}}}).status_code == 200
    assert bob.get(f"{API}/layout/subnets").json()["positions"] == {"host:dc01": {"x": 10.0, "y": 20.0}}
    assert alice.get(f"{API}/layout/nonsense").status_code == 400


def test_every_write_is_audited(app, alice, bound, world):
    alice.post(f"{API}/hosts/host:db01/anchor")
    alice.put(f"{API}/hosts/host:dc01/status", json={"status": "compromised"})
    alice.post(f"{API}/notes", json={"content": "x", "hosts": ["host:dc01"]})
    alice.post(f"{API}/chains/steps", json=step())
    rows = app.state.hub.store.audit_rows()
    actions = [r["action"] for r in rows]
    for a in ("login", "case.bind", "snapshot.publish", "host.anchor", "host.status", "note.create", "step.create"):
        assert a in actions, a
    assert all(r["user"].startswith("Alice Analyst <") for r in rows)


# ------------------------------------------------------------------------------------------- v2: Open map
def test_map_status_says_whether_a_case_has_a_map(alice, bob, world):
    r = alice.get(f"{API}/map-status")
    assert r.status_code == 200 and r.json() == {"published": False, "publishedAt": None, "publishedBy": None,
                                                 "bound": False, "mapUrl": f"/map?case={CASE}"}
    assert alice.put(f"{API}/assetmap", json=lab_assetmap()).status_code == 200
    j = bob.get(f"{API}/map-status").json()
    assert j["published"] is True and j["publishedBy"] == "Alice Analyst" and j["publishedAt"]
    assert alice.get("/api/cases/bad id/map-status").status_code == 400
