"""Manual hosts in the browser (v2 plan, section 3): add a host the logs do not show, or an external IP / domain.

On a hub they are shared by everyone on the case, survive a re-publish, anchor in OpenCTI by the conventions and are
chain-step endpoints. Opened from disk they live in the browser and travel in the exported map JSON.
"""
import json
import time
from pathlib import Path

import pytest

from conftest import ACME_PM_CASE
from e2e.browser import e2e_assetmap
from e2e.test_scale_map import open_file_map, wait
from gen_big_map import big_map

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]
API = f"/api/cases/{ACME_PM_CASE}"


def add_host(pg, name="", ips="", subnet="", os_name="", why=""):
    pg.click("#bAdd")
    pg.wait_for_selector("#mfN")
    pg.fill("#mfN", name)
    pg.fill("#mfI", ips)
    pg.fill("#mfS", subnet)
    pg.fill("#mfO", os_name)
    pg.fill("#mfW", why)
    pg.click("#mR button:has-text('Add to the map')")


def add_external(pg, value, why=""):
    pg.click("#bAdd")
    pg.wait_for_selector("#mfN")
    pg.check('input[name="mk"][value="external"]')
    pg.fill("#mfV", value)
    pg.fill("#mfW", why)
    pg.click("#mR button:has-text('Add to the map')")


def labels_of(world, oid):
    return sorted(world.objs[i]["value"] for i in world.objs[oid]["labels"])


def test_add_an_internal_host_everyone_sees_it_and_it_anchors_in_opencti(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    alice, bob = page_for(hub, "alice").open_map(), page_for(hub, "bob").open_map()
    add_host(alice.pg, "lab-pc7", "10.10.1.77", os_name="Windows 10", why="Seen on site, no agent installed")
    alice.wait("() => window.parryMap.ready() && !!window.parryMap.node('host:lab-pc7') && document.querySelector('#modal').hidden")
    n = alice.js("() => window.parryMap.node('host:lab-pc7')")
    assert n["manual"] is True and n["subnet"] == "subnet:10.10.1.0/24"      # subnet picked from the IP
    assert n["telemetry"] == [] and n["onWire"] == ["flow", "dns"]            # scored on its subnet's network sources only
    # the map jumped to it and shows who added it and why
    alice.pg.click("#tD")
    det = alice.pg.inner_text("#det")
    assert alice.pg.inner_text("#det h2") == "lab-pc7" and "added by hand" in det and "Alice Analyst" in det
    assert "Seen on site, no agent installed" in det and "no telemetry of its own" in det
    assert "Added by hand" in alice.pg.inner_text("#kpis")
    # the teammate's map shows it within 5 s, without a reload
    bob.wait("() => !!window.parryMap.node('host:lab-pc7') && !!window.parryMap.nodePoint('host:lab-pc7')", timeout=5)
    # a visibility badge on a manual host uses the same scoring: blind for a technique that needs endpoint telemetry
    assert alice.js("() => window.parryMap.vis('host:lab-pc7', ['T1003.001'])") == ["blind"]
    assert alice.js("() => window.parryMap.vis('host:ws-000', ['T1003.001'])") != ["blind"]
    # Intel tab: like any host. Not in OpenCTI yet -> Create System in case (conventions: "<host> (<cust>)")
    text = alice.intel("host:lab-pc7", "lab-pc7")
    assert "Not in OpenCTI" in text and "lab-pc7 (acme)" in text
    alice.pg.click("#intel [data-h=anchor]")
    alice.wait("() => /Linked/.test(document.querySelector('#intel .ihead')?.textContent || '')")
    system = next(o for o in w.objs.values() if o.get("entity_type") == "System" and o.get("name") == "lab-pc7 (acme)")
    assert system["description"].startswith("host:lab-pc7") and system["id"] in w.objs[w.refs["acme"]["id"]]["objects"]
    alice.pg.select_option("#intel select[data-hir]", "suspicious")
    bob.wait("() => window.parryMap.ring('host:lab-pc7') === 'suspicious'", timeout=5)
    assert "ir:suspicious" in labels_of(w, system["id"])
    # publishing again from PARRYMATRIX does not erase it
    with hub.api("alice") as c:
        assert c.put(f"{API}/assetmap", json=e2e_assetmap(w.refs["acme"]["id"])).status_code == 200
    alice.pg.click("#hubmsg [data-h=reload]") if alice.pg.is_visible("#hubmsg [data-h=reload]") else alice.pg.reload()
    alice.wait("() => window.parryMap.settled() && !!window.parryMap.node('host:lab-pc7')", timeout=30)
    assert alice.js("() => window.parryMap.node('host:lab-pc7').manual") is True
    assert not alice.errors and not bob.errors


def test_external_address_is_a_reusable_chain_endpoint(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    p = page_for(hub, "alice").open_map()
    add_external(p.pg, "45.33.32.156", "C2 address from the proxy logs")
    p.wait("() => window.parryMap.ready() && !!window.parryMap.nodePoint('ext:45.33.32.156') && document.querySelector('#modal').hidden")
    # Intel: an observable, not a System
    p.pg.click("#tI")
    p.wait("() => /Not in OpenCTI/.test(document.querySelector('#intel .ihead')?.textContent || '')")
    assert "IPv4-Addr" in p.pg.inner_text("#intel") and p.pg.locator("#intel select[data-hir]").count() == 0
    p.pg.click("#intel [data-h=anchor]")
    p.wait("() => /Linked/.test(document.querySelector('#intel .ihead')?.textContent || '')")
    obs = next(o for o in w.objs.values() if o.get("entity_type") == "IPv4-Addr" and o.get("observable_value") == "45.33.32.156")
    assert obs["id"] in w.objs[w.refs["acme"]["id"]]["objects"]
    # draw two steps from the same external node: no prompt, it is a real node now
    p.pg.click("#bDraw")
    p.pg.select_option("#dbChain", "__new")
    p.pg.fill("#ncN", "C2 traffic")
    p.pg.press("#ncN", "Enter")
    for i, target in enumerate(("host:ws-000", "host:fs01"), 1):
        p.click_node("ext:45.33.32.156")
        p.click_node(target)
        assert p.pg.locator("#exV").count() == 0                           # the one-off External prompt did not open
        p.pg.wait_for_selector("#sfT")
        p.pg.fill("#sfT", "T1071.001")
        p.pg.fill("#sfS", f"2026-11-27T03:{10 + i}")
        p.pg.fill("#sfEv", f"beacon {i}")
        p.pg.click("#mR button:has-text('Save to OpenCTI')")
        p.wait(f"() => window.parryMap.steps().filter(s => s.source === 'ext:45.33.32.156').length === {i}")
    p.pg.keyboard.press("Escape")
    rels = [o for o in w.objs.values() if o.get("entity_type") == "stix-core-relationship" and "chain:c2-traffic" in labels_of(w, o["id"])]
    assert len(rels) == 2 and {r["fromId"] for r in rels} == {obs["id"]}
    # the quick External path is still there, and can keep what you type as a node
    p.pg.click("#bDraw")
    p.click_node("host:dc01")
    p.click_node("ext:*")
    p.pg.wait_for_selector("#exV")
    p.pg.fill("#exV", "evil.example")
    p.pg.check("#exK")
    p.pg.press("#exV", "Enter")
    p.pg.wait_for_selector("#sfT")
    p.pg.fill("#sfT", "T1041")
    p.pg.fill("#sfS", "2026-11-27T05:00")
    p.pg.click("#mR button:has-text('Save to OpenCTI')")
    p.wait("() => window.parryMap.steps().some(s => s.target === 'ext:evil.example')")
    p.pg.keyboard.press("Escape")
    assert p.js("() => window.parryMap.node('ext:evil.example')")["manual"] is True
    with hub.api("alice") as c:
        assert {m["id"] for m in c.get(f"{API}/manual-nodes").json()["nodes"]} == {"ext:45.33.32.156", "ext:evil.example"}
    assert not p.errors


def test_edit_and_remove_with_confirmation_never_touch_opencti(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    with hub.api("alice") as c:
        assert c.post(f"{API}/manual-nodes", json={"kind": "host", "name": "kiosk-3", "ips": ["10.10.1.90"], "note": "lobby kiosk"}).status_code == 201
        assert c.post(f"{API}/hosts/host:kiosk-3/anchor").status_code == 200
    system = next(o for o in w.objs.values() if o.get("entity_type") == "System" and o.get("name") == "kiosk-3 (acme)")
    p = page_for(hub, "alice").open_map()
    p.click_node("host:kiosk-3")
    p.pg.click("#tD")
    assert "lobby kiosk" in p.pg.inner_text("#det")
    # edit
    p.pg.click('#det [data-man="edit"]')
    p.pg.wait_for_selector("#mfN")
    assert p.pg.input_value("#mfN") == "kiosk-3" and p.pg.input_value("#mfI") == "10.10.1.90"
    p.pg.fill("#mfI", "10.10.2.90")
    p.pg.fill("#mfS", "")
    p.pg.fill("#mfW", "moved to the server VLAN")
    p.pg.click("#mR button:has-text('Save changes')")
    p.wait("() => window.parryMap.ready() && window.parryMap.node('host:kiosk-3')?.subnet === 'subnet:10.10.2.0/24'")
    # what the hub refuses is shown in the form, and nothing is saved
    p.click_node("host:kiosk-3")
    p.pg.click("#tD")
    p.pg.click('#det [data-man="edit"]')
    p.pg.fill("#mfI", "10.10.2.10")                                        # dc01's address
    p.pg.click("#mR button:has-text('Save changes')")
    p.wait("() => /already belongs to dc01/.test(document.querySelector('#mfE')?.textContent || '')")
    p.pg.keyboard.press("Escape")
    # remove: asks first, says what stays in OpenCTI
    p.pg.click('#det [data-man="remove"]')
    text = p.pg.inner_text("#modal")
    assert "Remove kiosk-3 from the map?" in text and "Nothing is deleted in OpenCTI" in text
    p.pg.click("#mR button:has-text('Close')")                             # not confirmed: still there
    assert p.js("() => !!window.parryMap.node('host:kiosk-3')")
    p.pg.click('#det [data-man="remove"]')
    p.pg.click("#mR button:has-text('Remove from the map')")
    p.wait("() => window.parryMap.ready() && !window.parryMap.node('host:kiosk-3')")
    assert not w.objs[system["id"]].get("_deleted") and system["id"] in w.objs[w.refs["acme"]["id"]]["objects"]
    with hub.api("alice") as c:
        assert c.get(f"{API}/manual-nodes").json()["nodes"] == []
        acts = [a["action"] for a in hub.app.state.hub.store.audit_rows(f"{ACME_PM_CASE}:host:kiosk-3")]
    assert acts == ["manual.delete", "manual.update", "host.anchor", "manual.create"]
    assert [e for e in p.errors if "409" not in e] == []          # the refused edit is a 409 the browser logs; nothing else


def test_the_form_says_what_is_wrong(make_hub, page_for):
    hub = make_hub()
    p = page_for(hub, "alice").open_map()
    for fill, msg in ((lambda: add_external(p.pg, "192.168.4.4"), "not a public address"),):
        fill()
        p.wait("m => (document.querySelector('#mfE')?.textContent || '').includes(m)", msg)
        p.pg.keyboard.press("Escape")
    add_host(p.pg, "dc01")
    p.wait("() => /already on this map/.test(document.querySelector('#mfE')?.textContent || '')")
    p.pg.keyboard.press("Escape")
    add_host(p.pg, "", "")
    p.wait("() => /name, an IP address, or both/.test(document.querySelector('#mfE')?.textContent || '')")
    p.pg.keyboard.press("Escape")
    with hub.api("alice") as c:
        assert c.get(f"{API}/manual-nodes").json()["nodes"] == []
    assert not p.dialogs


def test_offline_manual_nodes_stay_in_the_browser_and_travel_in_the_export(browser, tmp_path):
    m = big_map(60, 8, case_id="c-offline-1")
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    cidr = next(n["cidr"] for n in m["nodes"] if n["type"] == "subnet" and n["telemetry"])
    base = cidr.rsplit(".", 1)[0]
    add_host(pg, "plc-7", f"{base}.201", why="On the plant floor, never logs")
    wait(pg, "() => window.parryMap.ready() && !!window.parryMap.node('host:plc-7') && document.querySelector('#modal').hidden")
    n = pg.evaluate("() => window.parryMap.node('host:plc-7')")
    sub = next(x for x in m["nodes"] if x["id"] == "subnet:" + cidr)
    assert n["manual"] and n["subnet"] == sub["id"] and n["onWire"] == sub["telemetry"] and n["telemetry"] == []
    add_host(pg, "island-1", "192.168.77.9")                               # no subnet holds it: one is created from the IP
    wait(pg, "() => window.parryMap.ready() && window.parryMap.node('host:island-1')?.subnet === 'subnet:192.168.77.0/24'")
    add_external(pg, "Evil.Example", "phish landing page")
    wait(pg, "() => window.parryMap.ready() && !!window.parryMap.node('ext:evil.example') && document.querySelector('#modal').hidden")
    add_external(pg, "10.9.9.9")                                           # the same rules as the hub: private is not External
    wait(pg, "() => /not a public address/.test(document.querySelector('#mfE')?.textContent || '')")
    pg.keyboard.press("Escape")
    add_host(pg, "dupe", f"{base}.201")
    wait(pg, "() => /already belongs to plc-7/.test(document.querySelector('#mfE')?.textContent || '')")
    pg.keyboard.press("Escape")
    # saved in this browser: a reload and re-open of the same case's file brings them back
    f = tmp_path / f"map-{len(m['nodes'])}.json"
    pg.reload()
    wait(pg, "() => !!window.parryMap && window.parryMap.ready()")
    pg.set_input_files("#file", str(f))
    wait(pg, "() => window.parryMap.ready() && !!window.parryMap.node('host:plc-7') && !!window.parryMap.node('ext:evil.example')")
    # and included in the exported map JSON, flagged manual
    pg.click("#more > summary")
    with pg.expect_download() as dl:
        pg.click("#bSave")
    out = json.loads(Path(dl.value.path()).read_text(encoding="utf-8"))
    man = {x["id"]: x for x in out["nodes"] if x.get("manual")}
    assert set(man) == {"host:plc-7", "host:island-1", "subnet:192.168.77.0/24", "ext:evil.example"}
    assert man["host:plc-7"]["note"] == "On the plant floor, never logs" and man["ext:evil.example"]["kind"] == "Domain-Name"
    assert {"source": "host:plc-7", "target": sub["id"], "type": "in_subnet"} in out["edges"]
    import jsonschema
    jsonschema.Draft202012Validator(json.loads((ROOT / "assetmap-1.schema.json").read_text(encoding="utf-8"))).validate(out)
    assert errors == []
    ctx.close()
    # another analyst's browser, which never saw them, gets them from the file
    exported = tmp_path / "exported.json"
    exported.write_text(json.dumps(out), encoding="utf-8")
    ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
    pg2 = ctx2.new_page()
    pg2.goto((ROOT / "map" / "dist" / "map.html").as_uri())
    wait(pg2, "() => !!window.parryMap && window.parryMap.ready()")
    pg2.set_input_files("#file", str(exported))
    wait(pg2, "() => window.parryMap.ready() && !!window.parryMap.node('host:island-1')")
    assert pg2.evaluate("() => window.parryMap.node('ext:evil.example').manual") is True
    # edit and remove work offline too
    pg2.fill("#q", "plc-7")
    wait(pg2, "() => !!document.querySelector('#qres [data-pick=\"host:plc-7\"]')")
    pg2.keyboard.press("Enter")
    wait(pg2, "() => document.querySelector('#det h2')?.textContent === 'plc-7'")
    pg2.click('#det [data-man="remove"]')
    pg2.click("#mR button:has-text('Remove from the map')")
    wait(pg2, "() => window.parryMap.ready() && !window.parryMap.node('host:plc-7')")
    ctx2.close()
