"""The map in a real browser against a real hub (TLS, CSP, cookies) and the seeded mock OpenCTI.

The plan's end-to-end check: log in, open the map, click a host, attach an unlinked note, draw a 3-step chain while
a second analyst watches; each step reaches the second browser within 5 s. Plus the security layer's browser half
(XSS payloads in a hostname and a note render as text) and the M3/M6 UI: link, IR status, opnote, Summarize.
"""
import time
from pathlib import Path

import pytest

from conftest import ACME_PM_CASE
from e2e.browser import XSS_HOST

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]


def labels_of(world, oid):
    return sorted(world.objs[i]["value"] for i in world.objs[oid]["labels"])


def save_step(p, technique, start, evidence):
    p.pg.wait_for_selector("#sfT")
    p.pg.fill("#sfT", technique)
    p.pg.fill("#sfS", start)
    p.pg.fill("#sfEv", evidence)
    p.pg.click("#mR button:has-text('Save to OpenCTI')")


def test_two_analysts_build_a_chain(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    alice, bob = page_for(hub, "alice").open_map(), page_for(hub, "bob").open_map()
    alice.wait("() => /also open: Bob Responder/.test(document.querySelector('#presence').textContent)")

    # click a host: its OpenCTI record, matched automatically
    text = alice.intel("host:dc01", "dc01")
    assert "Linked" in text and "Credential dumping on DC01" in text and "Weekly threat brief" in text
    assert "GLOBEX" not in text                                   # the other customer's dc01 never shows

    # attach an unlinked mention: it becomes one of the host's opnotes, in OpenCTI, as alice
    attach = alice.pg.locator("#intel [data-h=attach]")
    n = attach.count()
    assert n == 2
    note_id = attach.first.get_attribute("data-note")
    attach.first.click()
    alice.wait(f"() => document.querySelectorAll('#intel [data-h=attach]').length === {n - 1}")
    assert w.refs["dc01_acme"]["id"] in w.objs[note_id]["objects"]

    # draw a 3-step chain; bob's map shows each step within 5 s
    before = len(bob.steps())
    alice.pg.click("#bDraw")
    alice.pg.select_option("#dbChain", "__new")
    alice.pg.fill("#ncN", "Ransomware deploy")
    alice.pg.press("#ncN", "Enter")
    hops = [("host:ws-000", "host:fs01", "T1021.002", "2026-11-27T03:30"),
            ("host:fs01", "host:dc01", "T1003.006", "2026-11-27T03:50"),
            ("host:dc01", "ext:*", "T1041", "2026-11-27T04:10")]
    for i, (src, dst, tech, start) in enumerate(hops, 1):
        alice.click_node(src)
        alice.click_node(dst)
        if dst == "ext:*":
            alice.pg.wait_for_selector("#exV")
            alice.pg.fill("#exV", "45.33.32.156")
            alice.pg.press("#exV", "Enter")
        save_step(alice, tech, start, f"hop {i}")
        t0 = time.time()
        alice.wait(f"() => window.parryMap.steps().filter(s => s.sids.length).length >= {before + i}")
        bob.wait(f"() => window.parryMap.steps().length >= {before + i}", timeout=5)
        assert time.time() - t0 < 5
    alice.pg.keyboard.press("Escape")
    assert alice.pg.get_attribute("#bDraw", "aria-pressed") == "false"

    # in OpenCTI: three related-to relationships in the case, labelled, created by alice
    rels = [o for o in w.objs.values() if o.get("entity_type") == "stix-core-relationship" and not o.get("_deleted")
            and "chain:ransomware-deploy" in labels_of(w, o["id"])]
    assert len(rels) == 3
    acme = w.objs[w.refs["acme"]["id"]]
    for r in rels:
        assert r["creators"] == [w.user_by_key("alice")["id"]] and r["id"] in acme["objects"]
        assert "attack-chain" in labels_of(w, r["id"])

    # bob's Chains tab lists them in order, numbered, with visibility; the badge colours are on his map too
    bob.pg.click("#tC")
    bob.pg.select_option("#chSel", "ransomware-deploy")
    rows = bob.pg.locator("#chains tr[data-sid]")
    assert rows.count() == 3
    assert [rows.nth(i).locator("td").first.inner_text() for i in range(3)] == ["1", "2", "3"]
    assert "45.33.32.156" in rows.nth(2).inner_text()
    assert all(s["vcol"] for s in bob.steps())

    for p in (alice, bob):
        assert not p.errors, p.errors
        assert not p.dialogs


def test_xss_in_a_hostname_and_a_note_renders_as_text(make_hub, page_for):
    hub = make_hub()
    p = page_for(hub, "alice").open_map()
    # the note: markdown rendered through DOMPurify, raw HTML escaped, javascript: links dropped
    p.intel("host:dc01", "dc01")
    p.pg.locator("#intel .it details summary", has_text="Odd hostname value").click()
    md = p.pg.locator("#intel .it details[open] .md")
    assert "<img src=x onerror" in md.inner_text()
    assert md.locator("img, script, iframe").count() == 0
    assert p.js("() => document.querySelectorAll('[onerror], a[href^=\"javascript\"]').length") == 0
    # the hostname: shown as text in the details, the Intel tab and the tooltip-free title
    p.pg.click("#tD")
    p.click_node("host:xss-01")
    assert p.pg.inner_text("#det h2") == XSS_HOST
    p.pg.click("#tI")
    p.wait("() => /Not in OpenCTI|Possible matches/.test(document.querySelector('#intel').textContent)")
    assert p.pg.inner_text("#intel h2") == XSS_HOST
    time.sleep(0.5)
    assert p.dialogs == [] and not p.errors


def test_link_status_opnote_and_live_rings(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    alice, bob = page_for(hub, "alice").open_map(), page_for(hub, "bob").open_map()
    text = alice.intel("host:ws-005", "ws-005")
    assert "Possible matches" in text and "Workstation 5" in text      # weak match: nothing assumed
    alice.pg.click("#intel [data-h=link]")
    alice.wait("() => /Linked/.test(document.querySelector('#intel .ihead').textContent)")
    alice.pg.select_option("#intel select[data-hir]", "compromised")
    bob.wait("() => window.parryMap.ring('host:ws-005') === 'compromised'", timeout=5)
    assert "ir:compromised" in labels_of(w, w.refs["ws005"]["id"])
    # filter by IR status
    bob.pg.fill("#q", "ir:compromised")
    bob.wait("() => /1 shown/.test(document.querySelector('#qn').textContent)")
    # new opnote, markdown, attached to the host and the case, as alice
    alice.pg.click("#intel [data-h=note]")
    alice.pg.fill("#nfA", "Beacon confirmed")
    alice.pg.fill("#nfC", "Beacon from **ws-005** every 60 s.")
    alice.pg.click("#mR button:has-text('Save to OpenCTI')")
    alice.wait("() => /Beacon confirmed/.test(document.querySelector('#intel').textContent)")
    note = next(o for o in w.objs.values() if o.get("attribute_abstract") == "Beacon confirmed")
    assert {w.refs["acme"]["id"], w.refs["ws005"]["id"]} <= set(note["objects"])
    assert labels_of(w, note["id"]) == ["cust:acme"] and note["creators"] == [w.user_by_key("alice")["id"]]
    # create a System for a host OpenCTI has never seen
    text = alice.intel("host:db01", "db01")
    assert "Not in OpenCTI" in text and "db01 (acme)" in text
    alice.pg.click("#intel [data-h=anchor]")
    alice.wait("() => /Linked/.test(document.querySelector('#intel .ihead').textContent)")
    assert any(o.get("name") == "db01 (acme)" for o in w.objs.values() if o.get("entity_type") == "System")
    assert not alice.errors and not bob.errors


def test_summarize_is_suggest_only_and_hidden_without_a_model(make_hub, page_for):
    hub = make_hub(model=True)
    p = page_for(hub, "alice").open_map()
    p.intel("host:dc01", "dc01")
    notes = lambda: sum(1 for o in hub.world.objs.values() if o.get("entity_type") == "Note")   # noqa: E731
    before = notes()
    p.pg.click("#intel [data-h=sum]")
    p.wait("() => !!document.querySelector('#intel .sum [data-h=savesum]')")
    box = p.pg.inner_text("#intel .sum")
    assert "Model summary — verify" in box and "Sources" in box
    assert notes() == before                    # suggest only: nothing is written until the analyst saves it
    p.pg.click("#intel [data-h=savesum]")
    assert "Model-assisted summary" in p.pg.input_value("#nfA")
    p.pg.click("#mR button:has-text('Save to OpenCTI')")
    p.wait("() => /model-assisted/.test(document.querySelector('#intel').textContent)")
    saved = next(o for o in hub.world.objs.values() if (o.get("attribute_abstract") or "").startswith("Model-assisted summary"))
    labs = sorted(hub.world.objs[i]["value"] for i in saved["labels"])
    assert labs == ["cust:acme", "model-assisted"]
    assert not p.errors


def test_no_model_no_summarize_button(make_hub, page_for):
    hub = make_hub(model=False)
    p = page_for(hub, "alice").open_map()
    p.intel("host:dc01", "dc01")
    assert p.pg.locator("#intel [data-h=sum]").count() == 0
    assert "Model summary" not in p.pg.inner_text("#intel")


def test_unbound_case_and_case_picker(make_hub, page_for):
    hub = make_hub(publish=False)
    with hub.api("alice") as c:       # published but not bound: the map opens, OpenCTI features explain why not
        from e2e.browser import e2e_assetmap
        m = e2e_assetmap(hub.world.refs["acme"]["id"])
        m["case"]["id"] = "c-unbound"
        del m["case"]["octiCaseId"]
        assert c.put("/api/cases/c-unbound/assetmap", json=m).status_code == 200
    p = page_for(hub, "alice")
    p.pg.goto(f"{hub.base}/map")
    p.sign_in()
    p.pg.wait_for_selector(".picker tr[data-h=case]")
    p.pg.click(".picker tr[data-h=case]")
    p.wait("() => window.parryMap.ready() && /not bound/.test(document.querySelector('#hubmeta').textContent)")
    assert "case=c-unbound" in p.pg.url
    assert p.pg.is_disabled("#bDraw")
    p.click_node("host:dc01")
    p.pg.click("#tI")
    assert "not bound to an OpenCTI case" in p.pg.inner_text("#intel")


def test_chain_drawn_in_opencti_appears_after_refresh(make_hub, page_for):
    """Two-way: a relationship labelled by hand in OpenCTI is a step on the map once the map re-reads OpenCTI."""
    hub = make_hub()
    w = hub.world
    p = page_for(hub, "alice").open_map()
    n = len(p.steps())
    w.label("chain:exfil")
    rel = w.relationship(w.refs["fs01"], w.refs["ext_ip"], "related-to", w.user_by_key("bob"),
                         ["attack-chain", "chain:exfil", "ttp:t1041"], "exfil over https", "2026-11-28T00:00:00.000Z")
    w.objs[w.refs["acme"]["id"]]["objects"].append(rel["id"])          # in the case, as OpenCTI's UI would do
    p.pg.click("#bRefresh")
    p.wait(f"() => window.parryMap.steps().length > {n}")
    p.pg.click("#tC")
    assert "exfil" in p.pg.inner_text("#chSel")


def test_opencti_offline_keeps_the_map(make_hub, page_for):
    hub = make_hub()
    p = page_for(hub, "alice").open_map()
    hub.transport.unreachable = True
    p.click_node("host:fs01")
    p.wait("() => /OpenCTI offline/.test(document.querySelector('#intel').textContent)")
    assert "published snapshot" in p.pg.inner_text("#intel")
    p.pg.click("#bRefresh")
    p.wait("() => /OpenCTI offline/.test(document.querySelector('#hubmeta').textContent)")
    hub.transport.unreachable = False
    p.pg.click("#bRefresh")
    p.wait("() => !/OpenCTI offline/.test(document.querySelector('#hubmeta').textContent)")


def test_browser_annotations_move_into_opencti_once(make_hub, page_for):
    hub = make_hub()
    w = hub.world
    p = page_for(hub, "alice").open_map()
    p.js("""() => localStorage.setItem('assetmap-ann:c-acme-114', JSON.stringify({
        'host:dc01': {tag: 'suspicious', note: 'RDP from ws-000 at 03:10'},
        'host:db01': {tag: 'compromised', note: ''}}))""")
    p.pg.reload()
    p.wait("() => window.parryMap.settled()", timeout=30)
    assert p.pg.is_visible("#bAnnImp") and "2 nodes have annotations" in p.pg.inner_text("#annN")
    p.pg.click("#bAnnImp")
    p.pg.click("#mR button:has-text('Import')")
    p.wait("() => /Import finished/.test(document.querySelector('#mT').textContent)")
    done = p.pg.inner_text("#mB")
    assert "Imported 1" in done and "db01" in done          # db01 has no System yet: skipped, kept in the browser
    assert "ir:suspicious" in labels_of(w, w.refs["dc01_acme"]["id"])
    assert any(o.get("content") == "RDP from ws-000 at 03:10" for o in w.objs.values() if o.get("entity_type") == "Note")
    left = p.js("() => JSON.parse(localStorage.getItem('assetmap-ann:c-acme-114'))")
    assert list(left) == ["host:db01"]
    p.wait("() => window.parryMap.ring('host:dc01') === 'suspicious'")


def test_dragged_layout_is_pinned_for_the_team(make_hub, page_for):
    hub = make_hub()
    p = page_for(hub, "alice").open_map()
    a = p.js("id => window.parryMap.nodePoint(id)", "host:web01")
    p.pg.mouse.move(a["x"], a["y"])
    p.pg.mouse.down()
    p.pg.mouse.move(a["x"] + 60, a["y"] + 40, steps=8)
    p.pg.mouse.up()
    with hub.api("bob") as c:
        t0 = time.time()
        while time.time() - t0 < 5:
            lay = c.get(f"/api/cases/{ACME_PM_CASE}/layout/subnets").json()
            if lay["positions"]:
                break
            time.sleep(0.2)
    assert "host:web01" in lay["positions"] and lay["updatedBy"] == "Alice Analyst"
    b = page_for(hub, "bob").open_map()
    assert "Pinned layout by Alice Analyst" in b.pg.inner_text("#pinHint")


def test_offline_file_mode_is_unchanged(browser):
    """Opened from disk: the synthetic sample loads, nothing of the hub shows, no errors."""
    ctx = browser.new_context(viewport={"width": 1400, "height": 900})
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto((ROOT / "map" / "dist" / "map.html").as_uri())
    t0 = time.time()
    while not pg.evaluate("() => window.parryMap.ready()") and time.time() - t0 < 20:
        time.sleep(0.1)
    assert "SYNTHETIC SAMPLE" in pg.inner_text("#title")
    assert pg.is_visible("#bOpen") and not pg.is_visible("#bDraw") and not pg.is_visible("#tI") and not pg.is_visible("#tC")
    assert errors == []
    ctx.close()
