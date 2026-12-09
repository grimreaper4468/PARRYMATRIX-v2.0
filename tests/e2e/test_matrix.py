"""PARRYMATRIX v2 in a real browser: the three removed views are gone, the rest works, Open map is one click.

Section 1 of the v2 plan: Briefing matrix, Response & collection and Executive summary are removed; SIEM visibility is
the default view; saved cases that reference removed views still load; the header's Open map button takes an analyst
from a bound case to its map.
"""
import json
import time
from pathlib import Path

import pytest

import octi_seed
from conftest import lab_assetmap

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]
REMOVED = ["Briefing matrix", "Response & collection", "Executive summary"]

V1_CASE = {   # shaped like a v1 export: opened on a removed view, with v1-only state and data
    "kind": "mtx-case", "schema": 4, "app": "attack-d3fend-engage-matrix",
    "case": {"schema": 4, "id": "c-v1-old", "name": "Old v1 case", "customer": "Acme", "analyst": "alice", "status": "In review",
             "created": "2026-11-01T10:00:00.000Z", "modified": "2026-11-20T10:00:00.000Z",
             "state": {"sel": ["T1566.001", "T1059.001", "T1486"], "asel": [], "cats": ["winsec", "sysmon"], "raws": [], "preset": "Custom",
                       "plats": [], "inf": True, "inh": True, "edr": False, "view": "exec", "netPass": True, "dcEq": True,
                       "covOnlySel": False, "briefMode": "ids", "respAll": True, "somethingNewer": {"x": 1}},
             "notes": {"T1486": {"text": "encrypted FS01", "evidence": "FS01", "conf": "Confirmed"}}, "cm": {"D3-FE": "In place"},
             "artifacts": [{"id": "a1", "cat": "malware", "type": "File hash (SHA-256)", "value": "abc123", "loc": "FS01", "ts": "",
                            "note": "", "ttp": "T1486", "added": "2026-11-02T00:00:00.000Z"}],
             "caseNotes": "handover", "exec": {"meaning": "Analyst's findings text", "decisions": "", "rating": "High", "reason": "",
                                               "showIds": True}, "hv": ["T1486"], "kt": []}}


def open_file(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto((ROOT / "PARRYMATRIX.html").as_uri())
    return ctx, pg, errors


def menu(pg, selector):
    """Click an item that lives under a More menu."""
    if not pg.is_visible(selector):
        pg.locator(selector).locator("xpath=ancestor::details[1]/summary").click()
    pg.click(selector)


def tabs(pg):
    return [t.strip() for t in pg.locator("#tabs button").all_inner_texts()]


def test_removed_views_are_gone_and_the_rest_works(browser):
    ctx, pg, errors = open_file(browser)
    assert tabs(pg) == ["SIEM visibility", "Countermeasures", "Assets & telemetry", "AI / ATLAS"]
    assert pg.locator("#tabs button.on").inner_text() == "SIEM visibility"             # the default view
    assert pg.locator(".viewhead h2").inner_text() == "SIEM visibility"
    body = pg.content()
    for name in REMOVED:
        assert name not in pg.inner_text("body") and name.replace("&", "&amp;") not in body.split('<script id="data"')[0]
    # every remaining view renders, with and without techniques, and its exports open
    menu(pg, "#loadDemo")
    for v, head in (("cov", "SIEM visibility"), ("counter", "Countermeasures"), ("assets", "Assets & telemetry"), ("atlas", "AI / ATLAS")):
        pg.click(f'#tabs button[data-v="{v}"]')
        assert pg.locator(".viewhead h2").inner_text() == head
    pg.click('#tabs button[data-v="cov"]')
    pg.click('[data-exp="covlayer"]')
    layer = json.loads(pg.input_value("#mText"))
    assert layer["domain"] == "enterprise-attack" and len(layer["techniques"]) > 500
    pg.click("#mClose")
    pg.click('#tabs button[data-v="counter"]')
    pg.click('[data-exp="d3csv"]')
    assert pg.input_value("#mText").startswith('"Technique ID","Technique","Framework"')
    pg.click("#mClose")
    pg.click(".pitem >> nth=0")                          # a countermeasure's drawer
    pg.wait_for_selector("#drawer.open")
    pg.keyboard.press("Escape")
    pg.click('#tabs button[data-v="cov"]')
    pg.click(".cell.sel >> nth=0")                       # a technique's drawer, with notes and status
    pg.wait_for_selector("#drawer.open #nTx")
    pg.keyboard.press("Escape")
    pg.click('#tabs button[data-v="atlas"]')
    pg.click("#aLoadDemo")
    pg.click('[data-exp="atlasmd"]')
    assert "AI / ATLAS techniques" in pg.input_value("#mText")
    pg.click("#mClose")
    menu(pg, "#caseExport")
    exported = json.loads(pg.input_value("#mText"))
    assert exported["kind"] == "mtx-case" and exported["case"]["state"]["view"] == "atlas"
    assert errors == []
    ctx.close()


def test_a_v1_case_opened_on_a_removed_view_still_loads(browser):
    ctx, pg, errors = open_file(browser)
    menu(pg, "#caseImport")
    pg.fill("#impText", json.dumps(V1_CASE))
    pg.click("#dBtns button:has-text('Import')")
    assert "Old v1 case" in pg.inner_text("#caseHdr")
    assert pg.locator("#tabs button.on").inner_text() == "SIEM visibility"             # 'exec' is unknown now: ignored
    assert pg.locator("#selN").inner_text() == "3" and pg.locator(".cell.hv").count() >= 1
    # the same case straight from v1's browser storage (not only through Import)
    store = {"schema": 4, "current": "c-v1-old", "cases": {"c-v1-old": V1_CASE["case"]}}
    pg.evaluate("s => localStorage.setItem('mtx.v2', s)", json.dumps(store))
    pg.reload()
    assert "Old v1 case" in pg.inner_text("#caseHdr") and pg.locator("#tabs button.on").inner_text() == "SIEM visibility"
    # what the analyst logged in v1 is not thrown away: it travels in the export
    menu(pg, "#caseExport")
    case = json.loads(pg.input_value("#mText"))["case"]
    assert case["artifacts"][0]["value"] == "abc123" and case["exec"]["meaning"] == "Analyst's findings text"
    assert case["state"]["view"] == "cov" and "briefMode" not in case["state"] and "somethingNewer" not in case["state"]
    assert errors == []
    ctx.close()


def test_open_map_offline_explains(browser):
    ctx, pg, errors = open_file(browser)
    pg.click("#mapBtn")
    text = pg.inner_text("#dlg .box")
    assert "parry serve" in text and "map.html" in text and "exported map JSON" in text
    assert len(ctx.pages) == 1                                                     # nothing navigated away
    assert errors == []
    ctx.close()


def sign_in(p):
    p.pg.click("#hubBtn")
    p.pg.fill("#hubTok", octi_seed.TOKENS[p.who])
    p.pg.press("#hubTok", "Enter")
    p.wait("() => /Hub · \\w/.test(document.querySelector('#hubBtn').textContent) && !/Sign in/.test(document.querySelector('#hubBtn').textContent)")


def bind_current_case(p, hub):
    case_id = p.js("() => window.parryMatrix.caseId()")
    with hub.api(p.who) as c:
        r = c.put(f"/api/cases/{case_id}/binding", json={"octiCase": hub.world.refs["acme"]["id"], "customer": "acme"})
        assert r.status_code == 200, r.text
    return case_id


def test_open_map_is_one_click_from_a_bound_case(make_hub, page_for):
    hub = make_hub(publish=False)
    p = page_for(hub, "alice")
    p.pg.goto(hub.base + "/")
    sign_in(p)
    case_id = bind_current_case(p, hub)
    with hub.api("alice") as c:
        assert c.put(f"/api/cases/{case_id}/assetmap", json=lab_assetmap(case_id, hub.world.refs["acme"]["id"])).status_code == 200
    p.pg.reload()
    p.wait("id => document.querySelector('#mapBtn').getAttribute('href') === '/map?case=' + id && "
           "/published/.test(document.querySelector('#mapBtn').title)", case_id)
    with p.ctx.expect_page() as new:
        p.pg.click("#mapBtn")                                                      # the one click
    m = new.value
    t0 = time.time()
    while time.time() - t0 < 30 and not m.evaluate("() => !!window.parryMap && window.parryMap.settled()"):
        time.sleep(0.1)
    assert f"case={case_id}" in m.url and "Acme ransomware precursor" in m.inner_text("#title")
    assert "OpenCTI:" in m.inner_text("#hubmeta")                                  # bound: the OpenCTI side is live
    assert p.pg.locator("#dlg").is_hidden() and not p.errors


def test_open_map_publishes_first_when_there_is_no_map(make_hub, page_for):
    hub = make_hub(elastic=True, publish=False)
    p = page_for(hub, "alice")
    p.pg.goto(hub.base + "/")
    sign_in(p)
    case_id = bind_current_case(p, hub)
    # no asset list yet: Open map says what is missing and where to get it
    p.pg.click("#mapBtn")
    assert "no asset list to publish" in p.pg.inner_text("#dlg .box")
    p.pg.click("#dBtns button:has-text('Go to Assets')")
    assert p.pg.locator("#tabs button.on").inner_text() == "Assets & telemetry"
    p.pg.click('[data-as="sync"]')
    p.wait("() => window.parryMatrix.hosts() > 10", timeout=40)
    with hub.api("alice") as c:
        assert c.get(f"/api/cases/{case_id}/map-status").json()["published"] is False
    # an asset list, no published map: one confirmation, then it publishes and opens
    p.pg.click("#mapBtn")
    assert "has no published map yet" in p.pg.inner_text("#dlg .box")
    with p.ctx.expect_page() as new:
        p.pg.click("#dBtns button:has-text('Publish and open')")
    m = new.value
    t0 = time.time()
    while time.time() - t0 < 30 and not m.evaluate("() => !!window.parryMap && window.parryMap.ready()"):
        time.sleep(0.1)
    assert f"case={case_id}" in m.url
    with hub.api("alice") as c:
        st = c.get(f"/api/cases/{case_id}/map-status").json()
        assert st["published"] is True and st["publishedBy"] == "Alice Analyst"
    # from now on the button is a plain link to the map
    p.wait("() => /published/.test(document.querySelector('#mapBtn').title)")
    assert not p.errors
