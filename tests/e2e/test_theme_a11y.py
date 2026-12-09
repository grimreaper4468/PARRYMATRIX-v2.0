"""Dark mode, a calmer UI and accessibility on both pages (v2 plan, section 4).

- theme: system / light / dark in the header, saved in the browser, following the OS by default, shared by the two pages;
  Cytoscape and the PNG export use the same palette; coverage colours are paired with a shape or a mark
- calmer: one primary action per area with the rest under More, the Intel tab opens as a summary and remembers what
  was opened, empty sections and zero counts are left out, one type scale, a collapsible options panel
- keyboard access (Tab, Enter, Esc, "/"), visible focus, and an axe-core check of both pages in both themes
"""
import json
import time
from pathlib import Path

import pytest

from conftest import ACME_PM_CASE
from e2e.axe import violations
from e2e.test_manual_hosts import add_host
from e2e.test_matrix import menu as matrix_menu
from e2e.test_scale_map import open_file_map, wait
from gen_big_map import big_map

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]
MATRIX, MAP = (ROOT / "PARRYMATRIX.html").as_uri(), (ROOT / "map" / "dist" / "map.html").as_uri()
SCALE = {13, 14, 16, 20, 24}                       # the one type scale; 34 is the single big figure on the map
API = f"/api/cases/{ACME_PM_CASE}"


def new_page(browser, url, scheme="light", width=1440):
    ctx = browser.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto(url)
    if url == MAP:
        wait(pg, "() => !!window.parryMap && window.parryMap.ready()")
    return ctx, pg, errors


def lum(pg, selector="body"):
    """Perceived brightness (0-255) of an element's background."""
    rgb = pg.evaluate("s => getComputedStyle(document.querySelector(s)).backgroundColor.match(/[\\d.]+/g).slice(0, 3).map(Number)", selector)
    return 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]


def no_violations(pg, where):
    v = violations(pg)
    assert not v, f"axe: {where}: " + json.dumps([{"rule": x["id"], "n": len(x["nodes"]), "first": x["nodes"][0]["target"],
                                                   "data": (x["nodes"][0].get("any") or [{}])[0].get("data")} for x in v], default=str)[:1500]


# ------------------------------------------------------------------------------------------- theme
@pytest.mark.parametrize("url", [MATRIX, MAP], ids=["matrix", "map"])
def test_theme_has_three_settings_is_saved_and_follows_the_os(browser, url):
    ctx, pg, errors = new_page(browser, url, scheme="dark")
    assert [o.get_attribute("value") for o in pg.locator("#themeSel option").all()] == ["system", "light", "dark"]
    assert pg.input_value("#themeSel") == "system" and lum(pg) < 60                     # the OS is dark, so the page is
    pg.select_option("#themeSel", "light")
    assert lum(pg) > 200 and pg.evaluate("() => document.documentElement.dataset.theme") == "light"
    pg.reload()                                                                          # the choice is kept in this browser
    if url == MAP:
        wait(pg, "() => !!window.parryMap && window.parryMap.ready()")
    assert pg.input_value("#themeSel") == "light" and lum(pg) > 200
    pg.select_option("#themeSel", "dark")
    assert lum(pg) < 60
    pg.select_option("#themeSel", "system")                                              # back to following the OS
    assert pg.evaluate("() => document.documentElement.dataset.theme") is None and lum(pg) < 60
    pg.emulate_media(color_scheme="light")
    assert lum(pg) > 200
    assert errors == []
    ctx.close()


def test_cytoscape_and_the_png_export_use_the_same_palette(browser):
    ctx, pg, errors = new_page(browser, MAP, scheme="light")
    node = pg.evaluate("() => window.parryMap.drawn().find(i => window.parryMap.node(i)?.type === 'host')")

    def export_corner():
        pg.click("#more > summary")
        pg.click("#bPng")
        pg.wait_for_selector("#mB img")
        px = pg.evaluate("""async () => { const im = document.querySelector('#mB img'); await im.decode();
            const c = document.createElement('canvas'); c.width = im.naturalWidth; c.height = im.naturalHeight;
            const x = c.getContext('2d'); x.drawImage(im, 0, 0); return [...x.getImageData(3, 3, 1, 1).data].slice(0, 3); }""")
        pg.keyboard.press("Escape")
        return px

    seen = {}
    for theme in ("light", "dark"):
        pg.select_option("#themeSel", theme)
        c = pg.evaluate("() => window.parryMap.colors()")
        page_bg = pg.evaluate("() => getComputedStyle(document.body).backgroundColor")
        assert c["bg"] == page_bg                                                        # Cytoscape reads the page's own variable
        corner = export_corner()
        want = [int(float(v)) for v in c["bg"].replace("rgb(", "").replace(")", "").split(",")[:3]]
        assert all(abs(a - b) <= 2 for a, b in zip(corner, want)), f"{theme}: export background {corner}, page {want}"
        seen[theme] = (c, pg.evaluate("id => window.parryMap.nodeColor(id)", node), corner)
    assert seen["light"][0]["bg"] != seen["dark"][0]["bg"] and seen["light"][1] != seen["dark"][1]   # node colours changed with it
    assert sum(seen["light"][2]) > 600 and sum(seen["dark"][2]) < 150
    assert errors == []
    ctx.close()


def test_the_theme_is_shared_by_the_two_pages_on_a_hub(make_hub, page_for):
    hub = make_hub()
    p = page_for(hub, "alice")
    p.pg.goto(hub.base + "/")
    p.pg.select_option("#themeSel", "dark")
    p.pg.goto(f"{hub.base}/map?case={ACME_PM_CASE}")
    p.sign_in()
    p.wait("() => window.parryMap.settled()", timeout=30)
    assert p.pg.input_value("#themeSel") == "dark" and lum(p.pg) < 60
    p.pg.select_option("#themeSel", "light")
    p.pg.goto(hub.base + "/")
    assert p.pg.input_value("#themeSel") == "light" and lum(p.pg) > 200
    assert not p.errors


def test_coverage_is_a_colour_and_a_shape(browser, tmp_path):
    ctx, pg, errors = open_file_map(browser, big_map(60, 8), tmp_path)
    shapes = pg.evaluate("() => [...document.querySelectorAll('#legend > div')].map(d => [d.textContent.trim().split(':')[0], d.querySelector('svg')?.innerHTML.match(/<(circle|rect|polygon)/)?.[1] + (d.querySelector('svg')?.innerHTML.match(/points=\"([^\"]+)\"/)?.[1] || '')])")
    by = dict(shapes)
    assert by["Agent"].startswith("circle") and by["Forwarded"].startswith("rect") and by["Dark"].startswith("polygon")
    assert len({by["Agent"], by["Forwarded"], by["Dark"], by["Sensor or sensor host"]}) == 4       # four different shapes
    # subnet tiles say the mix in words under the pie, and the details panel pairs the word with the shape
    pg.click('#views [data-v="overview"]')
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'overview'")
    pg.fill("#q", "ws-")
    wait(pg, "() => document.querySelectorAll('#qres [data-pick]').length > 0")
    pg.keyboard.press("Enter")
    wait(pg, "() => window.parryMap.ready() && !!document.querySelector('#det .cov svg')")
    assert pg.inner_text("#det .cov").strip() == "agent"
    ctx.close()
    # PARRYMATRIX: every coverage cell carries a mark as well as its colour
    ctx, pg, errors = new_page(browser, MATRIX)
    marks = pg.evaluate("""() => Object.fromEntries(['full', 'part', 'blind', 'na'].map(k => { const c = document.querySelector('.cell.' + k + ' .i');
        return [k, c ? getComputedStyle(c, '::before').content : null]; }))""")
    assert marks["blind"] not in (None, "none", '""') and marks["na"] not in (None, "none", '""')
    matrix_menu(pg, "#loadDemo")
    pg.click('#presets [data-p="EDR enterprise"]')
    marks = pg.evaluate("""() => ['full', 'part', 'blind', 'na'].map(k => getComputedStyle(document.querySelector('.cell.' + k + ' .i'), '::before').content)""")
    assert len(set(marks)) == 4 and "none" not in marks
    assert len(pg.locator(".legend .mk").all_inner_texts()) == 4
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- calmer UI
def test_one_type_scale_on_both_pages(browser, tmp_path):
    sizes = """() => { const out = new Set();
        for (const el of document.querySelectorAll('body *')) {
            if (!el.offsetParent || ['SCRIPT', 'STYLE', 'OPTION', 'CANVAS'].includes(el.tagName)) continue;
            if (![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) continue;
            out.add(parseFloat(getComputedStyle(el).fontSize)); }
        return [...out].sort((a, b) => a - b); }"""
    ctx, pg, _ = new_page(browser, MATRIX)
    matrix_menu(pg, "#loadDemo")
    for v in ("cov", "counter", "assets", "atlas"):
        pg.click(f'#tabs button[data-v="{v}"]')
        got = set(pg.evaluate(sizes))
        assert got <= SCALE, f"PARRYMATRIX {v}: font sizes {sorted(got - SCALE)} are off the scale"
    pg.click('#tabs button[data-v="cov"]')
    pg.click(".cell.sel >> nth=0")
    pg.wait_for_selector("#drawer.open")
    assert set(pg.evaluate(sizes)) <= SCALE
    ctx.close()
    ctx, pg, _ = open_file_map(browser, big_map(60, 8), tmp_path)
    for tab in ("#tD", "#tG"):
        pg.click(tab)
        got = set(pg.evaluate(sizes))
        assert got <= SCALE | {34}, f"map {tab}: font sizes {sorted(got - SCALE)} are off the scale"
    ctx.close()


def test_one_primary_action_and_the_rest_under_more(browser, make_hub, page_for):
    ctx, pg, errors = new_page(browser, MAP)
    primary = [b for b in pg.locator(".bar .acts button.pri").all() if b.is_visible()]
    assert [b.inner_text() for b in primary] == ["Open JSON"]
    assert not pg.is_visible("#bPng") and not pg.is_visible("#bSample")                  # secondary actions: under More
    pg.click("#more > summary")
    assert pg.is_visible("#bPng") and pg.is_visible("#bSample") and pg.is_visible("#bPaste") and pg.is_visible("#bSave")
    pg.keyboard.press("Escape")
    assert not pg.is_visible("#bPng")
    ctx.close()
    hub = make_hub()
    p = page_for(hub, "alice").open_map()
    primary = [b for b in p.pg.locator(".bar .acts button.pri").all() if b.is_visible()]
    assert [b.inner_text() for b in primary] == ["Draw chain"]
    p.pg.click("#more > summary")
    assert [b.inner_text() for b in p.pg.locator("#more .menu button").all() if b.is_visible()] == [
        "Export map JSON", "Cases", "Refresh from OpenCTI", "Export image", "Sign out"]
    p.pg.mouse.click(700, 500)                                                           # a click elsewhere closes it
    assert not p.pg.is_visible("#bOut")
    # PARRYMATRIX: the sidebar's case area has one primary button; duplicate, export, import and delete are under More
    p.pg.goto(hub.base + "/")
    assert [b.inner_text() for b in p.pg.locator("aside .sec >> nth=0").locator("button.pri").all()] == ["Case details"]
    assert not p.pg.is_visible("#caseDel") and not p.pg.is_visible("#caseExportAll")
    matrix_menu(p.pg, "#caseDup")
    assert "(copy)" in p.pg.inner_text("#caseHdr") and not p.pg.is_visible("#caseDel")   # the menu closed after the pick
    assert p.pg.locator("header .hbtn.pri").inner_text() == "Open map"
    assert not p.errors


def test_zero_counts_and_empty_sections_are_left_out(browser, tmp_path):
    m = big_map(60, 8)
    m["nodes"] = [n for n in m["nodes"] if n.get("coverage") != "forwarded"]             # no forwarded host on this estate
    ids = {n["id"] for n in m["nodes"]}
    m["edges"] = [e for e in m["edges"] if e["source"] in ids and e["target"] in ids]
    m["summary"] = {}
    m["keyTerrain"] = []
    for n in m["nodes"]:
        n["keyTerrain"] = None
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    kpis = [k.split("\n")[-1] for k in pg.locator("#kpis button").all_inner_texts()]
    assert "Agent hosts" in kpis and "Dark IPs" in kpis
    assert not {"Forwarded hosts", "Conflict IPs", "Key terrain found", "High-value TTPs blind", "Added by hand"} & set(kpis)
    assert "Forwarded" not in pg.inner_text("#legend") and "Key terrain" not in pg.inner_text("#legend")
    pg.click("#tG")
    heads = pg.locator("#gaps details.g > summary").all_inner_texts()
    assert heads and all(not h.strip().endswith("\n0") and not h.strip().endswith(" 0") for h in heads)
    assert "Nothing to report for:" in pg.inner_text("#gaps") and "conflict ips" in pg.inner_text("#gaps")
    # details: rows with nothing in them are not printed
    host = next(n for n in m["nodes"] if n["type"] == "host" and not n["roles"])
    pg.fill("#q", host["label"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", host["id"])
    pg.keyboard.press("Enter")
    wait(pg, "l => document.querySelector('#det h2')?.textContent === l", host["label"])
    terms = pg.locator("#det dt").all_inner_texts()
    assert "Coverage" in terms and not {"Roles", "Forwards via", "Collects for", "Conflict IPs", "Observes"} & set(terms)
    assert errors == []
    ctx.close()


def test_options_panel_is_collapsible_and_closed_on_narrow_screens(browser):
    ctx, pg, errors = new_page(browser, MAP, width=1366)
    assert not pg.is_visible("#left") and pg.get_attribute("#bLeft", "aria-expanded") == "false"   # < 1400 px: closed
    pg.click("#bLeft")
    assert pg.is_visible("#left") and pg.is_visible("#views") and pg.get_attribute("#bLeft", "aria-expanded") == "true"
    pg.reload()
    wait(pg, "() => !!window.parryMap && window.parryMap.ready()")
    assert pg.is_visible("#left")                                                        # the choice is remembered
    ctx.close()
    ctx, pg, errors = new_page(browser, MAP, width=1440)
    assert pg.is_visible("#left")                                                        # 1400 px and up: open
    pg.click("#bLeft")
    assert not pg.is_visible("#left")
    before = pg.evaluate("() => document.querySelector('#cy').getBoundingClientRect().width")
    assert before > 1000                                                                 # the map takes the room
    assert errors == []
    ctx.close()


def test_intel_tab_opens_as_a_summary_and_remembers_what_was_opened(make_hub, page_for):
    hub = make_hub()
    with hub.api("alice") as c:                                             # a host with a System and almost nothing on it
        assert c.post(f"{API}/hosts/host:db01/anchor").status_code == 200
        counts = c.get(f"{API}/hosts/host:db01/intel?refresh=true").json()["intel"]["counts"]
    p = page_for(hub, "alice").open_map()
    p.click_node("host:db01")
    p.wait("() => /db01/.test(document.querySelector('#intel h2')?.textContent || '') && !!document.querySelector('#isum')")
    names = {"containers": "Cases and reports", "opnotes": "Opnotes", "unlinked": "Unlinked mentions", "chainSteps": "Chain steps",
             "relationships": "Relationships", "sightings": "Sightings", "indicators": "Indicators"}
    titles = [s.split("\n")[0] for s in p.pg.locator("#intel details.is > summary").all_inner_texts()]
    assert titles == [n for k, n in names.items() if counts[k]] and len(titles) < 4      # empty sections are left out
    p.click_node("host:dc01")
    p.wait("() => /dc01/.test(document.querySelector('#intel h2')?.textContent || '') && /Linked/.test(document.querySelector('#intel .ihead')?.textContent || '') && !!document.querySelector('#isum')")
    summary = p.pg.inner_text("#isum")
    assert "3 opnotes" in summary and "2 unlinked mentions" in summary and "cases and reports" in summary
    assert p.pg.locator("#intel details.is[open]").count() == 0                           # collapsed: status chip, IR status, counts
    assert "Credential dumping on DC01" not in p.pg.inner_text("#intel")
    p.pg.click('#intel details.is[data-sec="opnotes"] > summary')
    assert "Credential dumping on DC01" in p.pg.inner_text("#intel")
    # another host, and a reload: the Opnotes section is open because this analyst opened it; the rest stay closed
    p.click_node("host:fs01")
    p.wait("() => /FS01/.test(document.querySelector('#intel h2')?.textContent || '') && /Linked|Possible|Not in/.test(document.querySelector('#intel .ihead')?.textContent || '')")
    p.pg.reload()
    p.wait("() => window.parryMap.settled()", timeout=30)
    p.click_node("host:dc01")
    p.wait("() => !!document.querySelector('#intel details.is[data-sec=\"opnotes\"][open]')")
    assert p.pg.locator('#intel details.is[open]').evaluate_all("els => els.map(e => e.dataset.sec)") == ["opnotes"]
    assert not p.errors


# ------------------------------------------------------------------------------------------- keyboard
def focus_ring(pg):
    return pg.evaluate("() => { const s = getComputedStyle(document.activeElement); return s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2; }")


def test_keyboard_on_the_map(browser, tmp_path):
    m = big_map(60, 8)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    host = next(n for n in m["nodes"] if n["type"] == "host")
    pg.keyboard.press("/")                                                 # "/" goes to search
    assert pg.evaluate("() => document.activeElement.id") == "q" and focus_ring(pg)
    pg.keyboard.type(host["label"])
    wait(pg, "() => document.querySelectorAll('#qres [data-pick]').length > 0")
    pg.keyboard.press("Enter")                                             # Enter picks
    wait(pg, "l => document.querySelector('#det h2')?.textContent === l", host["label"])
    # Tab walks the header: every stop shows a focus ring; Enter opens More, Esc closes it and gives the focus back
    pg.focus("#bOpen")
    seen = []
    for _ in range(4):
        seen.append(pg.evaluate("() => document.activeElement.id || document.activeElement.tagName"))
        assert focus_ring(pg), seen
        pg.keyboard.press("Tab")
    assert seen[:3] == ["bOpen", "bAdd", "SUMMARY"]
    pg.focus("#more > summary")
    pg.keyboard.press("Enter")
    assert pg.is_visible("#bPng")
    pg.keyboard.press("Tab")
    assert pg.evaluate("() => document.activeElement.id") == "bPaste" and focus_ring(pg)
    pg.keyboard.press("Escape")
    assert not pg.is_visible("#bPng") and pg.evaluate("() => document.activeElement.tagName") == "SUMMARY"
    # a dialog: Enter on Add host opens it with the first field focused, Esc closes it
    pg.focus("#bAdd")
    pg.keyboard.press("Enter")
    wait(pg, "() => document.activeElement.id === 'mfN'")
    pg.keyboard.type("kb-host")
    pg.keyboard.press("Enter")                                             # Enter submits the form
    wait(pg, "() => !!window.parryMap.node('host:kb-host') && document.querySelector('#modal').hidden")
    pg.focus("#bAdd")
    pg.keyboard.press("Enter")
    wait(pg, "() => !document.querySelector('#modal').hidden")
    pg.keyboard.press("Escape")
    assert pg.is_hidden("#modal")
    # the view switcher and breadcrumbs are buttons too
    pg.focus('#views [data-v="overview"]')
    pg.keyboard.press("Enter")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'overview'")
    assert errors == []
    ctx.close()


def test_keyboard_on_parrymatrix(browser):
    ctx, pg, errors = new_page(browser, MATRIX)
    pg.keyboard.press("/")
    assert pg.evaluate("() => document.activeElement.id") == "tsearch" and focus_ring(pg)
    pg.keyboard.type("lsass")
    pg.wait_for_selector("#tsugg div")
    pg.keyboard.press("Enter")
    assert pg.inner_text("#selN") == "1"
    pg.keyboard.press("Escape")
    # the header: tabs, Open map and the theme setting are all tab stops with a visible ring
    pg.focus('#tabs button[data-v="cov"]')
    stops = []
    for _ in range(7):
        stops.append(pg.evaluate("() => document.activeElement.id || document.activeElement.dataset.v || document.activeElement.tagName"))
        assert focus_ring(pg), f"no visible focus ring on {stops[-1]} (after {stops[:-1]})"
        pg.keyboard.press("Tab")
    assert stops[:4] == ["cov", "counter", "assets", "atlas"] and "mapBtn" in stops and "themeSel" in stops
    # a coverage cell opens its technique with Enter; Esc closes the drawer
    pg.focus(".cell.sel")
    pg.keyboard.press("Enter")
    pg.wait_for_selector("#drawer.open")
    pg.keyboard.press("Escape")
    assert not pg.evaluate("() => document.querySelector('#drawer').classList.contains('open')")
    # things that are clickable without being buttons (a table row's technique, a countermeasure chip) are reachable too
    pg.click('#tabs button[data-v="atlas"]')
    pg.click("#aLoadDemo")
    pg.wait_for_selector("td.tname[role=button][tabindex]")
    pg.focus("td.tname[role=button]")
    pg.keyboard.press("Shift+Tab")                                         # arrive by keyboard, as a keyboard user would
    pg.keyboard.press("Tab")
    assert pg.evaluate("() => document.activeElement.matches('td.tname[role=button]')") and focus_ring(pg)
    pg.keyboard.press("Enter")
    pg.wait_for_selector("#drawer.open")
    pg.keyboard.press("Escape")
    # More menus: Enter opens, Esc closes and returns the focus
    pg.focus("aside details.more > summary")
    pg.keyboard.press("Enter")
    assert pg.is_visible("#caseDup")
    pg.keyboard.press("Escape")
    assert not pg.is_visible("#caseDup") and pg.evaluate("() => document.activeElement.tagName") == "SUMMARY"
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- axe-core
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_axe_parrymatrix(browser, scheme):
    ctx, pg, errors = new_page(browser, MATRIX, scheme=scheme)
    no_violations(pg, "empty case")
    matrix_menu(pg, "#loadDemo")
    pg.click('#presets [data-p="EDR enterprise"]')
    for v in ("cov", "counter", "assets", "atlas"):
        pg.click(f'#tabs button[data-v="{v}"]')
        no_violations(pg, v)
    pg.click("#aLoadDemo")
    no_violations(pg, "atlas with techniques")
    pg.click("td.tname >> nth=0")
    pg.wait_for_selector("#drawer.open")
    no_violations(pg, "technique drawer")
    pg.keyboard.press("Escape")
    pg.click("#caseEdit")
    no_violations(pg, "case dialog")
    pg.keyboard.press("Escape")
    pg.click("aside details.more > summary")
    no_violations(pg, "More menu")
    assert errors == []
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_axe_map_offline(browser, tmp_path, scheme):
    ctx, pg, errors = new_page(browser, MAP, scheme=scheme)
    no_violations(pg, "sample, all hosts")
    pg.click("#tG")
    no_violations(pg, "gaps")
    ctx.close()
    ctx, pg, errors = open_file_map(browser, big_map(475, 140), tmp_path, scheme)
    no_violations(pg, "overview")
    pg.fill("#q", "cov:dark")
    wait(pg, "() => document.querySelectorAll('#qres [data-pick]').length > 0")
    no_violations(pg, "search results")
    pg.keyboard.press("Enter")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'subnet'")
    no_violations(pg, "subnet with details")
    add_host(pg, "axe-host", "10.10.1.250", why="for the accessibility check")
    wait(pg, "() => !!window.parryMap.node('host:axe-host') && document.querySelector('#modal').hidden")
    no_violations(pg, "manual host details")
    pg.click("#bAdd")
    pg.wait_for_selector("#mfN")
    no_violations(pg, "add host dialog")
    pg.keyboard.press("Escape")
    pg.click("#more > summary")
    no_violations(pg, "More menu")
    assert errors == []
    ctx.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_axe_on_the_hub(make_hub, browser, scheme):
    """The same pages served by the hub (strict CSP), with the OpenCTI side on screen."""
    from e2e.browser import Page
    hub = make_hub()
    p = Page(browser, hub, "alice")
    p.ctx.close()
    p.ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}, color_scheme=scheme)
    p.pg = p.ctx.new_page()
    p.pg.on("console", lambda m: p.errors.append(m.text) if m.type == "error" else None)
    p.pg.on("pageerror", lambda e: p.errors.append(f"pageerror: {e}"))
    try:
        p.open_map()
        no_violations(p.pg, "hub map")
        p.intel("host:dc01", "dc01")
        no_violations(p.pg, "intel, sections open")
        p.pg.click("#tC")
        no_violations(p.pg, "chains")
        p.pg.click("#chains tr[data-sid] >> nth=0")
        p.wait("() => !!document.querySelector('#stepDet')")
        no_violations(p.pg, "chain step selected")
        p.pg.click("#bDraw")
        no_violations(p.pg, "drawing")
        p.pg.keyboard.press("Escape")
        p.pg.click("#tI")
        p.pg.click("#intel [data-h=note]")
        no_violations(p.pg, "opnote form")
        p.pg.keyboard.press("Escape")
        p.pg.goto(hub.base + "/")
        p.pg.click("#hubBtn")
        no_violations(p.pg, "PARRYMATRIX sign-in")
        assert not p.errors
    finally:
        p.ctx.close()
