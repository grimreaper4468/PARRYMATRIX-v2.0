"""The map at scale (v2 plan, section 2), in a real browser against the generated maps (tests/gen_big_map.py).

    475 hosts / 140 subnets (the analyst's test range): any view change < 1 s, search to focused host < 500 ms,
                                                        no dropped frames while panning
    5,000 hosts                                         the same actions < 2 s

The map never draws more than a few hundred elements: the overview is one tile per subnet (clustered above 60), a
click drills down, a subnet with more than 150 hosts pages, and search reaches any node directly.
"""
import json
import time
from pathlib import Path

import pytest

from conftest import ACME_PM_CASE
from gen_big_map import big_map

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]
DRAW_LIMIT = 500                    # "never draw more than about 300-500 elements at once"
BUDGET = {475: {"view": 1.0, "search": 0.5}, 5000: {"view": 2.0, "search": 2.0}}
API = f"/api/cases/{ACME_PM_CASE}"


def open_file_map(browser, m, tmp_path, scheme="light"):
    """The built viewer opened from disk with a generated map loaded through Open JSON."""
    f = tmp_path / f"map-{len(m['nodes'])}.json"
    f.write_text(json.dumps(m), encoding="utf-8")
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme=scheme)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    pg.goto((ROOT / "map" / "dist" / "map.html").as_uri())
    wait(pg, "() => !!window.parryMap && window.parryMap.ready()")
    pg.set_input_files("#file", str(f))
    wait(pg, "n => window.parryMap.ready() && window.parryMap.view().total === n", len(m["nodes"]))
    return ctx, pg, errors


def wait(pg, fn, arg=None, timeout=20.0) -> float:
    """Poll until fn is true; returns how long that took (the pages' CSP rules out wait_for_function)."""
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        if pg.evaluate(fn, arg):
            return time.perf_counter() - t0
        time.sleep(0.004)
    raise AssertionError(f"timed out waiting for {fn} ({arg!r}); view: {pg.evaluate('() => window.parryMap.view()')}")


def view(pg):
    return pg.evaluate("() => window.parryMap.view()")


def click_node(pg, node_id):
    wait(pg, "id => !!window.parryMap.nodePoint(id)", node_id)
    p = pg.evaluate("id => window.parryMap.nodePoint(id)", node_id)
    pg.mouse.click(p["x"], p["y"])


def timed(pg, act, done, arg=None) -> float:
    """Seconds from a user action until the map has drawn its result."""
    t0 = time.perf_counter()
    act()
    wait(pg, done, arg)
    return time.perf_counter() - t0


def crumbs(pg):
    return [b.strip() for b in pg.locator("#crumbL button").all_inner_texts()]


def drawn(pg):
    v = view(pg)
    return v["nodes"] + v["edges"]


# ------------------------------------------------------------------------------------------- 475 hosts: structure
def test_overview_is_subnets_only_and_clusters_expand(browser, tmp_path):
    m = big_map(475, 140)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    v = view(pg)
    assert v["view"] == "overview" and v["total"] == len(m["nodes"]) == 630
    ids = pg.evaluate("() => window.parryMap.drawn()")
    clusters = [i for i in ids if i.startswith("cluster:")]
    assert len(clusters) == 6 and not any(i.startswith("subnet:") for i in ids)          # 140 subnets > 60: grouped by site
    assert v["nodes"] + v["edges"] < 150
    kept = [i for i in ids if not i.startswith("cluster:")]                              # key terrain, sensors, collectors stay visible
    kt = {k["nodeId"] for k in m["keyTerrain"]}
    sensors = {n["id"] for n in m["nodes"] if n["type"] == "sensor" or "sensor/collector" in (n.get("roles") or [])}
    collectors = {n["id"] for n in m["nodes"] if "log collector" in (n.get("roles") or [])}
    assert kt <= set(kept) and sensors <= set(kept) and collectors <= set(kept) and set(kept) == kt | sensors | collectors
    assert pg.is_disabled('#views [data-v="subnets"]')                                   # every host at once is off at this size
    assert crumbs(pg) == ["Overview"]

    # a cluster expands on click: its subnets as tiles, sized and coloured by coverage mix
    click_node(pg, "cluster:Site HQ")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().cluster === 'cluster:Site HQ'")
    ids = pg.evaluate("() => window.parryMap.drawn()")
    hq = [n["id"] for n in m["nodes"] if n["type"] == "subnet" and n["site"] == "HQ"]
    assert sorted(i for i in ids if i.startswith("subnet:")) == sorted(hq) and crumbs(pg) == ["Overview", "Site HQ"]
    assert "cluster of 42 subnets" in pg.inner_text("#det")

    # a subnet opens on click: its hosts, with breadcrumbs back up
    busy = max((n for n in m["nodes"] if n["type"] == "subnet" and n["site"] == "HQ"), key=lambda n: n["counts"]["ips"])
    click_node(pg, busy["id"])
    wait(pg, "id => window.parryMap.ready() && window.parryMap.view().subnet === id", busy["id"])
    members = sorted(e["source"] for e in m["edges"] if e["type"] == "in_subnet" and e["target"] == busy["id"])
    ids = pg.evaluate("() => window.parryMap.drawn()")
    assert set(members) <= set(ids) and crumbs(pg) == ["Overview", "Site HQ", busy["cidr"]]
    assert pg.inner_text("#det h2") == busy["cidr"] and pg.is_hidden("#pager")            # 12 hosts: no paging
    pg.click("#crumbL button >> nth=1")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'overview' && window.parryMap.view().cluster === 'cluster:Site HQ'")
    pg.click("#crumbL button >> nth=0")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().cluster === null")
    assert errors == []
    ctx.close()


def test_subnets_cluster_by_prefix_when_there_is_no_site(browser, tmp_path):
    m = big_map(475, 140)
    for n in m["nodes"]:
        n.pop("site", None)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    clusters = sorted(i for i in pg.evaluate("() => window.parryMap.drawn()") if i.startswith("cluster:"))
    assert clusters == ["cluster:10.10.0.0/16", "cluster:10.20.0.0/16", "cluster:10.30.0.0/16", "cluster:10.40.0.0/16",
                        "cluster:172.20.0.0/16", "cluster:192.168.0.0/16"]
    click_node(pg, "cluster:10.20.0.0/16")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().cluster === 'cluster:10.20.0.0/16'")
    assert crumbs(pg) == ["Overview", "10.20.0.0/16"]
    assert all(i.startswith("subnet:10.20.") for i in pg.evaluate("() => window.parryMap.drawn()") if i.startswith("subnet:"))
    assert errors == []
    ctx.close()


def test_a_small_estate_still_shows_every_host_at_once(browser, tmp_path):
    m = big_map(60, 8)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    v = view(pg)
    assert v["view"] == "subnets" and v["nodes"] == len(m["nodes"]) and pg.is_enabled('#views [data-v="subnets"]')
    pg.click('#views [data-v="overview"]')
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'overview'")
    assert sum(1 for i in pg.evaluate("() => window.parryMap.drawn()") if i.startswith("subnet:")) == 8     # 8 subnets: no clusters
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- search first
def test_search_finds_any_host_ip_or_subnet_and_jumps_to_it(browser, tmp_path):
    m = big_map(475, 140)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    host = next(n for n in m["nodes"] if n["type"] == "host" and n["coverage"] == "agent" and not n["roles"])
    sub = next(e["target"] for e in m["edges"] if e["source"] == host["id"] and e["type"] == "in_subnet")
    # by name: results as you type; Enter jumps to the host and opens its details
    pg.keyboard.press("/")                                                 # "/" focuses the search box
    assert pg.evaluate("() => document.activeElement.id") == "q"
    pg.keyboard.type(host["label"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", host["id"])
    assert pg.get_attribute("#q", "aria-expanded") == "true"
    pg.keyboard.press("Enter")
    wait(pg, "id => window.parryMap.ready() && window.parryMap.view().subnet === id", sub)
    assert pg.inner_text("#det h2") == host["label"] and host["ips"][0] in pg.inner_text("#det")
    assert pg.evaluate("id => !!window.parryMap.nodePoint(id)", host["id"])
    assert pg.input_value("#q") == ""                                      # a name search is done once you pick
    # by IP address (a dark IP), picked with the mouse
    dark = next(n for n in m["nodes"] if n["type"] == "ip")
    pg.fill("#q", dark["ip"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", dark["id"])
    pg.locator(f'#qres [data-pick="{dark["id"]}"]').dispatch_event("mousedown")
    wait(pg, "ip => window.parryMap.ready() && document.querySelector('#det h2')?.textContent === ip", dark["ip"])
    assert "dark" in pg.inner_text("#det")
    # by subnet
    other = next(n for n in m["nodes"] if n["type"] == "subnet" and n["id"] != sub and n["counts"]["ips"] > 3)
    pg.fill("#q", other["cidr"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", other["id"])
    pg.keyboard.press("ArrowDown")
    pg.keyboard.press("ArrowUp")
    pg.keyboard.press("Enter")
    wait(pg, "id => window.parryMap.ready() && window.parryMap.view().subnet === id", other["id"])
    assert pg.inner_text("#det h2") == other["cidr"]
    # nothing matches: said plainly, the map is not left dimmed after Esc
    pg.fill("#q", "no-such-host-anywhere")
    wait(pg, "() => /No match/.test(document.querySelector('#qn').textContent)")
    assert "Nothing on this map matches" in pg.inner_text("#qres")
    pg.keyboard.press("Escape")                                            # Esc clears the search and the dimming
    assert pg.input_value("#q") == "" and pg.inner_text("#qn") == ""
    pg.keyboard.press("Escape")                                            # and once more leaves the box
    assert pg.evaluate("() => document.activeElement.id") != "q"
    assert errors == []
    ctx.close()


def test_filter_tokens_still_work_and_reach_hosts_that_are_not_drawn(browser, tmp_path):
    m = big_map(475, 140)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    n_dark = sum(1 for n in m["nodes"] if n.get("coverage") == "dark")

    def count(q):
        pg.fill("#q", q)
        wait(pg, "() => document.querySelector('#qn').textContent !== '' && !document.querySelector('#qres').hidden")
        time.sleep(0.25)                                                   # the box waits for you to stop typing
        text = pg.inner_text("#qn")
        return 0 if "No match" in text else int(text.split(" match")[0].replace(",", ""))

    assert count("cov:dark") == n_dark == 106                              # the overview draws no host, the filter still counts them
    assert pg.locator("#qres [data-pick]").count() == 12 and "more" in pg.inner_text("#qres")
    lit = pg.evaluate("() => window.parryMap.view().nodes")
    assert lit > 0
    assert count("kt:yes") == len(m["keyTerrain"])
    assert count("cov:agent os:ubuntu") == sum(1 for n in m["nodes"] if n.get("coverage") == "agent" and "Ubuntu" in (n.get("os") or ""))
    assert count("subnet:10.30 cov:forwarded") == sum(1 for n in m["nodes"] if n.get("coverage") == "forwarded" and n["ips"][0].startswith("10.30."))
    assert count('role:"log collector"') == 3 and count("role:sensor") == 12 and count("blind:yes") == sum(1 for n in m["nodes"] if n["type"] == "subnet" and not n["sensorIds"])
    # tag: (browser annotations in file mode)
    host = next(n for n in m["nodes"] if n["type"] == "host")
    pg.fill("#q", host["label"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", host["id"])
    pg.keyboard.press("Enter")
    wait(pg, "l => document.querySelector('#det h2')?.textContent === l", host["label"])
    pg.select_option('#det select[data-ann="tag"]', "compromised")
    assert count("tag:compromised") == 1 and pg.get_attribute("#qres [data-pick]", "data-pick") == host["id"]
    # picking from a filter keeps the filter on, so you can work through the list
    pg.keyboard.press("Enter")
    assert pg.input_value("#q") == "tag:compromised"
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- budgets
@pytest.mark.parametrize("hosts, subnets", [(475, 140), (5000, 220)])
def test_budget_view_changes_and_search(browser, tmp_path, hosts, subnets):
    m = big_map(hosts, subnets)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    lim = BUDGET[hosts]
    took, most = {}, 0
    ready = "() => window.parryMap.ready()"

    def note(name, seconds):
        nonlocal most
        took[name] = round(seconds, 3)
        most = max(most, drawn(pg))
        assert pg.evaluate("() => window.parryMap.perf().layout") in ("preset", "concentric", "cached", "grid", "fcose")
        if pg.evaluate("() => window.parryMap.view().nodes") > 300:        # no force-directed layout above ~300 visible nodes
            assert pg.evaluate("() => window.parryMap.perf().layout") != "fcose"

    site = "cluster:Site HQ"
    big = max((n for n in m["nodes"] if n["type"] == "subnet" and n["site"] == "HQ"), key=lambda n: n["counts"]["ips"])
    note("open cluster", timed(pg, lambda: click_node(pg, site), "c => window.parryMap.ready() && window.parryMap.view().cluster === c", site))
    note("open subnet", timed(pg, lambda: click_node(pg, big["id"]), "s => window.parryMap.ready() && window.parryMap.view().subnet === s", big["id"]))
    note("back to overview", timed(pg, lambda: pg.click("#crumbL button >> nth=0"),
                                   "() => window.parryMap.ready() && window.parryMap.view().view === 'overview' && !window.parryMap.view().cluster"))
    for v in ("logflow", "keyterrain", "overview"):
        note(v, timed(pg, lambda: pg.click(f'#views [data-v="{v}"]'), "v => window.parryMap.ready() && window.parryMap.view().view === v", v))
    # search result to focused host: from Enter on the result until the host is drawn, selected and its details are open
    host = [n for n in m["nodes"] if n["type"] == "host" and n["coverage"] == "agent"][len(m["nodes"]) // 3]
    pg.fill("#q", host["label"])
    wait(pg, "id => document.querySelector('#qres [data-pick]')?.dataset.pick === id", host["id"])
    note("search to host", timed(pg, lambda: pg.keyboard.press("Enter"),
                                 "([id, l]) => window.parryMap.ready() && !!window.parryMap.nodePoint(id) && document.querySelector('#det h2')?.textContent === l",
                                 [host["id"], host["label"]]))
    # typing a filter over the whole estate
    note("filter", timed(pg, lambda: pg.fill("#q", "cov:dark"), "() => / match/.test(document.querySelector('#qn').textContent)"))
    print(f"\n{hosts} hosts: {took} · most elements drawn at once: {most}")
    for name, s in took.items():
        assert s < (lim["search"] if name == "search to host" else lim["view"]), f"{name} took {s:.2f}s at {hosts} hosts"
    assert most <= DRAW_LIMIT
    assert errors == []
    ctx.close()


def test_panning_drops_no_frames_at_475_hosts(browser, tmp_path):
    ctx, pg, errors = open_file_map(browser, big_map(475, 140), tmp_path)
    click_node(pg, "cluster:Site HQ")                                      # the busiest level: 42 tiles and what watches them
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().cluster === 'cluster:Site HQ'")
    box = pg.evaluate("() => { const r = document.querySelector('#cy').getBoundingClientRect(); return {x: r.left, y: r.top, w: r.width, h: r.height}; }")
    x, y = box["x"] + 12, box["y"] + box["h"] - 80                         # bare canvas: a drag here pans
    pg.evaluate("""() => { window.__frames = []; window.__pan = true; let last = performance.now();
        const tick = t => { window.__frames.push(t - last); last = t; if (window.__pan) requestAnimationFrame(tick); };
        requestAnimationFrame(tick); }""")
    pg.mouse.move(x, y)
    pg.mouse.down()
    for i in range(1, 91):                                                 # about 1.5 s of dragging, there and back
        dx = i * 5 if i <= 45 else (90 - i) * 5
        pg.mouse.move(x + dx, y - dx * 0.4)
        time.sleep(0.012)
    pg.mouse.up()
    frames = pg.evaluate("() => { window.__pan = false; return window.__frames.slice(2); }")
    frames.sort()
    assert len(frames) > 40
    p95, worst = frames[int(len(frames) * 0.95)], frames[-1]
    print(f"\npan at 475 hosts: {len(frames)} frames, median {frames[len(frames) // 2]:.1f} ms, p95 {p95:.1f} ms, worst {worst:.1f} ms")
    assert p95 < 34 and worst < 100, f"frames dropped while panning: p95 {p95:.1f} ms, worst {worst:.1f} ms"
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- 5,000 hosts
def test_a_big_subnet_pages_and_has_its_own_search(browser, tmp_path):
    m = big_map(5000, 220)
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    big = max((n for n in m["nodes"] if n["type"] == "subnet"), key=lambda n: n["counts"]["ips"])
    members = [e["source"] for e in m["edges"] if e["type"] == "in_subnet" and e["target"] == big["id"]]
    assert len(members) > 800
    pg.fill("#q", big["cidr"])
    wait(pg, "id => !!document.querySelector(`#qres [data-pick=\"${id}\"]`)", big["id"])
    pg.keyboard.press("Enter")
    wait(pg, "id => window.parryMap.ready() && window.parryMap.view().subnet === id", big["id"])
    v = view(pg)
    assert v["nodes"] <= 150 + 6 and pg.is_visible("#pager")               # one page of hosts plus the box and its sensors
    assert pg.evaluate("() => window.parryMap.perf().layout") == "preset"  # a grid, not a force layout
    assert pg.inner_text("#pgN") == f"1–150 of {len(members):,} hosts" and pg.is_disabled("#pgP")
    first = set(pg.evaluate("() => window.parryMap.drawn()"))
    pg.click("#pgX")
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().page === 1")
    second = set(pg.evaluate("() => window.parryMap.drawn()"))
    assert pg.inner_text("#pgN").startswith("151–300 of") and len((first & second) & set(members)) == 0
    # the subnet's own search box narrows the list
    pg.fill("#hq", "srv-")
    wait(pg, "() => window.parryMap.ready() && /matching/.test(document.querySelector('#pgN').textContent)")
    shown = [i for i in pg.evaluate("() => window.parryMap.drawn()") if i in set(members)]
    assert shown and all(i.startswith("host:srv-") for i in shown)
    # a host deep in the list: search opens the page it is on
    deep = sorted(i for i in members if i.startswith("host:fwd-"))[-1]
    pg.fill("#q", deep[5:])
    wait(pg, "id => document.querySelector('#qres [data-pick]')?.dataset.pick === id", deep)
    pg.keyboard.press("Enter")
    wait(pg, "id => window.parryMap.ready() && !!window.parryMap.nodePoint(id)", deep)
    assert view(pg)["page"] > 0 and pg.inner_text("#det h2") == deep[5:]
    assert errors == []
    ctx.close()


def test_layouts_are_cached_per_view(browser, tmp_path):
    m = big_map(475, 140)
    for n in m["nodes"]:
        if n["type"] == "subnet":
            n["site"] = "HQ" if n["site"] in ("HQ", "DC-East", "Plant") else "Remote"   # two clusters: small enough for the force layout
    ctx, pg, errors = open_file_map(browser, m, tmp_path)
    assert pg.evaluate("() => window.parryMap.perf().layout") == "fcose"
    kt = m["keyTerrain"][0]["nodeId"]
    before = pg.evaluate("id => window.parryMap.nodePoint(id)", kt)
    pg.click('#views [data-v="logflow"]')
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'logflow'")
    pg.click('#views [data-v="overview"]')
    wait(pg, "() => window.parryMap.ready() && window.parryMap.view().view === 'overview'")
    assert pg.evaluate("() => window.parryMap.perf().layout") == "cached"                # not laid out again
    after = pg.evaluate("id => window.parryMap.nodePoint(id)", kt)
    assert abs(before["x"] - after["x"]) < 2 and abs(before["y"] - after["y"]) < 2      # and in the same place
    pg.click("#zRe")                                                                     # Re-layout asks for a fresh one
    wait(pg, "() => window.parryMap.ready()")
    assert pg.evaluate("() => window.parryMap.perf().layout") == "fcose"
    assert errors == []
    ctx.close()


# ------------------------------------------------------------------------------------------- chains at scale (hub)
def publish_range(hub, hosts=475, subnets=140):
    acme = hub.world.refs["acme"]["id"]
    m = big_map(hosts, subnets, ACME_PM_CASE, acme)
    with hub.api("alice") as c:
        r = c.put(f"{API}/assetmap", json=m)
        assert r.status_code == 200, r.text
    return m


def test_chains_aggregate_on_tiles_and_selecting_one_drills_to_its_hosts(make_hub, page_for):
    hub = make_hub()
    m = publish_range(hub)
    ws = [n for n in m["nodes"] if n["type"] == "host" and n["id"].startswith("host:ws-")]
    sub_of = {e["source"]: e["target"] for e in m["edges"] if e["type"] == "in_subnet"}
    site_of = {n["id"]: n["site"] for n in m["nodes"] if n["type"] == "subnet"}
    a = next(n["id"] for n in ws if site_of[sub_of[n["id"]]] == "HQ")
    b = next(n["id"] for n in ws if site_of[sub_of[n["id"]]] == "HQ" and sub_of[n["id"]] != sub_of[a])
    c_ = next(n["id"] for n in ws if site_of[sub_of[n["id"]]] == "DMZ")
    d = next(n["id"] for n in ws if sub_of[n["id"]] == sub_of[a] and n["id"] != a)
    with hub.api("alice") as c:
        for h in (a, b, c_, d):
            assert c.post(f"{API}/hosts/{h}/anchor").status_code == 200
        hops = [({"external": "45.33.32.156"}, {"node": a}, "T1190"), ({"node": a}, {"node": d}, "T1021.002"),
                ({"node": a}, {"node": b}, "T1021.002"), ({"node": b}, {"node": c_}, "T1003.001")]
        for i, (s, t, tech) in enumerate(hops):
            r = c.post(f"{API}/chains/steps", json={"chain": "range intrusion", "technique": tech, "startTime": f"2026-11-27T03:{10 + i}:00Z",
                                                   "evidence": f"hop {i + 1}", "source": s, "target": t})
            assert r.status_code == 200, r.text
    p = page_for(hub, "alice").open_map()
    assert p.js("() => window.parryMap.view().view") == "overview"
    # on the overview no host is drawn: the steps sit on the cluster tiles, aggregated
    steps = {(s["source"], s["target"]): s for s in p.steps()}
    assert set(steps) == {("ext:45.33.32.156", "cluster:Site HQ"), ("cluster:Site HQ", "cluster:Site HQ"), ("cluster:Site HQ", "cluster:Site DMZ")}
    assert steps[("cluster:Site HQ", "cluster:Site HQ")]["badge"].startswith("2 steps") and len(steps[("cluster:Site HQ", "cluster:Site HQ")]["sids"]) == 2
    # inside the HQ cluster they sit on its subnet tiles; the hop that leaves the cluster is counted, not lost
    p.click_node("cluster:Site HQ")
    p.wait("() => window.parryMap.ready() && window.parryMap.view().cluster === 'cluster:Site HQ' && window.parryMap.steps().length > 0")
    assert {(s["source"], s["target"]) for s in p.steps()} == {(sub_of[a], sub_of[a]), (sub_of[a], sub_of[b]), ("ext:45.33.32.156", sub_of[a])}
    # inside one subnet: host-to-host where both ends are here, and a tile for the subnet the next hop goes to
    p.click_node(sub_of[a])
    p.wait("s => window.parryMap.ready() && window.parryMap.view().subnet === s && window.parryMap.steps().length >= 3", sub_of[a])
    here = {(s["source"], s["target"]) for s in p.steps()}
    assert (a, d) in here and ("ext:45.33.32.156", a) in here and (a, sub_of[b]) in here
    # selecting the chain drills to the hosts it touches, wherever they are, step by step
    p.pg.click("#tC")
    p.pg.select_option("#chSel", "range-intrusion")
    p.wait("() => window.parryMap.ready() && window.parryMap.view().view === 'chain' && window.parryMap.steps().length === 4")
    assert {(s["source"], s["target"]) for s in p.steps()} == {("ext:45.33.32.156", a), (a, d), (a, b), (b, c_)}
    assert [s["badge"].split()[0] for s in sorted(p.steps(), key=lambda s: s["badge"])] == ["1", "2", "3", "4"]
    assert p.js("() => [...document.querySelectorAll('#crumbL button')].map(b => b.textContent)") == ["Overview", "Chain: range-intrusion"]
    assert p.js("() => window.parryMap.view().nodes") < 20
    # the chain: filter reaches its hosts from anywhere
    p.pg.select_option("#chSel", "")
    p.wait("() => window.parryMap.ready() && window.parryMap.view().view === 'overview'")
    p.pg.fill("#q", "chain:range")
    p.wait("() => /4 matches/.test(document.querySelector('#qn').textContent)")
    assert not p.errors
