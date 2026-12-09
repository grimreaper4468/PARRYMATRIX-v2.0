"""Shared pieces of the e2e tests: the hub under test, the published map, one analyst's browser tab."""
from __future__ import annotations

import ssl
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

import httpx

import octi_seed
from conftest import ACME_PM_CASE, lab_assetmap
from mock_llm import FakeModel

XSS_HOST = "<img src=x onerror=\"alert('xss-host')\">"


@dataclass
class Hub:
    base: str
    ca: str
    world: object
    app: object
    model: FakeModel | None
    transport: object = None          # conftest.FlakyTransport: set .unreachable to take OpenCTI away
    pages: list = field(default_factory=list)

    @contextmanager
    def api(self, who: str):
        """An API client signed in as `who`, trusting the hub's own CA."""
        with httpx.Client(base_url=self.base, verify=ssl.create_default_context(cafile=self.ca), timeout=30,
                          headers={"X-Requested-With": "parry", "Origin": self.base}) as c:
            r = c.post("/api/auth/login", json={"token": octi_seed.TOKENS[who]})
            assert r.status_code == 200, r.text
            yield c


def e2e_assetmap(octi_case_id: str) -> dict:
    """The lab map plus a host whose name is an XSS payload."""
    m = lab_assetmap(octi_case_id=octi_case_id)
    m["nodes"].append({"id": "host:xss-01", "type": "host", "label": XSS_HOST, "names": [XSS_HOST], "ips": ["10.10.1.99"],
                       "ipSource": "host.ip", "os": "Windows 11", "platform": "Windows", "coverage": "agent",
                       "telemetry": ["edr"], "onWire": ["flow"], "roles": [], "keyTerrain": None, "visibility": None})
    m["edges"].append({"source": "host:xss-01", "target": "subnet:10.10.1.0/24", "type": "in_subnet"})
    return m


# ------------------------------------------------------------------------------------------- page helpers
class Page:
    """One analyst's browser tab, with the console and dialogs recorded."""

    def __init__(self, browser, hub: Hub, who: str):
        self.ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
        self.pg = self.ctx.new_page()
        self.who, self.hub = who, hub
        self.errors: list[str] = []
        self.dialogs: list[str] = []
        self.pg.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        self.pg.on("pageerror", lambda e: self.errors.append(f"pageerror: {e}"))
        self.pg.on("dialog", lambda d: (self.dialogs.append(d.message), d.dismiss()))
        hub.pages.append(self)

    def js(self, fn: str, arg=None):
        return self.pg.evaluate(fn, arg)

    def wait(self, fn: str, arg=None, timeout: float = 15) -> float:
        # Playwright's wait_for_function compiles its predicate with eval, which the pages' CSP forbids: poll instead
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.pg.evaluate(fn, arg):
                return time.time() - t0
            time.sleep(0.05)
        state = self.pg.evaluate("() => ({tab: document.querySelector('.tabs [aria-selected=true]')?.id, "
                                 "intel: document.querySelector('#intel')?.innerText.slice(0, 300), "
                                 "det: document.querySelector('#det')?.innerText.slice(0, 200)})")
        raise AssertionError(f"timed out after {timeout}s waiting for {fn} ({arg!r}); page: {state}; errors: {self.errors}")

    def sign_in(self):
        self.pg.wait_for_selector("#login:not([hidden])")
        self.pg.fill("#loginT", octi_seed.TOKENS[self.who])
        self.pg.press("#loginT", "Enter")

    def open_map(self, case: str = ACME_PM_CASE) -> "Page":
        self.pg.goto(f"{self.hub.base}/map?case={case}")
        self.sign_in()
        self.wait("() => window.parryMap.settled()", timeout=30)
        return self

    def click_node(self, node_id: str):
        self.wait("id => !!window.parryMap.nodePoint(id)", node_id)
        on_screen = """id => { const p = window.parryMap.nodePoint(id), r = document.querySelector('#cy').getBoundingClientRect();
            return p.x > r.left + 4 && p.x < r.right - 4 && p.y > r.top + 4 && p.y < r.bottom - 4; }"""
        if not self.js(on_screen, node_id):       # zoomed in on something else: Fit brings the whole level back
            self.pg.click("#zFit")
        p = self.js("id => window.parryMap.nodePoint(id)", node_id)
        self.pg.mouse.click(p["x"], p["y"])

    def intel(self, node_id: str, label: str) -> str:
        """Click a node, wait for its Intel tab to settle, return the tab's text."""
        self.click_node(node_id)
        if not self.pg.is_visible("#intel"):          # the panel stays on whichever tab the analyst used last
            self.pg.click("#tI")
        self.wait("n => (document.querySelector('#intel h2')?.textContent||'').includes(n) && "
                  "/Linked|Possible matches|Not in OpenCTI|Error/.test(document.querySelector('#intel .ihead')?.textContent||'') && "
                  "!/refreshing/.test(document.querySelector('#intel .ihead')?.textContent||'')", label)
        self.open_sections()
        return self.pg.inner_text("#intel")

    def menu(self, selector: str):
        """Click an item of the header's More menu."""
        if not self.pg.is_visible(selector):
            self.pg.click("#more > summary")
        self.pg.click(selector)

    def open_sections(self, pane: str = "#intel"):
        """The Intel tab opens as a summary: expand every section (the page remembers which ones were opened)."""
        for _ in range(12):
            closed = self.pg.locator(f"{pane} details.is:not([open]) > summary")
            if not closed.count():
                return
            closed.first.click()

    def find(self, text: str, node_id: str | None = None):
        """Search for a node and pick the result (the first one, or the one for node_id): the map jumps to it."""
        self.pg.fill("#q", text)
        self.wait("() => !document.querySelector('#qres').hidden && document.querySelectorAll('#qres [data-pick]').length > 0")
        if node_id:
            self.pg.locator(f'#qres [data-pick="{node_id}"]').dispatch_event("mousedown")
        else:
            self.pg.press("#q", "Enter")
        self.wait("() => window.parryMap.ready()")

    def steps(self) -> list[dict]:
        return self.js("() => window.parryMap.steps()")
