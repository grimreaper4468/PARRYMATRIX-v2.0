"""End to end: a real hub over TLS with the seeded mock OpenCTI, driven by headless Chromium.

Run with `uv run pytest -m e2e` (needs Playwright's Chromium: `uv run playwright install chromium`, or set
PARRY_E2E_CHROME to a Chrome/Chromium binary). Without a browser these tests skip.
"""
from __future__ import annotations

import os
import shutil

import pytest

import mock_octi
from conftest import ACME_PM_CASE, OCTI_URL, FlakyTransport
from e2e.browser import Hub, Page, e2e_assetmap
from live import mock_es_app, serve
from mock_llm import FakeModel


def chrome() -> str | None:
    if os.environ.get("PARRY_E2E_CHROME"):
        return os.environ["PARRY_E2E_CHROME"]
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        if shutil.which(name):
            return shutil.which(name)
    return None      # Playwright's own Chromium, if installed


@pytest.fixture(scope="module")
def browser():
    # module scope, not session: Playwright's sync API keeps an event loop running while it is open, which would
    # break the asyncio.run() calls of the non-browser tests collected after this directory
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as p:
        exe = chrome()
        try:
            b = p.chromium.launch(executable_path=exe, args=["--no-sandbox"]) if exe else p.chromium.launch()
        except Exception as e:        # no browser on this machine
            pytest.skip(f"no Chromium for the e2e tests: {e}")
        yield b
        b.close()


@pytest.fixture
def make_hub(tmp_path, world):
    """make_hub(model=False, elastic=False, publish=True) -> Hub serving over TLS; the acme case bound and published."""
    from hub.config import Settings
    from hub.main import create_app
    from hub.tls import issue_server_cert
    stack = []

    def make(model: bool = False, elastic: bool = False, publish: bool = True) -> Hub:
        tls = tmp_path / "tls"
        tls.mkdir(exist_ok=True)
        cert, key = tls / "server.crt", tls / "server.key"
        issue_server_cert(tls, cert, key)
        es_url = ""
        if elastic:
            lab = tmp_path / "lab"
            lab.mkdir(exist_ok=True)
            cm = serve(mock_es_app(lab))
            es_url = cm.__enter__()
            stack.append(cm)
        settings = Settings(profile="e2e", data_dir=str(tmp_path / "data"), config_dir=str(tmp_path / "cfg"), octi_url=OCTI_URL,
                            es_url=es_url, model_url="http://127.0.0.1:11434/v1" if model else "http://127.0.0.1:9/v1")
        fake = FakeModel() if model else None
        transport = FlakyTransport(mock_octi.create_app(world), world)
        app = create_app(settings, octi_transport=transport, llm_transport=fake.transport() if fake else None)
        cm = serve(app, str(cert), str(key))
        base = cm.__enter__()
        stack.append(cm)
        h = Hub(base, str(tls / "ca.crt"), world, app, fake, transport)
        if publish:
            with h.api("alice") as c:
                acme = world.refs["acme"]["id"]
                assert c.put(f"/api/cases/{ACME_PM_CASE}/binding", json={"octiCase": acme, "customer": "acme"}).status_code == 200
                r = c.put(f"/api/cases/{ACME_PM_CASE}/assetmap", json=e2e_assetmap(acme))
                assert r.status_code == 200, r.text
        return h

    yield make
    for cm in reversed(stack):
        cm.__exit__(None, None, None)


@pytest.fixture
def page_for(browser):
    made: list[Page] = []

    def make(hub: Hub, who: str) -> Page:
        p = Page(browser, hub, who)
        made.append(p)
        return p

    yield make
    for p in made:
        p.ctx.close()
