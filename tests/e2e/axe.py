"""axe-core (the accessibility rule engine) for the browser tests.

axe-playwright-python ships axe.min.js; it is run through page.evaluate, which the pages' strict CSP allows (the CSP
blocks script elements and eval, not the debugger protocol the tests drive the browser with). The rule set is
WCAG 2.0 / 2.1 A and AA. The Cytoscape canvas is one opaque element to axe: what is checked is everything around it.
"""
from __future__ import annotations

from pathlib import Path

import axe_playwright_python

AXE = (Path(axe_playwright_python.__file__).parent / "axe.min.js").read_text(encoding="utf-8")
# preload off: axe would otherwise fetch the Google Fonts stylesheet itself (blocked from a file:// page, and noise).
# The toast is left out: it is a status line that fades in and out, so axe catches it half transparent.
RUN = ("() => axe.run({exclude: [['#toast'], ['.toast']]}, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}, "
       "resultTypes: ['violations'], preload: false})")


def violations(page) -> list[dict]:
    if not page.evaluate("() => typeof window.axe !== 'undefined'"):
        page.evaluate(AXE)
    return page.evaluate(RUN)["violations"]
