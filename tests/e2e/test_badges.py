"""Step badges agree with PARRYMATRIX, host by host and technique by technique (M5 exit, v1 acceptance).

PARRYMATRIX discovers the seeded Elastic lab and publishes the asset map; the map scores each node from the
exported fields (SC.nodeContext), PARRYMATRIX from its own asset profile (ktProfile + ktCtx). Same module, so any
disagreement means the two pages feed it different inputs.
"""
import pytest

import octi_seed

pytestmark = pytest.mark.e2e

def test_step_badges_match_parrymatrix(make_hub, page_for):
    hub = make_hub(elastic=True, publish=False)
    pm = page_for(hub, "alice")
    pm.pg.goto(hub.base + "/")
    pm.pg.click("#hubBtn")
    pm.pg.fill("#hubTok", octi_seed.TOKENS["alice"])
    pm.pg.press("#hubTok", "Enter")
    pm.wait("() => /Alice/.test(document.querySelector('#hubBtn').textContent)")
    pm.pg.click('#tabs button[data-v="assets"]')
    pm.pg.click('[data-as="sync"]')
    pm.wait("() => window.parryMatrix.hosts() > 10", timeout=40)
    pm.pg.click('[data-as="publish"]')
    pm.wait("() => /nodes and/.test(document.querySelector('#dBody')?.textContent || '')")
    case_id = pm.js("() => window.parryMatrix.caseId()")
    techs = pm.js("() => window.parryMatrix.techniques()")
    want = pm.js("t => window.parryMatrix.nodeStatus(t)", techs)
    assert len(want) > 30

    m = page_for(hub, "bob").open_map(case_id)
    seen = {"full": 0, "part": 0, "blind": 0, "na": 0}
    for node, statuses in want.items():
        got = m.js("([id, t]) => window.parryMap.vis(id, t)", [node, techs])
        assert got is not None, f"{node} is not on the published map"
        diff = [(t, a, b) for t, a, b in zip(techs, statuses, got) if a != b]
        assert not diff, f"{node}: PARRYMATRIX vs map disagree on {diff[:5]}"
        for s in got:
            seen[s] += 1
    assert seen["full"] and seen["part"] and seen["blind"], seen      # the comparison covers every outcome
    assert not pm.errors and not m.errors
