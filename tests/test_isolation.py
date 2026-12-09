"""Customer isolation, run on every change.

The seed collides on purpose: both customers have dc01 anchored on host:dc01, both relate to the same Hostname
dc01.corp.local and IPs 10.10.2.10 / 10.0.0.5, the Globex case wrongly contains Acme's System, and Globex notes
mention dc01 in text. Nothing of Globex's may reach Acme's map, and vice versa.
"""
import json

import pytest

from conftest import ACME_PM_CASE, GLOBEX_PM_CASE, lab_assetmap, login

GLOBEX_MARKERS = ("GLOBEX", "globex", "203.0.113.9")


def blob(j) -> str:
    return json.dumps(j)


@pytest.fixture
def both(app, alice, world):
    """Acme bound by alice; Globex bound by carol, each with the same lab asset map."""
    carol = login(app, "carol")
    assert alice.put(f"/api/cases/{ACME_PM_CASE}/binding", json={"octiCase": world.refs["acme"]["id"], "customer": "acme"}).status_code == 200
    assert alice.put(f"/api/cases/{ACME_PM_CASE}/assetmap", json=lab_assetmap(ACME_PM_CASE)).status_code == 200
    assert carol.put(f"/api/cases/{GLOBEX_PM_CASE}/binding", json={"octiCase": world.refs["globex"]["id"], "customer": "globex"}).status_code == 200
    assert carol.put(f"/api/cases/{GLOBEX_PM_CASE}/assetmap", json=lab_assetmap(GLOBEX_PM_CASE, customer_slug="globex")).status_code == 200
    return {"carol": carol}


def test_acme_dc01_panel_has_nothing_from_globex(alice, both, world):
    j = alice.get(f"/api/cases/{ACME_PM_CASE}/hosts/host:dc01/intel").json()
    assert j["resolution"]["system"]["id"] == world.refs["dc01_acme"]["id"]
    i = j["intel"]
    text = blob({k: i[k] for k in ("containers", "opnotes", "unlinked", "chainSteps", "relationships")})
    for m in GLOBEX_MARKERS:
        assert m not in text, m
    assert world.refs["globex"]["id"] not in [c["id"] for c in i["containers"]]          # the mistaken containment
    assert i["hidden"]["otherCustomer"] == 1
    assert all(r["id"] in world.refs["acme"]["objects"] for r in i["relationships"])


def test_globex_dc01_panel_has_nothing_from_acme(both, world):
    carol = both["carol"]
    j = carol.get(f"/api/cases/{GLOBEX_PM_CASE}/hosts/host:dc01/intel").json()
    assert j["resolution"]["system"]["id"] == world.refs["dc01_globex"]["id"]
    i = j["intel"]
    text = blob({k: i[k] for k in ("containers", "opnotes", "unlinked", "chainSteps", "relationships")})
    for m in ("ACME", "Acme", "LSASS", "Lateral movement", "Beacon traffic", "185.220.101.4"):
        assert m not in text, m
    assert [n["abstract"] for n in i["opnotes"]] == ["GLOBEX SECRET"]
    assert [n["abstract"] for n in i["unlinked"]] == ["Globex mention"]


def test_other_customer_system_in_case_is_never_matched(both, world):
    """Globex's case contains 'dc01 (acme)' by mistake; Globex's dc01 must still resolve to dc01 (globex) only."""
    carol = both["carol"]
    res = carol.get(f"/api/cases/{GLOBEX_PM_CASE}/hosts/host:dc01/intel").json()["resolution"]
    assert world.refs["dc01_acme"]["id"] not in [c["id"] for c in res["candidates"]]


def test_linking_another_customers_system_is_refused(alice, both, world):
    r = alice.post(f"/api/cases/{ACME_PM_CASE}/hosts/host:ws-005/link", json={"octiId": world.refs["dc01_globex"]["id"]})
    assert r.status_code == 409 and r.json()["code"] == "WRONG_CUSTOMER"


def test_chains_are_per_case(alice, both):
    def names_and_ends(resp):
        chains = resp["chains"]
        ends = {e.get("value") or e.get("name") for c in chains for s in c["steps"] for e in (s["source"], s["target"])}
        return {c["chain"] for c in chains}, ends
    # compare chain names and endpoint values, not substrings of the whole answer (random UUIDs contain "bec")
    a_chains, a_ends = names_and_ends(alice.get(f"/api/cases/{ACME_PM_CASE}/chains").json())
    g_chains, g_ends = names_and_ends(both["carol"].get(f"/api/cases/{GLOBEX_PM_CASE}/chains").json())
    assert "initial-access" in a_chains and "bec" not in a_chains and "203.0.113.9" not in a_ends
    assert "bec" in g_chains and "initial-access" not in g_chains and "185.220.101.4" not in g_ends


def test_cache_is_per_analyst(app, alice, bob, both, world):
    """alice (TLP:RED) loads the case first; bob must not be served her marking-filtered cache."""
    red = world.refs["n_red"]["id"]
    assert red in [n["id"] for n in alice.get(f"/api/cases/{ACME_PM_CASE}/hosts/host:dc01/intel").json()["intel"]["opnotes"]]
    j = bob.get(f"/api/cases/{ACME_PM_CASE}/hosts/host:dc01/intel").json()
    assert red not in blob(j) and "insider" not in blob(j)
    keys = [r[0] for r in app.state.hub.store.db.execute("SELECT key FROM octi_cache")]
    assert any(world.user_by_key("alice")["id"] in k for k in keys) and any(world.user_by_key("bob")["id"] in k for k in keys)


def test_writes_go_to_the_bound_case_only(alice, both, world):
    alice.post(f"/api/cases/{ACME_PM_CASE}/hosts/host:db01/anchor")
    alice.post(f"/api/cases/{ACME_PM_CASE}/notes", json={"content": "acme only", "hosts": ["host:dc01"]})
    g = world.refs["globex"]
    assert not any(world.objs[o].get("name") == "db01 (acme)" for o in g["objects"])
    assert not any((world.objs[o].get("content") or "") == "acme only" for o in g["objects"])


def test_unlinked_mentions_never_cross_cases(alice, both, world):
    i = alice.get(f"/api/cases/{ACME_PM_CASE}/hosts/host:dc01/intel").json()["intel"]
    assert world.refs["g_mention"]["id"] not in [n["id"] for n in i["unlinked"]]
