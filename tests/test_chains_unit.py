"""Step <-> relationship mapping, both ways, and ordering by start_time then seq."""
import pytest

from hub import chains as ch


def rel(id_, labels, start, created="2026-11-27T00:00:00.000Z", frm=None, to=None, desc="ev"):
    return {"id": id_, "relationship_type": "related-to", "objectLabel": [{"id": "l" + v, "value": v} for v in labels],
            "start_time": start, "stop_time": None, "description": desc, "created": created,
            "from": frm or {"id": "s1", "entity_type": "System", "name": "ws-000 (acme)"},
            "to": to or {"id": "s2", "entity_type": "System", "name": "dc01 (acme)"},
            "createdBy": None, "creators": [{"id": "u1", "name": "Alice Analyst"}]}


def node_of(o):
    return {"s1": "host:ws-000", "s2": "host:dc01"}.get(o.get("id"))


def test_labels_round_trip_with_opencti_lowercasing():
    labs = ch.labels_for("Initial Access", "T1021.002", 3)
    assert labs == ["attack-chain", "chain:initial-access", "ttp:t1021.002", "seq:03"]
    # OpenCTI hands them back lower-cased; parsing restores the technique id
    p = ch.parse_labels([v.lower() for v in labs])
    assert p == {"isStep": True, "chain": "initial-access", "technique": "T1021.002", "seq": 3, "other": []}


def test_rel_to_step_and_back():
    r = rel("r1", ["attack-chain", "chain:initial-access", "ttp:t1021.002"], "2026-11-26T03:14:00.000Z")
    s = ch.rel_to_step(r, node_of, lambda i: "u/" + i)
    assert s["chain"] == "initial-access" and s["technique"] == "T1021.002" and s["seq"] is None
    assert s["source"]["nodeId"] == "host:ws-000" and s["target"]["nodeId"] == "host:dc01"
    assert s["createdBy"] == "Alice Analyst" and s["url"] == "u/r1"
    assert ch.labels_for(s["chain"], s["technique"], s["seq"]) == ["attack-chain", "chain:initial-access", "ttp:t1021.002"]


def test_non_steps_are_ignored():
    assert ch.rel_to_step(rel("r", ["cust:acme"], "2026-01-01T00:00:00Z"), node_of) is None
    r = rel("r", ["attack-chain"], "2026-01-01T00:00:00Z")
    r["relationship_type"] = "uses"
    assert ch.rel_to_step(r, node_of) is None


def test_external_endpoint():
    ext = {"id": "x", "entity_type": "IPv4-Addr", "observable_value": "185.220.101.4"}
    s = ch.rel_to_step(rel("r", ["attack-chain", "chain:a"], "2026-01-01T00:00:00Z", frm=ext), node_of)
    assert s["source"]["external"] and s["source"]["nodeId"] == "ext:185.220.101.4"


def test_order_start_then_seq_then_created():
    a = ch.rel_to_step(rel("a", ["attack-chain", "chain:c"], "2026-11-26T03:14:10.000Z", created="2"), node_of)
    b = ch.rel_to_step(rel("b", ["attack-chain", "chain:c", "seq:02"], "2026-11-26T03:14:05.000Z", created="1"), node_of)
    c = ch.rel_to_step(rel("c", ["attack-chain", "chain:c"], "2026-11-26T02:00:00.000Z", created="3"), node_of)
    out = ch.order([a, b, c])
    assert [s["id"] for s in out] == ["c", "a", "b"]   # same minute: no seq (=1) before seq 2
    assert [s["n"] for s in out] == [1, 2, 3]


def test_next_seq_only_on_ties():
    steps = ch.order([ch.rel_to_step(rel("a", ["attack-chain", "chain:c"], "2026-11-26T03:14:00.000Z"), node_of)])
    assert ch.next_seq(steps, "c", "2026-11-26T03:15:00.000Z") is None
    assert ch.next_seq(steps, "c", "2026-11-26T03:14:30.000Z") == 2
    assert ch.next_seq(steps, "other", "2026-11-26T03:14:00.000Z") is None
    assert ch.next_seq(steps, "c", "2026-11-26T03:14:00.000Z", exclude_id="a") is None


@pytest.mark.parametrize("value,kind", [("185.220.101.4", "IPv4-Addr"), ("2001:4860::8888", "IPv6-Addr"), ("evil.example.com", "Domain-Name")])
def test_external_kind(value, kind):
    assert ch.external_kind(value) == kind


@pytest.mark.parametrize("value", ["10.0.0.5", "192.168.1.1", "127.0.0.1", "fe80::1", "not a host!", "dc01"])
def test_external_refuses_internal_or_junk(value):
    with pytest.raises(ch.StepError):
        ch.external_kind(value)


def test_bad_inputs():
    with pytest.raises(ch.StepError):
        ch.labels_for("x", "T99", None)
    with pytest.raises(ch.StepError):
        ch.chain_slug("   ")
    with pytest.raises(ch.StepError):
        ch.parse_time("yesterday")
    assert ch.parse_time("2026-11-26T03:14") == "2026-11-26T03:14:00.000Z"
    assert ch.parse_time("2026-11-26T05:14:00+02:00") == "2026-11-26T03:14:00.000Z"
    with pytest.raises(ch.StepError):
        ch.validate_external_position([], "c", True, True)


def test_markdown_table_escapes_pipes():
    s = ch.rel_to_step(rel("a", ["attack-chain", "chain:c", "ttp:t1021.002"], "2026-11-26T03:14:00.000Z", desc="a | b\nc"), node_of)
    g = ch.group([s])[0]
    md = ch.markdown_table(g, {"a": "Visible"})
    assert "a \\| b c" in md and "| 1 | 2026-11-26 03:14 | ws-000 (acme) | dc01 (acme) | T1021.002 | Visible |" in md
