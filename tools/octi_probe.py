"""Milestone 0 probe: run every query the hub uses against a real OpenCTI TEST case and report what works.

    uv run python tools/octi_probe.py --url https://octi-test.lab --token $TOKEN --case <case id or URL> \
        [--host dc01] [--write-test] [--save tests/fixtures/probe]

It uses the hub's own client and query strings (hub/octi.py), so a pass here means the hub's reads work on
your version. It prints the OpenCTI version, your account's rights, the case's cust: label, and for one host:
containers, notes, relationships, sightings, indicators and which convention labels already exist.
--write-test also confirms the conventions on that instance (do not use on production):
  * a System can be created, contained in the case and joined by related-to to a Hostname / IP observable;
  * two Systems can be joined by related-to (the chain-step shape) and the labels stick;
  * a note can reference the case and a System.
--save writes each raw response as JSON, to compare with tests/mock_octi.py.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hub.octi import IR_STATUSES, OctiClient, OctiError, case_id_from, label_values, norm_label  # noqa: E402

CONVENTION_LABELS = ["attack-chain", "model-assisted", *[f"ir:{x}" for x in IR_STATUSES]]


def show(ok: bool, what: str, detail: str = "") -> None:
    print(f"[{'ok' if ok else '!!'}] {what}{(': ' + detail) if detail else ''}", flush=True)


async def main(a) -> int:
    oc = OctiClient(a.url, verify=not a.insecure)
    save = Path(a.save) if a.save else None
    if save:
        save.mkdir(parents=True, exist_ok=True)

    def dump(name, obj):
        if save:
            (save / f"{name}.json").write_text(json.dumps(obj, indent=1, default=str))

    tok = a.token
    bad = 0
    try:
        me = await oc.me(tok)
        caps = sorted(c["name"] for c in me.get("capabilities") or [])
        dump("me", me)
        show(True, "Logged in as", f"{me.get('name')} ({', '.join(caps)})")
        try:
            show(True, "OpenCTI version", (await oc.about(tok)).get("version", "?"))
        except OctiError as e:
            show(False, "OpenCTI version", e.message)
        cid = case_id_from(a.case)
        case = await oc.case(tok, cid)
        dump("case", case)
        if not case:
            show(False, "Case", f"{cid} not found / not visible as an Incident Response case")
            return 1
        custs = [v for v in label_values(case) if v.startswith("cust:")]
        show(len(custs) == 1, "Case", f"{case['name']} · labels {label_values(case)}")
        objs = await oc.case_objects(tok, cid)
        dump("case_objects", objs)
        by = {}
        for o in objs:
            by[o.get("entity_type")] = by.get(o.get("entity_type"), 0) + 1
        show(True, "Case objects (paged)", json.dumps(by))
        systems = [o for o in objs if o.get("entity_type") == "System"]
        cust = custs[0][5:] if custs else ""
        host = None
        if a.host:
            want = f"{a.host} ({cust})".lower()
            host = next((s for s in systems if (s.get("name") or "").lower() == want), None)
        host = host or (systems[0] if systems else None)
        rels = await oc.rels_touching(tok, [s["id"] for s in systems], ["related-to"])
        dump("rels_touching", rels)
        show(True, "fromOrToId relationship filter", f"{len(rels)} related-to relationships touch the case's Systems")
        if host:
            print(f"--- host: {host.get('name')}")
            cont = await oc.containers_with(tok, host["id"])
            dump("containers_with", cont.nodes)
            show(True, "Container objects filter", f"{len(cont.nodes)} containers hold it: "
                 + ", ".join(sorted({c.get('entity_type') for c in cont.nodes})))
            notes = await oc.notes(tok, objects=[cid], search=(a.host or host.get("name", "").split(" (")[0]), first=20)
            dump("notes_search", notes.nodes)
            show(True, "Notes in case by full-text search", f"{len(notes.nodes)} hits")
            obs = [x for r in rels for x in (r.get("from"), r.get("to"))
                   if x and x.get("entity_type") in ("Hostname", "IPv4-Addr", "IPv6-Addr")
                   and host["id"] in ((r.get("from") or {}).get("id"), (r.get("to") or {}).get("id"))]
            for o in obs[:3]:
                sg = await oc.sightings(tok, o["id"])
                bo = await oc.based_on(tok, [o["id"]])
                dump(f"sightings_{o['observable_value']}", sg)
                dump(f"based_on_{o['observable_value']}", bo)
                show(True, f"Sightings / indicators of {o['observable_value']}", f"{len(sg)} / {len(bo)}")
        have = await oc.labels_by_value(tok, CONVENTION_LABELS + custs)
        missing = [x for x in CONVENTION_LABELS if x not in have]
        show(not missing, "Convention labels", "all exist" if not missing else f"missing: {', '.join(missing)} (run parry labels)")
        ap = await oc.attack_pattern(tok, "T1021.002")
        show(bool(ap), "ATT&CK dataset", "T1021.002 found" if ap else "T1021.002 not found: import MITRE ATT&CK so steps can add attack patterns")
        if a.write_test:
            print("--- write test (creates objects in the case; do not use on production)")
            labs = await oc.ensure_labels(tok, ["attack-chain", "chain:parry-probe", "ttp:t1021.002"])
            s1 = await oc.system_add(tok, f"parry-probe-a ({cust or 'probe'})", "host:parry-probe-a · probe")
            s2 = await oc.system_add(tok, f"parry-probe-b ({cust or 'probe'})", "host:parry-probe-b · probe")
            h = await oc.observable_add(tok, "Hostname", "parry-probe-a.invalid")
            ip = await oc.observable_add(tok, "IPv4-Addr", "192.0.2.77")
            r1 = await oc.rel_add(tok, s1["id"], h["id"])
            r2 = await oc.rel_add(tok, s1["id"], ip["id"])
            step = await oc.rel_add(tok, s1["id"], s2["id"], description="probe step", start_time="2026-01-01T00:00:00.000Z",
                                    label_ids=list(labs.values()))
            await oc.container_add(tok, cid, [s1["id"], s2["id"], h["id"], ip["id"], r1["id"], r2["id"], step["id"]])
            ok_labels = {norm_label(x) for x in label_values(step)} >= {"attack-chain", "chain:parry-probe", "ttp:t1021.002"}
            show(bool(step.get("id")), "System -> System related-to (chain step shape)")
            show(ok_labels, "Labels stick on the step", str(label_values(step)))
            n = await oc.note_add(tok, "probe note mentioning parry-probe-a", [cid, s1["id"]], abstract="parry probe")
            show(bool(n.get("id")), "Note referencing case + System")
            objs2 = {o["id"] for o in await oc.case_objects(tok, cid)}
            show({s1["id"], step["id"]} <= objs2, "Objects are contained in the case")
            bad += 0 if ok_labels else 1
    except OctiError as e:
        show(False, "OpenCTI", f"{type(e).__name__}: {e.message}")
        bad += 1
    finally:
        await oc.close()
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--case", required=True, help="Incident Response case id or URL")
    ap.add_argument("--host", help="host short name to inspect, e.g. dc01")
    ap.add_argument("--write-test", action="store_true", help="create probe objects to confirm the conventions (test instance only)")
    ap.add_argument("--save", help="folder for raw JSON responses")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    raise SystemExit(asyncio.run(main(ap.parse_args())))
