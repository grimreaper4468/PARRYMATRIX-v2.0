"""Everything OpenCTI holds on one resolved host, scoped to the bound customer and case.

| Section             | Source                                                             | Scope                              |
|---------------------|--------------------------------------------------------------------|------------------------------------|
| Cases and reports   | containers whose objects include the System                       | shown if it is the bound case or carries cust:<slug>; other customers' and unlabelled ones are hidden and counted |
| Opnotes             | notes whose objects include the System, newest first               | same, plus notes that reference the bound case |
| Unlinked mentions   | full-text search of the bound case's notes for each name and IP    | bound case only; word-boundary checked |
| Chain steps         | attack-chain relationships from or to the System                   | bound case                         |
| Other relationships | the rest of the relationships of the System and its observables    | bound case                         |
| Sightings           | sightings of the System's observables                              | shown with source, marked shared   |
| Indicators          | indicators based on the System's observables                       | shown                              |
"""
from __future__ import annotations

import asyncio
import re

from . import chains as ch
from .octi import OctiClient, OctiError, author, label_values
from .resolve import CaseData, NodeTerms

SNIPPET = 70


def mention_re(term: str) -> re.Pattern:
    if re.fullmatch(r"[0-9a-f.:]+", term, re.I) and any(c.isdigit() for c in term):
        return re.compile(r"(?<![\w.:])" + re.escape(term) + r"(?![\w]|\.\d)", re.I)
    return re.compile(r"(?<![\w.-])" + re.escape(term) + r"(?![\w-])", re.I)


def snippet(text: str, m: re.Match) -> str:
    a, b = max(0, m.start() - SNIPPET), min(len(text), m.end() + SNIPPET)
    return ("…" if a else "") + text[a:b].replace("\n", " ") + ("…" if b < len(text) else "")


def in_scope(c: dict, customer: str, case_id: str) -> str:
    """'show' | 'other-customer' | 'unlabelled' for a container."""
    if c.get("id") == case_id:
        return "show"
    labs = label_values(c)
    custs = [x for x in labs if x.startswith("cust:")]
    if f"cust:{customer}" in custs:
        return "show"
    if custs:
        return "other-customer"
    if c.get("entity_type") == "Note":
        refs = {(e.get("node") or {}).get("id") for e in ((c.get("objects") or {}).get("edges") or [])}
        if case_id in refs:
            return "show"
    return "unlabelled"


def note_view(octi: OctiClient, n: dict) -> dict:
    labs = label_values(n)
    return {"id": n["id"], "abstract": n.get("attribute_abstract") or "", "content": n.get("content") or "",
            "noteTypes": n.get("note_types") or [], "author": author(n), "created": n.get("created"),
            "labels": labs, "modelAssisted": "model-assisted" in labs, "url": octi.link(n["id"])}


def other_side(r: dict, ids: set[str]) -> tuple[dict, str]:
    f, t = r.get("from") or {}, r.get("to") or {}
    return (t, "out") if f.get("id") in ids else (f, "in")


async def host_intel(octi: OctiClient, sess, binding: dict, case: CaseData, res: dict, terms: NodeTerms,
                     node_of) -> dict:
    customer, case_id = binding["customer"], binding["octi_case_id"]
    sysid = res["system"]["id"]
    own_obs = res.get("observables") or []
    obs_ids = [o["id"] for o in own_obs]
    ids = {sysid, *obs_ids}
    tok = sess.token

    async def containers():
        return await octi.containers_with(tok, sysid)

    async def rels():
        return await octi.rels_touching(tok, [sysid, *obs_ids])

    async def mentions():
        found: dict[str, dict] = {}
        terms_ = terms.search_terms()
        results = await asyncio.gather(*[octi.notes(tok, objects=[case_id], search=t, first=50, max_items=200) for t in terms_],
                                       return_exceptions=True)
        for t, r in zip(terms_, results):
            if isinstance(r, Exception):
                if isinstance(r, OctiError) and r.status == 503:
                    raise r
                continue
            for n in r.nodes:
                found.setdefault(n["id"], n).setdefault("_terms", set()).add(t)
        return found

    async def sightings():
        out = []
        rs = await asyncio.gather(*[octi.sightings(tok, o["id"]) for o in own_obs], return_exceptions=True)
        for o, r in zip(own_obs, rs):
            if isinstance(r, Exception):
                continue
            for s in r:
                out.append({"id": s["id"], "observable": o.get("observable_value"), "observableType": o.get("entity_type"),
                            "where": ((s.get("to") or {}).get("name")) or "", "firstSeen": s.get("first_seen"),
                            "lastSeen": s.get("last_seen"), "count": s.get("attribute_count"),
                            "negative": s.get("x_opencti_negative"), "source": author(s), "shared": True,
                            "url": octi.link(s["id"])})
        return out

    async def indicators():
        out = []
        for r in await octi.based_on(tok, obs_ids):
            i = r.get("from") or {}
            if not i.get("id"):
                continue
            out.append({"id": i["id"], "name": i.get("name"), "pattern": i.get("pattern"), "score": i.get("x_opencti_score"),
                        "validUntil": i.get("valid_until"), "revoked": i.get("revoked"),
                        "observable": (r.get("to") or {}).get("observable_value"), "url": octi.link(i["id"])})
        return out

    cont, rel_list, ment, sights, inds = await asyncio.gather(containers(), rels(), mentions(), sightings(), indicators())

    # ---- containers and opnotes, scoped
    hidden = {"otherCustomer": 0, "unlabelled": 0}
    boxes, notes = [], []
    linked_note_ids = set()
    for c in cont.nodes:
        scope = in_scope(c, customer, case_id)
        if scope != "show":
            hidden["otherCustomer" if scope == "other-customer" else "unlabelled"] += 1
            continue
        if c.get("entity_type") == "Note":
            notes.append(note_view(octi, c))
            linked_note_ids.add(c["id"])
        else:
            boxes.append({"id": c["id"], "type": c.get("entity_type"), "name": c.get("name"), "created": c.get("created"),
                          "author": author(c), "labels": label_values(c), "isBoundCase": c["id"] == case_id,
                          "url": octi.link(c["id"])})
    notes.sort(key=lambda n: n.get("created") or "", reverse=True)

    # ---- unlinked mentions: in the bound case, not attached to this System, the term really is in the text
    unlinked = []
    for nid, n in ment.items():
        refs = {(e.get("node") or {}).get("id") for e in ((n.get("objects") or {}).get("edges") or [])}
        if nid in linked_note_ids or sysid in refs or case_id not in refs:
            continue
        if any(x.startswith("cust:") and x != f"cust:{customer}" for x in label_values(n)):
            continue
        text = (n.get("attribute_abstract") or "") + "\n" + (n.get("content") or "")
        hits, snip = [], ""
        for t in sorted(n.get("_terms") or [], key=len, reverse=True):
            m = mention_re(t).search(text)
            if m:
                hits.append(t)
                snip = snip or snippet(text, m)
        if hits:
            unlinked.append({**note_view(octi, n), "matched": sorted(hits), "snippet": snip})
    unlinked.sort(key=lambda n: n.get("created") or "", reverse=True)

    # ---- chain steps (from the case's own relationships) and other relationships, bound case only
    steps = []
    for r in case.rels:
        if (r.get("from") or {}).get("id") == sysid or (r.get("to") or {}).get("id") == sysid:
            st = ch.rel_to_step(r, node_of, octi.link)
            if st:
                steps.append(st)
    step_ids = {s["id"] for s in steps}
    others = []
    for r in rel_list:
        if r["id"] in step_ids or r["id"] not in case.object_ids:
            continue
        if "attack-chain" in label_values(r):
            continue
        o, direction = other_side(r, ids)
        others.append({"id": r["id"], "type": r.get("relationship_type"), "direction": direction,
                       "via": "system" if sysid in ((r.get("from") or {}).get("id"), (r.get("to") or {}).get("id")) else "observable",
                       "other": {"id": o.get("id"), "type": o.get("entity_type"),
                                 "name": o.get("name") or o.get("observable_value") or o.get("x_mitre_id") or o.get("id")},
                       "startTime": r.get("start_time"), "description": r.get("description") or "",
                       "author": author(r), "url": octi.link(r["id"])})

    labs = res["system"].get("labels") or []
    ir = next((x[3:] for x in labs if x.startswith("ir:")), None)
    return {
        "containers": boxes, "opnotes": notes, "unlinked": unlinked, "chainSteps": ch.order(steps),
        "relationships": others, "sightings": sights, "indicators": inds, "irStatus": ir, "hidden": hidden,
        "counts": {"containers": len(boxes), "opnotes": len(notes), "unlinked": len(unlinked), "chainSteps": len(steps),
                   "relationships": len(others), "sightings": len(sights), "indicators": len(inds),
                   "containersTotal": cont.total},
    }
