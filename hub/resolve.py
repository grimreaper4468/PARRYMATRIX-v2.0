"""Map a map node (host:dc01, ip:10.10.3.20) to its OpenCTI System anchor in the bound case.

Order (see CONVENTIONS.md):
  1. a confirmed alias for this node -> done
  2. the bound case's contained Systems, Hostnames and IPs (paged, cached 60 s per analyst)
  3. rank candidates; 4. exactly one strong System -> use it and write the alias (method=auto)
  5. medium / weak only -> "Possible matches", nothing assumed; 6. nothing -> offer "Create System in case"

Never auto-matched: anything outside the bound case. A System whose name carries another customer's suffix
("dc01 (globex)") is never a candidate, even if someone added it to this case by mistake.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass, field

from .octi import OctiClient, label_values

STRENGTH = {"strong": 3, "medium": 2, "weak": 1}
OBS_TYPES = ("Hostname", "IPv4-Addr", "IPv6-Addr")
CASE_TTL = 60.0
SUFFIX_RE = re.compile(r"\(([a-z0-9][a-z0-9._-]*)\)\s*$", re.I)


def is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


@dataclass
class NodeTerms:
    node_id: str
    kind: str
    key: str
    label: str
    shorts: set[str] = field(default_factory=set)
    fqdns: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)

    @property
    def names(self) -> set[str]:
        return self.shorts | self.fqdns

    def search_terms(self) -> list[str]:
        return sorted(self.shorts | self.fqdns | self.ips, key=lambda t: (-len(t), t))


def node_terms(node: dict) -> NodeTerms:
    nid = node.get("id") or ""
    kind = node.get("type") or nid.split(":", 1)[0]
    key = nid.split(":", 1)[1] if ":" in nid else nid
    t = NodeTerms(nid, kind, key.lower(), str(node.get("label") or key))
    names = list(node.get("names") or [])
    if kind == "host":
        names += [node.get("label") or "", key]
    for n in names:
        n = str(n or "").strip().rstrip(".").lower()
        if not n or is_ip(n):
            if n:
                t.ips.add(n)
            continue
        if "." in n:
            t.fqdns.add(n)
            t.shorts.add(n.split(".")[0])
        else:
            t.shorts.add(n)
    for ip in list(node.get("ips") or []) + ([node["ip"]] if node.get("ip") else []):
        t.ips.add(str(ip).lower())
    return t


def anchor_name(terms: NodeTerms, customer: str) -> str:
    return f"{terms.key} ({customer})"


@dataclass
class CaseData:
    case_id: str
    systems: dict[str, dict]
    observables: dict[str, dict]
    rels: list[dict]
    attack_patterns: dict[str, dict]
    object_ids: set[str]
    links: dict[str, list[dict]]          # System id -> its related-to observables (Hostname / IPs)
    linked_obs: set[str]

    @classmethod
    def from_json(cls, j: dict) -> "CaseData":
        return cls(j["case_id"], j["systems"], j["observables"], j["rels"], j["attack_patterns"], set(j["object_ids"]),
                   j["links"], set(j["linked_obs"]))

    def to_json(self) -> dict:
        return {"case_id": self.case_id, "systems": self.systems, "observables": self.observables, "rels": self.rels,
                "attack_patterns": self.attack_patterns, "object_ids": sorted(self.object_ids), "links": self.links,
                "linked_obs": sorted(self.linked_obs)}


def cache_key(pm_case_id: str, octi_case_id: str, user_id: str, what: str = "case") -> str:
    # pm case first so purge-case and write invalidation can drop by prefix; the user id keeps one analyst's
    # marking-filtered view from ever being served to another
    return f"{pm_case_id}|{octi_case_id}|{user_id}|{what}"


async def load_case(octi: OctiClient, store, token: str, user_id: str, pm_case_id: str, octi_case_id: str,
                    fresh: bool = False) -> CaseData:
    key = cache_key(pm_case_id, octi_case_id, user_id)
    if not fresh:
        hit = store.cache_get(key)
        if hit:
            return CaseData.from_json(hit)
    objs = await octi.case_objects(token, octi_case_id)
    systems, observables, rels, aps = {}, {}, [], {}
    for o in objs:
        et = o.get("entity_type") or ""
        if et == "System":
            systems[o["id"]] = o
        elif et in OBS_TYPES or et == "Domain-Name":
            observables[o["id"]] = o
        elif et == "stix-core-relationship":
            rels.append(o)
        elif et == "Attack-Pattern":
            aps[o["id"]] = o
    links: dict[str, list[dict]] = {}
    linked: set[str] = set()
    if systems:
        for r in await octi.rels_touching(token, list(systems), ["related-to"]):
            if "attack-chain" in label_values(r):
                continue  # chain steps are not identity links
            f, t = r.get("from") or {}, r.get("to") or {}
            for s, o in ((f, t), (t, f)):
                if s.get("id") in systems and o.get("entity_type") in OBS_TYPES:
                    links.setdefault(s["id"], [])
                    if all(x["id"] != o["id"] for x in links[s["id"]]):
                        links[s["id"]].append({"id": o["id"], "entity_type": o["entity_type"],
                                               "observable_value": o.get("observable_value")})
                    linked.add(o["id"])
    cd = CaseData(octi_case_id, systems, observables, rels, aps, {o["id"] for o in objs if o.get("id")}, links, linked)
    store.cache_set(key, cd.to_json(), CASE_TTL)
    return cd


def other_customer(name: str, customer: str) -> str | None:
    m = SUFFIX_RE.search(name or "")
    if m and m.group(1).lower() != customer.lower():
        return m.group(1).lower()
    return None


def token_in(text: str, token: str) -> bool:
    return re.search(r"(?<![\w:.-])" + re.escape(token) + r"(?![\w-]|\.\d)", text or "", re.I) is not None


def rank_system(s: dict, terms: NodeTerms, customer: str, links: list[dict]) -> list[tuple[str, str]]:
    reasons: list[tuple[str, str]] = []
    if token_in(s.get("description") or "", terms.node_id):
        reasons.append(("strong", f"Description holds {terms.node_id}"))
    names = {(s.get("name") or "").strip().lower()} | {a.strip().lower() for a in s.get("x_opencti_aliases") or []}
    for k in sorted({terms.key} | (terms.shorts if terms.kind == "host" else set())):
        if f"{k} ({customer})".lower() in names:
            reasons.append(("strong", f"Named {k} ({customer})"))
            break
    for o in links:
        v = (o.get("observable_value") or "").strip().lower().rstrip(".")
        if o.get("entity_type") == "Hostname":
            if v in terms.fqdns:
                reasons.append(("strong" if terms.kind == "host" else "medium", f"Related to Hostname {v}"))
            elif "." not in v and v in terms.shorts:
                reasons.append(("medium", f"Related to short Hostname {v} (inside this case)"))
        elif v in terms.ips:
            reasons.append(("weak", f"Related to IP {v} (DHCP, VPN pools and bridges can reuse it)"))
    return reasons


def best(reasons: list[tuple[str, str]]) -> str | None:
    return max((r[0] for r in reasons), key=lambda x: STRENGTH[x], default=None)


async def resolve(octi: OctiClient, store, sess, pm_case_id: str, binding: dict, node: dict, case: CaseData,
                  write_alias: bool = True) -> dict:
    customer = binding["customer"]
    terms = node_terms(node)
    out: dict = {"status": "none", "method": None, "system": None, "candidates": [], "observables": []}

    def sys_view(s: dict) -> dict:
        return {"id": s["id"], "name": s.get("name"), "description": s.get("description"), "labels": label_values(s),
                "inCase": s["id"] in case.systems, "url": octi.link(s["id"])}

    # 1. confirmed alias
    al = store.get_alias(pm_case_id, terms.node_id)
    if al:
        s = case.systems.get(al["octi_id"])
        if s is None:
            s = await octi.get_object(sess.token, al["octi_id"])
            if s is not None and s.get("entity_type") != "System":
                s = None
        if s is not None:
            out.update(status="linked", method=al["method"], system=sys_view(s))
            out["observables"] = case.links.get(s["id"], [])
            return out
        store.delete_alias(pm_case_id, terms.node_id)   # the System is gone (or now hidden from this analyst)

    # 2-3. rank Systems in the bound case
    cands = []
    for s in case.systems.values():
        if other_customer(s.get("name") or "", customer):
            continue
        reasons = rank_system(s, terms, customer, case.links.get(s["id"], []))
        b = best(reasons)
        if b:
            cands.append({**sys_view(s), "kind": "system", "entityType": "System", "strength": b,
                          "reasons": [r[1] for r in reasons]})
    # observables in the case that no System claims yet
    for o in case.observables.values():
        if o["id"] in case.linked_obs:
            continue
        v = (o.get("observable_value") or "").strip().lower().rstrip(".")
        why = None
        if o.get("entity_type") == "Hostname" and (v in terms.fqdns or v in terms.shorts):
            why = ("medium", f"Hostname {v} in this case, not anchored to a System yet")
        elif o.get("entity_type") in ("IPv4-Addr", "IPv6-Addr") and v in terms.ips:
            why = ("weak", f"IP {v} in this case, not anchored to a System yet")
        if why:
            cands.append({"id": o["id"], "name": o.get("observable_value"), "kind": "observable", "entityType": o["entity_type"],
                          "strength": why[0], "reasons": [why[1]], "inCase": True, "url": octi.link(o["id"])})
    cands.sort(key=lambda c: (-STRENGTH[c["strength"]], c["kind"] != "system", c.get("name") or ""))
    strong = [c for c in cands if c["kind"] == "system" and c["strength"] == "strong"]

    if len(strong) == 1:
        s = case.systems[strong[0]["id"]]
        if write_alias:
            store.set_alias(pm_case_id, terms.node_id, s["id"], "auto", sess.name)
        out.update(status="linked", method="auto", system=sys_view(s), candidates=[c for c in cands if c["id"] != s["id"]])
        out["observables"] = case.links.get(s["id"], [])
        return out

    # same customer, conventional name, but not in this case yet: suggest, never assume
    if not strong:
        names = [anchor_name(terms, customer)]
        try:
            found = await octi.systems_named(sess.token, names)
        except Exception:
            found = []
        for s in found:
            if s["id"] in case.systems or (s.get("name") or "").lower() not in {n.lower() for n in names}:
                continue
            cands.append({**sys_view(s), "kind": "system", "entityType": "System", "strength": "medium", "inCase": False,
                          "reasons": [f"Named {s.get('name')} but not in this case yet (linking adds it)"]})
    out["candidates"] = cands
    out["status"] = "possible" if cands else "none"
    if len(strong) > 1:
        out["ambiguous"] = True
    out["anchorName"] = anchor_name(terms, customer)
    return out


async def node_index(store, pm_case_id: str, customer: str, case: CaseData, snapshot_nodes: list[dict] | None):
    """A function System -> node id, for drawing chain steps that were saved in OpenCTI onto the map."""
    by_octi = {a["octi_id"]: a["node_id"] for a in store.aliases(pm_case_id)}
    nodes = {n["id"]: n for n in (snapshot_nodes or []) if n.get("id")}
    by_name: dict[str, str] = {}
    for nid, n in nodes.items():
        if n.get("type") in ("host", "ip"):
            t = node_terms(n)
            by_name[anchor_name(t, customer).lower()] = nid
    tok_re = re.compile(r"(?<![\w:.-])((?:host|ip):[^\s,;()]+)", re.I)

    def node_of(obj: dict) -> str | None:
        if not obj or obj.get("entity_type") != "System":
            return None
        if obj["id"] in by_octi:
            return by_octi[obj["id"]]
        name = (obj.get("name") or "").strip().lower()
        if name in by_name:
            return by_name[name]
        if other_customer(name, customer):
            return None
        for m in tok_re.finditer(obj.get("description") or ""):
            cand = m.group(1).rstrip(".").lower()
            if cand in nodes:
                return cand
        return None
    return node_of


async def gather_safely(*aws):
    return await asyncio.gather(*aws, return_exceptions=True)
