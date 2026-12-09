"""In-memory OpenCTI for tests: the hub's GraphQL runs against the REAL OpenCTI schema (vendored in
tests/octi_schema/, 6.9.29 and 7.x) with graphql-core, so an invalid query fails here exactly as it would on
the platform. Resolvers implement the behaviour the hub relies on:

  * per-user tokens, capabilities (KNUPDATE, KNDELETE, SETTINGS_SETLABELS) and marking-based visibility;
  * deterministic ids: Systems by lower-cased name, observables by type + lower-cased value, labels by
    lower-cased value, core relationships by (type, from, to, start, stop) - so creates upsert;
  * objectLabel values resolve to existing labels only; unknown values are silently dropped (as OpenCTI does);
  * filters: objects, name, value, x_mitre_id, entity_type, objectLabel (anything else is an error);
  * search: every term must appear (case-insensitive) in name / description / content / abstract / value;
  * creators and an object history record who did what (the "as the analyst" checks).

Run standalone for manual work or the browser tests:
    python tests/mock_octi.py --port 4000 [--version 6.9.29]
"""
from __future__ import annotations

import argparse
import gzip
import itertools
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from graphql import GraphQLError, GraphQLObjectType, build_schema, graphql
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

HERE = Path(__file__).parent
DEFAULT_VERSION = "7.261127.0"
NS = uuid.UUID("b5a2c1d4-1b8f-4d6e-9c3a-7f0e2d4b6a81")

TYPENAME = {
    "System": "System", "Case-Incident": "CaseIncident", "Note": "Note", "Report": "Report", "Grouping": "Grouping",
    "Hostname": "Hostname", "IPv4-Addr": "IPv4Addr", "IPv6-Addr": "IPv6Addr", "Domain-Name": "DomainName",
    "Attack-Pattern": "AttackPattern", "Label": "Label", "Indicator": "Indicator", "Organization": "Organization",
    "stix-core-relationship": "StixCoreRelationship", "stix-sighting-relationship": "StixSightingRelationship",
}
CONTAINERS = {"Case-Incident", "Note", "Report", "Grouping"}
OBSERVABLES = {"Hostname", "IPv4-Addr", "IPv6-Addr", "Domain-Name"}
ABSTRACT = {
    "Stix-Cyber-Observable": OBSERVABLES,
    "stix-core-relationship": {"stix-core-relationship"},
    "Stix-Domain-Object": {"System", "Case-Incident", "Note", "Report", "Grouping", "Attack-Pattern", "Indicator", "Organization"},
    "Container": CONTAINERS,
}
ABSTRACT["Stix-Core-Object"] = ABSTRACT["Stix-Domain-Object"] | OBSERVABLES
ALLOWED_RELS = {"related-to": None, "based-on": ({"Indicator"}, OBSERVABLES)}
SEARCH_FIELDS = ("name", "description", "content", "attribute_abstract", "value", "x_mitre_id", "pattern")


def load_schema(version: str = DEFAULT_VERSION):
    return build_schema(gzip.open(HERE / "octi_schema" / f"opencti-{version}.graphql.gz", "rt", encoding="utf-8").read())


class World:
    """The data and users behind the mock."""

    def __init__(self, version: str = DEFAULT_VERSION):
        self.version = version
        self.objs: dict[str, dict] = {}
        self.std: dict[str, str] = {}
        self.users: dict[str, dict] = {}       # token -> user
        self.history: list[dict] = []
        self.calls: list[tuple[str, str]] = []  # (user name, operation name)
        self.down = False
        self._t = itertools.count()
        self.t0 = datetime(2026, 11, 20, tzinfo=timezone.utc)

    # ------------------------------------------------------------------ basics
    def now(self) -> str:
        return (self.t0 + timedelta(seconds=next(self._t))).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def add_user(self, key: str, token: str, name: str, caps: list[str], markings: list[str]) -> dict:
        u = {"id": str(uuid.uuid5(NS, "user|" + key)), "key": key, "name": name, "user_email": f"{key}@example.test",
             "token": token, "caps": list(caps), "markings": set(markings), "entity_type": "User"}
        self.users[token] = u
        return u

    def user_by_key(self, key: str | None) -> dict | None:
        return next((u for u in self.users.values() if u["key"] == key), None)

    def can(self, user: dict, cap: str) -> bool:
        caps = set(user["caps"])
        return "BYPASS" in caps or cap in caps or any(c.startswith(cap + "_") for c in caps)

    def visible(self, user: dict | None, o: dict | None) -> bool:
        if o is None or o.get("_deleted"):
            return False
        if user is None:
            return True
        return all(m in user["markings"] for m in o.get("markings") or [])

    def get(self, user: dict | None, oid: str | None) -> dict | None:
        o = self.objs.get(oid or "") or (self.objs.get(self.std.get(oid or "", "")) if oid else None)
        return o if self.visible(user, o) else None

    def _create(self, entity_type: str, std_key: str | None, by: dict | None, markings=(), **fields) -> tuple[dict, bool]:
        std = f"{entity_type.lower()}--{uuid.uuid5(NS, entity_type + '|' + std_key) if std_key is not None else uuid.uuid4()}"
        if std in self.std and not self.objs[self.std[std]].get("_deleted"):
            o = self.objs[self.std[std]]
            self.log(by, "upsert", o)
            return o, False
        ts = self.now()
        o = {"id": str(uuid.uuid4()), "standard_id": std, "entity_type": entity_type, "__typename": TYPENAME[entity_type],
             "created": ts, "modified": ts, "updated_at": ts, "created_at": ts, "labels": [], "markings": list(markings),
             "creators": [by["id"]] if by else [], "createdBy": None, "objects": [], **fields}
        self.objs[o["id"]] = o
        self.std[std] = o["id"]
        self.log(by, "create", o)
        return o, True

    def log(self, user: dict | None, action: str, o: dict, **detail) -> None:
        self.history.append({"ts": self.now(), "user": user["name"] if user else "seed", "user_id": user["id"] if user else None,
                             "action": action, "id": o["id"], "type": o["entity_type"], **detail})

    def history_of(self, oid: str) -> list[dict]:
        return [h for h in self.history if h["id"] == oid]

    # ------------------------------------------------------------------ creation (also used by the seed builder)
    def label(self, value: str, by: dict | None = None, color: str = "#8a949c") -> dict:
        v = value.strip().lower()
        o, _ = self._create("Label", v, by, value=v, color=color)
        return o

    def resolve_labels(self, refs) -> list[str]:
        out = []
        for r in refs or []:
            o = self.objs.get(r)
            if o and o["entity_type"] == "Label":
                out.append(o["id"])
                continue
            sid = self.std.get(f"label--{uuid.uuid5(NS, 'Label|' + str(r).strip().lower())}")
            if sid:
                out.append(sid)          # unknown values are dropped silently, like OpenCTI
        return list(dict.fromkeys(out))

    def system(self, name: str, description: str = "", by=None, labels=(), markings=()) -> dict:
        o, created = self._create("System", name.strip().lower() + "|system", by, markings, name=name, description=description,
                                  x_opencti_aliases=[], identity_class="system")
        o["labels"] = list(dict.fromkeys(o["labels"] + self.resolve_labels(labels)))
        return o

    def observable(self, kind: str, value: str, by=None) -> dict:
        o, _ = self._create(kind, kind + "|" + value.strip().lower(), by, value=value, observable_value=value)
        return o

    def relationship(self, src: dict, dst: dict, rtype: str = "related-to", by=None, labels=(), description=None,
                     start=None, stop=None, markings=()) -> dict:
        key = "|".join([rtype, src["id"], dst["id"], start or "", stop or ""])
        o, _ = self._create("stix-core-relationship", key, by, markings, relationship_type=rtype, fromId=src["id"],
                            toId=dst["id"], description=description, start_time=start, stop_time=stop)
        o["labels"] = list(dict.fromkeys(o["labels"] + self.resolve_labels(labels)))
        return o

    def container(self, kind: str, name: str | None, by=None, labels=(), markings=(), objects=(), **fields) -> dict:
        key = None if kind == "Note" else kind + "|" + (name or "").lower()
        o, _ = self._create(kind, key, by, markings, name=name, **fields)
        o["labels"] = list(dict.fromkeys(o["labels"] + self.resolve_labels(labels)))
        o["objects"] = list(dict.fromkeys(o["objects"] + [x for x in objects if x in self.objs]))
        return o

    def identity(self, name: str) -> dict:
        o, _ = self._create("Organization", name.lower() + "|organization", None, name=name)
        return o


# ---------------------------------------------------------------------------------------------- seed builder
class MockBuilder:
    """tests/octi_seed.py builder that writes into a World."""

    def __init__(self, w: World):
        self.w = w

    def u(self, key):
        return self.w.user_by_key(key)

    def label(self, value):
        return self.w.label(value)

    def case(self, name, labels=(), by=None):
        return self.w.container("Case-Incident", name, self.u(by), labels=labels, description="", response_types=[])

    def system(self, name, description="", by=None, labels=()):
        return self.w.system(name, description, self.u(by), labels)

    def observable(self, kind, value, by=None):
        return self.w.observable(kind, value, self.u(by))

    def rel(self, src, dst, rtype="related-to", labels=(), description=None, start=None, stop=None, by=None):
        return self.w.relationship(src, dst, rtype, self.u(by), labels, description, start, stop)

    def note(self, abstract, content, objects, labels=(), by=None, markings=()):
        return self.w.container("Note", None, self.u(by), labels, markings, [o["id"] for o in objects],
                                attribute_abstract=abstract, content=content, note_types=["analysis"])

    def report(self, name, objects, labels=(), by=None):
        return self.w.container("Report", name, self.u(by), labels, objects=[o["id"] for o in objects], published=self.w.now())

    def grouping(self, name, objects, labels=(), by=None):
        return self.w.container("Grouping", name, self.u(by), labels, objects=[o["id"] for o in objects], context="suspicious-activity")

    def attack_pattern(self, mitre_id, name):
        o, _ = self.w._create("Attack-Pattern", mitre_id.upper(), None, name=name, x_mitre_id=mitre_id.upper())
        return o

    def indicator(self, name, pattern, main_type, based_on, by=None):
        o, _ = self.w._create("Indicator", pattern, self.u(by), name=name, pattern=pattern, pattern_type="stix",
                              x_opencti_score=70, revoked=False, valid_until=None, x_opencti_main_observable_type=main_type)
        self.w.relationship(o, based_on, "based-on", self.u(by))
        return o

    def sighting(self, of, where_name, first_seen, last_seen, count, by=None):
        where = self.w.identity(where_name)
        o, _ = self.w._create("stix-sighting-relationship", None, self.u(by), fromId=of["id"], toId=where["id"],
                              first_seen=first_seen, last_seen=last_seen, attribute_count=count,
                              x_opencti_negative=False, description=f"Sighted at {where_name}")
        o["createdBy"] = where["id"]
        return o

    def contain(self, container, refs):
        container["objects"] = list(dict.fromkeys(container["objects"] + [r["id"] for r in refs]))


def seeded_world(version: str = DEFAULT_VERSION) -> tuple[World, dict]:
    sys.path.insert(0, str(HERE))
    import octi_seed
    w = World(version)
    for key, (token, name, caps, marks) in octi_seed.USERS.items():
        w.add_user(key, token, name, caps, marks)
    refs = octi_seed.seed(MockBuilder(w))
    return w, refs


# ---------------------------------------------------------------------------------------------- query helpers
def _err(msg: str, code: str):
    return GraphQLError(msg, extensions={"code": code})


def ctx(info) -> tuple[World, dict]:
    return info.context["world"], info.context["user"]


def need(info, cap: str) -> dict:
    w, u = ctx(info)
    if not w.can(u, cap):
        raise _err("You are not allowed to do this.", "FORBIDDEN_ACCESS")
    return u


def conn(items: list, first: int | None, after: str | None, with_types: bool = False) -> dict:
    start = int(after) if after not in (None, "") else 0
    n = 500 if first is None else max(0, first)
    page = items[start:start + n]
    edges = []
    for i, x in enumerate(page):
        e = {"cursor": str(start + i + 1), "node": x}
        if with_types:
            e["types"] = ["manual"]
        edges.append(e)
    return {"edges": edges, "pageInfo": {"startCursor": str(start), "endCursor": str(start + len(page)),
                                         "hasNextPage": start + len(page) < len(items), "hasPreviousPage": start > 0,
                                         "globalCount": len(items)}}


def _vals(v) -> list:
    return v if isinstance(v, list) else [v]


def match_filter(w: World, o: dict, key: str, values: list, op: str) -> bool:
    low = {str(v).lower() for v in values}
    if key == "objects":
        hit = any(v in (o.get("objects") or []) for v in values)
    elif key == "name":
        hit = str(o.get("name") or "").lower() in low
    elif key == "value":
        hit = str(o.get("value") or "").lower() in low
    elif key == "x_mitre_id":
        hit = str(o.get("x_mitre_id") or "").lower() in low
    elif key == "entity_type":
        hit = any(o["entity_type"] == v or o["entity_type"] in ABSTRACT.get(v, ()) for v in values)
    elif key == "objectLabel":
        hit = any(v in (o.get("labels") or []) for v in values)
    else:
        raise _err(f"Unsupported filter key {key}", "UNSUPPORTED_ERROR")
    if op in (None, "eq"):
        return hit
    if op == "not_eq":
        return not hit
    raise _err(f"Unsupported filter operator {op}", "UNSUPPORTED_ERROR")


def match_group(w: World, o: dict, fg: dict | None) -> bool:
    if not fg:
        return True
    res = []
    for f in fg.get("filters") or []:
        keys = _vals(f.get("key"))
        res.append(any(match_filter(w, o, k, _vals(f.get("values") or []), f.get("operator")) for k in keys))
    for sub in fg.get("filterGroups") or []:
        res.append(match_group(w, o, sub))
    if not res:
        return True
    return all(res) if (fg.get("mode") or "and") == "and" else any(res)


def match_search(o: dict, search: str | None) -> bool:
    if not search:
        return True
    hay = " ".join(str(o.get(f) or "") for f in SEARCH_FIELDS).lower()
    return all(t in hay for t in search.lower().split())


def listing(info, types: set[str], first=None, after=None, filters=None, search=None, orderBy=None, orderMode=None,
            extra=None, with_types=False) -> dict:
    w, u = ctx(info)
    items = [o for o in w.objs.values() if o["entity_type"] in types and w.visible(u, o)
             and match_group(w, o, filters) and match_search(o, search) and (extra is None or extra(o))]
    key = orderBy or "created"
    items.sort(key=lambda o: (str(o.get(key) or ""), o["created"]), reverse=(orderMode == "desc"))
    return conn(items, first, after, with_types)


def type_set(types: list[str] | None) -> set[str]:
    if not types:
        return set(TYPENAME) - {"Label"}
    out: set[str] = set()
    for t in types:
        out |= ABSTRACT.get(t, {t})
    return out


# ---------------------------------------------------------------------------------------------- resolvers
def q_me(_, info):
    w, u = ctx(info)
    return {**u, "capabilities": [{"id": c, "name": c} for c in u["caps"]]}


def q_about(_, info):
    return {"version": ctx(info)[0].version}


def q_by_type(kind):
    def r(_, info, id=None):
        w, u = ctx(info)
        o = w.get(u, id)
        return o if o and o["entity_type"] == kind else None
    return r


def q_core_object(_, info, id):
    w, u = ctx(info)
    o = w.get(u, id)
    return o if o and o["entity_type"] in ABSTRACT["Stix-Core-Object"] else None


def q_core_rel(_, info, id=None):
    w, u = ctx(info)
    o = w.get(u, id)
    return o if o and o["entity_type"] == "stix-core-relationship" else None


def q_list(types):
    def r(_, info, first=None, after=None, filters=None, search=None, orderBy=None, orderMode=None, **kw):
        return listing(info, types, first, after, filters, search, orderBy, orderMode)
    return r


def q_observables(_, info, types=None, first=None, after=None, filters=None, search=None, orderBy=None, orderMode=None, **kw):
    return listing(info, type_set(types) & OBSERVABLES if types else OBSERVABLES, first, after, filters, search, orderBy, orderMode)


def q_rels(_, info, first=None, after=None, fromOrToId=None, fromId=None, toId=None, relationship_type=None,
           fromTypes=None, toTypes=None, filters=None, search=None, orderBy=None, orderMode=None, **kw):
    w, u = ctx(info)
    ft, tt = (type_set(fromTypes) if fromTypes else None), (type_set(toTypes) if toTypes else None)

    def extra(o):
        if fromOrToId and o["fromId"] not in fromOrToId and o["toId"] not in fromOrToId:
            return False
        if fromId and o["fromId"] not in fromId:
            return False
        if toId and o["toId"] not in toId:
            return False
        if relationship_type and o["relationship_type"] not in relationship_type:
            return False
        f, t = w.get(u, o["fromId"]), w.get(u, o["toId"])
        if f is None or t is None:
            return False
        if ft and f["entity_type"] not in ft:
            return False
        if tt and t["entity_type"] not in tt:
            return False
        return True
    return listing(info, {"stix-core-relationship"}, first, after, filters, search, orderBy, orderMode, extra)


def q_sightings(_, info, first=None, after=None, fromOrToId=None, fromId=None, toId=None, orderBy=None, orderMode=None, **kw):
    w, u = ctx(info)

    def extra(o):
        if fromOrToId and fromOrToId not in (o["fromId"], o["toId"]):
            return False
        if fromId and o["fromId"] != fromId:
            return False
        if toId and o["toId"] != toId:
            return False
        return w.get(u, o["fromId"]) is not None and w.get(u, o["toId"]) is not None
    return listing(info, {"stix-sighting-relationship"}, first, after, None, None, orderBy, orderMode, extra)


def f_labels(o, info):
    w, u = ctx(info)
    return [w.objs[i] for i in o.get("labels") or [] if i in w.objs]


def f_created_by(o, info):
    w, u = ctx(info)
    return w.get(u, o.get("createdBy")) if o.get("createdBy") else None


def f_creators(o, info):
    w, _ = ctx(info)
    by_id = {x["id"]: x for x in w.users.values()}
    return [{"id": i, "name": by_id[i]["name"], "entity_type": "User"} for i in o.get("creators") or [] if i in by_id]


def f_objects(o, info, first=None, after=None, types=None, filters=None, search=None, all=None, **kw):
    w, u = ctx(info)
    ts = type_set(types)
    items = [w.objs[i] for i in o.get("objects") or [] if w.visible(u, w.objs.get(i)) and w.objs[i]["entity_type"] in ts
             and match_group(w, w.objs[i], filters) and match_search(w.objs[i], search)]
    return conn(items, first, after, with_types=True)


def f_from(o, info):
    w, u = ctx(info)
    return w.get(u, o.get("fromId"))


def f_to(o, info):
    w, u = ctx(info)
    return w.get(u, o.get("toId"))


# ---- mutations
def m_label_add(_, info, input):
    u = need(info, "SETTINGS_SETLABELS")
    return ctx(info)[0].label(input["value"], u, input.get("color") or "#8a949c")


def m_system_add(_, info, input):
    u = need(info, "KNOWLEDGE_KNUPDATE")
    return ctx(info)[0].system(input["name"], input.get("description") or "", u, input.get("objectLabel") or [])


def m_observable_add(_, info, type, **kw):
    u = need(info, "KNOWLEDGE_KNUPDATE")
    key = {"Hostname": "Hostname", "IPv4-Addr": "IPv4Addr", "IPv6-Addr": "IPv6Addr", "Domain-Name": "DomainName"}.get(type)
    if not key or not (kw.get(key) or {}).get("value"):
        raise _err(f"Unsupported observable type {type}", "UNSUPPORTED_ERROR")
    return ctx(info)[0].observable(type, kw[key]["value"], u)


def m_rel_add(_, info, input=None, **kw):
    u = need(info, "KNOWLEDGE_KNUPDATE")
    w = ctx(info)[0]
    src, dst = w.get(u, input["fromId"]), w.get(u, input["toId"])
    if src is None or dst is None:
        raise _err("Missing reference", "MISSING_REFERENCE_ERROR")
    rt = input["relationship_type"]
    if rt not in ALLOWED_RELS:
        raise _err(f"The relationship type {rt} is not allowed between {src['entity_type']} and {dst['entity_type']}",
                   "FUNCTIONAL_ERROR")
    rule = ALLOWED_RELS[rt]
    if rule and (src["entity_type"] not in rule[0] or dst["entity_type"] not in rule[1]):
        raise _err(f"The relationship type {rt} is not allowed here", "FUNCTIONAL_ERROR")
    return w.relationship(src, dst, rt, u, input.get("objectLabel") or [], input.get("description"),
                          input.get("start_time"), input.get("stop_time"))


def m_note_add(_, info, input):
    u = need(info, "KNOWLEDGE_KNUPDATE")
    w = ctx(info)[0]
    objs = [i for i in input.get("objects") or [] if w.get(u, i)]   # unresolved refs are dropped
    return w.container("Note", None, u, input.get("objectLabel") or [], input.get("objectMarking") or [], objs,
                       attribute_abstract=input.get("attribute_abstract"), content=input["content"],
                       note_types=input.get("note_types") or [])


def m_edit(kind):
    def r(_, info, id):
        w, u = ctx(info)
        if kind == "container":
            need(info, "KNOWLEDGE_KNUPDATE")
        o = w.get(u, id)
        if o is None:
            raise _err("Cant find element to update", "FUNCTIONAL_ERROR")
        return {"__edit": o["id"]}
    return r


def _edited(info, parent) -> tuple[World, dict, dict]:
    w, u = ctx(info)
    return w, u, w.objs[parent["__edit"]]


def e_relation_add(parent, info, input, **kw):
    w, u, o = _edited(info, parent)
    need(info, "KNOWLEDGE_KNUPDATE")
    rt, to = input["relationship_type"], w.get(u, input.get("toId"))
    if to is None:
        raise _err("Missing reference", "MISSING_REFERENCE_ERROR")
    if rt == "object-label":
        if to["entity_type"] != "Label":
            raise _err("object-label needs a label", "FUNCTIONAL_ERROR")
        if to["id"] not in o["labels"]:
            o["labels"].append(to["id"])
    elif rt == "object":
        if o["entity_type"] not in CONTAINERS:
            raise _err("Only containers have objects", "FUNCTIONAL_ERROR")
        if to["id"] not in o["objects"]:
            o["objects"].append(to["id"])
    else:
        raise _err(f"Unsupported ref {rt}", "UNSUPPORTED_ERROR")
    o["updated_at"] = w.now()
    w.log(u, "add-" + rt, o, to=to["id"])
    return {"id": str(uuid.uuid4()), "entity_type": rt, "relationship_type": rt}


def e_relation_delete(parent, info, toId, relationship_type=None, **kw):
    w, u, o = _edited(info, parent)
    need(info, "KNOWLEDGE_KNUPDATE")
    field_ = "labels" if relationship_type == "object-label" else "objects"
    if toId in o[field_]:
        o[field_].remove(toId)
    w.log(u, "remove-" + str(relationship_type), o, to=toId)
    return o


def e_field_patch(parent, info, input, **kw):
    w, u, o = _edited(info, parent)
    need(info, "KNOWLEDGE_KNUPDATE")
    for e in input:
        if e["key"] not in ("description", "start_time", "stop_time", "content", "attribute_abstract", "name"):
            raise _err(f"Field {e['key']} cannot be patched here", "FUNCTIONAL_ERROR")
        v = e.get("value") or []
        o[e["key"]] = v[0] if v else None
    o["updated_at"] = w.now()
    w.log(u, "update", o, fields=[e["key"] for e in input])
    return o


def e_delete(parent, info):
    w, u, o = _edited(info, parent)
    need(info, "KNOWLEDGE_KNUPDATE_KNDELETE")
    o["_deleted"] = True
    for c in w.objs.values():
        if o["id"] in c.get("objects") or []:
            c["objects"].remove(o["id"])
    w.log(u, "delete", o)
    return o["id"]


def build_executable_schema(version: str):
    s = load_schema(version)
    Q, M = s.query_type.fields, s.mutation_type.fields
    Q["me"].resolve = q_me
    Q["about"].resolve = q_about
    Q["caseIncident"].resolve = q_by_type("Case-Incident")
    Q["note"].resolve = q_by_type("Note")
    Q["system"].resolve = q_by_type("System")
    Q["stixCoreObject"].resolve = q_core_object
    Q["stixCoreRelationship"].resolve = q_core_rel
    Q["containers"].resolve = q_list(CONTAINERS)
    Q["notes"].resolve = q_list({"Note"})
    Q["systems"].resolve = q_list({"System"})
    Q["labels"].resolve = q_list({"Label"})
    Q["attackPatterns"].resolve = q_list({"Attack-Pattern"})
    Q["indicators"].resolve = q_list({"Indicator"})
    Q["caseIncidents"].resolve = q_list({"Case-Incident"})
    Q["stixCyberObservables"].resolve = q_observables
    Q["stixCoreRelationships"].resolve = q_rels
    Q["stixSightingRelationships"].resolve = q_sightings
    M["labelAdd"].resolve = m_label_add
    M["systemAdd"].resolve = m_system_add
    M["stixCyberObservableAdd"].resolve = m_observable_add
    M["stixCoreRelationshipAdd"].resolve = m_rel_add
    M["noteAdd"].resolve = m_note_add
    M["containerEdit"].resolve = m_edit("container")
    M["noteEdit"].resolve = m_edit("note")
    M["stixCoreObjectEdit"].resolve = m_edit("object")
    M["stixDomainObjectEdit"].resolve = m_edit("object")
    M["stixCoreRelationshipEdit"].resolve = m_edit("relationship")
    edits = {"relationAdd": e_relation_add, "relationDelete": e_relation_delete, "fieldPatch": e_field_patch, "delete": e_delete}
    for tname in ("ContainerEditMutations", "NoteEditMutations", "StixCoreObjectEditMutations",
                  "StixDomainObjectEditMutations", "StixCoreRelationshipEditMutations"):
        for fname, fn in edits.items():
            if fname in s.type_map[tname].fields:
                s.type_map[tname].fields[fname].resolve = fn
    fields = {"objectLabel": f_labels, "createdBy": f_created_by, "creators": f_creators, "objects": f_objects,
              "from": f_from, "to": f_to}
    for t in s.type_map.values():
        if isinstance(t, GraphQLObjectType) and not t.name.startswith("__") and t.name not in ("Query", "Mutation", "Subscription"):
            for fname, fn in fields.items():
                if fname in t.fields and t.fields[fname].resolve is None:
                    t.fields[fname].resolve = fn
    return s


def create_app(world: World):
    schema = build_executable_schema(world.version)

    async def endpoint(request: Request):
        if world.down:
            return JSONResponse({"error": "maintenance"}, status_code=503)
        auth = request.headers.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        user = world.users.get(token)
        body = await request.json()
        q = body.get("query") or ""
        m = re.search(r"\b(query|mutation)\s+(\w+)", q)
        op = m.group(2) if m else "anonymous"
        if user is None:
            if q.strip() == "{ __typename }":
                return JSONResponse({"data": {"__typename": "Query"}})
            return JSONResponse({"data": None, "errors": [{"message": "You must be logged in to do this.",
                                                           "extensions": {"code": "AUTH_REQUIRED"}}]})
        world.calls.append((user["name"], op))
        res = await graphql(schema, q, variable_values=body.get("variables") or {}, context_value={"world": world, "user": user})
        out: dict[str, Any] = {"data": res.data}
        if res.errors:
            out["errors"] = [{"message": e.message, "extensions": e.extensions or {}, "path": e.path} for e in res.errors]
        return JSONResponse(out)

    async def health(request: Request):
        return JSONResponse({"ok": not world.down, "version": world.version})

    app = Starlette(routes=[Route("/graphql", endpoint, methods=["POST"]), Route("/health", health)])
    app.state.world = world
    return app


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=4000)
    ap.add_argument("--version", default=DEFAULT_VERSION, choices=["6.9.29", "7.261127.0"])
    a = ap.parse_args()
    import uvicorn
    w, refs = seeded_world(a.version)
    print(json.dumps({"tokens": {k: v[0] for k, v in __import__("octi_seed").USERS.items()},
                      "acme_case": refs["acme"]["id"], "globex_case": refs["globex"]["id"]}, indent=1))
    uvicorn.run(create_app(w), host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
