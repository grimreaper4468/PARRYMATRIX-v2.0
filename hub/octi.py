"""Thin async GraphQL client for OpenCTI. Every call runs with the logged-in analyst's own token.

All query strings live in QUERIES below, so an OpenCTI schema change is fixed in one file. They are checked
against the vendored OpenCTI 6.9.29 and 7.x schemas by tests/test_octi_schema.py, and against a live instance
by tools/octi_probe.py (Milestone 0).

Findings from checking the plan's query sketch against the real schema:
  * stixCoreRelationships(fromOrToId:) takes [String], not String! (stixSightingRelationships takes String).
  * Filter.key is a list: {key: ["objects"], values: [...]}; filter groups need mode, filters and filterGroups.
  * Labels given by value in objectLabel are resolved to existing labels only; unknown values are silently
    dropped, and creating a label (labelAdd) needs SETTINGS_SETLABELS. ensure_labels() checks first.
  * OpenCTI stores label values lower-cased (ttp:T1021.002 is saved as ttp:t1021.002), and System and
    observable ids come from the lower-cased name / value, so "DC01 (acme)" and "dc01 (acme)" are one System.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any, Iterable

import httpx

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)

# ------------------------------------------------------------------------------------------- fragments
F_REL = """
fragment Rel on StixCoreRelationship {
  id standard_id entity_type relationship_type description start_time stop_time created updated_at
  objectLabel { id value color }
  createdBy { ... on Identity { id name } }
  creators { id name }
  from { ...End }
  to { ...End }
}
fragment End on StixObjectOrStixRelationshipOrCreator {
  ... on BasicObject { id entity_type }
  ... on BasicRelationship { id entity_type }
  ... on System { name description }
  ... on StixCyberObservable { observable_value }
  ... on AttackPattern { name x_mitre_id }
  ... on Indicator { name }
  ... on StixDomainObject { created }
}
"""

QUERIES: dict[str, str] = {
    "me": """
query Me { me { id name user_email capabilities { name } } }""",
    "about": """
query About { about { version } }""",
    "case": """
query CaseInfo($id: String!) {
  caseIncident(id: $id) {
    id standard_id entity_type name created modified
    objectLabel { id value color }
    createdBy { ... on Identity { id name } }
  }
}""",
    "case_objects": F_REL + """
query CaseObjects($id: String!, $first: Int!, $after: ID, $types: [String]) {
  caseIncident(id: $id) {
    id
    objects(first: $first, after: $after, types: $types) {
      edges {
        node {
          ... on BasicObject { id entity_type }
          ... on System { name description x_opencti_aliases objectLabel { id value } }
          ... on StixCyberObservable { observable_value objectLabel { id value } }
          ... on AttackPattern { name x_mitre_id }
          ... on Note { attribute_abstract }
          ... on StixCoreRelationship { ...Rel }
        }
      }
      pageInfo { endCursor hasNextPage globalCount }
    }
  }
}""",
    "rels_touching": F_REL + """
query RelsTouching($ids: [String], $types: [String], $first: Int!, $after: ID) {
  stixCoreRelationships(fromOrToId: $ids, relationship_type: $types, first: $first, after: $after,
                        orderBy: created, orderMode: asc) {
    edges { node { ...Rel } }
    pageInfo { endCursor hasNextPage globalCount }
  }
}""",
    "containers_with": """
query HostContainers($filters: FilterGroup, $first: Int!, $after: ID) {
  containers(first: $first, after: $after, orderBy: created, orderMode: desc, filters: $filters) {
    edges {
      node {
        id entity_type created
        objectLabel { id value }
        createdBy { ... on Identity { id name } }
        creators { id name }
        ... on Report { name published }
        ... on CaseIncident { name }
        ... on CaseRfi { name }
        ... on CaseRft { name }
        ... on Grouping { name }
        ... on Note {
          attribute_abstract content note_types
          objects(first: 20, types: ["Case-Incident"]) { edges { node { ... on BasicObject { id entity_type } } } }
        }
        ... on Opinion { opinion explanation }
      }
    }
    pageInfo { endCursor hasNextPage globalCount }
  }
}""",
    "notes": """
query CaseNotes($filters: FilterGroup, $search: String, $first: Int!, $after: ID) {
  notes(first: $first, after: $after, search: $search, filters: $filters, orderBy: created, orderMode: desc) {
    edges {
      node {
        id entity_type attribute_abstract content note_types created
        objectLabel { id value }
        createdBy { ... on Identity { id name } }
        creators { id name }
        objects(first: 200) {
          edges { node { ... on BasicObject { id entity_type } ... on BasicRelationship { id entity_type } } }
        }
      }
    }
    pageInfo { endCursor hasNextPage globalCount }
  }
}""",
    "note": """
query NoteById($id: String) {
  note(id: $id) {
    id attribute_abstract content created objectLabel { id value }
    objects(first: 500) { edges { node { ... on BasicObject { id entity_type } ... on BasicRelationship { id entity_type } } } }
  }
}""",
    "sightings": """
query Sightings($id: String, $first: Int!) {
  stixSightingRelationships(fromOrToId: $id, first: $first, orderBy: first_seen, orderMode: desc) {
    edges {
      node {
        id first_seen last_seen attribute_count description x_opencti_negative created
        createdBy { ... on Identity { id name } }
        from { ... on BasicObject { id entity_type } ... on StixCyberObservable { observable_value } ... on Indicator { name } }
        to { ... on BasicObject { id entity_type } ... on Identity { name } ... on Location { name } }
      }
    }
  }
}""",
    "based_on": """
query BasedOn($ids: [String], $first: Int!) {
  stixCoreRelationships(toId: $ids, relationship_type: ["based-on"], fromTypes: ["Indicator"], first: $first) {
    edges {
      node {
        id
        from { ... on Indicator { id entity_type name pattern pattern_type x_opencti_score valid_until revoked created } }
        to { ... on BasicObject { id entity_type } ... on StixCyberObservable { observable_value } }
      }
    }
  }
}""",
    "systems": """
query SystemsByName($filters: FilterGroup, $first: Int!) {
  systems(first: $first, filters: $filters) {
    edges { node { id entity_type name description objectLabel { id value } } }
  }
}""",
    "observables": """
query ObservablesByValue($types: [String], $filters: FilterGroup, $first: Int!) {
  stixCyberObservables(types: $types, filters: $filters, first: $first) {
    edges { node { id entity_type observable_value } }
  }
}""",
    "labels": """
query LabelsByValue($filters: FilterGroup, $first: Int!) {
  labels(first: $first, filters: $filters) { edges { node { id value color } } }
}""",
    "attack_pattern": """
query AttackPatternByMitreId($filters: FilterGroup) {
  attackPatterns(first: 5, filters: $filters) { edges { node { id name x_mitre_id } } }
}""",
    "object": """
query ObjectById($id: String!) {
  stixCoreObject(id: $id) {
    id entity_type
    ... on System { name description objectLabel { id value } }
    ... on StixCyberObservable { observable_value }
    ... on CaseIncident { name }
  }
}""",
    "relationship": F_REL + """
query RelById($id: String) { stixCoreRelationship(id: $id) { ...Rel } }""",
    # ---------------------------------------------------------------------------- mutations
    "label_add": """
mutation LabelAdd($input: LabelAddInput!) { labelAdd(input: $input) { id value color } }""",
    "system_add": """
mutation SystemAdd($input: SystemAddInput!) {
  systemAdd(input: $input) { id entity_type name description objectLabel { id value } }
}""",
    "observable_add": """
mutation ObservableAdd($type: String!, $hostname: HostnameAddInput, $ipv4: IPv4AddrAddInput,
                       $ipv6: IPv6AddrAddInput, $domain: DomainNameAddInput) {
  stixCyberObservableAdd(type: $type, Hostname: $hostname, IPv4Addr: $ipv4, IPv6Addr: $ipv6, DomainName: $domain) {
    id entity_type observable_value
  }
}""",
    "rel_add": F_REL + """
mutation RelAdd($input: StixCoreRelationshipAddInput!) { stixCoreRelationshipAdd(input: $input) { ...Rel } }""",
    "rel_patch": F_REL + """
mutation RelPatch($id: ID!, $input: [EditInput]!) { stixCoreRelationshipEdit(id: $id) { fieldPatch(input: $input) { ...Rel } } }""",
    "rel_delete": """
mutation RelDelete($id: ID!) { stixCoreRelationshipEdit(id: $id) { delete } }""",
    "rel_ref_add": """
mutation RelRefAdd($id: ID!, $input: StixRefRelationshipAddInput!) {
  stixCoreRelationshipEdit(id: $id) { relationAdd(input: $input) { id } }
}""",
    "rel_ref_delete": """
mutation RelRefDelete($id: ID!, $toId: StixRef!, $type: String!) {
  stixCoreRelationshipEdit(id: $id) { relationDelete(toId: $toId, relationship_type: $type) { id } }
}""",
    "object_ref_add": """
mutation ObjectRefAdd($id: ID!, $input: StixRefRelationshipAddInput!) {
  stixCoreObjectEdit(id: $id) { relationAdd(input: $input) { id } }
}""",
    "object_ref_delete": """
mutation ObjectRefDelete($id: ID!, $toId: StixRef!, $type: String!) {
  stixCoreObjectEdit(id: $id) { relationDelete(toId: $toId, relationship_type: $type) { id } }
}""",
    "container_add": """
mutation ContainerAddObject($id: ID!, $input: StixRefRelationshipAddInput!) {
  containerEdit(id: $id) { relationAdd(input: $input) { id } }
}""",
    "note_add": """
mutation NoteAdd($input: NoteAddInput!) {
  noteAdd(input: $input) { id attribute_abstract content created objectLabel { id value } }
}""",
    "note_ref_add": """
mutation NoteRefAdd($id: ID!, $input: StixRefRelationshipAddInput!) {
  noteEdit(id: $id) { relationAdd(input: $input) { id } }
}""",
}


# ------------------------------------------------------------------------------------------- errors
class OctiError(Exception):
    status = 502

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.message = message
        self.code = code


class OctiUnavailable(OctiError):
    status = 503


class OctiAuthError(OctiError):
    status = 401


class OctiForbidden(OctiError):
    status = 403


class OctiNotFound(OctiError):
    status = 404


class MissingLabels(OctiError):
    status = 409

    def __init__(self, values: list[str]):
        vals = ", ".join(values)
        super().__init__(
            f"These OpenCTI labels don't exist yet and your account can't create labels "
            f"(that needs the 'Manage labels' capability, SETTINGS_SETLABELS): {vals}. "
            f"Ask an OpenCTI admin to run `parry labels` or create them in OpenCTI, then try again.",
            "MISSING_LABELS")
        self.values = values


def filters(*items: tuple[str, Iterable[Any]] | tuple[str, Iterable[Any], str], mode: str = "and") -> dict:
    """FilterGroup from (key, values[, operator]) tuples. Values within one filter are OR-ed."""
    out = []
    for it in items:
        key, values = it[0], list(it[1])
        op = it[2] if len(it) > 2 else "eq"
        out.append({"key": [key], "values": values, "operator": op, "mode": "or"})
    return {"mode": mode, "filters": out, "filterGroups": []}


def case_id_from(value: str) -> str:
    """Accept an OpenCTI case id or a pasted URL (…/dashboard/cases/incidents/<uuid>/…)."""
    v = (value or "").strip()
    ids = UUID_RE.findall(v)
    if not ids:
        raise OctiNotFound("That is not an OpenCTI case id or case URL.", "BAD_ID")
    if v.lower().startswith(("http://", "https://")):
        # the case id is the first uuid after the incidents/cases path component
        return ids[0].lower()
    return ids[0].lower()


@dataclass
class Page:
    nodes: list[dict]
    total: int | None


class OctiClient:
    def __init__(self, url: str, verify: bool | str = True, timeout: float = 30.0,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.url = url.rstrip("/")
        self.endpoint = self.url + "/graphql"
        self._client = httpx.AsyncClient(verify=verify, timeout=timeout, transport=transport,
                                         follow_redirects=False, headers={"Content-Type": "application/json"})
        self._labels: dict[str, str] = {}   # label value -> id (labels are global, safe to share)

    async def close(self) -> None:
        await self._client.aclose()

    def link(self, obj_id: str) -> str:
        """Deep link that OpenCTI redirects to the object's own page."""
        return f"{self.url}/dashboard/id/{obj_id}"

    # ---------------------------------------------------------------------------- transport
    async def gql(self, token: str, name: str, variables: dict | None = None) -> dict:
        q = QUERIES[name]
        try:
            r = await self._client.post(self.endpoint, json={"query": q, "variables": variables or {}},
                                        headers={"Authorization": f"Bearer {token}"})
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError,
                httpx.WriteError, httpx.ReadError, httpx.PoolTimeout) as e:
            raise OctiUnavailable(f"OpenCTI is not reachable at {self.url} ({type(e).__name__}).", "UNREACHABLE") from e
        if r.status_code in (401, 403):
            raise OctiAuthError("OpenCTI rejected the token.", "AUTH_REQUIRED")
        if r.status_code >= 500 and "application/json" not in r.headers.get("content-type", ""):
            raise OctiUnavailable(f"OpenCTI returned HTTP {r.status_code}.", "HTTP_" + str(r.status_code))
        try:
            j = r.json()
        except ValueError as e:
            raise OctiError(f"OpenCTI returned a non-JSON response (HTTP {r.status_code}).", "BAD_RESPONSE") from e
        errs = j.get("errors") or []
        if errs:
            e0 = errs[0]
            code = str(((e0.get("extensions") or {}).get("code")) or "")
            msg = str(e0.get("message") or code or "OpenCTI error")
            up = code.upper()
            if up in ("AUTH_REQUIRED", "AUTHREQUIRED", "UNAUTHENTICATED"):
                raise OctiAuthError("OpenCTI rejected the token (" + msg + ").", up)
            if up in ("FORBIDDEN_ACCESS", "FORBIDDENACCESS", "FORBIDDEN"):
                raise OctiForbidden("Your OpenCTI account is not allowed to do this (" + msg + ").", up)
            if j.get("data") is None or not any(v is not None for v in (j.get("data") or {}).values()):
                raise OctiError(msg, up)
        return j.get("data") or {}

    async def paged(self, token: str, name: str, variables: dict, path: list[str], first: int = 500,
                    max_items: int = 20000) -> Page:
        out: list[dict] = []
        after = None
        total = None
        while True:
            data = await self.gql(token, name, {**variables, "first": first, "after": after})
            conn: Any = data
            for p in path:
                conn = (conn or {}).get(p)
            if not conn:
                break
            out.extend(e["node"] for e in conn.get("edges") or [] if e and e.get("node"))
            pi = conn.get("pageInfo") or {}
            total = pi.get("globalCount", total)
            if not pi.get("hasNextPage") or len(out) >= max_items:
                break
            after = pi.get("endCursor")
        return Page(out, total)

    # ---------------------------------------------------------------------------- reads
    async def me(self, token: str) -> dict:
        return (await self.gql(token, "me")).get("me") or {}

    async def about(self, token: str) -> dict:
        return (await self.gql(token, "about")).get("about") or {}

    async def case(self, token: str, case_id: str) -> dict | None:
        return (await self.gql(token, "case", {"id": case_id})).get("caseIncident")

    async def case_objects(self, token: str, case_id: str, types: list[str] | None = None) -> list[dict]:
        p = await self.paged(token, "case_objects", {"id": case_id, "types": types}, ["caseIncident", "objects"])
        return p.nodes

    async def rels_touching(self, token: str, ids: list[str], types: list[str] | None = None,
                            max_items: int = 2000) -> list[dict]:
        if not ids:
            return []
        p = await self.paged(token, "rels_touching", {"ids": ids, "types": types}, ["stixCoreRelationships"],
                             first=200, max_items=max_items)
        return p.nodes

    async def containers_with(self, token: str, obj_id: str, max_items: int = 500) -> Page:
        return await self.paged(token, "containers_with", {"filters": filters(("objects", [obj_id]))},
                                ["containers"], first=100, max_items=max_items)

    async def notes(self, token: str, *, objects: list[str] | None = None, search: str | None = None,
                    first: int = 100, max_items: int = 500) -> Page:
        f = filters(("objects", objects)) if objects else None
        return await self.paged(token, "notes", {"filters": f, "search": search}, ["notes"], first=first,
                                max_items=max_items)

    async def note(self, token: str, note_id: str) -> dict | None:
        return (await self.gql(token, "note", {"id": note_id})).get("note")

    async def sightings(self, token: str, obj_id: str, first: int = 50) -> list[dict]:
        d = await self.gql(token, "sightings", {"id": obj_id, "first": first})
        return [e["node"] for e in ((d.get("stixSightingRelationships") or {}).get("edges") or []) if e.get("node")]

    async def based_on(self, token: str, obs_ids: list[str], first: int = 50) -> list[dict]:
        if not obs_ids:
            return []
        d = await self.gql(token, "based_on", {"ids": obs_ids, "first": first})
        return [e["node"] for e in ((d.get("stixCoreRelationships") or {}).get("edges") or []) if e.get("node")]

    async def systems_named(self, token: str, names: list[str]) -> list[dict]:
        if not names:
            return []
        d = await self.gql(token, "systems", {"filters": filters(("name", names)), "first": 50})
        return [e["node"] for e in ((d.get("systems") or {}).get("edges") or []) if e.get("node")]

    async def observables(self, token: str, values: list[str], types: list[str] | None = None) -> list[dict]:
        if not values:
            return []
        d = await self.gql(token, "observables", {"types": types, "filters": filters(("value", values)), "first": 200})
        return [e["node"] for e in ((d.get("stixCyberObservables") or {}).get("edges") or []) if e.get("node")]

    async def get_object(self, token: str, obj_id: str) -> dict | None:
        return (await self.gql(token, "object", {"id": obj_id})).get("stixCoreObject")

    async def relationship(self, token: str, rel_id: str) -> dict | None:
        return (await self.gql(token, "relationship", {"id": rel_id})).get("stixCoreRelationship")

    async def attack_pattern(self, token: str, mitre_id: str) -> dict | None:
        d = await self.gql(token, "attack_pattern", {"filters": filters(("x_mitre_id", [mitre_id]))})
        for e in (d.get("attackPatterns") or {}).get("edges") or []:
            n = e.get("node") or {}
            if (n.get("x_mitre_id") or "").upper() == mitre_id.upper():
                return n
        return None

    # ---------------------------------------------------------------------------- labels
    async def labels_by_value(self, token: str, values: list[str]) -> dict[str, str]:
        """value -> id for existing labels. OpenCTI stores label values lower-cased, so lookups are too."""
        values = [norm_label(v) for v in values if norm_label(v)]
        want = [v for v in dict.fromkeys(values) if v not in self._labels]
        if want:
            d = await self.gql(token, "labels", {"filters": filters(("value", want)), "first": max(10, len(want) * 2)})
            for e in (d.get("labels") or {}).get("edges") or []:
                n = e.get("node") or {}
                if n.get("value") in want:
                    self._labels[n["value"]] = n["id"]
        return {v: self._labels[v] for v in values if v in self._labels}

    async def ensure_labels(self, token: str, values: list[str], color: str | None = None) -> dict[str, str]:
        """value -> label id for every value; creates missing labels if the analyst may, else MissingLabels."""
        values = [v for v in dict.fromkeys(norm_label(x) for x in values) if v]
        have = await self.labels_by_value(token, values)
        missing = [v for v in values if v not in have]
        refused = []
        for v in missing:
            try:
                d = await self.gql(token, "label_add", {"input": {"value": v, "color": color or label_color(v)}})
                lab = d.get("labelAdd") or {}
                if lab.get("id"):
                    self._labels[v] = lab["id"]
                    have[v] = lab["id"]
            except OctiForbidden:
                refused.append(v)
        if refused:
            raise MissingLabels(refused)
        return have

    def forget_labels(self) -> None:
        self._labels.clear()

    # ---------------------------------------------------------------------------- writes
    async def system_add(self, token: str, name: str, description: str, label_ids: list[str] | None = None) -> dict:
        d = await self.gql(token, "system_add", {"input": {"name": name, "description": description,
                                                           "objectLabel": label_ids or []}})
        return d.get("systemAdd") or {}

    async def observable_add(self, token: str, kind: str, value: str) -> dict:
        key = {"Hostname": "hostname", "IPv4-Addr": "ipv4", "IPv6-Addr": "ipv6", "Domain-Name": "domain"}[kind]
        d = await self.gql(token, "observable_add", {"type": kind, key: {"value": value}})
        return d.get("stixCyberObservableAdd") or {}

    async def rel_add(self, token: str, from_id: str, to_id: str, rel_type: str = "related-to", *,
                      description: str | None = None, start_time: str | None = None, stop_time: str | None = None,
                      label_ids: list[str] | None = None) -> dict:
        inp: dict[str, Any] = {"fromId": from_id, "toId": to_id, "relationship_type": rel_type,
                               "objectLabel": label_ids or []}
        if description is not None:
            inp["description"] = description
        if start_time:
            inp["start_time"] = start_time
        if stop_time:
            inp["stop_time"] = stop_time
        d = await self.gql(token, "rel_add", {"input": inp})
        return d.get("stixCoreRelationshipAdd") or {}

    async def rel_patch(self, token: str, rel_id: str, fields_: dict[str, Any]) -> dict:
        inp = [{"key": k, "value": [v] if v is not None else [], "operation": "replace"} for k, v in fields_.items()]
        d = await self.gql(token, "rel_patch", {"id": rel_id, "input": inp})
        return ((d.get("stixCoreRelationshipEdit") or {}).get("fieldPatch")) or {}

    async def rel_delete(self, token: str, rel_id: str) -> None:
        await self.gql(token, "rel_delete", {"id": rel_id})

    async def rel_label(self, token: str, rel_id: str, label_id: str, add: bool = True) -> None:
        if add:
            await self.gql(token, "rel_ref_add", {"id": rel_id, "input": {"toId": label_id, "relationship_type": "object-label"}})
        else:
            await self.gql(token, "rel_ref_delete", {"id": rel_id, "toId": label_id, "type": "object-label"})

    async def object_label(self, token: str, obj_id: str, label_id: str, add: bool = True) -> None:
        if add:
            await self.gql(token, "object_ref_add", {"id": obj_id, "input": {"toId": label_id, "relationship_type": "object-label"}})
        else:
            await self.gql(token, "object_ref_delete", {"id": obj_id, "toId": label_id, "type": "object-label"})

    async def container_add(self, token: str, container_id: str, obj_ids: Iterable[str]) -> None:
        ids = [i for i in dict.fromkeys(obj_ids) if i]
        await asyncio.gather(*[self.gql(token, "container_add", {"id": container_id, "input": {"toId": i, "relationship_type": "object"}})
                               for i in ids])

    async def note_add(self, token: str, content: str, objects: list[str], *, abstract: str = "",
                       label_ids: list[str] | None = None, note_types: list[str] | None = None) -> dict:
        inp: dict[str, Any] = {"content": content, "objects": objects, "objectLabel": label_ids or []}
        if abstract:
            inp["attribute_abstract"] = abstract
        if note_types:
            inp["note_types"] = note_types
        d = await self.gql(token, "note_add", {"input": inp})
        return d.get("noteAdd") or {}

    async def note_add_object(self, token: str, note_id: str, obj_id: str) -> None:
        await self.gql(token, "note_ref_add", {"id": note_id, "input": {"toId": obj_id, "relationship_type": "object"}})

    # ---------------------------------------------------------------------------- reachability
    async def reachable(self, timeout: float = 3.0) -> bool:
        """True if something answers HTTP at the GraphQL endpoint (no token needed)."""
        try:
            r = await self._client.post(self.endpoint, json={"query": "{ __typename }"}, timeout=timeout)
            return r.status_code < 500
        except httpx.HTTPError:
            return False


IR_STATUSES = ("patient-zero", "compromised", "suspicious", "contained", "cleared")
LABEL_COLORS = {"cust:": "#5a6b7d", "ir:patient-zero": "#c2187a", "ir:compromised": "#e8251a", "ir:suspicious": "#d99a00",
                "ir:contained": "#2f6fde", "ir:cleared": "#2e9e5b", "attack-chain": "#7a3fc4", "chain:": "#9b6ad6",
                "ttp:": "#c4302b", "seq:": "#8a949c", "model-assisted": "#8a6d1f"}


def norm_label(value: str | None) -> str:
    """OpenCTI lower-cases label values on creation (normalizeName(value).toLowerCase())."""
    return (value or "").strip().lower()


def label_color(value: str) -> str:
    if value in LABEL_COLORS:
        return LABEL_COLORS[value]
    for k, c in LABEL_COLORS.items():
        if k.endswith(":") and value.startswith(k):
            return c
    return "#8a949c"


def label_values(obj: dict | None) -> list[str]:
    return [norm_label(lab.get("value")) for lab in ((obj or {}).get("objectLabel") or []) if lab and lab.get("value")]


def author(obj: dict | None) -> str:
    o = obj or {}
    cb = o.get("createdBy") or {}
    if cb.get("name"):
        return cb["name"]
    cr = o.get("creators") or []
    return cr[0].get("name", "") if cr else ""
