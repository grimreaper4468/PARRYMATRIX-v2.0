"""Manual nodes: hosts and external addresses an analyst adds to a case's map because the logs do not show them.

They are stored on the hub per case (table manual_node) and layered over the published snapshot every time the map is
read, so publishing again from PARRYMATRIX never erases them. Nothing here talks to OpenCTI: a manual node reaches
OpenCTI the same way any map node does, when an analyst anchors it or uses it in a chain step.

    internal host   host:<short name>  (or ip:<address> when only an address is known), in a subnet picked by the
                    analyst or worked out from its first IP. It has no telemetry of its own, so it is scored on the
                    network sources of its subnet only (onWire), exactly like a dark IP.
    external        ext:<ip or domain>: attacker infrastructure. Private addresses are refused (they belong on the
                    map as internal hosts). In OpenCTI it is an IPv4-Addr / IPv6-Addr / Domain-Name observable.

When a later publish contains a node with the same id (the host started shipping logs), the published node wins and
the manual one is reported as superseded instead of being drawn twice.
"""
from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

from . import chains as ch

HOST_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
NAME_MAX, NOTE_MAX, IPS_MAX = 253, 2000, 16
INTERNAL_TYPES = ("host", "ip")


class ManualError(ValueError):
    def __init__(self, detail: str, code: str = "BAD_MANUAL", status: int = 400, **extra):
        super().__init__(detail)
        self.detail, self.code, self.status, self.extra = detail, code, status, extra


def platform_of(os_name: str) -> str:
    """The scoring platform for a free-text OS string (same buckets PARRYMATRIX uses)."""
    s = (os_name or "").lower()
    if re.search(r"windows|win\d|win ", s):
        return "Windows"
    if re.search(r"mac ?os|os ?x|darwin", s):
        return "macOS"
    if re.search(r"linux|ubuntu|debian|rhel|red ?hat|centos|rocky|alma|suse|fedora|amazon|oracle|kali|arch", s):
        return "Linux"
    return ""


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ManualError(f"{value!r} is not an IP address.") from None


def _cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError:
        raise ManualError(f"{value!r} is not a subnet (use CIDR, e.g. 10.20.3.0/24).") from None


def subnet_for(ip: str, assetmap: dict) -> str:
    """The published subnet that holds this address, or the subnet the export's roll-up would put it in."""
    addr = ipaddress.ip_address(ip)
    best = None
    for n in assetmap.get("nodes") or []:
        if n.get("type") != "subnet" or not n.get("cidr"):
            continue
        try:
            net = ipaddress.ip_network(n["cidr"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and addr in net and (best is None or net.prefixlen > best.prefixlen):
            best = net
    if best is not None:
        return str(best)
    src = assetmap.get("source") or {}
    try:
        plen = int(src.get("subnetV4") or 24) if addr.version == 4 else int(src.get("subnetV6") or 64)
    except (TypeError, ValueError):
        plen = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{plen}", strict=False))


def owners(assetmap: dict) -> dict[str, str]:
    """IP -> the id of the node that owns it on this map."""
    out: dict[str, str] = {}
    for n in assetmap.get("nodes") or []:
        if n.get("type") == "subnet":
            continue
        for ip in list(n.get("ips") or []) + ([n["ip"]] if n.get("ip") else []):
            out.setdefault(str(ip).lower(), n.get("id") or "")
    return out


def build(req: dict, assetmap: dict, user: str, now: str, existing: dict | None = None) -> dict:
    """Validate an add / edit request and return the node to store. `assetmap` is the map as currently layered
    (published nodes plus the other manual nodes), used for subnet lookup and clash checks."""
    kind = existing["type"] if existing else req.get("kind")
    note = str(req.get("note") or "").strip()
    if len(note) > NOTE_MAX:
        raise ManualError(f"The note is longer than {NOTE_MAX} characters.")
    meta: dict[str, Any] = {"manual": True, "note": note,
                            "addedBy": existing.get("addedBy") if existing else user,
                            "addedAt": existing.get("addedAt") if existing else now}
    if existing:
        meta.update(updatedBy=user, updatedAt=now)
    ids = {n.get("id") for n in assetmap.get("nodes") or []}

    if kind in ("external",):
        value = existing["value"] if existing else str(req.get("value") or "").strip()
        try:
            otype = ch.external_kind(value)
        except ch.StepError as e:
            raise ManualError(str(e)) from None
        value = value.lower() if otype == "Domain-Name" else str(ipaddress.ip_address(value))
        nid = "ext:" + value
        if not existing and nid in ids:
            raise ManualError(f"{value} is already on this map.", "EXISTS", 409, node=nid)
        return {"id": nid, "type": "external", "label": value, "value": value, "kind": otype, **meta}

    if kind not in ("host", "ip"):
        raise ManualError("kind must be host (an internal host) or external (an external IP or domain).")
    name = str(req.get("name") or "").strip().rstrip(".")
    if len(name) > NAME_MAX or re.search(r"[\s/<>\"'`\\]", name):
        raise ManualError("The host name cannot contain spaces, slashes, quotes or angle brackets.")
    raw_ips = req.get("ips") or []
    if isinstance(raw_ips, str):
        raw_ips = re.split(r"[\s,;]+", raw_ips)
    ips = list(dict.fromkeys(_ip(x) for x in raw_ips if str(x).strip()))
    if len(ips) > IPS_MAX:
        raise ManualError(f"At most {IPS_MAX} IP addresses per host.")
    if existing:
        nid = existing["id"]
    elif name:
        key = name.lower().split(".")[0]
        if not HOST_KEY_RE.match(key):
            raise ManualError("The host name must start with a letter or digit and use letters, digits, '-' or '_'.")
        nid = "host:" + key
    elif ips:
        nid = "ip:" + ips[0]
    else:
        raise ManualError("Give the host a name, an IP address, or both.")
    if not existing and nid in ids:
        raise ManualError(f"{nid.split(':', 1)[1]} is already on this map.", "EXISTS", 409, node=nid)
    own = owners(assetmap)
    for ip in ips:
        o = own.get(ip.lower())
        if o and o != nid:
            raise ManualError(f"{ip} already belongs to {o.split(':', 1)[1]} on this map.", "IP_TAKEN", 409, node=o)
    subnet = str(req.get("subnet") or "").strip()
    subnet = _cidr(subnet) if subnet else (subnet_for(ips[0], assetmap) if ips else "")
    os_name = str(req.get("os") or "").strip()[:120]
    if nid.startswith("ip:"):
        ip0 = nid[3:]
        if existing and ips and ips[0] != ip0:
            raise ManualError("This entry is identified by its address. Remove it and add the new address instead.")
        return {"id": nid, "type": "ip", "label": name or ip0, "ip": ip0, "names": [name] if name else [], "coverage": "manual",
                "telemetry": [], "onWire": [], "seenBy": [], "reportedBy": [], "networkDevice": None, "os": os_name,
                "platform": platform_of(os_name), "keyTerrain": None, "visibility": None, "subnet": subnet, **meta}
    label = name or (existing or {}).get("label") or nid.split(":", 1)[1]
    return {"id": nid, "type": "host", "label": label, "names": [label], "ips": ips, "ipSource": "manual", "os": os_name,
            "platform": platform_of(os_name), "coverage": "manual", "telemetry": [], "onWire": [],
            "roles": ["no endpoint telemetry"], "agents": [], "datasets": [], "keyTerrain": None, "visibility": None,
            "subnet": subnet, **meta}


def layer(assetmap: dict, manual: list[dict]) -> dict:
    """The published map with the manual nodes laid over it (a new dict; the stored snapshot is not touched)."""
    if not manual:
        return assetmap
    out = dict(assetmap)
    nodes = list(assetmap.get("nodes") or [])
    edges = list(assetmap.get("edges") or [])
    by_id = {n.get("id"): i for i, n in enumerate(nodes)}
    network = {c.get("key") for c in assetmap.get("categories") or [] if c.get("layer") == "network"}
    superseded = []
    for m in manual:
        if m.get("id") in by_id:
            superseded.append({"id": m["id"], "note": m.get("note") or "", "addedBy": m.get("addedBy")})
            continue
        n = copy.deepcopy(m)
        cidr = n.get("subnet") if n.get("type") in INTERNAL_TYPES else None
        if cidr:
            sid = "subnet:" + cidr
            if sid not in by_id:
                by_id[sid] = len(nodes)
                nodes.append({"id": sid, "type": "subnet", "label": cidr, "cidr": cidr, "manual": True,
                              "counts": {"ips": 0, "agent": 0, "forwarded": 0, "dark": 0, "conflict": 0, "onWire": 0, "manual": 0},
                              "onWirePct": 0, "telemetry": [], "sensorIds": []})
            i = by_id[sid]
            s = nodes[i] = {**nodes[i], "counts": dict(nodes[i].get("counts") or {})}
            s["counts"]["manual"] = int(s["counts"].get("manual") or 0) + 1
            # no telemetry of its own: only the network sources that see its subnet
            tel = s.get("telemetry") or []
            n["onWire"] = [k for k in tel if not network or k in network]
            edges.append({"source": n["id"], "target": sid, "type": "in_subnet"})
        by_id[n["id"]] = len(nodes)
        nodes.append(n)
    out["nodes"], out["edges"] = nodes, edges
    if superseded:
        out["manualSuperseded"] = superseded
    return out
