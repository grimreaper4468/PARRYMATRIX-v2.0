"""Synthetic asset maps at the two sizes the v2 plan names: the analyst's test range (about 140 subnets and 475
hosts) and 5,000 hosts. The same seed always gives the same map, so timings and screenshots are comparable.

    uv run python tests/gen_big_map.py --size range -o /tmp/range.json      # 140 subnets, 475 hosts
    uv run python tests/gen_big_map.py --size large -o /tmp/large.json      # 5,000 hosts
    uv run python tests/gen_big_map.py --hosts 1200 --subnets 90 -o x.json  # any size

Drop the file on map/dist/map.html (or publish it to a hub) to look at it. The browser tests import big_map().

The estate is shaped like a real one rather than a uniform grid: a few sites (one /16 each), most subnets small, a
handful of large user VLANs (in the large map two of them hold several hundred hosts, which is what pages), roughly
60% agent / 20% forwarded / 20% dark, a sensor per site that sees only some subnets, WEF collectors, key terrain.
"""
from __future__ import annotations

import argparse
import json
import random
import sys

SIZES = {"range": (475, 140), "large": (5000, 220)}
SITES = [("10.10", "HQ"), ("10.20", "DC-East"), ("10.30", "Plant"), ("10.40", "Branch"), ("172.20", "DMZ"), ("192.168", "Lab")]
CATEGORIES = [
    {"key": "edr", "name": "EDR telemetry", "group": "Endpoint", "layer": "endpoint"},
    {"key": "sysmon", "name": "Sysmon", "group": "Windows", "layer": "endpoint"},
    {"key": "winsec", "name": "Windows Security", "group": "Windows", "layer": "endpoint"},
    {"key": "winsys", "name": "Windows System", "group": "Windows", "layer": "endpoint"},
    {"key": "auditd", "name": "Linux auditd", "group": "Linux", "layer": "endpoint"},
    {"key": "linsys", "name": "Linux syslog", "group": "Linux", "layer": "endpoint"},
    {"key": "flow", "name": "Network flow", "group": "Network", "layer": "network"},
    {"key": "dns", "name": "DNS", "group": "Network", "layer": "network"},
    {"key": "fw", "name": "Firewall", "group": "Network", "layer": "network"},
]


def big_map(hosts: int = 475, subnets: int = 140, case_id: str = "c-range-475", octi_case_id: str | None = None,
            customer_slug: str | None = "acme", seed: int = 7, name: str | None = None) -> dict:
    """A parrymatrix.assetmap/1 with `subnets` subnets and `hosts` endpoints (hosts with telemetry plus dark IPs)."""
    rnd = random.Random(seed * 100003 + hosts * 31 + subnets)
    nodes: list[dict] = []
    edges: list[dict] = []
    # ---- subnets, spread over the sites; weights decide how many endpoints each gets
    cidrs, site_of = [], {}
    per_site = [max(1, round(subnets * w)) for w in (0.30, 0.22, 0.16, 0.14, 0.08, 0.10)]
    while sum(per_site) > subnets:
        per_site[per_site.index(max(per_site))] -= 1
    while sum(per_site) < subnets:
        per_site[0] += 1
    for (prefix, site), n in zip(SITES, per_site):
        for third in rnd.sample(range(1, 250), n):
            cidr = f"{prefix}.{third}.0/24"
            cidrs.append(cidr)
            site_of[cidr] = site
    big = {}
    if hosts >= 2000:                                 # two big user VLANs (/22): several hundred hosts each (these page)
        for (prefix, site), w in zip(SITES[:2], (140, 95)):
            old = next(c for c in cidrs if site_of[c] == site)
            cidr = f"{prefix}.252.0/22"
            cidrs[cidrs.index(old)] = cidr
            site_of[cidr] = site_of.pop(old)
            big[cidr] = w
    cidrs.sort(key=lambda c: [int(x) for x in c.split("/")[0].split(".")])
    weights = [big.get(c) or rnd.choice([0, 1, 1, 1, 2, 2, 3, 5, 8]) for c in cidrs]
    total_w = sum(weights) or 1
    share = [int(hosts * w / total_w) for w in weights]
    order = sorted(range(len(cidrs)), key=lambda i: -weights[i])
    i = 0
    while sum(share) < hosts:                         # hand out the rounding remainder, biggest subnets first
        share[order[i % len(order)]] += 1
        i += 1
    room = [1000 if c in big else 240 for c in cidrs]  # what fits: .10-.249 of a /24, four of those and more in a /22
    for _ in range(3):
        for k in range(len(share)):                   # push any overflow on to the next biggest subnet
            over = share[k] - room[k]
            if over > 0:
                share[k] -= over
                share[order[(order.index(k) + 1) % len(order)]] += over

    # ---- sensors: one Zeek box and one firewall per site; each sees only part of its site
    sensors: dict[str, list[str]] = {}
    seen_by: dict[str, list[str]] = {c: [] for c in cidrs}
    for prefix, site in SITES:
        mine = [c for c in cidrs if site_of[c] == site]
        if not mine:
            continue
        z, fw = f"host:zeek-{site.lower()}", f"sensor:FW-{site.upper()}"
        sensors[z] = rnd.sample(mine, max(1, int(len(mine) * 0.55)))
        sensors[fw] = rnd.sample(mine, max(1, int(len(mine) * 0.35)))
        for sid, watched in ((z, sensors[z]), (fw, sensors[fw])):
            for c in watched:
                seen_by[c].append(sid)

    # ---- endpoints
    collectors = [f"host:wef-{s.lower()}" for _, s in SITES[:3]]
    counts = {c: {"ips": 0, "agent": 0, "forwarded": 0, "dark": 0, "conflict": 0, "onWire": 0} for c in cidrs}
    summary = {"agent_hosts": 0, "forwarded_hosts": 0, "unmanaged_ips": 0, "conflict_ips": 0}
    key_terrain = []
    n = 0
    for cidr, k in zip(cidrs, share):
        base = cidr.split("/")[0].rsplit(".", 1)[0]
        two = base.rsplit(".", 1)[0]
        site = site_of[cidr]
        net = sorted({("flow", "dns") if s.startswith("host:zeek") else ("fw",) for s in seen_by[cidr]})
        on_wire = [x for t in net for x in t]
        for j in range(k):
            n += 1
            ip = f"{two}.{252 + j // 250}.{1 + j % 250}" if cidr in big else f"{base}.{10 + j}"
            roll = rnd.random()
            server = rnd.random() < 0.18
            linux = server and rnd.random() < 0.5
            c = counts[cidr]
            c["ips"] += 1
            c["onWire"] += 1 if on_wire and rnd.random() < 0.85 else 0
            if roll < 0.60:                              # agent
                hid, label = f"host:{'srv' if server else 'ws'}-{n:05d}", f"{'srv' if server else 'ws'}-{n:05d}"
                nodes.append({"id": hid, "type": "host", "label": label, "names": [label, f"{label}.corp.example"], "ips": [ip],
                              "ipSource": "host.ip", "os": "Ubuntu 22.04" if linux else "Windows Server 2022" if server else "Windows 11",
                              "platform": "Linux" if linux else "Windows", "coverage": "agent",
                              "telemetry": ["auditd", "linsys"] if linux else ["edr", "sysmon", "winsec"], "onWire": on_wire,
                              "roles": [], "agents": ["endpoint"], "datasets": ["endpoint.events.process"], "keyTerrain": None,
                              "visibility": None, "firstSeen": "2026-11-25T00:00:00Z", "lastSeen": "2026-12-01T09:00:00Z", "docs": rnd.randint(500, 90000)})
                c["agent"] += 1
                summary["agent_hosts"] += 1
            elif roll < 0.80:                            # only seen through a WEF collector
                hid, label = f"host:fwd-{n:05d}", f"fwd-{n:05d}"
                via = collectors[n % len(collectors)]
                nodes.append({"id": hid, "type": "host", "label": label, "names": [label], "ips": [ip], "ipSource": "resolved",
                              "os": "Windows 10", "platform": "Windows", "coverage": "forwarded", "telemetry": ["winsec"], "onWire": on_wire,
                              "roles": ["no endpoint telemetry"], "agents": [], "datasets": ["system.security"], "keyTerrain": None,
                              "visibility": None, "lastSeen": "2026-11-30T12:00:00Z", "docs": rnd.randint(50, 5000)})
                edges.append({"source": hid, "target": via, "type": "forwards_logs_via"})
                c["forwarded"] += 1
                summary["forwarded_hosts"] += 1
            else:                                        # dark: something answers there, nothing reports from it
                hid = f"ip:{ip}"
                nodes.append({"id": hid, "type": "ip", "label": ip, "ip": ip, "names": [], "coverage": "dark", "telemetry": on_wire,
                              "onWire": on_wire, "seenBy": list(seen_by[cidr]), "reportedBy": [], "networkDevice": None,
                              "keyTerrain": None, "visibility": None, "lastSeen": "2026-11-28T08:00:00Z", "docs": rnd.randint(1, 900)})
                c["dark"] += 1
                summary["unmanaged_ips"] += 1
            edges.append({"source": hid, "target": f"subnet:{cidr}", "type": "in_subnet"})
            if server and roll < 0.60 and len(key_terrain) < 12 and rnd.random() < 0.25:
                label = ["Domain controller", "File server", "Backup server", "ERP database", "Jump host", "CI runner"][len(key_terrain) % 6]
                nodes[-1]["keyTerrain"] = {"label": label}
                nodes[-1]["visibility"] = {"platforms": [nodes[-1]["platform"]], "attackVisiblePct": rnd.randint(20, 85),
                                           "caseTtps": {"visible": 3, "partial": 2, "total": 8}, "highValueTtps": {"visible": 1, "partial": 1, "total": 4}}
                key_terrain.append({"key": "h:" + hid[5:], "label": label, "found": True, "nodeId": hid})
        nodes.append({"id": f"subnet:{cidr}", "type": "subnet", "label": cidr, "cidr": cidr, "site": site,
                      "counts": counts[cidr], "onWirePct": round(100 * counts[cidr]["onWire"] / counts[cidr]["ips"]) if counts[cidr]["ips"] else 0,
                      "telemetry": on_wire, "sensorIds": list(seen_by[cidr])})

    # ---- the sensors and collectors themselves (extra to the endpoint count: they are the estate's own plumbing)
    for sid, watched in sensors.items():
        home = next((c for c in watched if c not in big), watched[0])
        base = home.split("/")[0].rsplit(".", 1)[0]
        if sid.startswith("host:"):
            nodes.append({"id": sid, "type": "host", "label": sid[5:], "names": [sid[5:]], "ips": [f"{base}.5"], "ipSource": "host.ip",
                          "os": "Ubuntu 22.04", "platform": "Linux", "coverage": "agent", "telemetry": ["flow", "dns", "linsys"], "onWire": [],
                          "roles": ["sensor/collector"], "keyTerrain": None, "visibility": None})
        else:
            nodes.append({"id": sid, "type": "sensor", "label": sid[7:], "sensorType": "firewall", "vendor": "Palo Alto Networks PAN-OS",
                          "ips": [f"{base}.1"], "telemetry": ["fw"], "datasets": ["panw.panos"]})
        edges.append({"source": sid, "target": f"subnet:{home}", "type": "in_subnet"})
        edges += [{"source": sid, "target": f"subnet:{c}", "type": "observes"} for c in watched]
    for i, cid in enumerate(collectors):
        home = [c for c in cidrs if c not in big][(i * 7) % (len(cidrs) - len(big))]
        nodes.append({"id": cid, "type": "host", "label": cid[5:], "names": [cid[5:]], "ips": [f"{home.split('/')[0].rsplit('.', 1)[0]}.6"],
                      "ipSource": "host.ip", "os": "Windows Server 2022", "platform": "Windows", "coverage": "agent",
                      "telemetry": ["winsec", "winsys"], "onWire": [], "roles": ["log collector"], "keyTerrain": None, "visibility": None})
        edges.append({"source": cid, "target": f"subnet:{home}", "type": "in_subnet"})

    case = {"id": case_id, "name": name or f"Synthetic range: {subnets} subnets, {hosts} hosts", "customer": "Acme Corp", "analyst": "generator"}
    if octi_case_id:
        case["octiCaseId"] = octi_case_id
    if customer_slug:
        case["customerSlug"] = customer_slug
    return {"schema": "parrymatrix.assetmap/1", "exported": "2026-12-01T10:00:00.000Z", "case": case,
            "source": {"cluster": "synthetic", "fetched": "2026-12-01T09:59:00Z", "from": "2026-11-24T10:00:00Z", "to": "2026-12-01T10:00:00Z",
                       "hostIndices": "logs-*", "netIndices": "logs-*", "cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                       "subnetV4": 24, "subnetV6": 64},
            "settings": {"dataSourceEquivalents": True, "networkPassthrough": True, "edrCoversNative": True,
                         "subtechniquesInherit": True, "environmentPlatforms": []},
            "summary": {**summary, "subnets": subnets, "ips": hosts, "est_endpoints": hosts, "observers": len(sensors)},
            "categories": CATEGORIES, "nodes": nodes, "edges": edges, "keyTerrain": key_terrain, "highValueTtps": [], "warnings": []}


def stats(m: dict) -> dict:
    t: dict[str, int] = {}
    for n in m["nodes"]:
        t[n["type"]] = t.get(n["type"], 0) + 1
    endpoints = sum(1 for n in m["nodes"] if n["type"] in ("host", "ip") and not set(n.get("roles") or []) & {"sensor/collector", "log collector"})
    biggest = max((n["counts"]["ips"] for n in m["nodes"] if n["type"] == "subnet"), default=0)
    return {"nodes": len(m["nodes"]), "edges": len(m["edges"]), "subnets": t.get("subnet", 0), "endpoints": endpoints,
            "biggest_subnet": biggest, **{k: v for k, v in t.items() if k != "subnet"}}


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Write a synthetic parrymatrix.assetmap/1 for scale testing.")
    p.add_argument("--size", choices=sorted(SIZES), help="range = 140 subnets / 475 hosts, large = 5,000 hosts")
    p.add_argument("--hosts", type=int)
    p.add_argument("--subnets", type=int)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--case", default=None, help="case id written into the file")
    p.add_argument("-o", "--out", default="-", help="output file (default: stdout)")
    a = p.parse_args(argv)
    hosts, subnets = SIZES[a.size] if a.size else (a.hosts or 475, a.subnets or 140)
    hosts, subnets = a.hosts or hosts, a.subnets or subnets
    m = big_map(hosts, subnets, case_id=a.case or f"c-synthetic-{hosts}", seed=a.seed)
    text = json.dumps(m, separators=(",", ":"))
    if a.out == "-":
        sys.stdout.write(text + "\n")
    else:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"{a.out}: {stats(m)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
