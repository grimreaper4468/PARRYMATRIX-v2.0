"""Build an asset list from whatever telemetry is already in Elasticsearch.

Four passes, all composite aggregations (paged, so they scale past 10k buckets):

1. Agent hosts      group by host.name            -> host.ip, OS, agent.type, datasets, channels
2. Forwarded hosts  group by winlog.computer_name / log.syslog.hostname
                    -> hosts we only see because something forwarded their logs (WEF, syslog)
3. Name resolution  DNS answers (dns.question.name -> dns.resolved_ip) and DC logons
                    (WorkstationName -> source.ip) put names on IPs, so log-forwarded hosts
                    get an address and dark IPs get a likely hostname
4. Private IPs      group by source.ip and destination.ip, filtered to private CIDRs
                    -> every internal address any log mentions, and which datasets/sensors saw it
5. Observers        group by observer.name        -> firewalls, sensors, network devices reporting

Then each IP gets a status:
  managed    an agent host reports it in host.ip
  forwarded  it resolves to a host we only see through forwarded logs (WEF/syslog)
  unmanaged  seen in logs, nothing with telemetry owns it  -> the blind spots
  conflict   more than one host claims it (docker bridges, DHCP churn, VPN pools)
"""
from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field

import httpx

from .source_map import ENDPOINT_CATS, NETWORK_CATS, categorise

DEFAULT_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]
INDEX_RE = re.compile(r"^[A-Za-z0-9_.*,:\-+]+$")
TIME_RE = re.compile(r"^(now([+-]\d+[smhdwMy])*(/[smhdwMy])?|\d{4}-\d{2}-\d{2}([T ][0-9:.]+)?(Z|[+-]\d{2}:?\d{2})?)$")


class DiscoveryError(Exception):
    pass


@dataclass
class Settings:
    es_url: str
    api_key: str = ""
    username: str = ""
    password: str = ""
    verify: bool | str = True
    host_indices: str = "logs-*,winlogbeat-*,filebeat-*,auditbeat-*,packetbeat-*"
    net_indices: str = "logs-*,filebeat-*,packetbeat-*"
    forward_fields: list[str] = field(default_factory=lambda: ["winlog.computer_name", "log.syslog.hostname"])
    ip_fields: list[str] = field(default_factory=lambda: ["source.ip", "destination.ip"])
    # (name field, ip field) pairs used to put a name on an IP: DNS answers and DC logon events
    name_pairs: list[tuple[str, str]] = field(default_factory=lambda: [
        ("dns.question.name", "dns.resolved_ip"), ("winlog.event_data.WorkstationName", "source.ip")])
    page_size: int = 1000
    max_ips: int = 50000
    max_hosts: int = 50000
    timeout: float = 120.0


class ES:
    def __init__(self, s: Settings):
        headers = {"Content-Type": "application/json"}
        auth = None
        if s.api_key:
            headers["Authorization"] = f"ApiKey {s.api_key}"
        elif s.username:
            auth = (s.username, s.password)
        self.c = httpx.AsyncClient(base_url=s.es_url.rstrip("/"), headers=headers, auth=auth,
                                   verify=s.verify, timeout=s.timeout)
        self.warnings: list[str] = []

    async def close(self):
        await self.c.aclose()

    async def info(self) -> dict:
        r = await self.c.get("/")
        if r.status_code == 403:
            raise DiscoveryError("Elasticsearch returned 403: the API key authenticated but lacks the 'monitor' cluster "
                                 "privilege. Recreate it with \"cluster\": [\"monitor\"] (see README). " + r.text[:200])
        if r.status_code >= 400:
            raise DiscoveryError(f"Elasticsearch returned {r.status_code}: {r.text[:300]}")
        try:
            j = r.json()
        except ValueError:
            j = None
        if not isinstance(j, dict) or "version" not in j:
            loc = r.headers.get("location", "")
            raise DiscoveryError(
                f"ES_URL doesn't look like Elasticsearch: HTTP {r.status_code}"
                f"{' redirect to ' + loc if loc else ''}, content-type {r.headers.get('content-type', '?')!r}, "
                f"body {r.text[:160]!r}. Point ES_URL at the Elasticsearch REST port (usually :9200), not Kibana/SOC.")
        return j

    async def search(self, index: str, body: dict) -> dict:
        r = await self.c.post(f"/{index}/_search",
                              params={"ignore_unavailable": "true", "allow_no_indices": "true"},
                              json=body)
        if r.status_code >= 400:
            raise DiscoveryError(f"Search on {index} failed ({r.status_code}): {r.text[:400]}")
        j = r.json()
        sh = j.get("_shards", {})
        if sh.get("failed"):
            reasons = {f.get("reason", {}).get("reason", "?")[:160] for f in sh.get("failures", [])}
            self.warnings.append(f"{sh['failed']} shard(s) failed on {index}: " + "; ".join(sorted(reasons)[:3]))
        if j.get("timed_out"):
            self.warnings.append(f"Search on {index} timed out - results may be partial.")
        return j

    async def composite(self, index: str, query: dict, source_field: str, sub: dict, page: int, cap: int):
        after = None
        n = 0
        while True:
            comp = {"size": page, "sources": [{"k": {"terms": {"field": source_field}}}]}
            if after:
                comp["after"] = after
            body = {"size": 0, "track_total_hits": False, "query": query,
                    "aggs": {"c": {"composite": comp, "aggs": sub}}}
            j = await self.search(index, body)
            agg = (j.get("aggregations") or {}).get("c")
            if not agg or not agg.get("buckets"):
                return
            for b in agg["buckets"]:
                yield b
                n += 1
                if n >= cap:
                    self.warnings.append(f"Stopped at {cap} buckets for {source_field} on {index} (raise the cap or narrow the time range).")
                    return
            after = agg.get("after_key")
            if not after:
                return


# ---------------------------------------------------------------- helpers
def _terms(field_: str, size: int) -> dict:
    return {"terms": {"field": field_, "size": size}}


def _keys(b: dict, name: str) -> list[str]:
    return [str(x["key"]) for x in (b.get(name) or {}).get("buckets", [])]


def _ts(b: dict, name: str) -> str | None:
    v = (b.get(name) or {}).get("value_as_string")
    return v


def host_key(name: str) -> str:
    """Normalise a host name so WS-01, ws-01.corp.local and ws-01 merge."""
    n = name.strip().lower()
    try:
        ipaddress.ip_address(n)
        return n
    except ValueError:
        return n.split(".")[0]


def _time_filter(frm: str, to: str) -> dict:
    return {"range": {"@timestamp": {"gte": frm, "lte": to}}}


def validate(frm: str, to: str, *indices: str) -> None:
    for t in (frm, to):
        if not TIME_RE.match(t or ""):
            raise DiscoveryError(f"Bad time value: {t!r} (use now-7d, now, or an ISO date)")
    for i in indices:
        if not INDEX_RE.match(i or ""):
            raise DiscoveryError(f"Bad index pattern: {i!r}")


def parse_cidrs(cidrs: list[str]) -> list[ipaddress._BaseNetwork]:
    out = []
    for c in cidrs:
        try:
            out.append(ipaddress.ip_network(c.strip(), strict=False))
        except ValueError:
            raise DiscoveryError(f"Bad CIDR: {c!r}")
    if not out:
        raise DiscoveryError("At least one CIDR is required")
    return out


def subnet_of(ip: str, v4: int, v6: int) -> str:
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{v4 if a.version == 4 else v6}", strict=False))


def _merge_range(rec: dict, first: str | None, last: str | None):
    if first and (not rec.get("first") or first < rec["first"]):
        rec["first"] = first
    if last and (not rec.get("last") or last > rec["last"]):
        rec["last"] = last


# ---------------------------------------------------------------- main
async def discover(s: Settings, frm: str = "now-7d", to: str = "now", host_indices: str | None = None,
                   net_indices: str | None = None, cidrs: list[str] | None = None,
                   subnet_v4: int = 24, subnet_v6: int = 64) -> dict:
    t0 = time.time()
    host_idx = host_indices or s.host_indices
    net_idx = net_indices or s.net_indices
    validate(frm, to, host_idx, net_idx)
    nets = parse_cidrs(cidrs or DEFAULT_CIDRS)
    in_scope = lambda ip: any(ipaddress.ip_address(ip) in n for n in nets)  # noqa: E731
    tf = _time_filter(frm, to)
    es = ES(s)
    try:
        # Status check (GET /) disabled - needs the "monitor" cluster privilege. Uncomment to restore.
        # info = await es.info()
        info = {}
        hosts: dict[str, dict] = {}
        unmapped: set[str] = set()

        def host_rec(name: str) -> dict:
            k = host_key(name)
            if k not in hosts:
                hosts[k] = {"key": k, "names": [], "ips": [], "other_ips": 0, "os": "", "agents": [],
                            "datasets": [], "channels": [], "cats": [], "tier": "", "via": [],
                            "first": None, "last": None, "docs": 0}
            r = hosts[k]
            if name not in r["names"]:
                r["names"].append(name)
            return r

        # ---- 1. agent hosts
        sub = {"ip": _terms("host.ip", 64), "os": _terms("host.os.name", 2), "fam": _terms("host.os.family", 2),
               "plat": _terms("host.os.platform", 2), "ag": _terms("agent.type", 10),
               "ds": _terms("event.dataset", 100), "mod": _terms("event.module", 30),
               "ch": _terms("winlog.channel", 60), "first": {"min": {"field": "@timestamp"}},
               "last": {"max": {"field": "@timestamp"}}}
        # forwarded events are the *source* host's telemetry, not the collector's
        q = {"bool": {"filter": [tf, {"exists": {"field": "host.name"}}],
                      "must_not": [{"term": {"tags": "forwarded"}}, {"term": {"event.dataset": "windows.forwarded"}},
                                   {"term": {"winlog.channel": "ForwardedEvents"}}]}}
        async for b in es.composite(host_idx, q, "host.name", sub, s.page_size, s.max_hosts):
            r = host_rec(str(b["key"]["k"]))
            r["tier"] = "agent"
            r["docs"] += b["doc_count"]
            for ip in _keys(b, "ip"):
                try:
                    if in_scope(ip):
                        if ip not in r["ips"]:
                            r["ips"].append(ip)
                    else:
                        r["other_ips"] += 1
                except ValueError:
                    pass
            osn = (_keys(b, "os") or _keys(b, "plat") or _keys(b, "fam") or [""])[0]
            if osn and not r["os"]:
                r["os"] = osn
            r["_fam"] = (_keys(b, "fam") or _keys(b, "plat") or [r.get("_fam", "")])[0]
            for f_ in ("agents", "datasets", "channels"):
                src = {"agents": "ag", "datasets": "ds", "channels": "ch"}[f_]
                r[f_] = sorted(set(r[f_]) | set(_keys(b, src)))
            r.setdefault("_mods", set()).update(_keys(b, "mod"))
            _merge_range(r, _ts(b, "first"), _ts(b, "last"))

        # ---- 2. hosts seen only through forwarded logs (WEF / syslog)
        for fwd in s.forward_fields:
            sub = {"ds": _terms("event.dataset", 50), "mod": _terms("event.module", 20),
                   "ch": _terms("winlog.channel", 60), "via": _terms("host.name", 5),
                   "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
            q = {"bool": {"filter": [tf, {"exists": {"field": fwd}}]}}
            async for b in es.composite(host_idx, q, fwd, sub, s.page_size, s.max_hosts):
                name = str(b["key"]["k"])
                r = host_rec(name)
                via = [v for v in _keys(b, "via") if host_key(v) != r["key"]]
                if not r["tier"]:
                    r["tier"] = "forwarded"
                if r["tier"] == "forwarded" or via:
                    # only count the dataset as this host's own telemetry if it came via a collector
                    r["datasets"] = sorted(set(r["datasets"]) | set(_keys(b, "ds")))
                    r["channels"] = sorted(set(r["channels"]) | set(_keys(b, "ch")))
                    r.setdefault("_mods", set()).update(_keys(b, "mod"))
                    r["via"] = sorted(set(r["via"]) | set(via))
                    if r["tier"] == "forwarded":
                        r["docs"] += b["doc_count"]
                        _merge_range(r, _ts(b, "first"), _ts(b, "last"))

        # categorise hosts
        collectors = {host_key(v) for r in hosts.values() for v in r["via"]}
        for r in hosts.values():
            cats, um = categorise(r["datasets"], r.pop("_mods", set()), r["channels"], r["agents"])
            if "osquery" in cats and (r.pop("_fam", "") or r["os"]).lower().startswith("win"):
                cats.add("winmisc")
            r.pop("_fam", None)
            r["cats"] = sorted(cats)
            unmapped |= um
            roles = []
            if r["key"] in collectors:
                roles.append("log collector")
            wire_cats, _ = categorise(r["datasets"])  # datasets only: a Windows Firewall channel isn't a sensor
            if wire_cats & NETWORK_CATS:
                roles.append("sensor/collector")
            if not (cats & ENDPOINT_CATS) and cats:
                roles.append("no endpoint telemetry")
            r["roles"] = roles

        cidr_strs = [str(n) for n in nets]

        # ---- 3. name resolution
        name_ips: dict[str, set[str]] = defaultdict(set)   # host key -> IPs
        ip_names: dict[str, set[str]] = defaultdict(set)   # IP -> host keys
        both_idx = ",".join(dict.fromkeys(host_idx.split(",") + net_idx.split(",")))
        for nf, ipf in s.name_pairs:
            q = {"bool": {"filter": [tf, {"exists": {"field": nf}}, {"terms": {ipf: cidr_strs}}]}}
            async for b in es.composite(both_idx, q, nf, {"ip": _terms(ipf, 8)}, s.page_size, s.max_ips):
                name = str(b["key"]["k"]).strip().rstrip(".")
                if not name or name == "-" or name.startswith("_") or "$" in name or not re.search(r"[a-zA-Z]", name):
                    continue
                k = host_key(name)
                if k in ("localhost", "wpad", "isatap", "www"):
                    continue
                for ip in _keys(b, "ip"):
                    try:
                        if in_scope(ip):
                            name_ips[k].add(ip)
                            ip_names[ip].add(k)
                    except ValueError:
                        pass
        for r in hosts.values():
            if not r["ips"] and name_ips.get(r["key"]):
                r["ips"] = sorted(name_ips[r["key"]])
                r["ip_source"] = "resolved"

        # ---- 4. private IPs mentioned anywhere
        ips: dict[str, dict] = {}
        for fld in s.ip_fields:
            sub = {"ds": _terms("event.dataset", 40), "mod": _terms("event.module", 15),
                   "obs": _terms("observer.name", 10), "rep": _terms("host.name", 10),
                   "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
            q = {"bool": {"filter": [tf, {"terms": {fld: cidr_strs}}]}}
            async for b in es.composite(net_idx, q, fld, sub, s.page_size, s.max_ips):
                ip = str(b["key"]["k"])
                try:
                    if not in_scope(ip):
                        continue
                except ValueError:
                    continue
                if ip not in ips:
                    if len(ips) >= s.max_ips:
                        es.warnings.append(f"IP list capped at {s.max_ips}.")
                        break
                    ips[ip] = {"ip": ip, "fields": [], "datasets": set(), "mods": set(), "seen_by": set(),
                               "reporters": set(), "first": None, "last": None, "docs": 0}
                r = ips[ip]
                r["fields"].append(fld)
                r["datasets"].update(_keys(b, "ds"))
                r["mods"].update(_keys(b, "mod"))
                r["seen_by"].update(_keys(b, "obs"))
                r["reporters"].update(_keys(b, "rep"))
                r["docs"] += b["doc_count"]
                _merge_range(r, _ts(b, "first"), _ts(b, "last"))

        # ---- 5. observers (firewalls, IDS sensors, network devices)
        observers = []
        sub = {"ip": _terms("observer.ip", 8), "vendor": _terms("observer.vendor", 2),
               "product": _terms("observer.product", 2), "type": _terms("observer.type", 2),
               "ds": _terms("event.dataset", 20), "first": {"min": {"field": "@timestamp"}},
               "last": {"max": {"field": "@timestamp"}}}
        q = {"bool": {"filter": [tf, {"exists": {"field": "observer.name"}}]}}
        async for b in es.composite(net_idx, q, "observer.name", sub, s.page_size, 5000):
            cats, um = categorise(_keys(b, "ds"))
            unmapped |= um
            observers.append({"name": str(b["key"]["k"]), "ips": _keys(b, "ip"),
                              "vendor": " ".join(_keys(b, "vendor") + _keys(b, "product")),
                              "type": (_keys(b, "type") or [""])[0], "datasets": _keys(b, "ds"),
                              "cats": sorted(cats), "first": _ts(b, "first"), "last": _ts(b, "last"),
                              "docs": b["doc_count"]})
        observer_ips = {ip: o["name"] for o in observers for ip in o["ips"]}

        # ---- correlate IP -> agent host
        owner: dict[str, list[str]] = defaultdict(list)
        for r in hosts.values():
            for ip in r["ips"]:
                owner[ip].append(r["key"])
        for ip in owner:  # IPs an agent reports but no log mentions in source/destination
            if ip not in ips:
                ips[ip] = {"ip": ip, "fields": ["host.ip"], "datasets": set(), "mods": set(), "seen_by": set(),
                           "reporters": set(), "first": None, "last": None, "docs": 0}

        ip_list = []
        for ip, r in ips.items():
            cats, um = categorise(sorted(r["datasets"]), sorted(r["mods"]))
            unmapped |= um
            wire = sorted(cats & NETWORK_CATS)
            hs = owner.get(ip, [])
            if len(hs) > 1:
                status = "conflict"
            elif hs:
                status = "managed" if hosts[hs[0]]["tier"] == "agent" else "forwarded"
            else:
                status = "unmanaged"
            # who saw it on the wire: observers, plus reporting hosts that are sensors
            sensors = set(r["seen_by"]) | {h for h in r["reporters"]
                                            if hosts.get(host_key(h), {}).get("roles") and
                                            "sensor/collector" in hosts[host_key(h)]["roles"]}
            ip_list.append({
                "ip": ip, "subnet": subnet_of(ip, subnet_v4, subnet_v6), "status": status, "hosts": hs,
                "fields": sorted(set(r["fields"])), "datasets": sorted(r["datasets"]), "cats": sorted(cats),
                "wire": wire, "sensors": sorted(sensors), "reporters": sorted(r["reporters"])[:10],
                "names": sorted(ip_names.get(ip, set()) - set(hs)) if not hs else [],
                "observer": observer_ips.get(ip, ""), "first": r["first"], "last": r["last"], "docs": r["docs"],
            })
        ip_list.sort(key=lambda x: (ipaddress.ip_address(x["ip"]).version, ipaddress.ip_address(x["ip"])))

        # ---- subnet roll-up
        sn: dict[str, dict] = {}
        for x in ip_list:
            r = sn.setdefault(x["subnet"], {"subnet": x["subnet"], "ips": 0, "managed": 0, "forwarded": 0, "unmanaged": 0,
                                            "conflict": 0, "wire": 0, "sensors": set(), "cats": set()})
            r["ips"] += 1
            r[x["status"]] += 1
            if x["wire"]:
                r["wire"] += 1
            r["sensors"].update(x["sensors"])
            r["cats"].update(x["wire"])
        subnets = sorted(({**v, "sensors": sorted(v["sensors"]), "cats": sorted(v["cats"])} for v in sn.values()),
                         key=lambda v: (ipaddress.ip_network(v["subnet"]).version, ipaddress.ip_network(v["subnet"])))

        # ---- summary
        host_list = sorted(hosts.values(), key=lambda r: r["key"])
        agent_hosts = [h for h in host_list if h["tier"] == "agent"]
        fwd_hosts = [h for h in host_list if h["tier"] == "forwarded"]
        unmanaged = [x for x in ip_list if x["status"] == "unmanaged"]
        endpoint_hosts = [h for h in host_list if set(h["cats"]) & ENDPOINT_CATS]
        est = len(host_list) + len(unmanaged)
        cats_present = set()
        for h in host_list:
            cats_present |= set(h["cats"])
        for x in ip_list:
            cats_present |= set(x["cats"])
        for o in observers:
            cats_present |= set(o["cats"])
        per_cat = {}
        for c in sorted(cats_present):
            per_cat[c] = {"hosts": sum(1 for h in host_list if c in h["cats"]),
                          "ips": sum(1 for x in ip_list if c in x["cats"])}
        summary = {
            "agent_hosts": len(agent_hosts), "forwarded_hosts": len(fwd_hosts),
            "endpoint_hosts": len(endpoint_hosts), "est_endpoints": est,
            "ips": len(ip_list), "managed_ips": sum(1 for x in ip_list if x["status"] == "managed"),
            "forwarded_ips": sum(1 for x in ip_list if x["status"] == "forwarded"),
            "unmanaged_ips": len(unmanaged), "conflict_ips": sum(1 for x in ip_list if x["status"] == "conflict"),
            "wire_ips": sum(1 for x in ip_list if x["wire"]), "subnets": len(subnets),
            "resolved_names": len(name_ips), "observers": len(observers), "cats_present": sorted(cats_present), "per_cat": per_cat,
            "edr": "edr" in cats_present,
        }
        return {
            "kind": "mtx-assets", "version": 1, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "took_s": round(time.time() - t0, 1),
            "cluster": {"name": info.get("cluster_name"), "version": (info.get("version") or {}).get("number")},
            "query": {"from": frm, "to": to, "host_indices": host_idx, "net_indices": net_idx,
                      "cidrs": cidr_strs, "subnet_v4": subnet_v4, "subnet_v6": subnet_v6},
            "summary": summary, "hosts": host_list, "ips": ip_list, "subnets": subnets,
            "observers": sorted(observers, key=lambda o: o["name"]),
            "unmapped_datasets": sorted(unmapped), "warnings": es.warnings,
        }
    finally:
        await es.close()
