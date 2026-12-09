"""Tiny in-memory Elasticsearch stand-in: just enough of _search for the bridge's queries.
Supports bool.filter of range/exists/terms(with CIDR), composite agg (terms source, after,
size) with sub-aggs terms/min/max. Multi-valued fields behave like ES (a bucket per value)."""
import ipaddress, json, sys
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import uvicorn

DOCS = json.load(open(sys.argv[1]))
CALLS = []
app = FastAPI()


def vals(d, f):
    v = d.get(f)
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def ip_match(v, pat):
    try:
        if "/" in pat:
            return ipaddress.ip_address(v) in ipaddress.ip_network(pat, strict=False)
        return ipaddress.ip_address(v) == ipaddress.ip_address(pat)
    except ValueError:
        return v == pat


def parse_t(s):
    if s.startswith("now"):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        if s == "now":
            return now
        n = int(s[4:-1]); u = s[-1]
        return now - timedelta(days=n) if u == "d" else now - timedelta(hours=n)
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def match(d, q):
    if "bool" in q:
        return all(match(d, c) for c in q["bool"].get("filter", [])) and not any(match(d, c) for c in q["bool"].get("must_not", []))
    if "term" in q:
        (f, v), = q["term"].items()
        return v in vals(d, f)
    if "exists" in q:
        return bool(vals(d, q["exists"]["field"]))
    if "terms" in q:
        (f, pats), = q["terms"].items()
        return any(ip_match(v, p) for v in vals(d, f) for p in pats)
    if "range" in q:
        (f, r), = q["range"].items()
        t = datetime.fromisoformat(d[f].replace("Z", "+00:00"))
        return parse_t(r["gte"]) <= t <= parse_t(r["lte"])
    raise ValueError(q)


def agg(docs, spec):
    if "terms" in spec:
        c = {}
        for d in docs:
            for v in set(vals(d, spec["terms"]["field"])):
                c[v] = c.get(v, 0) + 1
        b = sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))[: spec["terms"]["size"]]
        return {"buckets": [{"key": k, "doc_count": n} for k, n in b]}
    for op in ("min", "max"):
        if op in spec:
            vs = [x for d in docs for x in vals(d, spec[op]["field"])]
            if not vs:
                return {"value": None}
            v = (min if op == "min" else max)(vs)
            return {"value": 0, "value_as_string": v}
    raise ValueError(spec)


@app.get("/")
def root():
    return {"cluster_name": "mock-lab", "version": {"number": "8.15.3"}}


@app.post("/{index}/_search")
async def search(index: str, req: Request):
    body = await req.json()
    CALLS.append((index, body))
    pats = [p.replace("*", "") for p in index.split(",")]
    docs = [d for d in DOCS if any(d["_index"].startswith(p) for p in pats)]
    docs = [d for d in docs if match(d, body["query"])]
    comp = body["aggs"]["c"]["composite"]
    f = comp["sources"][0]["k"]["terms"]["field"]
    groups = {}
    for d in docs:
        for v in set(vals(d, f)):
            groups.setdefault(v, []).append(d)
    keys = sorted(groups, key=str)
    if "after" in comp:
        keys = [k for k in keys if str(k) > str(comp["after"]["k"])]
    page = keys[: comp["size"]]
    buckets = []
    for k in page:
        b = {"key": {"k": k}, "doc_count": len(groups[k])}
        for name, spec in body["aggs"]["c"].get("aggs", {}).items():
            b[name] = agg(groups[k], spec)
        buckets.append(b)
    out = {"buckets": buckets}
    if page:
        out["after_key"] = {"k": page[-1]}
    return {"_shards": {"total": 1, "failed": 0}, "timed_out": False, "aggregations": {"c": out}}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9200, log_level="warning")
