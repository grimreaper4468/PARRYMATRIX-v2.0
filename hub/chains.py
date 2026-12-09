"""Attack-chain steps <-> OpenCTI relationships (see CONVENTIONS.md).

A step is a `related-to` relationship, source System -> target System (or an external IPv4/IPv6/Domain-Name
observable as the first or last hop), contained in the engagement's case, with labels:
    attack-chain, chain:<name>, ttp:<technique id>, and seq:NN only when two steps of one chain share a minute.
start_time = first evidence, stop_time optional, description = evidence text.
OpenCTI stores label values lower-cased, so ttp:T1021.002 comes back as ttp:t1021.002; parse_labels() undoes it.
Order: start_time (to the minute), then seq, then the exact start_time, then created.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Callable

from .octi import label_values, norm_label

CHAIN_LABEL = "attack-chain"
TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
SLUG_RE = re.compile(r"[^a-z0-9._-]+")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.I)
EXTERNAL_TYPES = {"IPv4-Addr", "IPv6-Addr", "Domain-Name"}


class StepError(ValueError):
    pass


def chain_slug(name: str) -> str:
    s = SLUG_RE.sub("-", (name or "").strip().lower()).strip("-.")
    s = re.sub(r"-{2,}", "-", s)[:60]
    if not s:
        raise StepError("A chain needs a name, e.g. initial access.")
    return s


def parse_labels(values: list[str]) -> dict:
    out = {"isStep": False, "chain": None, "technique": None, "seq": None, "other": []}
    for raw in values:
        v = norm_label(raw)
        if v == CHAIN_LABEL:
            out["isStep"] = True
        elif v.startswith("chain:") and len(v) > 6:
            out["chain"] = v[6:]
        elif v.startswith("ttp:") and TECH_RE.match(v[4:]):
            out["technique"] = v[4:].upper()
        elif v.startswith("seq:") and v[4:].isdigit():
            out["seq"] = int(v[4:])
        else:
            out["other"].append(v)
    return out


def labels_for(chain: str, technique: str | None, seq: int | None) -> list[str]:
    labs = [CHAIN_LABEL, "chain:" + chain_slug(chain)]
    if technique:
        if not TECH_RE.match(technique):
            raise StepError(f"{technique!r} is not an ATT&CK technique id (T1234 or T1234.001).")
        labs.append("ttp:" + technique.lower())
    if seq:
        labs.append(f"seq:{seq:02d}")
    return labs


def parse_time(value: str | None, field: str = "time") -> str | None:
    """ISO-8601 in, ISO-8601 UTC with Z out. None/'' stays None."""
    if value in (None, ""):
        return None
    try:
        d = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError as e:
        raise StepError(f"Bad {field}: {value!r} (use ISO 8601, e.g. 2026-11-26T03:14:00Z).") from e
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def minute(ts: str | None) -> str:
    return (ts or "")[:16]


def external_kind(value: str) -> str:
    """IPv4-Addr / IPv6-Addr / Domain-Name for attacker infrastructure; private addresses are refused."""
    v = (value or "").strip()
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        if DOMAIN_RE.match(v):
            return "Domain-Name"
        raise StepError(f"{v!r} is not an IP address or a domain name.")
    if not ip.is_global:
        raise StepError(f"{v} is not a public address. Internal hosts are drawn from the map, not as External.")
    return "IPv4-Addr" if ip.version == 4 else "IPv6-Addr"


def endpoint(obj: dict | None, node_of: Callable[[dict], str | None]) -> dict:
    o = obj or {}
    et = o.get("entity_type") or ""
    ext = et in EXTERNAL_TYPES
    value = o.get("observable_value")
    return {"octiId": o.get("id"), "type": et, "name": o.get("name") or value or o.get("id"), "value": value,
            "external": ext, "nodeId": ("ext:" + (value or "")) if ext else node_of(o)}


def rel_to_step(rel: dict, node_of: Callable[[dict], str | None], link: Callable[[str], str] | None = None) -> dict | None:
    labs = parse_labels(label_values(rel))
    if not labs["isStep"] or rel.get("relationship_type") != "related-to":
        return None
    cb = rel.get("createdBy") or {}
    creators = [c.get("name") for c in rel.get("creators") or [] if c.get("name")]
    return {
        "id": rel["id"], "chain": labs["chain"] or "unnamed", "technique": labs["technique"], "seq": labs["seq"],
        "startTime": rel.get("start_time"), "stopTime": rel.get("stop_time"), "evidence": rel.get("description") or "",
        "source": endpoint(rel.get("from"), node_of), "target": endpoint(rel.get("to"), node_of),
        "createdBy": cb.get("name") or (creators[0] if creators else ""), "creators": creators,
        "created": rel.get("created"), "updated": rel.get("updated_at"), "labels": label_values(rel),
        "url": link(rel["id"]) if link else None,
    }


def sort_key(step: dict) -> tuple:
    return (minute(step.get("startTime")) or "9999", step.get("seq") or 1, step.get("startTime") or "", step.get("created") or "")


def order(steps: list[dict]) -> list[dict]:
    """Sort and number steps within each chain (step['n'] = 1, 2, ...)."""
    out = sorted(steps, key=lambda s: (s["chain"], *sort_key(s)))
    count: dict[str, int] = {}
    for s in out:
        count[s["chain"]] = count.get(s["chain"], 0) + 1
        s["n"] = count[s["chain"]]
    return out


def group(steps: list[dict]) -> list[dict]:
    chains: dict[str, list] = {}
    for s in order(steps):
        chains.setdefault(s["chain"], []).append(s)
    res = []
    for name, ss in chains.items():
        res.append({"chain": name, "steps": ss, "first": ss[0].get("startTime"), "last": ss[-1].get("startTime"),
                    "techniques": sorted({s["technique"] for s in ss if s.get("technique")})})
    return sorted(res, key=lambda c: c["first"] or "")


def next_seq(steps: list[dict], chain: str, start: str | None, exclude_id: str | None = None) -> int | None:
    """seq for a new step at `start`, or None when no other step of the chain shares that minute."""
    m = minute(start)
    tied = [s for s in steps if s["chain"] == chain and minute(s.get("startTime")) == m and s["id"] != exclude_id]
    if not tied:
        return None
    return max((s.get("seq") or 1) for s in tied) + 1


def validate_external_position(steps: list[dict], chain: str, source_ext: bool, target_ext: bool) -> None:
    if source_ext and target_ext:
        raise StepError("A step needs at least one internal host: External -> External is not a hop on this network.")


def markdown_table(chain: dict, visibility: dict[str, str] | None = None) -> str:
    vis = visibility or {}
    esc = lambda s: str(s or "").replace("|", "\\|").replace("\n", " ")  # noqa: E731
    rows = ["| Step | Time (UTC) | Source | Target | Technique | Visibility | Evidence |", "|---|---|---|---|---|---|---|"]
    for s in chain["steps"]:
        rows.append(f"| {s['n']} | {esc((s.get('startTime') or '')[:16].replace('T', ' '))} | {esc(s['source']['name'])} | "
                    f"{esc(s['target']['name'])} | {esc(s.get('technique') or '—')} | {esc(vis.get(s['id'], '—'))} | {esc(s.get('evidence'))} |")
    return "\n".join(rows)
