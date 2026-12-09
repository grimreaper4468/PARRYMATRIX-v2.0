"""The PARRY hub: FastAPI app serving PARRYMATRIX (/), the map viewer (/map) and the API (/api).

Every route except /api/health and /api/auth/login needs a session (see auth.py). Every OpenCTI call uses the
logged-in analyst's own token, so OpenCTI enforces their permissions and records them as the author. Every
write the hub makes is also appended to the audit table.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from . import __version__
from . import chains as ch
from . import manual as mn
from .auth import COOKIE, Session, SessionStore, client_addr, cookie_kwargs, csrf_problem, current_session, optional_session
from .config import Settings, es_settings, octi_verify, secure_mkdir
from .discovery import DiscoveryError, discover
from .events import EventBus, sse
from .intel import host_intel
from .llm import SUMMARY_LABEL, ModelClient, ModelRefused, build_summary_prompt, parse_citations, timed
from .octi import (IR_STATUSES, MissingLabels, OctiClient, OctiError, OctiUnavailable, case_id_from, label_values,
                   norm_label)
from .resolve import CaseData, anchor_name, load_case, node_index, node_terms, other_customer, resolve
from .security import AddressAllowlist, PageCache, SecurityHeaders
from .store import Store
from .store import now_iso as store_now

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
# pinned layouts: the four views, plus one per drill-down level of the overview (a cluster, a subnet, a chain)
VIEW_RE = re.compile(r"^(overview|subnets|logflow|keyterrain|(cluster|subnet|chain):[A-Za-z0-9._ -]{1,80})$")
REPO = Path(__file__).resolve().parent.parent


class ApiError(Exception):
    def __init__(self, status: int, detail: str, code: str = "", **extra):
        super().__init__(detail)
        self.status, self.detail, self.code, self.extra = status, detail, code, extra


def find_static(settings: Settings) -> dict[str, Path]:
    names = {"matrix": "PARRYMATRIX.html", "map": "map.html", "schema": "assetmap-1.schema.json"}
    repo = {"matrix": REPO / "PARRYMATRIX.html", "map": REPO / "map" / "dist" / "map.html",
            "schema": REPO / "assetmap-1.schema.json"}
    dirs = [Path(settings.static_dir)] if settings.static_dir else []
    dirs.append(Path(__file__).parent / "static")
    out = {}
    for k, fn in names.items():
        for d in dirs:
            if (d / fn).is_file() and (d / fn).stat().st_size > 0:
                out[k] = d / fn
                break
        else:
            if repo[k].is_file() and repo[k].stat().st_size > 0:
                out[k] = repo[k]
    return out


class Hub:
    def __init__(self, settings: Settings, octi_transport=None, llm_transport=None):
        self.settings = settings
        if str(settings.db_path) != ":memory:":
            secure_mkdir(Path(settings.db_path).parent)
        self.store = Store(settings.db_path)
        self.sessions = SessionStore(settings.session_idle_minutes)
        self.events = EventBus()
        self.octi = (OctiClient(settings.octi_url, octi_verify(settings), settings.octi_timeout, transport=octi_transport)
                     if settings.octi_url else None)
        self.model = ModelClient(settings.model_url, settings.model_name, settings.model_api_key, settings.allow_remote_model,
                                 settings.model_timeout, settings.model_tier, transport=llm_transport)
        self.static = find_static(settings)
        self.pages = PageCache()
        self.discover_locks: dict[str, asyncio.Lock] = {}
        self.allowed_nets: list = []
        self._reach: tuple[float, bool | None] = (0.0, None)
        self._validator = None

    # ---------------------------------------------------------------------------- helpers
    def need_octi(self) -> OctiClient:
        if self.octi is None:
            raise ApiError(503, "OpenCTI is not configured on this hub. Run `parry init` and set the OpenCTI URL.", "NO_OCTI")
        return self.octi

    async def octi_reachable(self) -> bool | None:
        if self.octi is None:
            return None
        t, v = self._reach
        if time.time() - t > 30:
            v = await self.octi.reachable()
            self._reach = (time.time(), v)
        return v

    def invalidate(self, pm_case_id: str) -> None:
        self.store.cache_drop_prefix(f"{pm_case_id}|")

    def audit(self, s: Session, action: str, target: str | None, detail: dict | None = None) -> None:
        self.store.audit(f"{s.name} <{s.user_id}>", action, target, detail)

    def validator(self):
        if self._validator is None:
            import jsonschema
            p = self.static.get("schema")
            if not p:
                raise ApiError(500, "assetmap-1.schema.json is missing from this install.", "NO_SCHEMA")
            self._validator = jsonschema.Draft202012Validator(json.loads(p.read_text(encoding="utf-8")))
        return self._validator

    async def close(self) -> None:
        if self.octi:
            await self.octi.close()
        await self.model.close()
        self.store.close()


# ------------------------------------------------------------------------------------------- request bodies
class LoginReq(BaseModel):
    token: str = Field(min_length=8, max_length=300)


class DiscoverReq(BaseModel):
    model_config = {"populate_by_name": True}
    case: str | None = None
    from_: str = Field("now-7d", alias="from")
    to: str = "now"
    host_indices: str | None = None
    net_indices: str | None = None
    cidrs: list[str] | None = None
    subnet_v4: int = Field(24, ge=8, le=32)
    subnet_v6: int = Field(64, ge=16, le=128)


class BindingReq(BaseModel):
    octiCase: str = Field(min_length=8, max_length=600)
    customer: str = Field("", max_length=40)
    addLabel: bool = False


class LinkReq(BaseModel):
    octiId: str = Field(min_length=8, max_length=200)


class StatusReq(BaseModel):
    status: str | None = None


class NoteReq(BaseModel):
    content: str = Field(min_length=1, max_length=100_000)
    abstract: str = Field("", max_length=500)
    hosts: list[str] = Field(default_factory=list, max_length=100)
    modelAssisted: bool = False


class RefReq(BaseModel):
    node: str = Field(min_length=3, max_length=300)


class EndpointReq(BaseModel):
    node: str | None = Field(None, max_length=300)
    external: str | None = Field(None, max_length=253)


class StepReq(BaseModel):
    chain: str = Field(min_length=1, max_length=80)
    source: EndpointReq
    target: EndpointReq
    technique: str | None = Field(None, max_length=20)
    startTime: str
    stopTime: str | None = None
    evidence: str = Field("", max_length=20_000)
    noteId: str | None = Field(None, max_length=200)


class StepPatch(BaseModel):
    chain: str | None = Field(None, max_length=80)
    technique: str | None = Field(None, max_length=20)
    startTime: str | None = None
    stopTime: str | None = None
    evidence: str | None = Field(None, max_length=20_000)
    noteId: str | None = Field(None, max_length=200)


class ManualReq(BaseModel):
    kind: str | None = Field(None, max_length=20)             # host | external (fixed once created)
    name: str = Field("", max_length=253)
    ips: list[str] = Field(default_factory=list, max_length=16)
    value: str | None = Field(None, max_length=253)          # external: the IP address or domain
    subnet: str | None = Field(None, max_length=64)          # CIDR; worked out from the first IP when empty
    os: str = Field("", max_length=120)
    note: str = Field("", max_length=2000)


class LayoutReq(BaseModel):
    positions: dict[str, dict[str, float]]


# ------------------------------------------------------------------------------------------- ASGI guards
class CSRFGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            prob = csrf_problem(Request(scope))
            if prob:
                return await JSONResponse({"detail": prob, "code": "CSRF"}, status_code=403)(scope, receive, send)
        return await self.app(scope, receive, send)


# ------------------------------------------------------------------------------------------- app
def create_app(settings: Settings, *, octi_transport=None, llm_transport=None) -> FastAPI:
    hub = Hub(settings, octi_transport=octi_transport, llm_transport=llm_transport)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async def sweeper():
            while True:
                await asyncio.sleep(300)
                hub.sessions.sweep()
                hub.store.cache_sweep()
        task = asyncio.create_task(sweeper())
        try:
            yield
        finally:
            task.cancel()
            if not getattr(app.state, "external_lifecycle", False):   # `parry serve` restarts servers on one hub
                await hub.close()

    app = FastAPI(title="PARRY hub", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.hub = hub
    app.add_middleware(CSRFGuard)
    app.add_middleware(SecurityHeaders)
    app.add_middleware(AddressAllowlist, get_allowed=lambda: hub.allowed_nets)

    @app.exception_handler(ApiError)
    async def _api_error(request, e: ApiError):
        return JSONResponse({"detail": e.detail, "code": e.code, **e.extra}, status_code=e.status)

    @app.exception_handler(OctiError)
    async def _octi_error(request, e: OctiError):
        extra = {"labels": e.values} if isinstance(e, MissingLabels) else {}
        return JSONResponse({"detail": e.message, "code": e.code or type(e).__name__, **extra}, status_code=e.status)

    @app.exception_handler(mn.ManualError)
    async def _manual_error(request, e: mn.ManualError):
        return JSONResponse({"detail": e.detail, "code": e.code, **e.extra}, status_code=e.status)

    @app.exception_handler(ch.StepError)
    async def _step_error(request, e: ch.StepError):
        return JSONResponse({"detail": str(e), "code": "BAD_STEP"}, status_code=400)

    # ---------------------------------------------------------------------------- local helpers
    def check_case(cid: str) -> str:
        if not CASE_ID_RE.match(cid or ""):
            raise ApiError(400, "Bad case id.", "BAD_CASE_ID")
        return cid

    def need_binding(cid: str) -> dict:
        b = hub.store.get_binding(check_case(cid))
        if not b:
            raise ApiError(409, "This case is not bound to an OpenCTI case yet. Bind it in PARRYMATRIX: Case details -> OpenCTI case.",
                           "UNBOUND")
        return b

    def layered(cid: str) -> dict | None:
        """The latest published snapshot with the case's manual nodes laid over it (what every route calls the map)."""
        snap = hub.store.latest_snapshot(cid)
        if snap:
            snap["assetmap"] = mn.layer(snap["assetmap"], hub.store.manual_nodes(cid))
        return snap

    def need_snapshot(cid: str) -> dict:
        snap = layered(check_case(cid))
        if not snap:
            raise ApiError(404, "No asset map has been published for this case. Use Publish to map in PARRYMATRIX.", "NO_SNAPSHOT")
        return snap

    def find_node(snap: dict, node_id: str, kinds=("host", "ip")) -> dict:
        for n in snap["assetmap"].get("nodes") or []:
            if n.get("id") == node_id:
                if n.get("type") == "external" and "external" not in kinds:
                    raise ApiError(400, f"{n.get('value')} is an external address: in OpenCTI it is an observable, which carries "
                                   "no System, IR status or opnotes.", "BAD_NODE")
                if n.get("type") not in kinds:
                    raise ApiError(400, f"{node_id} is a {n.get('type')}; only hosts and IPs link to OpenCTI.", "BAD_NODE")
                return n
        raise ApiError(404, f"{node_id} is not in the latest asset map of this case.", "NO_NODE")

    async def case_data(s: Session, cid: str, b: dict, fresh: bool = False) -> CaseData:
        return await load_case(hub.need_octi(), hub.store, s.token, s.user_id, cid, b["octi_case_id"], fresh)

    async def linked_system(s: Session, cid: str, b: dict, node: dict, case: CaseData) -> dict:
        res = await resolve(hub.need_octi(), hub.store, s, cid, b, node, case)
        if res["status"] != "linked":
            raise ApiError(409, f"{node.get('label') or node['id']} is not linked to an OpenCTI System yet: link a match or "
                           "create its System first.", "NEEDS_LINK", node=node["id"], candidates=res["candidates"])
        return res["system"]

    def binding_view(b: dict) -> dict:
        o = hub.octi
        return {"bound": True, "pmCaseId": b["pm_case_id"], "octiCaseId": b["octi_case_id"], "octiCaseName": b.get("octi_case_name"),
                "customer": b["customer"], "boundBy": b["bound_by"], "boundAt": b["bound_at"],
                "url": o.link(b["octi_case_id"]) if o else None}

    async def anchor(s: Session, cid: str, b: dict, node: dict, extra_obs: list[dict] | None = None) -> dict:
        octi = hub.need_octi()
        terms = node_terms(node)
        name = anchor_name(terms, b["customer"])
        desc = f"{node['id']} · anchored from the PARRY asset map by {s.name}"
        system = await octi.system_add(s.token, name, desc)
        if not system.get("id"):
            raise ApiError(502, "OpenCTI did not return the new System.", "NO_SYSTEM")
        if other_customer(system.get("name") or "", b["customer"]):
            raise ApiError(409, f"OpenCTI returned {system.get('name')}, which belongs to another customer.", "WRONG_CUSTOMER")
        specs: list[tuple[str, str]] = []
        if terms.kind == "host":
            specs += [("Hostname", h) for h in (sorted(terms.fqdns) or sorted(terms.shorts))]
        specs += [("IPv6-Addr" if ":" in ip else "IPv4-Addr", ip) for ip in sorted(terms.ips)]
        obs = list(extra_obs or [])
        for kind, value in specs:
            if any((o.get("observable_value") or "").lower() == value.lower() for o in obs):
                continue
            obs.append(await octi.observable_add(s.token, kind, value))
        rel_ids = [(await octi.rel_add(s.token, system["id"], o["id"], "related-to"))["id"] for o in obs if o.get("id")]
        await octi.container_add(s.token, b["octi_case_id"], [system["id"], *[o["id"] for o in obs], *rel_ids])
        hub.store.set_alias(cid, node["id"], system["id"], "anchor", s.name)
        hub.invalidate(cid)
        hub.audit(s, "host.anchor", f"{cid}:{node['id']}", {"system": system["id"], "name": name,
                                                             "observables": [o.get("observable_value") for o in obs]})
        hub.events.publish(cid, "host.linked", {"node": node["id"], "octiId": system["id"], "created": True}, by=s.name)
        return system

    def page(name: str) -> Response:
        p = hub.static.get(name)
        if not p:
            return Response(f"{name} page is not built in this install.", status_code=404, media_type="text/plain")
        body, csp = hub.pages.get(p)
        return Response(body, media_type="text/html; charset=utf-8",
                        headers={"Content-Security-Policy": csp, "Cache-Control": "no-cache"})

    # ---------------------------------------------------------------------------- pages
    @app.get("/", include_in_schema=False)
    async def index():
        return page("matrix")

    @app.get("/map", include_in_schema=False)
    async def map_page():
        return page("map")

    @app.get("/assetmap-1.schema.json", include_in_schema=False)
    async def schema_file():
        p = hub.static.get("schema")
        if not p:
            return Response(status_code=404)
        return Response(p.read_bytes(), media_type="application/schema+json")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        return Response(status_code=204)

    @app.get("/api/openapi.json", include_in_schema=False)
    async def openapi(s: Session = Depends(current_session)):
        return app.openapi()

    # ---------------------------------------------------------------------------- health + auth
    @app.get("/api/health")
    async def health(request: Request):
        s = optional_session(request)
        out: dict[str, Any] = {"hub": True, "version": __version__, "profile": settings.profile,
                               "octi": {"configured": hub.octi is not None, "reachable": await hub.octi_reachable()},
                               "elastic": {"configured": bool(settings.es_url)}, "user": s.public() if s else None}
        if settings.es_url:
            out.update(ok=True, skipped=True)
        else:
            out.update(ok=False, error="ES_URL is not set: run `parry init` (or add it to .env) and restart the hub.")
        if s:
            out["defaults"] = {"host_indices": settings.host_indices, "net_indices": settings.net_indices,
                               "cidrs": settings.private_cidrs, "lookback": settings.default_lookback}
        return out

    @app.post("/api/auth/login")
    async def login(body: LoginReq, request: Request):
        octi = hub.need_octi()
        client = client_addr(request)
        if not hub.sessions.login_allowed(client):
            raise ApiError(429, "Too many login attempts from this address. Wait five minutes.", "RATE_LIMIT")
        token = body.token.strip()
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{8,300}", token):
            raise ApiError(400, "That does not look like an OpenCTI API token.", "BAD_TOKEN")
        me = await octi.me(token)
        if not me.get("id"):
            raise ApiError(401, "OpenCTI rejected that token.", "AUTH_REQUIRED")
        s = hub.sessions.create(me, token)
        hub.sessions.login_ok(client)
        hub.audit(s, "login", None, {"client": client})
        resp = JSONResponse(s.public())
        resp.set_cookie(COOKIE, s.sid, max_age=settings.session_idle_minutes * 60, **cookie_kwargs())
        return resp

    @app.post("/api/auth/logout")
    async def logout(request: Request):
        s = optional_session(request)
        if s:
            hub.audit(s, "logout", None)
            hub.sessions.delete(s.sid)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, **cookie_kwargs())
        return resp

    @app.get("/api/me")
    async def me(s: Session = Depends(current_session)):
        return s.public()

    # ---------------------------------------------------------------------------- Elastic discovery
    @app.post("/api/discover")
    async def api_discover(req: DiscoverReq, s: Session = Depends(current_session)):
        if not settings.es_url:
            raise ApiError(503, "ES_URL is not set: run `parry init` (or add it to .env) and restart the hub.", "NO_ES")
        key = check_case(req.case) if req.case else f"user:{s.user_id}"
        lock = hub.discover_locks.setdefault(key, asyncio.Lock())
        if lock.locked():
            raise ApiError(409, "A discovery run for this case is already in progress.", "BUSY")
        async with lock:
            hub.audit(s, "discover.start", key, {"from": req.from_, "to": req.to, "host_indices": req.host_indices,
                                                 "net_indices": req.net_indices})
            try:
                res = await discover(es_settings(settings), req.from_, req.to, req.host_indices or None, req.net_indices or None,
                                     req.cidrs or settings.private_cidrs, req.subnet_v4, req.subnet_v6)
            except DiscoveryError as e:
                hub.audit(s, "discover.error", key, {"error": str(e)[:300]})
                return JSONResponse({"error": str(e)}, status_code=400)
            except Exception as e:  # network, TLS, auth...
                hub.audit(s, "discover.error", key, {"error": f"{type(e).__name__}: {e}"[:300]})
                return JSONResponse({"error": f"{type(e).__name__}: {e}"[:500]}, status_code=502)
            hub.audit(s, "discover.done", key, {"hosts": len(res["hosts"]), "ips": len(res["ips"]), "took_s": res["took_s"]})
            return res

    # ---------------------------------------------------------------------------- cases, binding, asset map
    @app.get("/api/cases")
    async def cases(s: Session = Depends(current_session)):
        return {"cases": hub.store.list_cases()}

    @app.get("/api/cases/{case_id}/binding")
    async def get_binding(case_id: str, s: Session = Depends(current_session)):
        """{"bound": false} for a case not bound yet (a normal state, not an error: the map opens it without OpenCTI)."""
        b = hub.store.get_binding(check_case(case_id))
        return binding_view(b) if b else {"bound": False, "pmCaseId": case_id}

    @app.put("/api/cases/{case_id}/binding")
    async def put_binding(case_id: str, body: BindingReq, s: Session = Depends(current_session)):
        check_case(case_id)
        octi = hub.need_octi()
        octi_id = case_id_from(body.octiCase)
        case = await octi.case(s.token, octi_id)
        if not case:
            raise ApiError(404, "No Incident Response case with that id is visible to your OpenCTI account.", "NO_CASE")
        slug = body.customer.strip().lower()
        if slug and not SLUG_RE.match(slug):
            raise ApiError(400, "Customer slug: lower-case letters, digits, '.', '_' or '-' (max 40), e.g. acme.", "BAD_SLUG")
        custs = sorted({v[5:] for v in label_values(case) if v.startswith("cust:")})
        if len(custs) > 1:
            raise ApiError(409, f"The OpenCTI case has more than one customer label ({', '.join('cust:' + c for c in custs)}). "
                           "Keep exactly one.", "MULTI_CUST")
        if not custs:
            if not slug:
                raise ApiError(409, "The OpenCTI case has no cust: label. Enter the customer slug so the hub can add it.",
                               "NO_CUST_LABEL")
            if not body.addLabel:
                raise ApiError(409, f"The OpenCTI case has no cust: label. Add cust:{slug} to it?", "NO_CUST_LABEL",
                               label=f"cust:{slug}")
            ids = await octi.ensure_labels(s.token, [f"cust:{slug}"])
            await octi.object_label(s.token, octi_id, ids[f"cust:{slug}"], add=True)
            hub.audit(s, "case.label", f"{case_id}", {"octiCase": octi_id, "label": f"cust:{slug}"})
            custs = [slug]
        if slug and slug != custs[0]:
            raise ApiError(409, f"The OpenCTI case is labelled cust:{custs[0]}, but this case says {slug}. "
                           "Fix one of them: the hub will not guess.", "CUST_MISMATCH", label=f"cust:{custs[0]}")
        b = hub.store.set_binding(case_id, octi_id, case.get("name") or "", custs[0], s.name)
        hub.invalidate(case_id)
        hub.audit(s, "case.bind", case_id, {"octiCase": octi_id, "customer": custs[0]})
        return binding_view(b)

    @app.put("/api/cases/{case_id}/assetmap")
    async def put_assetmap(case_id: str, request: Request, s: Session = Depends(current_session)):
        check_case(case_id)
        raw = await request.body()
        if len(raw) > settings.max_assetmap_mb * 1024 * 1024:
            raise ApiError(413, f"Asset map larger than {settings.max_assetmap_mb} MB.", "TOO_LARGE")
        try:
            j = json.loads(raw)
        except ValueError:
            raise ApiError(400, "Body is not JSON.", "BAD_JSON")
        errs = sorted(hub.validator().iter_errors(j), key=lambda e: list(e.absolute_path))
        if errs:
            raise ApiError(422, "Not a valid parrymatrix.assetmap/1 export.", "BAD_ASSETMAP",
                           errors=[f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message[:200]}" for e in errs[:20]])
        if j["case"]["id"] != case_id:
            raise ApiError(409, f"This asset map belongs to case {j['case']['id']}, not {case_id}.", "CASE_MISMATCH")
        b = hub.store.get_binding(case_id)
        oc = j["case"].get("octiCaseId")
        if b and oc and oc.lower() != b["octi_case_id"]:
            raise ApiError(409, "The asset map names a different OpenCTI case than the one bound on the hub. Save the case "
                           "binding again in PARRYMATRIX, then publish.", "BINDING_MISMATCH")
        ids = {n["id"] for n in j["nodes"]}
        dangling = sum(1 for e in j["edges"] if e["source"] not in ids or e["target"] not in ids)
        meta = hub.store.add_snapshot(case_id, j, s.name)
        hub.audit(s, "snapshot.publish", case_id, {"nodes": len(j["nodes"]), "edges": len(j["edges"]), "bytes": len(raw)})
        hub.events.publish(case_id, "snapshot.published", {"publishedAt": meta["published_at"]}, by=s.name)
        return {"ok": True, "publishedAt": meta["published_at"], "publishedBy": s.name, "nodes": len(j["nodes"]),
                "edges": len(j["edges"]), "danglingEdges": dangling, "mapUrl": f"/map?case={case_id}"}

    @app.get("/api/cases/{case_id}/assetmap")
    async def get_assetmap(case_id: str, s: Session = Depends(current_session)):
        snap = need_snapshot(case_id)
        return JSONResponse(snap["assetmap"], headers={"X-Parry-Published-At": snap["published_at"],
                                                       "X-Parry-Published-By": snap["published_by"].encode("ascii", "replace").decode()})

    @app.get("/api/cases/{case_id}/map-status")
    async def map_status(case_id: str, s: Session = Depends(current_session)):
        """Whether this case has a published map yet (PARRYMATRIX's Open map button asks before it opens or publishes)."""
        meta = hub.store.snapshot_meta(check_case(case_id))
        return {"published": bool(meta), "publishedAt": meta and meta["published_at"], "publishedBy": meta and meta["published_by"],
                "bound": bool(hub.store.get_binding(case_id)), "mapUrl": f"/map?case={case_id}"}

    # ---------------------------------------------------------------------------- manual nodes (v2)
    @app.get("/api/cases/{case_id}/manual-nodes")
    async def manual_list(case_id: str, s: Session = Depends(current_session)):
        """What analysts added to this case's map by hand. `superseded` are entries a later publish made redundant."""
        rows = hub.store.manual_nodes(check_case(case_id))
        snap = hub.store.latest_snapshot(case_id)
        ids = {n.get("id") for n in (snap or {}).get("assetmap", {}).get("nodes") or []}
        return {"nodes": rows, "superseded": [r["id"] for r in rows if r["id"] in ids]}

    def manual_saved(s: Session, case_id: str, node: dict, action: str) -> dict:
        hub.store.put_manual(case_id, node, s.name)
        hub.invalidate(case_id)
        hub.audit(s, f"manual.{action}", f"{case_id}:{node['id']}",
                  {k: node.get(k) for k in ("type", "label", "ips", "ip", "value", "subnet", "os", "note") if node.get(k)})
        hub.events.publish(case_id, f"manual.{action}d", {"node": node["id"], "label": node.get("label")}, by=s.name)
        return {"ok": True, "node": node}

    @app.post("/api/cases/{case_id}/manual-nodes", status_code=201)
    async def manual_add(case_id: str, body: ManualReq, s: Session = Depends(current_session)):
        snap = need_snapshot(case_id)
        node = mn.build(body.model_dump(), snap["assetmap"], s.name, store_now())
        if hub.store.get_manual(case_id, node["id"]):
            raise ApiError(409, f"{node['label']} was already added to this map.", "EXISTS", node=node["id"])
        return manual_saved(s, case_id, node, "create")

    @app.put("/api/cases/{case_id}/manual-nodes/{node_id:path}")
    async def manual_edit(case_id: str, node_id: str, body: ManualReq, s: Session = Depends(current_session)):
        check_case(case_id)
        old = hub.store.get_manual(case_id, node_id)
        if not old:
            raise ApiError(404, f"{node_id} is not a manual node of this case.", "NO_NODE")
        snap = hub.store.latest_snapshot(case_id) or {"assetmap": {"nodes": [], "edges": []}}
        others = [m for m in hub.store.manual_nodes(case_id) if m["id"] != node_id]
        node = mn.build(body.model_dump(), mn.layer(snap["assetmap"], others), s.name, store_now(), existing=old)
        return manual_saved(s, case_id, node, "update")

    @app.delete("/api/cases/{case_id}/manual-nodes/{node_id:path}")
    async def manual_remove(case_id: str, node_id: str, s: Session = Depends(current_session)):
        """Takes the node off the map. Nothing is deleted in OpenCTI: a System or observable made for it stays there."""
        check_case(case_id)
        old = hub.store.get_manual(case_id, node_id)
        if not old or not hub.store.delete_manual(case_id, node_id):
            raise ApiError(404, f"{node_id} is not a manual node of this case.", "NO_NODE")
        hub.store.delete_alias(case_id, node_id)      # the hub's own pointer; the OpenCTI object is untouched
        hub.invalidate(case_id)
        hub.audit(s, "manual.delete", f"{case_id}:{node_id}", {"label": old.get("label"), "type": old.get("type")})
        hub.events.publish(case_id, "manual.deleted", {"node": node_id, "label": old.get("label")}, by=s.name)
        return {"ok": True}

    # ---------------------------------------------------------------------------- host intel
    @app.get("/api/cases/{case_id}/hosts/{node_id:path}/intel")
    async def intel(case_id: str, node_id: str, refresh: bool = False, s: Session = Depends(current_session)):
        b = need_binding(case_id)
        snap = need_snapshot(case_id)
        node = find_node(snap, node_id, ("host", "ip", "external"))
        octi = hub.need_octi()
        t0 = time.perf_counter()
        try:
            case = await case_data(s, case_id, b, fresh=refresh)
            if node["type"] == "external":
                return {**await external_intel(s, case_id, b, snap, node, case), "tookMs": round((time.perf_counter() - t0) * 1000)}
            res = await resolve(octi, hub.store, s, case_id, b, node, case)
            out = {"node": node_id, "status": res["status"], "binding": binding_view(b), "resolution": res}
            if res["status"] == "linked":
                node_of = await node_index(hub.store, case_id, b["customer"], case, snap["assetmap"].get("nodes"))
                out["intel"] = await host_intel(octi, s, b, case, res, node_terms(node), node_of)
        except OctiUnavailable as e:
            return {"node": node_id, "status": "offline", "detail": e.message, "binding": binding_view(b)}
        out["tookMs"] = round((time.perf_counter() - t0) * 1000)
        return out

    @app.post("/api/cases/{case_id}/hosts/{node_id:path}/link")
    async def link(case_id: str, node_id: str, body: LinkReq, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        node = find_node(snap, node_id)
        octi = hub.need_octi()
        obj = await octi.get_object(s.token, body.octiId)
        if not obj:
            raise ApiError(404, "That OpenCTI object does not exist or is not visible to you.", "NO_OBJECT")
        if obj.get("entity_type") == "System":
            other = other_customer(obj.get("name") or "", b["customer"])
            if other:
                raise ApiError(409, f"{obj.get('name')} belongs to customer {other}, not {b['customer']}.", "WRONG_CUSTOMER")
            case = await case_data(s, case_id, b)
            if obj["id"] not in case.systems:
                await octi.container_add(s.token, b["octi_case_id"], [obj["id"]])
            hub.store.set_alias(case_id, node_id, obj["id"], "manual", s.name)
            hub.invalidate(case_id)
            hub.audit(s, "host.link", f"{case_id}:{node_id}", {"system": obj["id"], "name": obj.get("name")})
            hub.events.publish(case_id, "host.linked", {"node": node_id, "octiId": obj["id"]}, by=s.name)
            return {"ok": True, "system": {"id": obj["id"], "name": obj.get("name"), "url": octi.link(obj["id"])}}
        if obj.get("entity_type") in ("Hostname", "IPv4-Addr", "IPv6-Addr"):
            system = await anchor(s, case_id, b, node, extra_obs=[obj])
            return {"ok": True, "created": True, "system": {"id": system["id"], "name": system.get("name"),
                                                           "url": octi.link(system["id"])}}
        raise ApiError(400, f"A host links to a System (or a Hostname / IP to anchor), not a {obj.get('entity_type')}.", "BAD_TARGET")

    def external_obs(case: CaseData, node: dict) -> dict | None:
        want = str(node.get("value") or "").lower()
        return next((o for o in case.observables.values() if o.get("entity_type") in ch.EXTERNAL_TYPES
                     and str(o.get("observable_value") or "").lower() == want), None)

    async def external_intel(s: Session, cid: str, b: dict, snap: dict, node: dict, case: CaseData) -> dict:
        """An external address is an observable, not a System: whether it is in the case yet, and the chain steps on it."""
        octi = hub.need_octi()
        obs = external_obs(case, node)
        out = {"node": node["id"], "external": True, "status": "linked" if obs else "none", "binding": binding_view(b),
               "resolution": {"observableType": node.get("kind")}}
        if obs:
            node_of = await node_index(hub.store, cid, b["customer"], case, snap["assetmap"].get("nodes"))
            steps = [st for st in (ch.rel_to_step(r, node_of, octi.link) for r in case.rels
                                   if obs["id"] in ((r.get("from") or {}).get("id"), (r.get("to") or {}).get("id"))) if st]
            out["resolution"]["observable"] = {"id": obs["id"], "type": obs.get("entity_type"),
                                               "value": obs.get("observable_value"), "url": octi.link(obs["id"])}
            out["intel"] = {"chainSteps": ch.order(steps), "counts": {"chainSteps": len(steps)}}
        return out

    @app.post("/api/cases/{case_id}/hosts/{node_id:path}/anchor")
    async def anchor_route(case_id: str, node_id: str, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        node = find_node(snap, node_id, ("host", "ip", "external"))
        if node["type"] == "external":      # conventions: attacker infrastructure is an observable in the case
            octi = hub.need_octi()
            obs = await octi.observable_add(s.token, node["kind"], node["value"])
            if not obs.get("id"):
                raise ApiError(502, "OpenCTI did not return the new observable.", "NO_OBSERVABLE")
            await octi.container_add(s.token, b["octi_case_id"], [obs["id"]])
            hub.invalidate(case_id)
            hub.audit(s, "external.anchor", f"{case_id}:{node_id}", {"observable": obs["id"], "type": node["kind"], "value": node["value"]})
            hub.events.publish(case_id, "host.linked", {"node": node_id, "octiId": obs["id"], "created": True}, by=s.name)
            return {"ok": True, "observable": {"id": obs["id"], "type": node["kind"], "value": node["value"], "url": octi.link(obs["id"])}}
        system = await anchor(s, case_id, b, node)
        return {"ok": True, "system": {"id": system["id"], "name": system.get("name"), "url": hub.need_octi().link(system["id"])}}

    @app.put("/api/cases/{case_id}/hosts/{node_id:path}/status")
    async def set_status(case_id: str, node_id: str, body: StatusReq, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        node = find_node(snap, node_id)
        new = (body.status or "").strip().lower() or None
        if new is not None and new not in IR_STATUSES:
            raise ApiError(400, f"IR status must be one of {', '.join(IR_STATUSES)} (or empty to clear).", "BAD_STATUS")
        octi = hub.need_octi()
        system = await linked_system(s, case_id, b, node, await case_data(s, case_id, b))
        obj = await octi.get_object(s.token, system["id"]) or {}
        current = [lab for lab in obj.get("objectLabel") or [] if norm_label(lab.get("value")).startswith("ir:")]
        want = f"ir:{new}" if new else None
        if want:
            ids = await octi.ensure_labels(s.token, [want])
            if all(norm_label(lab.get("value")) != want for lab in current):
                await octi.object_label(s.token, system["id"], ids[want], add=True)
        for lab in current:
            if norm_label(lab.get("value")) != want:
                await octi.object_label(s.token, system["id"], lab["id"], add=False)
        hub.invalidate(case_id)
        hub.audit(s, "host.status", f"{case_id}:{node_id}", {"system": system["id"], "status": new})
        hub.events.publish(case_id, "host.status", {"node": node_id, "status": new}, by=s.name)
        return {"ok": True, "status": new}

    @app.get("/api/cases/{case_id}/statuses")
    async def statuses(case_id: str, refresh: bool = False, s: Session = Depends(current_session)):
        """IR status of every map node whose System is in the case (node rings and the ir: filter)."""
        b = need_binding(case_id)
        snap = layered(case_id)
        try:
            case = await case_data(s, case_id, b, fresh=refresh)
        except OctiUnavailable as e:
            return {"status": "offline", "detail": e.message, "statuses": {}, "linked": []}
        node_of = await node_index(hub.store, case_id, b["customer"], case, (snap or {}).get("assetmap", {}).get("nodes"))
        out, linked = {}, set()
        for sysobj in case.systems.values():
            nid = node_of(sysobj)
            if not nid:
                continue
            linked.add(nid)
            ir = next((v[3:] for v in label_values(sysobj) if v.startswith("ir:")), None)
            if ir:
                out[nid] = ir
        return {"status": "ok", "statuses": out, "linked": sorted(linked)}

    # ---------------------------------------------------------------------------- opnotes
    @app.post("/api/cases/{case_id}/notes")
    async def add_note(case_id: str, body: NoteReq, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        octi = hub.need_octi()
        case = await case_data(s, case_id, b)
        systems, missing = [], []
        for nid in dict.fromkeys(body.hosts):
            node = find_node(snap, nid)
            res = await resolve(octi, hub.store, s, case_id, b, node, case)
            if res["status"] == "linked":
                systems.append(res["system"]["id"])
            else:
                missing.append(nid)
        if missing:
            raise ApiError(409, "Link or create a System for these hosts first, so the note attaches to them: "
                           + ", ".join(missing), "NEEDS_LINK", nodes=missing)
        labels = [f"cust:{b['customer']}"] + (["model-assisted"] if body.modelAssisted else [])
        lids = await octi.ensure_labels(s.token, labels)
        note = await octi.note_add(s.token, body.content, [b["octi_case_id"], *systems], abstract=body.abstract.strip(),
                                   label_ids=[lids[x] for x in labels], note_types=["analysis"])
        if not note.get("id"):
            raise ApiError(502, "OpenCTI did not return the new note.", "NO_NOTE")
        hub.invalidate(case_id)
        hub.audit(s, "note.create", case_id, {"note": note["id"], "hosts": body.hosts, "modelAssisted": body.modelAssisted,
                                               "chars": len(body.content)})
        hub.events.publish(case_id, "note.created", {"noteId": note["id"], "nodes": body.hosts}, by=s.name)
        return {"ok": True, "note": {"id": note["id"], "url": octi.link(note["id"]), "labels": label_values(note)}}

    @app.post("/api/cases/{case_id}/notes/{note_id}/refs")
    async def attach_host(case_id: str, note_id: str, body: RefReq, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        node = find_node(snap, body.node)
        octi = hub.need_octi()
        note = await octi.note(s.token, note_id)
        if not note:
            raise ApiError(404, "That note does not exist or is not visible to you.", "NO_NOTE")
        refs = {(e.get("node") or {}).get("id") for e in ((note.get("objects") or {}).get("edges") or [])}
        if b["octi_case_id"] not in refs:
            raise ApiError(409, "That note is not part of this case.", "NOT_IN_CASE")
        system = await linked_system(s, case_id, b, node, await case_data(s, case_id, b))
        if system["id"] not in refs:
            await octi.note_add_object(s.token, note_id, system["id"])
        hub.invalidate(case_id)
        hub.audit(s, "note.attach", f"{case_id}:{body.node}", {"note": note_id, "system": system["id"]})
        hub.events.publish(case_id, "note.attached", {"noteId": note_id, "node": body.node}, by=s.name)
        return {"ok": True}

    # ---------------------------------------------------------------------------- attack chains
    async def all_steps(s: Session, cid: str, b: dict, case: CaseData, snap: dict | None) -> list[dict]:
        node_of = await node_index(hub.store, cid, b["customer"], case, (snap or {}).get("assetmap", {}).get("nodes"))
        out = []
        for r in case.rels:
            st = ch.rel_to_step(r, node_of, hub.need_octi().link)
            if st:
                out.append(st)
        return out

    @app.get("/api/cases/{case_id}/chains")
    async def get_chains(case_id: str, refresh: bool = False, s: Session = Depends(current_session)):
        b = need_binding(case_id)
        snap = layered(case_id)
        try:
            case = await case_data(s, case_id, b, fresh=refresh)
        except OctiUnavailable as e:
            return {"status": "offline", "detail": e.message, "chains": []}
        steps = await all_steps(s, case_id, b, case, snap)
        return {"status": "ok", "chains": ch.group(steps), "count": len(steps)}

    async def endpoint_obj(s: Session, cid: str, b: dict, snap: dict, case: CaseData, ep: EndpointReq) -> dict:
        octi = hub.need_octi()
        if ep.external and ep.node:
            raise ch.StepError("An endpoint is either a map node or External, not both.")
        if ep.external:
            value = ep.external.strip()
            kind = ch.external_kind(value)
            return await octi.observable_add(s.token, kind, value.lower() if kind == "Domain-Name" else value)
        if ep.node:
            node = find_node(snap, ep.node)
            res = await resolve(octi, hub.store, s, cid, b, node, case)
            if res["status"] == "linked":
                return {"id": res["system"]["id"], "entity_type": "System", "name": res["system"]["name"]}
            if res["status"] == "possible":
                raise ApiError(409, f"{node.get('label') or node['id']} has possible matches in OpenCTI. Link one (or create "
                               "its System) from the Intel tab, then save the step again.", "NEEDS_LINK",
                               node=node["id"], candidates=res["candidates"])
            return await anchor(s, cid, b, node)
        raise ch.StepError("Each end of a step needs a host from the map or an External address.")

    async def add_technique(s: Session, b: dict, technique: str | None) -> str | None:
        if not technique:
            return None
        ap = await hub.need_octi().attack_pattern(s.token, technique)
        if not ap:
            return f"{technique} is not in this OpenCTI (import the MITRE ATT&CK dataset): only the ttp: label was set."
        await hub.need_octi().container_add(s.token, b["octi_case_id"], [ap["id"]])
        return None

    @app.post("/api/cases/{case_id}/chains/steps")
    async def add_step(case_id: str, body: StepReq, s: Session = Depends(current_session)):
        b, snap = need_binding(case_id), need_snapshot(case_id)
        octi = hub.need_octi()
        chain = ch.chain_slug(body.chain)
        technique = (body.technique or "").strip().upper() or None
        start = ch.parse_time(body.startTime, "start time")
        if not start:
            raise ch.StepError("A step needs a start time (first evidence).")
        stop = ch.parse_time(body.stopTime, "end time")
        if stop and stop < start:
            raise ch.StepError("The end time is before the start time.")
        ch.validate_external_position([], chain, bool(body.source.external), bool(body.target.external))
        if body.source.node and body.source.node == body.target.node:
            raise ch.StepError("Source and target are the same host.")
        case = await case_data(s, case_id, b)
        steps = await all_steps(s, case_id, b, case, snap)
        seq = ch.next_seq(steps, chain, start)
        labels = ch.labels_for(chain, technique, seq)
        lids = await octi.ensure_labels(s.token, labels)   # refuse before anything is written
        src = await endpoint_obj(s, case_id, b, snap, case, body.source)
        dst = await endpoint_obj(s, case_id, b, snap, case, body.target)
        if src["id"] == dst["id"]:
            raise ch.StepError("Source and target are the same host.")
        rel = await octi.rel_add(s.token, src["id"], dst["id"], "related-to", description=body.evidence.strip(),
                                 start_time=start, stop_time=stop, label_ids=[lids[norm_label(x)] for x in labels])
        if not rel.get("id"):
            raise ApiError(502, "OpenCTI did not return the new relationship.", "NO_REL")
        await octi.container_add(s.token, b["octi_case_id"], [rel["id"], src["id"], dst["id"]])
        warning = await add_technique(s, b, technique)
        if body.noteId:
            note = await octi.note(s.token, body.noteId)
            if note:
                await octi.note_add_object(s.token, body.noteId, rel["id"])
        hub.invalidate(case_id)
        node_of = await node_index(hub.store, case_id, b["customer"], await case_data(s, case_id, b), snap["assetmap"].get("nodes"))
        step = ch.rel_to_step(rel, node_of, octi.link) or {"id": rel["id"]}
        hub.audit(s, "step.create", f"{case_id}:{rel['id']}", {"chain": chain, "technique": technique, "start": start,
                                                              "source": src["id"], "target": dst["id"], "seq": seq})
        hub.events.publish(case_id, "step.created", {"stepId": rel["id"], "chain": chain}, by=s.name)
        return {"ok": True, "step": step, "warning": warning}

    async def step_in_case(s: Session, cid: str, b: dict, rel_id: str) -> tuple[dict, CaseData]:
        case = await case_data(s, cid, b, fresh=True)
        rel = next((r for r in case.rels if r["id"] == rel_id), None)
        if rel is None or not ch.parse_labels(label_values(rel))["isStep"]:
            raise ApiError(404, "That chain step is not in this case.", "NO_STEP")
        return rel, case

    @app.patch("/api/cases/{case_id}/chains/steps/{rel_id}")
    async def edit_step(case_id: str, rel_id: str, body: StepPatch, s: Session = Depends(current_session)):
        b = need_binding(case_id)
        snap = layered(case_id)
        octi = hub.need_octi()
        rel, case = await step_in_case(s, case_id, b, rel_id)
        given = body.model_fields_set
        cur = ch.parse_labels(label_values(rel))
        fields: dict[str, Any] = {}
        if "evidence" in given:
            fields["description"] = (body.evidence or "").strip()
        start = rel.get("start_time")
        if "startTime" in given:
            start = ch.parse_time(body.startTime, "start time")
            if not start:
                raise ch.StepError("A step needs a start time.")
            fields["start_time"] = start
        if "stopTime" in given:
            fields["stop_time"] = ch.parse_time(body.stopTime, "end time")
        if fields.get("stop_time") and fields["stop_time"] < (start or ""):
            raise ch.StepError("The end time is before the start time.")
        chain = ch.chain_slug(body.chain) if "chain" in given and body.chain else (cur["chain"] or "unnamed")
        technique = cur["technique"]
        if "technique" in given:
            technique = (body.technique or "").strip().upper() or None
        seq = cur["seq"]
        if "chain" in given or "startTime" in given:
            steps = await all_steps(s, case_id, b, case, snap)
            seq = ch.next_seq(steps, chain, start, exclude_id=rel_id)
        want = set(ch.labels_for(chain, technique, seq))
        have = {norm_label(lab["value"]): lab["id"] for lab in rel.get("objectLabel") or []
                if norm_label(lab["value"]).startswith(("chain:", "ttp:", "seq:")) or norm_label(lab["value"]) == "attack-chain"}
        if fields:
            await octi.rel_patch(s.token, rel_id, fields)
        add = [x for x in want if x not in have]
        if add:
            ids = await octi.ensure_labels(s.token, add)
            for x in add:
                await octi.rel_label(s.token, rel_id, ids[x], add=True)
        for v, lid in have.items():
            if v not in want:
                await octi.rel_label(s.token, rel_id, lid, add=False)
        warning = await add_technique(s, b, technique) if "technique" in given else None
        if "noteId" in given and body.noteId:
            if await octi.note(s.token, body.noteId):
                await octi.note_add_object(s.token, body.noteId, rel_id)
        hub.invalidate(case_id)
        hub.audit(s, "step.update", f"{case_id}:{rel_id}", {"fields": sorted(given)})
        hub.events.publish(case_id, "step.updated", {"stepId": rel_id, "chain": chain}, by=s.name)
        fresh = await octi.relationship(s.token, rel_id) or rel
        node_of = await node_index(hub.store, case_id, b["customer"], await case_data(s, case_id, b),
                                   (snap or {}).get("assetmap", {}).get("nodes"))
        return {"ok": True, "step": ch.rel_to_step(fresh, node_of, octi.link), "warning": warning}

    @app.delete("/api/cases/{case_id}/chains/steps/{rel_id}")
    async def delete_step(case_id: str, rel_id: str, s: Session = Depends(current_session)):
        b = need_binding(case_id)
        rel, _ = await step_in_case(s, case_id, b, rel_id)
        await hub.need_octi().rel_delete(s.token, rel_id)
        hub.invalidate(case_id)
        hub.audit(s, "step.delete", f"{case_id}:{rel_id}", {"chain": ch.parse_labels(label_values(rel))["chain"],
                                                           "source": (rel.get("from") or {}).get("id"),
                                                           "target": (rel.get("to") or {}).get("id")})
        hub.events.publish(case_id, "step.deleted", {"stepId": rel_id}, by=s.name)
        return {"ok": True}

    # ---------------------------------------------------------------------------- layouts
    @app.get("/api/cases/{case_id}/layout/{view}")
    async def get_layout(case_id: str, view: str, s: Session = Depends(current_session)):
        if not VIEW_RE.match(view):
            raise ApiError(400, "Unknown view.", "BAD_VIEW")
        lay = hub.store.get_layout(check_case(case_id), view)
        return {"view": view, "positions": lay["positions"] if lay else {}, "updatedBy": lay and lay["updated_by"],
                "updatedAt": lay and lay["updated_at"]}

    @app.put("/api/cases/{case_id}/layout/{view}")
    async def put_layout(case_id: str, view: str, body: LayoutReq, s: Session = Depends(current_session)):
        if not VIEW_RE.match(view):
            raise ApiError(400, "Unknown view.", "BAD_VIEW")
        if len(body.positions) > 50_000:
            raise ApiError(413, "Too many pinned nodes.", "TOO_LARGE")
        pos = {k[:300]: {"x": float(v.get("x", 0)), "y": float(v.get("y", 0))} for k, v in body.positions.items()}
        hub.store.set_layout(check_case(case_id), view, pos, s.name)
        return {"ok": True, "count": len(pos)}

    # ---------------------------------------------------------------------------- live updates
    @app.get("/api/cases/{case_id}/events")
    async def events(case_id: str, request: Request, s: Session = Depends(current_session)):
        check_case(case_id)
        sub = hub.events.subscribe(case_id, s.user_id, s.name)
        sid = s.sid

        async def gen():
            try:
                yield "retry: 3000\n\n"
                yield sse({"id": 0, "type": "hello", "case": case_id, "users": hub.events.presence(case_id), "you": s.name})
                while True:
                    if await request.is_disconnected():
                        break
                    if hub.sessions.peek(sid) is None:
                        yield sse({"id": 0, "type": "hello", "case": case_id, "loggedOut": True})
                        break
                    try:
                        msg = await asyncio.wait_for(sub.queue.get(), timeout=15)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield sse(msg)
            finally:
                hub.events.unsubscribe(sub)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # ---------------------------------------------------------------------------- local model
    @app.get("/api/model")
    async def model_status(s: Session = Depends(current_session)):
        return await hub.model.status()

    @app.post("/api/cases/{case_id}/hosts/{node_id:path}/summary")
    async def summarize(case_id: str, node_id: str, s: Session = Depends(current_session)):
        st = await hub.model.status()
        if not st["available"]:
            raise ApiError(409, st["reason"] or "No local model available.", "MODEL_UNAVAILABLE")
        b, snap = need_binding(case_id), need_snapshot(case_id)
        node = find_node(snap, node_id)
        octi = hub.need_octi()
        case = await case_data(s, case_id, b)
        res = await resolve(octi, hub.store, s, case_id, b, node, case)
        if res["status"] != "linked":
            raise ApiError(409, "Link the host to its OpenCTI System first.", "NEEDS_LINK", candidates=res["candidates"])
        node_of = await node_index(hub.store, case_id, b["customer"], case, snap["assetmap"].get("nodes"))
        info = await host_intel(octi, s, b, case, res, node_terms(node), node_of)
        msgs, refs = build_summary_prompt(node, info["opnotes"], info["chainSteps"], info["irStatus"], st["tier"])
        try:
            (text, usage, model), ms = await timed(hub.model.chat(msgs))
        except ModelRefused as e:
            raise ApiError(409, str(e), "MODEL_REFUSED")
        except Exception as e:
            raise ApiError(502, f"The local model failed: {type(e).__name__}.", "MODEL_ERROR")
        cit = parse_citations(text, refs)
        hub.audit(s, "model.summary", f"{case_id}:{node_id}", {"model": model, "notes": len(info["opnotes"]),
                                                               "steps": len(info["chainSteps"]), "ms": ms, "uncited": cit["uncited"]})
        return {"label": SUMMARY_LABEL, "text": text.strip(), **cit, "model": model, "tookMs": ms,
                "noteCount": len(info["opnotes"]), "stepCount": len(info["chainSteps"])}

    return app
