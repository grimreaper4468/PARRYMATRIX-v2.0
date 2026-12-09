"""Login with an OpenCTI token, in-memory sessions, CSRF checks.

* POST /api/auth/login {token}: the hub runs OpenCTI's `me` query with that token. On success it creates a
  session and sets an HttpOnly, Secure, SameSite=Strict cookie. The token is kept in this process's memory
  only (never in SQLite, never logged), so a hub restart logs everyone out.
* Sessions expire after `session_idle_minutes` without a request (8 h by default).
* Every state-changing /api request must carry `X-Requested-With`, and its Origin (when the browser sends one)
  must be this hub's own origin. Combined with SameSite=Strict that stops cross-site request forgery.
"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from fastapi import HTTPException, Request

COOKIE = "parry_session"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
LOGIN_WINDOW_S = 300
LOGIN_MAX_ATTEMPTS = 10


@dataclass
class Session:
    sid: str
    user_id: str
    name: str
    email: str
    token: str = field(repr=False)
    capabilities: list[str] = field(default_factory=list)
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def can(self, cap: str) -> bool:
        caps = set(self.capabilities)
        return "BYPASS" in caps or cap in caps or any(c.startswith(cap + "_") for c in caps)

    def public(self) -> dict:
        return {"id": self.user_id, "name": self.name, "email": self.email, "capabilities": self.capabilities}


class SessionStore:
    def __init__(self, idle_minutes: int = 480):
        self.idle = idle_minutes * 60
        self._s: dict[str, Session] = {}
        self._lock = threading.Lock()
        self._attempts: dict[str, deque] = defaultdict(deque)

    def create(self, user: dict, token: str) -> Session:
        sid = secrets.token_urlsafe(32)
        caps = sorted({c.get("name") for c in (user.get("capabilities") or []) if isinstance(c, dict) and c.get("name")})
        s = Session(sid=sid, user_id=user["id"], name=user.get("name") or user.get("user_email") or user["id"],
                    email=user.get("user_email") or "", token=token, capabilities=caps)
        with self._lock:
            self._s[sid] = s
        return s

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        now = time.time()
        with self._lock:
            s = self._s.get(sid)
            if s is None:
                return None
            if now - s.last_seen > self.idle:
                del self._s[sid]
                return None
            s.last_seen = now
            return s

    def peek(self, sid: str | None) -> Session | None:
        """Like get() but does not count as activity (an open event stream must not keep a session alive)."""
        if not sid:
            return None
        with self._lock:
            s = self._s.get(sid)
            if s is None or time.time() - s.last_seen > self.idle:
                return None
            return s

    def delete(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                self._s.pop(sid, None)

    def sweep(self) -> int:
        now = time.time()
        with self._lock:
            dead = [k for k, s in self._s.items() if now - s.last_seen > self.idle]
            for k in dead:
                del self._s[k]
            return len(dead)

    def count(self) -> int:
        with self._lock:
            return len(self._s)

    # ---- login throttling (per client address)
    def login_allowed(self, client: str) -> bool:
        now = time.time()
        q = self._attempts[client]
        while q and now - q[0] > LOGIN_WINDOW_S:
            q.popleft()
        if len(q) >= LOGIN_MAX_ATTEMPTS:
            return False
        q.append(now)
        return True

    def login_ok(self, client: str) -> None:
        self._attempts.pop(client, None)


def cookie_kwargs(secure: bool = True) -> dict:
    return {"httponly": True, "secure": secure, "samesite": "strict", "path": "/"}


def client_addr(request: Request) -> str:
    return request.client.host if request.client else "?"


def current_session(request: Request) -> Session:
    """FastAPI dependency: the logged-in analyst, or 401."""
    hub = request.app.state.hub
    s = hub.sessions.get(request.cookies.get(COOKIE))
    if s is None:
        raise HTTPException(status_code=401, detail="Login required.")
    return s


def optional_session(request: Request) -> Session | None:
    return request.app.state.hub.sessions.get(request.cookies.get(COOKIE))


def _origin_of(url: str) -> str:
    p = urlsplit(url)
    if not p.scheme or not p.netloc:
        return ""
    return f"{p.scheme}://{p.netloc}".lower()


def expected_origin(request: Request) -> str:
    host = request.headers.get("host") or (request.url.netloc if request.url else "")
    return f"{request.url.scheme}://{host}".lower()


def csrf_problem(request: Request) -> str | None:
    """None if the request may change state, else the reason it may not."""
    if request.method not in UNSAFE or not request.url.path.startswith("/api/"):
        return None
    if not request.headers.get("x-requested-with"):
        return "Missing X-Requested-With header."
    sfs = request.headers.get("sec-fetch-site")
    if sfs and sfs not in ("same-origin", "none"):
        return f"Cross-site request refused (Sec-Fetch-Site: {sfs})."
    origin = request.headers.get("origin")
    if origin is not None:
        if origin == "null" or not hmac.compare_digest(_origin_of(origin), expected_origin(request)):
            return "Origin does not match this hub."
    else:
        ref = request.headers.get("referer")
        if ref and _origin_of(ref) != expected_origin(request):
            return "Referer does not match this hub."
    return None
