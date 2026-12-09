"""Security headers, a strict Content-Security-Policy for the two pages, and the share-mode address allowlist.

The PARRYMATRIX page and the map viewer are single self-contained files with inline scripts, so the CSP
allows exactly those scripts by SHA-256 hash: no 'unsafe-inline', no eval, no remote script. Inline styles
are allowed (style attributes are used throughout); fonts may come from Google Fonts.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from pathlib import Path

from starlette.responses import JSONResponse

SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S | re.I)

BASE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
API_CSP = "default-src 'none'; frame-ancestors 'none'"


def inline_script_hashes(html: str) -> list[str]:
    """CSP hashes for every executable inline <script> (JSON data blocks are not scripts)."""
    out = []
    for m in SCRIPT_RE.finditer(html):
        attrs = m.group("attrs").lower()
        if "src=" in attrs:
            continue
        t = re.search(r'type\s*=\s*["\']?([^"\'\s>]+)', attrs)
        if t and t.group(1) not in ("text/javascript", "module", "application/javascript"):
            continue  # application/json etc. are not executed
        digest = hashlib.sha256(m.group("body").encode("utf-8")).digest()
        out.append("'sha256-" + base64.b64encode(digest).decode() + "'")
    return out


def page_csp(html: str) -> str:
    hashes = " ".join(dict.fromkeys(inline_script_hashes(html)))
    return ("default-src 'none'; "
            f"script-src {hashes}; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")


class PageCache:
    """Serves a static page with its CSP; re-reads the file when it changes (edit without restart)."""

    def __init__(self):
        self._c: dict[str, tuple[float, bytes, str]] = {}

    def get(self, path: Path) -> tuple[bytes, str]:
        mt = path.stat().st_mtime
        hit = self._c.get(str(path))
        if hit and hit[0] == mt:
            return hit[1], hit[2]
        html = path.read_text(encoding="utf-8")
        body = html.encode("utf-8")
        csp = page_csp(html)
        self._c[str(path)] = (mt, body, csp)
        return body, csp


class SecurityHeaders:
    """Pure ASGI (not BaseHTTPMiddleware) so SSE streams and disconnect detection are untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        is_api = scope.get("path", "").startswith("/api/")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                have = {k.decode("latin-1").lower() for k, _ in headers}
                extra = dict(BASE_HEADERS)
                if is_api:
                    extra["Content-Security-Policy"] = API_CSP
                    extra["Cache-Control"] = "no-store"
                for k, v in extra.items():
                    if k.lower() not in have:
                        headers.append((k.encode("latin-1"), v.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


def parse_cidrs(cidrs: list[str]) -> list[ipaddress._BaseNetwork]:
    return [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip()]


class AddressAllowlist:
    """Share mode: only this laptop and the team's subnet(s) may connect at all."""

    def __init__(self, app, get_allowed):
        self.app = app
        self.get_allowed = get_allowed

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            nets = self.get_allowed()
            if nets:
                host = (scope.get("client") or ("", 0))[0]
                try:
                    ip = ipaddress.ip_address(host)
                except ValueError:
                    ip = None
                if ip is None or not (ip.is_loopback or any(ip in n for n in nets)):
                    resp = JSONResponse({"detail": "This address is not allowed to use this hub."}, status_code=403)
                    return await resp(scope, receive, send)
        return await self.app(scope, receive, send)
