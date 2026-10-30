"""Access control for a UI without user accounts: client CIDR allowlist, Host check (DNS rebinding),
CSRF header + Origin check on every state-changing request, and browser hardening headers.

Pure ASGI (no BaseHTTPMiddleware) so Server-Sent-Event streams are never buffered."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from urllib.parse import urlsplit

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]

CSRF_HEADER = "x-secaudit-csrf"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

# styles: Tailwind/Recharts/CodeMirror set inline styles; scripts stay strictly same-origin
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "font-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
       "form-action 'self'; object-src 'none'")
SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


def host_only(value: str) -> str:
    """'Example.com:8080' -> 'example.com'; '[::1]:80' -> '::1'."""
    v = value.strip().lower()
    if v.startswith("["):
        return v[1:].split("]")[0]
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


class AccessControl:
    def __init__(self, app: Any, allow_cidrs: list[str], allowed_hosts: list[str]) -> None:
        self.app = app
        self.nets = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]
        self.hosts = {host_only(h) for h in allowed_hosts}

    # -- helpers
    def client_allowed(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in n for n in self.nets)

    def origin_allowed(self, origin: str, host_header: str) -> bool:
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        # same origin as the Host the browser used, and that Host must itself be allowed
        return parts.netloc.lower() == host_header.strip().lower() and parts.hostname.lower() in self.hosts

    @staticmethod
    async def _deny(send: Send, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}}).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                   (b"cache-control", b"no-store")] + [(k.encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":      # not used; refuse instead of bypassing the checks
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        client = scope.get("client")
        if not self.client_allowed(client[0] if client else None):
            await self._deny(send, 403, "client_not_allowed", "this client address is not allowed (webui.allow_cidrs)")
            return
        host = headers.get("host", "")
        if host_only(host) not in self.hosts:
            await self._deny(send, 403, "host_not_allowed", "unexpected Host header (webui.allowed_hosts)")
            return
        method = scope["method"].upper()
        if method in UNSAFE:
            if headers.get(CSRF_HEADER) != "1":
                await self._deny(send, 403, "csrf", "missing header X-Secaudit-CSRF: 1")
                return
            if "origin" in headers and not self.origin_allowed(headers["origin"], host):
                await self._deny(send, 403, "origin", "cross-origin request refused")
                return
            if headers.get("content-length", "0") not in ("", "0") and \
                    not headers.get("content-type", "").lower().startswith("application/json"):
                await self._deny(send, 415, "content_type", "Content-Type must be application/json")
                return
        elif method == "OPTIONS":                # no CORS: preflights are never answered positively
            await self._deny(send, 403, "cors", "cross-origin requests are not supported")
            return

        is_api = scope["path"].startswith("/api/")

        async def send_wrapper(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                present = {k.decode("latin-1").lower() for k, _ in hdrs}
                for k, v in SECURITY_HEADERS.items():
                    if k not in present:             # endpoints (e.g. the report iframe) may set stricter/own values
                        hdrs.append((k.encode(), v.encode()))
                if is_api and "cache-control" not in present:
                    hdrs.append((b"cache-control", b"no-store"))
                message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, receive, send_wrapper)
