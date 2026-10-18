"""Egress scope proxy: every DAST connection is re-validated (incl. fresh DNS) before it leaves.

Binds to 127.0.0.1 only, requires a per-run Proxy-Authorization token, supports CONNECT and
absolute-form HTTP. Upstream connections go to the *validated IP* (no second resolution -> no
DNS-rebinding window). Cooperative: scanners must be configured to use it.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from secaudit.logging import Output
from secaudit.scope.guard import ScopeGuard

_HEAD_LIMIT = 64 * 1024


IDLE_TIMEOUT = 120.0  # seconds without data in one direction before a tunnel is torn down


@dataclass
class ProxyStats:
    allowed: int = 0
    blocked: int = 0
    errors: int = 0
    blocked_hosts: dict[str, int] = field(default_factory=dict)


class EgressProxy:
    def __init__(self, guard: ScopeGuard, out: Output, *, breaker_threshold: int = 25,
                 require_token: bool = True) -> None:
        self.guard = guard
        self.require_token = require_token
        self.out = out
        self.stats = ProxyStats()
        self.token = secrets.token_urlsafe(24)
        self.breaker_threshold = breaker_threshold
        self.tripped = False
        self._bad_streak = 0
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[object]] = set()
        self.port = 0

    # -- lifecycle -----------------------------------------------------------
    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        self.out.audit("proxy_start", port=self.port)
        self.out.verbose(f"egress proxy listening on 127.0.0.1:{self.port}")

    async def stop(self) -> None:
        if self._server:
            self._server.close()
        # Open tunnels must not keep wait_closed() waiting forever: cancel them first.
        pending = [t for t in self._tasks if not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.wait(pending, timeout=5)
        if self._server:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._server.wait_closed(), timeout=5)
        self.out.audit("proxy_stop", **self.stats.__dict__)

    def url(self, host: str = "127.0.0.1") -> str:
        """host='host.docker.internal' for scanners running in Docker."""
        cred = f"secaudit:{self.token}@" if self.require_token else ""
        return f"http://{cred}{host}:{self.port}"

    # -- request handling ---------------------------------------------------
    def _authorized(self, headers: dict[str, str]) -> bool:
        if not self.require_token:       # for tools that cannot send proxy credentials (testssl.sh)
            return True
        auth = headers.get("proxy-authorization", "")
        if not auth.lower().startswith("basic "):
            return False
        try:
            user_pass = base64.b64decode(auth[6:]).decode()
        except (ValueError, UnicodeError):
            return False
        return secrets.compare_digest(user_pass.partition(":")[2], self.token)

    async def _deny(self, w: asyncio.StreamWriter, code: int, msg: str) -> None:
        body = f"secaudit egress proxy: {msg}\n".encode()
        w.write(f"HTTP/1.1 {code} Denied\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n".encode() + body)
        with contextlib.suppress(ConnectionError):
            await w.drain()
        w.close()

    def _bad(self, host: str, reason: str) -> None:
        self.stats.blocked += 1
        self.stats.blocked_hosts[host] = self.stats.blocked_hosts.get(host, 0) + 1
        self.out.audit("proxy_block", host=host, reason=reason)
        self.out.debug(f"proxy BLOCK {host}: {reason}")

    def _note_result(self, ok: bool) -> None:
        self._bad_streak = 0 if ok else self._bad_streak + 1
        if self._bad_streak >= self.breaker_threshold and not self.tripped:
            self.tripped = True
            self.out.audit("proxy_circuit_open", streak=self._bad_streak)
            self.out.warn("egress proxy circuit breaker open: too many upstream failures, refusing traffic")

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        await self._handle_inner(r, w)

    async def _handle_inner(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        # Tolerant head parsing: bare-LF line endings are accepted, and a CONNECT request line without
        # a terminating blank line (testssl.sh sends exactly that) is served after a short idle wait.
        raw_lines: list[bytes] = []
        total = 0
        try:
            first = await asyncio.wait_for(r.readline(), timeout=30)
            raw_lines.append(first)
            is_connect = first.upper().startswith(b"CONNECT ")
            while first.strip():
                try:
                    ln = await asyncio.wait_for(r.readline(), timeout=1.0 if is_connect else 30)
                except TimeoutError:
                    if is_connect:
                        break
                    raise
                if not ln.strip():
                    break
                raw_lines.append(ln)
                total += len(ln)
                if total > _HEAD_LIMIT:
                    await self._deny(w, 431, "header too large")
                    return
        except (TimeoutError, ConnectionError, ValueError):
            w.close()
            return
        lines = [ln.decode("latin-1").rstrip("\r\n") for ln in raw_lines]
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            await self._deny(w, 400, "bad request line")
            return
        headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:] if ":" in ln)}
        if not self._authorized(headers):
            self._bad("<unauthenticated>", "missing/invalid proxy token")
            await self._deny(w, 407, "proxy authentication required")
            return
        if self.tripped:
            await self._deny(w, 503, "circuit breaker open")
            return

        if method.upper() == "CONNECT":
            host, _, port_s = target.rpartition(":")
            host = host.strip("[]")
            if not port_s.isdigit():
                await self._deny(w, 400, "bad CONNECT target")
                return
            await self._tunnel(r, w, host, int(port_s), None)
            return

        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            await self._deny(w, 400, "absolute-form http URL required")
            return
        if parts.username is not None or "@" in parts.netloc:
            self._bad(parts.netloc, "userinfo in URL")
            await self._deny(w, 403, "blocked: userinfo in URL")
            return
        port = parts.port or 80
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        fwd = [f"{method} {path} {version}"]
        for hl in lines[1:]:
            name = hl.split(":", 1)[0].lower()
            if hl and name not in ("proxy-authorization", "proxy-connection", "connection"):
                fwd.append(hl)
        fwd.append("Connection: close")
        await self._tunnel(r, w, parts.hostname, port, ("\r\n".join(fwd) + "\r\n\r\n").encode("latin-1"))

    async def _tunnel(self, r: asyncio.StreamReader, w: asyncio.StreamWriter,
                      host: str, port: int, initial: bytes | None) -> None:
        d = await self.guard.resolve_and_check(host, port)
        if not d.allowed:
            self._bad(host, d.reason)
            await self._deny(w, 403, f"blocked: {d.reason}")
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(d.ips[0], port), timeout=15)
        except (OSError, TimeoutError) as e:
            self.stats.errors += 1
            self._note_result(False)
            self.out.audit("proxy_upstream_error", host=host, port=port, error=str(e))
            await self._deny(w, 502, "upstream connect failed")
            return
        self.stats.allowed += 1
        self.out.audit("proxy_allow", host=host, port=port, ip=d.ips[0])
        self.out.debug(f"proxy ALLOW {host}:{port} -> {d.ips[0]}")
        if initial is None:
            w.write(b"HTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\n")  # CL: rawhttp (nuclei) waits for a body otherwise
            await w.drain()
        else:
            uw.write(initial)

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, watch: bool) -> None:
            """Copy src->dst. EOF on src only half-closes dst (HTTP clients may shut down their write side
            and still wait for the response); both sockets are closed once both directions are done."""
            first = True
            try:
                while chunk := await asyncio.wait_for(src.read(65536), timeout=IDLE_TIMEOUT):
                    if watch and first and initial is not None:
                        self._note_result(not (chunk.startswith(b"HTTP/1.") and chunk[9:10] == b"5"))
                    first = False
                    dst.write(chunk)
                    await dst.drain()
                if dst.can_write_eof():
                    dst.write_eof()
            except (ConnectionError, asyncio.CancelledError, OSError, TimeoutError):
                pass

        up = asyncio.ensure_future(pipe(r, uw, False))
        down = asyncio.ensure_future(pipe(ur, w, True))
        try:
            # Server done (closed) -> response complete; a client keeping its side open (keep-alive) must not
            # hold the tunnel. Client done first -> wait for the response (bounded by the idle timeout).
            done, _ = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
            if down not in done:
                await down
        finally:
            for t in (up, down):
                t.cancel()
            for wr in (uw, w):
                with contextlib.suppress(Exception):
                    wr.close()
