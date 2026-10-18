import asyncio
import base64

from secaudit.config.models import ScopeConfig, ScopeEntry
from secaudit.logging import Output
from secaudit.scope.guard import ScopeGuard
from secaudit.scope.proxy import EgressProxy


async def _origin():
    async def h(r, w):
        await r.readuntil(b"\r\n\r\n")
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await w.drain()
        w.close()
    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _req(proxy, raw: bytes, auth=True) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
    if auth:
        cred = base64.b64encode(f"secaudit:{proxy.token}".encode()).decode()
        raw = raw.replace(b"\r\n\r\n", f"\r\nProxy-Authorization: Basic {cred}\r\n\r\n".encode(), 1)
    w.write(raw)
    await w.drain()
    data = await asyncio.wait_for(r.read(), 10)
    w.close()
    return data


def _guard(port):
    return ScopeGuard(ScopeConfig(allow=[ScopeEntry(host="127.0.0.1", ports=[port])]))


def test_allows_in_scope_and_blocks_rest():
    async def main():
        origin, oport = await _origin()
        p = EgressProxy(_guard(oport), Output())
        await p.start()
        ok = await _req(p, f"GET http://127.0.0.1:{oport}/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        blocked = await _req(p, b"GET http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n")
        wrong_port = await _req(p, f"GET http://127.0.0.1:{oport + 1}/ HTTP/1.1\r\n\r\n".encode())
        connect_bad = await _req(p, b"CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n")
        noauth = await _req(p, f"GET http://127.0.0.1:{oport}/ HTTP/1.1\r\n\r\n".encode(), auth=False)
        await p.stop()
        origin.close()
        return p, ok, blocked, wrong_port, connect_bad, noauth
    p, ok, blocked, wrong_port, connect_bad, noauth = asyncio.run(main())
    assert ok.endswith(b"ok") and b"200" in ok.split(b"\r\n")[0]
    assert b" 403 " in blocked.split(b"\r\n")[0]
    assert b" 403 " in wrong_port.split(b"\r\n")[0]
    assert b" 403 " in connect_bad.split(b"\r\n")[0]
    assert b" 407 " in noauth.split(b"\r\n")[0]
    assert p.stats.allowed == 1 and p.stats.blocked >= 4
    assert "evil.example" in p.stats.blocked_hosts


def test_connect_tunnel_in_scope():
    async def main():
        origin, oport = await _origin()
        p = EgressProxy(_guard(oport), Output())
        await p.start()
        r, w = await asyncio.open_connection("127.0.0.1", p.port)
        cred = base64.b64encode(f"x:{p.token}".encode()).decode()
        w.write(f"CONNECT 127.0.0.1:{oport} HTTP/1.1\r\nProxy-Authorization: Basic {cred}\r\n\r\n".encode())
        est = await r.readuntil(b"\r\n\r\n")
        w.write(b"GET / HTTP/1.1\r\n\r\n")
        body = await asyncio.wait_for(r.read(), 10)
        w.close()
        await p.stop()
        origin.close()
        return est, body
    est, body = asyncio.run(main())
    assert b"200" in est and body.endswith(b"ok")
    assert b"Content-Length: 0" in est        # regression: nuclei's rawhttp hung waiting for a body


def test_circuit_breaker():
    async def main():
        p = EgressProxy(_guard(1), Output(), breaker_threshold=2)
        await p.start()
        for _ in range(2):  # allowed by scope but nothing listens on port 1 -> upstream errors
            await _req(p, b"GET http://127.0.0.1:1/ HTTP/1.1\r\n\r\n")
        resp = await _req(p, b"GET http://127.0.0.1:1/ HTTP/1.1\r\n\r\n")
        await p.stop()
        return p, resp
    p, resp = asyncio.run(main())
    assert p.tripped and b" 503 " in resp.split(b"\r\n")[0]


def test_connect_with_bare_lf_and_no_blank_line():
    """testssl.sh sends 'CONNECT host:port HTTP/1.0\\n' and then waits for the reply."""
    async def main():
        origin, oport = await _origin()
        p = EgressProxy(_guard(oport), Output(), require_token=False)
        await p.start()
        r, w = await asyncio.open_connection("127.0.0.1", p.port)
        w.write(f"CONNECT 127.0.0.1:{oport} HTTP/1.0\n".encode())
        est = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
        w.close()
        r2, w2 = await asyncio.open_connection("127.0.0.1", p.port)
        w2.write(b"CONNECT 169.254.169.254:80 HTTP/1.0\n")
        denied = await asyncio.wait_for(r2.read(), 10)
        w2.close()
        await p.stop()
        origin.close()
        return est, denied
    est, denied = asyncio.run(main())
    assert b" 200 " in est and b" 403 " in denied.split(b"\r\n")[0]


def test_stop_does_not_hang_on_keepalive_client_after_server_close():
    """Regression: server closes, client keeps its side open -> tunnel must end and stop() must return."""
    async def main():
        origin, oport = await _origin()
        p = EgressProxy(_guard(oport), Output())
        await p.start()
        r, w = await asyncio.open_connection("127.0.0.1", p.port)
        cred = base64.b64encode(f"secaudit:{p.token}".encode()).decode()
        w.write((f"GET http://127.0.0.1:{oport}/x HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                 f"Proxy-Authorization: Basic {cred}\r\n\r\n").encode())
        await w.drain()
        await asyncio.wait_for(r.readuntil(b"ok"), 10)
        await asyncio.sleep(0.3)  # client deliberately stays connected
        await asyncio.wait_for(p.stop(), 15)
        w.close()
        origin.close()
    asyncio.run(main())
