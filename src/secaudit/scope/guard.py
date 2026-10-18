"""ScopeGuard: decides whether a host/port/URL may be contacted. Deny wins; default is deny."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from secaudit.config.models import ScopeConfig, ScopeEntry

IP = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], Awaitable[list[str]]]

# Never scannable, regardless of config (cloud metadata, link-local, unspecified, multicast, broadcast).
BUILTIN_DENY = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8",
    "255.255.255.255/32", "fd00:ec2::/32",
)]
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    host: str = ""
    port: int | None = None
    ips: tuple[str, ...] = field(default_factory=tuple)


def parse_ip(host: str) -> IP | None:
    """Parse IPs incl. legacy IPv4 notations (decimal/octal/hex/short) and IPv4-mapped IPv6."""
    h = host.strip("[]")
    try:
        ip: IP = ipaddress.ip_address(h)
    except ValueError:
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(h))  # accepts 2130706433, 0x7f.1, 0177.0.0.1
        except (OSError, ValueError, UnicodeError):
            return None
        if not h.replace(".", "").isalnum() or h.replace(".", "").isalpha():
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def normalize_host(host: str) -> str | None:
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    ip = parse_ip(h)
    if ip is not None:
        return str(ip)
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def _entry_matches_host(entry: ScopeEntry, host: str, ip: IP | None) -> bool:
    if entry.cidr:
        return ip is not None and ip in ipaddress.ip_network(entry.cidr, strict=False)
    pattern = normalize_host(entry.host or "") if not (entry.host or "").startswith("*.") else \
        "*." + (normalize_host((entry.host or "")[2:]) or "")
    if not pattern:
        return False
    if pattern.startswith("*."):
        return ip is None and host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


def _port_ok(entry: ScopeEntry, port: int | None) -> bool:
    return entry.ports is None or (port is not None and port in entry.ports)


async def system_resolver(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(i[4][0]).split("%")[0] for i in infos})


class ScopeGuard:
    def __init__(self, scope: ScopeConfig, resolver: Resolver = system_resolver) -> None:
        self.scope = scope
        self._resolver = resolver

    # -- pure (no DNS) check -------------------------------------------------
    def check_hostport(self, host: str, port: int | None) -> Decision:
        h = normalize_host(host)
        if h is None:
            return Decision(False, f"invalid host {host!r}")
        ip = parse_ip(h)
        if ip is not None:
            for net in BUILTIN_DENY:
                if ip.version == net.version and ip in net:
                    return Decision(False, f"{h} is in built-in blocked range {net}", h, port)
        for e in self.scope.deny:
            if _entry_matches_host(e, h, ip) and _port_ok(e, port):
                return Decision(False, f"{h} matches deny entry {e.host or e.cidr}", h, port)
        for e in self.scope.allow:
            if _entry_matches_host(e, h, ip):
                if _port_ok(e, port):
                    return Decision(True, f"allowed by {e.host or e.cidr}", h, port)
                return Decision(False, f"port {port} not allowed for {e.host or e.cidr}", h, port)
        return Decision(False, f"{h} is not in scope.allow", h, port)

    # -- URL / endpoint helpers ---------------------------------------------
    def check_url(self, url: str) -> Decision:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as e:
            return Decision(False, f"invalid URL: {e}")
        if parts.scheme not in _DEFAULT_PORTS:
            return Decision(False, f"unsupported scheme {parts.scheme!r}")
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            return Decision(False, "userinfo in URL is not allowed")
        if not parts.hostname:
            return Decision(False, "URL has no host")
        return self.check_hostport(parts.hostname, port or _DEFAULT_PORTS[parts.scheme])

    def check_endpoint(self, endpoint: str) -> Decision:
        """'host:port' or 'host:port/starttls-proto' (IPv6 as [::1]:443)."""
        ep = endpoint.split("/", 1)[0]
        host, sep, port_s = ep.rpartition(":")
        if not sep or not port_s.isdigit() or not host:
            return Decision(False, f"endpoint {endpoint!r} must be host:port")
        return self.check_hostport(host, int(port_s))

    # -- DNS-aware check (preflight and per proxy connection) ---------------
    async def resolve_and_check(self, host: str, port: int | None) -> Decision:
        d = self.check_hostport(host, port)
        if not d.allowed:
            return d
        if parse_ip(d.host) is not None:
            return Decision(True, d.reason, d.host, port, (d.host,))
        try:
            ips = await self._resolver(d.host)
        except OSError as e:
            return Decision(False, f"DNS resolution failed for {d.host}: {e}", d.host, port)
        if not ips:
            return Decision(False, f"{d.host} did not resolve", d.host, port)
        if self.scope.dns_check_resolved_ips:
            for ip_s in ips:
                ip = parse_ip(ip_s)
                if ip is None:
                    return Decision(False, f"unparsable resolved address {ip_s}", d.host, port, tuple(ips))
                for net in BUILTIN_DENY:
                    if ip.version == net.version and ip in net:
                        return Decision(False, f"{d.host} resolves to blocked {ip_s}", d.host, port, tuple(ips))
                for de in self.scope.deny:
                    if de.cidr and ip in ipaddress.ip_network(de.cidr, strict=False):
                        return Decision(False, f"{d.host} resolves to denied {ip_s}", d.host, port, tuple(ips))
        return Decision(True, d.reason, d.host, port, tuple(ips))
