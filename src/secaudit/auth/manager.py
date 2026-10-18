"""Login strategies. All traffic goes through the egress proxy; redirects are never followed."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urljoin

import httpx

from secaudit.config.models import AuthConfig, WebConfig

_TIMEOUT = httpx.Timeout(20.0)


@dataclass
class AuthSession:
    method: str
    ok: bool
    detail: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    @property
    def authenticated(self) -> bool:
        return self.method != "none" and self.ok

    @property
    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def request_headers(self) -> dict[str, str]:
        h = dict(self.headers)
        if self.cookies:
            h["Cookie"] = self.cookie_header
        return h

    def secret_values(self) -> tuple[str, ...]:
        vals = list(self.cookies.values()) + [v.split(" ", 1)[-1] for v in self.headers.values()]
        return tuple(v for v in vals if len(v) >= 6)


def _dig(obj: Any, path: str) -> Any:
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def _csrf(html: str, field_name: str) -> str | None:
    for tag in re.findall(r"<input\b[^>]*>", html, flags=re.I):
        if re.search(rf"""name=["']{re.escape(field_name)}["']""", tag, flags=re.I):
            m = re.search(r"""value=["']([^"']*)["']""", tag, flags=re.I)
            return m.group(1) if m else None
    return None


async def _verify(client: httpx.AsyncClient, web: WebConfig, a: AuthConfig, headers: dict[str, str]) -> tuple[bool, str]:
    url = urljoin(web.base_url, a.verify_path or "/")
    r = await client.get(url, headers=headers)
    if r.status_code >= 400 or 300 <= r.status_code < 400:
        loc = r.headers.get("location", "")
        return False, f"verification {url} -> HTTP {r.status_code}" + (f" (redirect to {loc})" if loc else "")
    if a.logged_in_indicator and a.logged_in_indicator not in r.text:
        return False, "verification page lacks logged_in_indicator"
    return True, f"verified via {a.verify_path or '/'} (HTTP {r.status_code})"


def _cookies_from_jar(client: httpx.AsyncClient) -> dict[str, str]:
    return {c.name: c.value or "" for c in client.cookies.jar}


async def authenticate(web: WebConfig, proxy_url: str | None) -> AuthSession:
    a = web.auth
    if a.type == "none":
        return AuthSession("none", True, "no authentication configured")
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=_TIMEOUT, follow_redirects=False) as c:
            if a.type == "bearer_static":
                h = {"Authorization": f"Bearer {a.token}"}
                ok, d = await _verify(c, web, a, h)
                return AuthSession(a.type, ok, d, headers=h)
            if a.type == "cookie_static":
                jar = {k: v.value for k, v in SimpleCookie(a.cookie or "").items()}
                ok, d = await _verify(c, web, a, {"Cookie": a.cookie or ""})
                return AuthSession(a.type, ok, d, cookies=jar)
            login = urljoin(web.base_url, a.login_url or "/login")
            if a.type == "json_login":
                r = await c.post(login, json={a.username_field.lstrip("_"): a.username,
                                              a.password_field.lstrip("_"): a.password})
                if r.status_code >= 400:
                    return AuthSession(a.type, False, f"login failed: HTTP {r.status_code}")
                headers: dict[str, str] = {}
                try:
                    body = r.json()
                except ValueError:
                    body = {}
                tok = _dig(body, a.token_json_path) if a.token_json_path else (body.get("token") or body.get("access_token") if isinstance(body, dict) else None)
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"
                jar = _cookies_from_jar(c)
                if not headers and not jar:
                    return AuthSession(a.type, False, "login succeeded but returned neither token nor session cookie")
                ok, d = await _verify(c, web, a, {**headers, **({"Cookie": "; ".join(f'{k}={v}' for k, v in jar.items())} if jar else {})})
                return AuthSession(a.type, ok, d, headers=headers, cookies=jar)
            # form_login
            page = await c.get(login)
            data = {a.username_field: a.username or "", a.password_field: a.password or ""}
            if a.csrf_field:
                token = _csrf(page.text, a.csrf_field)
                if token is None:
                    return AuthSession(a.type, False, f"CSRF field {a.csrf_field!r} not found on login page")
                data[a.csrf_field] = token
            r = await c.post(login, data=data)
            if r.status_code >= 400:
                return AuthSession(a.type, False, f"login failed: HTTP {r.status_code}")
            jar = _cookies_from_jar(c)
            ok, d = await _verify(c, web, a, {})
            return AuthSession(a.type, ok, d, cookies=jar)
    except httpx.HTTPError as e:
        return AuthSession(a.type, False, f"login request failed: {type(e).__name__}: {str(e)[:150]}")
