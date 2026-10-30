"""Request-scoped dependencies: config snapshot, store, actor, write guard."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import Request

from secaudit.config.loader import ConfigError
from secaudit.config.models import GlobalConfig, WebUiConfig
from secaudit.services.context import Ctx
from secaudit.services.errors import ReadOnly
from secaudit.store.db import Store
from secaudit.web.errors import NoConfig
from secaudit.web.jobs.manager import JobManager


@dataclass
class WebSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    allow_cidrs: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    allowed_hosts: list[str] = field(default_factory=list)
    max_jobs: int = 1
    read_only: bool = False
    expose_raw: bool = False
    confirm_timeout_minutes: int = 15
    secrets_remote_write: bool = False

    @classmethod
    def from_config(cls, w: WebUiConfig) -> WebSettings:
        return cls(w.host, w.port, list(w.allow_cidrs), list(w.allowed_hosts), w.max_jobs, w.read_only,
                   w.expose_raw, w.confirm_timeout_minutes, w.secrets_remote_write)

    def effective_hosts(self) -> list[str]:
        hosts = {"localhost", "127.0.0.1", "::1", *self.allowed_hosts}
        if self.host not in ("0.0.0.0", "::", ""):          # noqa: S104 - comparison, not a bind
            hosts.add(self.host)
        return sorted(hosts)


@dataclass
class AppCtx:
    config_path: Path | None
    settings: WebSettings
    jobs: JobManager
    static_dir: Path | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def app_ctx(request: Request) -> AppCtx:
    return request.app.state.sx  # type: ignore[no-any-return]


def get_ctx(request: Request) -> Ctx:
    sx = app_ctx(request)
    try:
        return Ctx.load(sx.config_path)
    except ConfigError as e:
        if str(e).startswith("no config found"):
            raise NoConfig(str(e)) from e
        raise


def get_store(request: Request) -> Iterator[Store]:
    store = Store(get_ctx(request).workspace)
    try:
        yield store
    finally:
        store.close()


def actor(request: Request) -> dict[str, Any]:
    client = request.client.host if request.client else None
    return {"ip": client, "user": request.headers.get("x-forwarded-user")}


def writable(request: Request) -> None:
    if app_ctx(request).settings.read_only:
        raise ReadOnly("the web UI runs in read-only mode (webui.read_only / --read-only)")


def load_global_or_none(path: Path | None) -> GlobalConfig | None:
    try:
        return Ctx.load(path).cfg
    except ConfigError:
        return None
