"""FastAPI application factory for `secaudit web`."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib import resources
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from secaudit import __version__
from secaudit.web import errors
from secaudit.web.deps import AppCtx, WebSettings, load_global_or_none
from secaudit.web.jobs.manager import JobManager
from secaudit.web.routers import config, jobs, runs, secrets, system
from secaudit.web.security import AccessControl

NOT_BUILT = """<!doctype html><meta charset=utf-8><title>secaudit</title>
<body style="font:16px system-ui;max-width:42rem;margin:4rem auto;padding:0 1rem">
<h1>secaudit web</h1><p>The API is running (<a href="/api/docs">/api/docs</a>), but the web UI assets are not built.</p>
<p>Build them once: <code>scripts/build-webui.sh</code> (needs Node 22 + pnpm).</p></body>"""


def default_static_dir() -> Path | None:
    p = Path(str(resources.files("secaudit"))) / "web" / "static"
    return p if (p / "index.html").is_file() else None


def resolve_settings(config_path: Path | None, overrides: dict[str, Any] | None = None) -> WebSettings:
    cfg = load_global_or_none(config_path)
    s = WebSettings.from_config(cfg.webui) if cfg else WebSettings()
    for k, v in (overrides or {}).items():
        if v is not None:
            setattr(s, k, v)
    return s


def create_app(config_path: str | Path | None = None, overrides: dict[str, Any] | None = None,
               static_dir: Path | None = None, recover: bool = True, hooks: dict[str, Any] | None = None) -> FastAPI:
    cpath = Path(config_path) if config_path else None
    settings = resolve_settings(cpath, overrides)
    jm = JobManager(cpath, settings.max_jobs, settings.confirm_timeout_minutes * 60.0)
    jm.hooks.update(hooks or {})
    candidate = static_dir if static_dir is not None else default_static_dir()
    sx = AppCtx(cpath, settings, jm, candidate if candidate is not None and (candidate / "index.html").is_file() else None)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if recover:
            await asyncio.to_thread(jm.recover)          # uses asyncio.run internally: not inside this loop
        yield
        await asyncio.to_thread(jm.shutdown)

    app = FastAPI(title="secaudit web", version=__version__, lifespan=lifespan, docs_url="/api/docs",
                  openapi_url="/api/openapi.json", redoc_url=None)
    app.state.sx = sx
    errors.install(app)
    for r in (system.router, config.router, runs.router, jobs.router, secrets.router):
        app.include_router(r)

    @app.get("/api/v1/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/{rest:path}", include_in_schema=False)
    def api_404(rest: str) -> JSONResponse:
        return JSONResponse(errors.body("not_found", f"no such endpoint: /api/{rest}"), status_code=404)

    static = sx.static_dir
    if static is not None:
        if (static / "assets").is_dir():
            app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")
        index = static / "index.html"

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str, request: Request) -> Response:
            f = (static / path).resolve()
            if path and f.is_file() and static.resolve() in f.parents:      # favicon, robots, …
                return FileResponse(f)
            return FileResponse(index, media_type="text/html; charset=utf-8", headers={"cache-control": "no-cache"})
    else:
        @app.get("/", include_in_schema=False)
        def not_built() -> HTMLResponse:
            return HTMLResponse(NOT_BUILT)

    # outermost: nothing reaches a route without passing the access checks
    app.add_middleware(AccessControl, allow_cidrs=settings.allow_cidrs, allowed_hosts=settings.effective_hosts())
    return app
