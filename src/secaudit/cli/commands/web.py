from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from secaudit.cli.state import AppState


def web_cmd(
    ctx: typer.Context,
    host: Annotated[str | None, typer.Option("--host", help="Bind address (default: webui.host, 127.0.0.1).")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Port (default: webui.port, 8765).")] = None,
    allow_cidr: Annotated[list[str] | None, typer.Option("--allow-cidr", help="Client network allowed to connect (repeatable).")] = None,
    allowed_host: Annotated[list[str] | None, typer.Option("--allowed-host", help="Accepted Host header value (repeatable).")] = None,
    max_jobs: Annotated[int | None, typer.Option("--max-jobs", min=1, max=8, help="Jobs running at the same time.")] = None,
    read_only: Annotated[bool, typer.Option("--read-only", help="Disable edits of config, targets, suppressions, overrides.")] = False,
) -> None:
    """Start the web UI (no user login: restrict access with --allow-cidr / --allowed-host)."""
    state: AppState = ctx.obj
    out = state.out
    try:
        import uvicorn

        from secaudit.web.app import create_app, resolve_settings
    except ImportError:
        out.error("the web UI needs extra dependencies: pip install 'secaudit[web]'")
        raise typer.Exit(2) from None
    cpath = Path(state.config_path) if state.config_path else None
    over = {"host": host, "port": port, "allow_cidrs": allow_cidr or None, "allowed_hosts": allowed_host or None,
            "max_jobs": max_jobs, "read_only": True if read_only else None}
    settings = resolve_settings(cpath, over)
    if settings.host not in ("127.0.0.1", "localhost", "::1"):
        out.warn(f"listening on {settings.host}:{settings.port} without user authentication — only clients in "
                 f"{', '.join(settings.allow_cidrs)} are accepted; put it behind your internal network/VPN")
        if settings.allow_cidrs == ["127.0.0.0/8", "::1/128"]:
            out.warn("allow_cidrs is still loopback-only: remote clients will get 403 (set --allow-cidr / webui.allow_cidrs)")
    app = create_app(cpath, over)
    url = f"http://{settings.host if settings.host not in ('0.0.0.0', '::') else 'localhost'}:{settings.port}"  # noqa: S104
    out.result(f"secaudit web: {url}  (read-only: {settings.read_only}, max jobs: {settings.max_jobs})")
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning", access_log=False)
