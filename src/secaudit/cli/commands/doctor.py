from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path

import typer
from rich.table import Table

from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError, discover_config, load_global
from secaudit.config.models import GlobalConfig, ToolsConfig
from secaudit.report.pdf import available_engine
from secaudit.runner.tooling import REGISTRY, ToolStatus, docker_running, probe


async def _collect(state: AppState, tools: ToolsConfig) -> tuple[bool, list[ToolStatus]]:
    docker_ok = await docker_running(state.out)
    statuses = [await probe(spec, tools, state.out, docker_ok) for spec in REGISTRY.values()]
    return docker_ok, statuses


def doctor_cmd(ctx: typer.Context) -> None:
    """Check config, external tools, Docker, Anthropic credentials and PDF support."""
    state: AppState = ctx.obj
    out = state.out
    problems = 0

    cfg: GlobalConfig | None = None
    try:
        path = discover_config(Path(state.config_path) if state.config_path else None)
        cfg, warns = load_global(path)
        out.info(f"config: {path}  (scope entries: {len(cfg.scope.allow)})")
        for w in warns:
            out.warn(w)
    except ConfigError as e:
        out.error(str(e))
        problems += 1
    docker_ok, statuses = asyncio.run(_collect(state, cfg.tools if cfg else ToolsConfig()))
    table = Table(title="Tools")
    for col in ("tool", "mode", "version / image", "note"):
        table.add_column(col)
    for s in statuses:
        style = "red" if (s.mode == "missing" and s.required) else ("yellow" if s.mode == "missing" else None)
        table.add_row(s.name, s.mode, s.version or s.image or "-", s.note, style=style)
        if s.mode == "missing" and s.required:
            problems += 1
        if s.mode == "docker" and s.image and "@sha256:" not in s.image:
            out.verbose(f"{s.name}: docker image is not digest-pinned")
    if out.verbosity >= 1:
        out.console.print(table)

    out.info(f"docker: {'running' if docker_ok else 'not available'}")
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    out.info("anthropic credentials: " + ("found in env" if has_key else
             "not in env (only needed for --triage; `ant auth login` profiles also work)"))
    engine = available_engine()
    out.info("pdf: " + {"weasyprint": "weasyprint available", "chrome": "headless Chrome/Chromium available"}.get(
        engine or "", "no engine (pip install 'secaudit[pdf]' + brew install pango, or install Chrome) — HTML only"))
    out.verbose(f"python: {shutil.which('python3')}")

    if problems:
        out.result(f"doctor: {problems} problem(s) found")
        raise typer.Exit(2)
    out.result("doctor: ok")
