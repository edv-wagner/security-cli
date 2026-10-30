from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError, discover_config, load_global
from secaudit.config.models import ToolsConfig
from secaudit.services.system import (
    Row,
    _row,
    is_newer,
    parse_brew_outdated,
    update_apply,
    update_check,
)

__all__ = ["Row", "_row", "is_newer", "parse_brew_outdated", "update_cmd"]


def update_cmd(
    ctx: typer.Context,
    apply: Annotated[bool, typer.Option("--apply", help="Actually upgrade (brew upgrade, nuclei -ut). "
                                        "Default: only report.")] = False,
) -> None:
    """Compare installed tools, Docker pins and nuclei templates with the latest releases (report only by default)."""
    state: AppState = ctx.obj
    out = state.out
    tools = ToolsConfig()
    try:
        tools = load_global(discover_config(Path(state.config_path) if state.config_path else None))[0].tools
    except ConfigError as e:
        out.warn(f"config not loaded, using defaults: {e}")
    rows, outdated = asyncio.run(update_check(out, tools))

    table = Table(title="Updates")
    for col in ("component", "installed", "latest", "status", "how"):
        table.add_column(col)
    style = {"outdated": "yellow", "missing": "red", "unknown": "dim"}
    for r in rows:
        table.add_row(r.name, r.installed or "-", r.latest or "?", r.state, r.action if r.state == "outdated" else "",
                      style=style.get(r.state))
    out.console.print(table)
    n = sum(r.state == "outdated" for r in rows)
    if not apply:
        out.result(f"update: {n} component(s) outdated" + (" — run `secaudit update --apply` for brew tools + templates" if n else ""))
        return
    failed = asyncio.run(update_apply(rows, outdated, out))
    out.result("update: done" + (f" ({failed} step(s) failed)" if failed else "")
               + "; Docker pins (zap/testssl) are never changed automatically")
    if failed:
        raise typer.Exit(1)
