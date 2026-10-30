from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from secaudit.cli.state import AppState
from secaudit.services.system import init_files


def init_cmd(ctx: typer.Context,
             force: Annotated[bool, typer.Option("--force", help="Overwrite existing files.")] = False) -> None:
    """Create secaudit.yaml and an example target in the current directory."""
    state: AppState = ctx.obj
    res = init_files(Path.cwd(), force)
    for s in res.skipped:
        state.out.warn(f"{s} exists — skipped (use --force)")
    state.out.result("created: " + ", ".join(res.created) if res.created else "nothing to do")
    state.out.info("Next: edit scope.allow in secaudit.yaml, adapt the target, run `secaudit doctor`.")
