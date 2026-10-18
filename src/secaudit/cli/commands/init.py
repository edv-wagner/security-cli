from __future__ import annotations

import shutil
from pathlib import Path
from typing import Annotated

import typer

from secaudit.cli.state import AppState

_EXAMPLE_GLOBAL = "secaudit.example.yaml"
_EXAMPLE_TARGET = "targets/example-symfony-app.yaml"


def _repo_root() -> Path | None:
    for p in Path(__file__).resolve().parents:
        if (p / _EXAMPLE_GLOBAL).is_file():
            return p
    return None


def init_cmd(ctx: typer.Context,
             force: Annotated[bool, typer.Option("--force", help="Overwrite existing files.")] = False) -> None:
    """Create secaudit.yaml and an example target in the current directory."""
    state: AppState = ctx.obj
    root = _repo_root()
    if root is None:
        state.out.error("example templates not found in this installation")
        raise typer.Exit(2)
    cwd = Path.cwd()
    created = []
    for src_rel, dst_rel in [(_EXAMPLE_GLOBAL, "secaudit.yaml"), (_EXAMPLE_TARGET, _EXAMPLE_TARGET)]:
        dst = cwd / dst_rel
        if dst.exists() and not force:
            state.out.warn(f"{dst_rel} exists — skipped (use --force)")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / src_rel, dst)
        created.append(dst_rel)
    state.out.result("created: " + ", ".join(created) if created else "nothing to do")
    state.out.info("Next: edit scope.allow in secaudit.yaml, adapt the target, run `secaudit doctor`.")

