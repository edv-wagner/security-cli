from __future__ import annotations

import typer
from rich.table import Table

from secaudit.cli.common import fail, load_ctx
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.services import targets as svc
from secaudit.services.errors import ServiceError

targets_app = typer.Typer(help="List, validate and show targets.", no_args_is_help=True)


@targets_app.command("list")
def list_cmd(ctx: typer.Context) -> None:
    """List target files and their validity."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    rows = svc.list_targets(c)
    table = Table("id", "env", "authorized until", "status")
    for r in rows:
        table.add_row(r.id, r.environment, r.valid_until, r.status)
    if not rows:
        state.out.info(f"no targets in {c.cfg.targets_dir}")
    else:
        state.out.console.print(table)


@targets_app.command("validate")
def validate_cmd(ctx: typer.Context, app: str | None = typer.Argument(None, help="Target id (default: all).")) -> None:
    """Validate target config + scope + gates. Exit 2 if any target is rejected."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    try:
        if app:
            svc.load_target_strict(c, app)          # a single named target must load (errors like the CLI always did)
        rows = svc.validate_targets(c, app)
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    bad = 0
    for r in rows:
        if r.status == "INVALID":
            bad += 1
            state.out.result(f"{r.key}: INVALID\n{r.error}")
        elif r.status == "ok":
            state.out.result(f"{r.id}: OK")
            for n in r.notes:
                state.out.verbose(f"  {n}")
        else:
            bad += 1
            state.out.result(f"{r.id}: REJECTED")
            for reason in r.reasons:
                state.out.result(f"  - {reason}")
    raise typer.Exit(2 if bad else 0)


@targets_app.command("show")
def show_cmd(ctx: typer.Context, app: str) -> None:
    """Show the resolved target (credentials masked)."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    try:
        t, _, warns = svc.load_target_strict(c, app)
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    for w in warns:
        state.out.warn(w)
    state.out.result(t.model_dump_json(indent=2, exclude_none=True))  # masking is applied by Output
