from __future__ import annotations

from datetime import date

import typer
from rich.table import Table

from secaudit.cli.common import load_cfg, load_one_target
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError, load_target, load_targets
from secaudit.scope.gates import evaluate_gates
from secaudit.scope.guard import ScopeGuard

targets_app = typer.Typer(help="List, validate and show targets.", no_args_is_help=True)


@targets_app.command("list")
def list_cmd(ctx: typer.Context) -> None:
    """List target files and their validity."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    files = load_targets(cfg)
    table = Table("id", "env", "authorized until", "status")
    for key, f in files.items():
        try:
            t, _ = load_target(f)
            ok = evaluate_gates(t, ScopeGuard(cfg.scope), "passive").ok
            table.add_row(t.id, t.environment, str(t.authorization.valid_until), "ok" if ok else "BLOCKED")
        except ConfigError:
            table.add_row(key, "?", "?", "INVALID")
    if not files:
        state.out.info(f"no targets in {cfg.targets_dir}")
    else:
        state.out.console.print(table)


@targets_app.command("validate")
def validate_cmd(ctx: typer.Context, app: str | None = typer.Argument(None, help="Target id (default: all).")) -> None:
    """Validate target config + scope + gates. Exit 2 if any target is rejected."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    guard = ScopeGuard(cfg.scope)
    names = [app] if app else sorted(load_targets(cfg))
    bad = 0
    for name in names:
        t, _ = load_one_target(state, cfg, name) if app else _quiet_load(state, cfg, name)
        if t is None:
            bad += 1
            continue
        res = evaluate_gates(t, guard, "passive", today=date.today())
        if res.ok:
            state.out.result(f"{t.id}: OK")
            for n in res.notes:
                state.out.verbose(f"  {n}")
        else:
            bad += 1
            state.out.result(f"{t.id}: REJECTED")
            for r in res.reasons:
                state.out.result(f"  - {r}")
    raise typer.Exit(2 if bad else 0)


def _quiet_load(state: AppState, cfg, name):  # type: ignore[no-untyped-def]
    f = load_targets(cfg)[name]
    try:
        return load_target(f)
    except ConfigError as e:
        state.out.result(f"{name}: INVALID\n{e}")
        return None, None


@targets_app.command("show")
def show_cmd(ctx: typer.Context, app: str) -> None:
    """Show the resolved target (credentials masked)."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    t, _ = load_one_target(state, cfg, app)
    dumped = t.model_dump_json(indent=2, exclude_none=True)
    state.out.result(dumped)  # masking is applied by Output
