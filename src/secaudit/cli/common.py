from __future__ import annotations

from pathlib import Path

import typer

from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.services.context import Ctx
from secaudit.services.errors import ServiceError
from secaudit.services.targets import load_target_strict


def fail(state: AppState, e: Exception, code: int = 2) -> typer.Exit:
    """Print a service/config error the way the CLI always did and return the Exit to raise."""
    state.out.error(str(e))
    return typer.Exit(code)


def load_ctx(state: AppState) -> Ctx:
    try:
        ctx = Ctx.load(state.config_path)
    except ConfigError as e:
        raise fail(state, e) from e
    for w in ctx.warnings:
        state.out.warn(w)
    return ctx


def load_cfg(state: AppState) -> tuple[GlobalConfig, Path]:
    ctx = load_ctx(state)
    return ctx.cfg, ctx.cfg_path


def load_one_target(state: AppState, cfg: GlobalConfig, app: str) -> tuple[TargetConfig, Path]:
    ctx = Ctx(cfg, Path(state.config_path) if state.config_path else Path("secaudit.yaml"), [])
    try:
        t, f, warns = load_target_strict(ctx, app)
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    for w in warns:
        state.out.warn(w)
    return t, f
