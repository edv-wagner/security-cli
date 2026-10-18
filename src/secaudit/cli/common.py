from __future__ import annotations

from pathlib import Path

import typer

from secaudit.cli.state import AppState
from secaudit.config.loader import (
    ConfigError,
    discover_config,
    load_global,
    load_target,
    load_targets,
)
from secaudit.config.models import GlobalConfig, TargetConfig


def load_cfg(state: AppState) -> tuple[GlobalConfig, Path]:
    try:
        path = discover_config(Path(state.config_path) if state.config_path else None)
        cfg, warns = load_global(path)
    except ConfigError as e:
        state.out.error(str(e))
        raise typer.Exit(2) from e
    for w in warns:
        state.out.warn(w)
    return cfg, path


def load_one_target(state: AppState, cfg: GlobalConfig, app: str) -> tuple[TargetConfig, Path]:
    files = load_targets(cfg)
    f = files.get(app)
    if f is None:
        known = ", ".join(sorted(files)) or "none"
        state.out.error(f"unknown target {app!r} (known: {known}; dir: {cfg.targets_dir})")
        raise typer.Exit(2)
    try:
        t, warns = load_target(f)
    except ConfigError as e:
        state.out.error(str(e))
        raise typer.Exit(2) from e
    for w in warns:
        state.out.warn(w)
    return t, f
