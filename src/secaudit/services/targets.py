"""List / validate / show targets; strict loading used by scans."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from secaudit.config.loader import ConfigError, load_target, load_targets
from secaudit.config.models import TargetConfig
from secaudit.masking import mask
from secaudit.scope.gates import evaluate_gates
from secaudit.scope.guard import ScopeGuard
from secaudit.services.context import Ctx
from secaudit.services.errors import NotFound


@dataclass
class TargetRow:
    key: str                       # file stem
    id: str
    name: str = ""
    environment: str = "?"
    exposure: str = "?"
    valid_until: str = "?"
    status: str = "ok"             # ok | BLOCKED | INVALID
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None
    allow_active: bool = False
    stages: list[str] = field(default_factory=list)   # what the target has: repo / images / web / tls


def target_stages(t: TargetConfig) -> list[str]:
    return [n for n, has in (("repo", t.repo), ("images", t.images), ("web", t.web), ("tls", t.tls.endpoints)) if has]


def load_target_strict(ctx: Ctx, name: str) -> tuple[TargetConfig, Path, list[str]]:
    files = load_targets(ctx.cfg)
    f = files.get(name)
    if f is None:
        known = ", ".join(sorted(files)) or "none"
        raise NotFound(f"unknown target {name!r} (known: {known}; dir: {ctx.cfg.targets_dir})")
    t, warns = load_target(f, lookup=ctx.env_lookup())   # ConfigError for invalid files / unset ${ENV}
    return t, f, warns


def _row(ctx: Ctx, key: str, f: Path, guard: ScopeGuard, today: date | None = None) -> TargetRow:
    try:
        t, _ = load_target(f, lookup=ctx.env_lookup())
    except ConfigError as e:
        return TargetRow(key, key, status="INVALID", error=str(e))
    res = evaluate_gates(t, guard, "passive", today=today)
    return TargetRow(key, t.id, t.name, t.environment, t.exposure, str(t.authorization.valid_until),
                     "ok" if res.ok else "BLOCKED", res.reasons, res.notes, None, t.allow_active, target_stages(t))


def list_targets(ctx: Ctx, today: date | None = None) -> list[TargetRow]:
    guard = ScopeGuard(ctx.cfg.scope)
    return [_row(ctx, key, f, guard, today) for key, f in load_targets(ctx.cfg).items()]


def validate_targets(ctx: Ctx, app: str | None = None, today: date | None = None) -> list[TargetRow]:
    files = load_targets(ctx.cfg)
    if app and app not in files:
        raise NotFound(f"unknown target {app!r} (known: {', '.join(sorted(files)) or 'none'}; dir: {ctx.cfg.targets_dir})")
    guard = ScopeGuard(ctx.cfg.scope)
    return [_row(ctx, k, files[k], guard, today or date.today()) for k in ([app] if app else sorted(files))]


def show_target(ctx: Ctx, app: str) -> dict[str, Any]:
    """Resolved target as JSON-able dict. Credentials are expanded values — callers must mask before output."""
    t, _, _ = load_target_strict(ctx, app)
    return t.model_dump(mode="json", exclude_none=True)


_SENSITIVE = {"password", "token", "cookie", "secret"}


def _mask_creds(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: ("***" if k in _SENSITIVE and v else _mask_creds(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [_mask_creds(v) for v in o]
    return o


def _mask_strings(o: Any) -> Any:
    if isinstance(o, str):
        return mask(o)
    if isinstance(o, dict):
        return {k: _mask_strings(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_mask_strings(v) for v in o]
    return o


def show_target_masked(ctx: Ctx, app: str) -> dict[str, Any]:
    """For the web API: credential fields never leave the server, not even as ${ENV}-expanded values."""
    masked: dict[str, Any] = _mask_strings(_mask_creds(show_target(ctx, app)))
    return masked
