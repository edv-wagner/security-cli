"""Config discovery, YAML loading, ${ENV} expansion and validation with field paths."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.vault import EnvLookup, VaultError

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SENSITIVE_KEYS = {"password", "token", "cookie", "secret"}


class ConfigError(Exception):
    """Invalid configuration — callers map this to exit code 2."""


def discover_config(explicit: Path | None = None, cwd: Path | None = None) -> Path:
    cwd = cwd or Path.cwd()
    candidates: list[Path] = []
    if explicit:
        candidates.append(explicit)
    elif os.environ.get("SECAUDIT_CONFIG"):
        candidates.append(Path(os.environ["SECAUDIT_CONFIG"]))
    else:
        candidates += [cwd / "secaudit.yaml", Path.home() / ".config/secaudit/secaudit.yaml"]
    for c in candidates:
        if c.is_file():
            return c
    raise ConfigError("no config found (tried: " + ", ".join(str(c) for c in candidates)
                      + "). Run `secaudit init`.")


def _expand(obj: Any, path: str, missing: list[str], placeholder: str = "", lookup: EnvLookup | None = None) -> Any:
    """lookup: where ${VAR} comes from. Default: the process environment; services pass one that also reads the vault."""
    get = lookup or os.environ.get
    if isinstance(obj, str):
        def repl(m: re.Match[str]) -> str:
            try:
                val = get(m.group(1))
            except VaultError as e:                 # say that the vault is broken, not just that the variable is unset
                missing.append(f"{path}: ${{{m.group(1)}}} (vault: {e})")
                return placeholder
            if val is None:
                missing.append(f"{path}: ${{{m.group(1)}}}")
                return placeholder
            return val
        return _ENV.sub(repl, obj)
    if isinstance(obj, dict):
        return {k: _expand(v, f"{path}.{k}" if path else str(k), missing, placeholder, lookup) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand(v, f"{path}[{i}]", missing, placeholder, lookup) for i, v in enumerate(obj)]
    return obj


def plaintext_credential_warnings(raw: Any, path: str = "") -> list[str]:
    """Credentials must come from ${ENV}; report literal values."""
    out: list[str] = []
    if isinstance(raw, dict):
        for k, v in raw.items():
            p = f"{path}.{k}" if path else str(k)
            if k in _SENSITIVE_KEYS and isinstance(v, str) and v and not _ENV.fullmatch(v):
                out.append(f"{p}: plaintext credential — use ${{ENV_VAR}}")
            else:
                out += plaintext_credential_warnings(v, p)
    elif isinstance(raw, list):
        for i, v in enumerate(raw):
            out += plaintext_credential_warnings(v, f"{path}[{i}]")
    return out


def _format(err: ValidationError, file: Path) -> str:
    lines = [f"{file}:"]
    for e in err.errors():
        loc = ".".join(str(x) for x in e["loc"]) or "<root>"
        lines.append(f"  {loc}: {e['msg']}")
    return "\n".join(lines)


def _load_yaml(file: Path) -> Any:
    try:
        return yaml.safe_load(file.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"{file}: cannot read YAML: {e}") from e


def load_global(file: Path) -> tuple[GlobalConfig, list[str]]:
    raw = _load_yaml(file)
    warnings = plaintext_credential_warnings(raw)
    try:
        cfg = GlobalConfig.model_validate(raw)
    except ValidationError as e:
        raise ConfigError(_format(e, file)) from e
    base = file.parent
    cfg.workspace = (base / cfg.workspace).expanduser() if not cfg.workspace.is_absolute() else cfg.workspace
    cfg.targets_dir = (base / cfg.targets_dir).expanduser() if not cfg.targets_dir.is_absolute() else cfg.targets_dir
    cfg.tools.semgrep.configs = [_resolve_local_rule(c, base) for c in cfg.tools.semgrep.configs]
    return cfg, warnings


def _resolve_local_rule(entry: str, base: Path) -> str:
    """Local rule dirs/files (./x, ../x, ~/x, /x) are resolved against the config dir; registry refs untouched."""
    if entry.startswith(("./", "../", "~")):
        return str((base / Path(entry).expanduser()).resolve())
    return entry


def load_target(file: Path, allow_missing_env: bool = False,
                lookup: EnvLookup | None = None) -> tuple[TargetConfig, list[str]]:
    """allow_missing_env: for report/triage commands that never use the credentials.
    lookup: resolves ${VAR} (default: the process environment only)."""
    raw = _load_yaml(file)
    warnings = plaintext_credential_warnings(raw)
    missing: list[str] = []
    expanded = _expand(raw, "", missing, "<unset>" if allow_missing_env else "", lookup)
    if missing and not allow_missing_env:
        raise ConfigError(f"{file}: unset environment variables:\n  " + "\n  ".join(missing))
    try:
        target = TargetConfig.model_validate(expanded)
    except ValidationError as e:
        raise ConfigError(_format(e, file)) from e
    if target.repo:
        target.repo.path = target.repo.path.expanduser()
    return target, warnings


def load_targets(cfg: GlobalConfig) -> dict[str, Path]:
    """Map target id -> file (ids come from filenames only for lookup; validated on load)."""
    if not cfg.targets_dir.is_dir():
        return {}
    return {p.stem: p for p in sorted(cfg.targets_dir.glob("*.y*ml"))
            if not p.name.endswith(".ignore.yaml")}
