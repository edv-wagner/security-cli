"""One loaded configuration (global config + paths), re-read per request so UI edits are picked up."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from secaudit.config.loader import discover_config, load_global
from secaudit.config.models import GlobalConfig
from secaudit.logging import Output
from secaudit.vault import EnvLookup, Vault, VaultError, anthropic_api_key, env_lookup


@dataclass
class Ctx:
    cfg: GlobalConfig
    cfg_path: Path
    warnings: list[str]

    @property
    def config_dir(self) -> Path:
        return self.cfg_path.parent

    @property
    def workspace(self) -> Path:
        return Path(self.cfg.workspace)

    @property
    def vault(self) -> Vault:
        return Vault(self.workspace)

    def env_lookup(self) -> EnvLookup:
        """${VAR} resolution for targets: process environment first, then the vault."""
        return env_lookup(self.workspace)

    def anthropic_api_key(self) -> str | None:
        return anthropic_api_key(self.workspace)

    @classmethod
    def load(cls, explicit: str | Path | None = None) -> Ctx:
        path = discover_config(Path(explicit) if explicit else None)
        cfg, warnings = load_global(path)
        return cls(cfg, path, warnings)


def triage_api_key(ctx: Ctx, out: Output) -> str | None:
    """The Anthropic key for triage (environment, else vault). An unreadable vault costs the triage its key — a warning,
    never the scan; None leaves it to the SDK (profiles, ANTHROPIC_AUTH_TOKEN)."""
    try:
        return ctx.anthropic_api_key()
    except VaultError as e:
        out.warn(f"vault unreadable, so no stored Anthropic key is used: {e}")
        return None
