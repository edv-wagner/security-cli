from __future__ import annotations

from dataclasses import dataclass

from secaudit.logging import Output


@dataclass
class AppState:
    out: Output
    config_path: str | None = None
    debug: bool = False
