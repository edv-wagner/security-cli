"""Audit trail for every change made through the web UI (who/when/what)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secaudit.masking import mask


def _mask_obj(o: Any) -> Any:
    if isinstance(o, str):
        return mask(o)
    if isinstance(o, dict):
        return {k: _mask_obj(v) for k, v in o.items()}
    if isinstance(o, list | tuple):
        return [_mask_obj(v) for v in o]
    return o


def web_audit(workspace: Path, action: str, actor: dict[str, Any] | None = None, **data: Any) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    path = workspace / "web-audit.log.jsonl"
    new = not path.exists()
    rec = _mask_obj({"ts": datetime.now(UTC).isoformat(), "action": action, "actor": actor or {}, **data})
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, default=str, ensure_ascii=False) + "\n")
    if new:
        os.chmod(path, 0o600)
