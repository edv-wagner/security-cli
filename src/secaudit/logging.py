"""Verbosity-aware console output plus an always-complete JSONL audit log."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from enum import IntEnum
from pathlib import Path
from typing import Any

from rich.console import Console

from secaudit.masking import mask


class Verbosity(IntEnum):
    QUIET = 0
    NORMAL = 1
    VERBOSE = 2
    DEBUG = 3


def resolve_verbosity(quiet: bool, verbose: int) -> Verbosity:
    if quiet and verbose:
        raise ValueError("-q and -v/-vv are mutually exclusive")
    if quiet:
        return Verbosity.QUIET
    if verbose:
        return Verbosity.DEBUG if verbose >= 2 else Verbosity.VERBOSE
    env = os.environ.get("SECAUDIT_VERBOSITY", "").lower()
    return {"quiet": Verbosity.QUIET, "normal": Verbosity.NORMAL,
            "verbose": Verbosity.VERBOSE, "debug": Verbosity.DEBUG}.get(env, Verbosity.NORMAL)


def _mask_obj(obj: Any) -> Any:
    """Mask string values before serialization so the JSON stays valid."""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, dict):
        return {k: _mask_obj(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [_mask_obj(v) for v in obj]
    return obj


Sink = Callable[[dict[str, Any]], None]


class Output:
    """Console (filtered by verbosity, always masked) + audit log (always full, masked).

    Sinks (e.g. the web UI's event bus) receive *every* message as a masked dict, independent of the console
    verbosity: {"type": "log", "level": info|verbose|debug|result|warn|error, "text", "ts"} and
    {"type": "audit", "event", "ts", **data}. silent=True keeps the process console free of output."""

    def __init__(self, verbosity: Verbosity = Verbosity.NORMAL, no_color: bool = False, silent: bool = False) -> None:
        self.verbosity = verbosity
        self.silent = silent
        self._sinks: list[Sink] = []
        no_color = no_color or "NO_COLOR" in os.environ
        self.console = Console(no_color=no_color, highlight=False)
        self.err = Console(stderr=True, no_color=no_color, highlight=False)
        self.is_tty = sys.stdout.isatty()
        self._audit: Path | None = None

    def add_sink(self, sink: Sink) -> None:
        self._sinks.append(sink)

    @property
    def has_sinks(self) -> bool:
        return bool(self._sinks)

    def _publish(self, rec: dict[str, Any]) -> None:
        for sink in self._sinks:
            try:
                sink(rec)
            except Exception:  # noqa: BLE001, S110 - a broken sink must never break a scan
                pass

    def _log(self, level: str, msg: str) -> str:
        text = mask(msg)
        if self._sinks:
            self._publish({"type": "log", "level": level, "text": text, "ts": datetime.now(UTC).isoformat()})
        return text

    def attach_audit_log(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
        self._audit = path

    def audit(self, event: str, **data: Any) -> None:
        if self._audit is None and not self._sinks:
            return
        rec = _mask_obj({"ts": datetime.now(UTC).isoformat(), "event": event, **data})
        if self._audit is not None:
            line = json.dumps(rec, default=str, ensure_ascii=False)
            with self._audit.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        if self._sinks:
            self._publish({"type": "audit", **rec})

    def _emit(self, level: Verbosity, msg: str, style: str | None = None) -> None:
        text = self._log("info" if level == Verbosity.NORMAL else level.name.lower(), msg)
        if self.verbosity >= level and not self.silent:
            self.console.print(text, style=style, markup=False, soft_wrap=True)

    def info(self, msg: str) -> None:
        self._emit(Verbosity.NORMAL, msg)

    def verbose(self, msg: str) -> None:
        self._emit(Verbosity.VERBOSE, msg, "dim")

    def debug(self, msg: str) -> None:
        self._emit(Verbosity.DEBUG, msg, "dim")

    def result(self, msg: str) -> None:
        """Shown even with -q (final results)."""
        text = self._log("result", msg)
        if not self.silent:
            self.console.print(text, markup=False, soft_wrap=True)

    def warn(self, msg: str) -> None:
        text = self._log("warn", msg)
        if not self.silent:
            self.err.print(f"warning: {text}", style="yellow", markup=False, soft_wrap=True)

    def error(self, msg: str) -> None:
        text = self._log("error", msg)
        if not self.silent:
            self.err.print(f"error: {text}", style="red", markup=False, soft_wrap=True)
