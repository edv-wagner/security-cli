"""(Re)generate reports of a finished run."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from secaudit.config.loader import ConfigError
from secaudit.logging import Output
from secaudit.pipeline.rebuild import load_outcome
from secaudit.report.service import make_reports
from secaudit.services import runs as runs_svc
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, NotFound
from secaudit.services.scans import probe_all
from secaudit.store.db import Store
from secaudit.triage.pipeline import apply_overrides

FORMATS = {"md", "html", "pdf", "json", "sarif"}


def parse_formats(formats: str | list[str] | None) -> list[str] | None:
    if not formats:
        return None
    parts = formats.split(",") if isinstance(formats, str) else formats
    wanted = [f.strip() for f in parts if f.strip()]
    bad = set(wanted) - FORMATS
    if bad:
        raise BadRequest(f"unknown format(s): {', '.join(sorted(bad))}")
    return wanted


async def generate(ctx: Ctx, store: Store, ref: str, app: str | None, formats: list[str] | None,
                   out: Output, with_llm_summary: bool = False) -> tuple[str, list[Path], dict[str, Any]]:
    """Returns (run_id, written files, report data)."""
    if formats:
        ctx.cfg.report.formats = formats  # type: ignore[assignment]
    rid = runs_svc.resolve(store, ref, app)
    try:
        outcome, t, profile = load_outcome(ctx.cfg, store, rid)
    except (ConfigError, KeyError) as e:
        raise NotFound(str(e)) from e
    apply_overrides(outcome.findings, store, t.id)
    tools = await probe_all(out, ctx.cfg.tools, docker_ok=False)
    files, data = await asyncio.to_thread(make_reports, ctx.cfg, t, outcome, profile, tools, out,
                                          with_llm_summary=with_llm_summary)
    return rid, files, data
