"""LLM triage of a finished run plus human decisions (override)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from secaudit.config.loader import ConfigError
from secaudit.logging import Output
from secaudit.pipeline.rebuild import find_target, load_outcome
from secaudit.report.service import make_reports
from secaudit.services import runs as runs_svc
from secaudit.services.context import Ctx, triage_api_key
from secaudit.services.errors import BadRequest, NotFound
from secaudit.services.scans import probe_all
from secaudit.store.db import Store
from secaudit.triage import batch as batch_mod
from secaudit.triage.pipeline import TriageOutcome, apply_overrides, run_triage
from secaudit.triage.schemas import ManualOverride

MODES = ("sync", "batch")


@dataclass
class TriageRun:
    run_id: str
    result: TriageOutcome
    report_files: list[Path] = field(default_factory=list)
    persisted: bool = False
    payload_dir: Path | None = None


def manifest_triage(res: TriageOutcome) -> dict[str, Any]:
    return {"triaged": res.triaged, "cached": res.from_cache, "fallback": res.fallback,
            "cost_usd": round(res.cost_usd, 4), "skipped": res.skipped, "tokens": res.usage.__dict__}


async def _persist(ctx: Ctx, store: Store, outcome: Any, t: Any, profile: str, res: TriageOutcome, out: Output) -> list[Path]:
    store.replace_findings(outcome.run_id, outcome.findings)
    store.update_manifest(outcome.run_id, {"triage": manifest_triage(res)})
    outcome.triage = res
    tools = await probe_all(out, ctx.cfg.tools, docker_ok=False)
    files, _ = await asyncio.to_thread(make_reports, ctx.cfg, t, outcome, profile, tools, out, with_llm_summary=True)
    return files


def estimate_only_note() -> str:
    return "dry-run: the exact payloads were written, nothing was sent; est_cost_usd is the estimate"


async def run(ctx: Ctx, store: Store, ref: str, app: str | None, out: Output, *, dry_run: bool = False,
              mode: str = "sync", confirm: Callable[[float], bool] | None = None) -> TriageRun:
    if mode not in MODES:
        raise BadRequest("--mode must be sync or batch")
    rid = runs_svc.resolve(store, ref, app)
    try:
        outcome, t, profile = load_outcome(ctx.cfg, store, rid)
    except (ConfigError, KeyError) as e:
        raise NotFound(str(e)) from e
    apply_overrides(outcome.findings, store, t.id)
    payloads = outcome.run_dir / "triage" / "payloads"
    if mode == "batch" and not dry_run:
        res = await batch_mod.submit(outcome.findings, t, ctx.cfg, out, store, outcome.run_dir,
                                     api_key=triage_api_key(ctx, out))
    else:                                   # --dry-run wins over --mode batch: nothing is ever submitted
        res = await run_triage(outcome.findings, t, ctx.cfg, out, store, confirm=confirm,
                               dry_run_dir=payloads if dry_run else None,
                               api_key=None if dry_run else triage_api_key(ctx, out))
    tr = TriageRun(rid, res, payload_dir=payloads if dry_run else None)
    if not dry_run and (res.triaged or res.from_cache or res.fallback):
        tr.report_files = await _persist(ctx, store, outcome, t, profile, res, out)
        tr.persisted = True
    return tr


async def collect(ctx: Ctx, store: Store, ref: str, app: str | None, out: Output) -> TriageRun:
    rid = runs_svc.resolve(store, ref, app)
    try:
        outcome, t, profile = load_outcome(ctx.cfg, store, rid)
    except (ConfigError, KeyError) as e:
        raise NotFound(str(e)) from e
    res = await batch_mod.collect(outcome.findings, ctx.cfg, out, store, outcome.run_dir, api_key=triage_api_key(ctx, out))
    tr = TriageRun(rid, res)
    if res.skipped:
        return tr
    tr.report_files = await _persist(ctx, store, outcome, t, profile, res, out)
    tr.persisted = True
    return tr


def payloads(ctx: Ctx, store: Store, ref: str, app: str | None = None) -> list[dict[str, Any]]:
    """Files written by a triage dry-run (exact text that would be sent)."""
    rid = runs_svc.resolve(store, ref, app)
    info = store.run_info(rid)
    d = ctx.workspace / "runs" / info["app_id"] / rid / "triage" / "payloads"
    if not d.is_dir():
        return []
    return [{"name": f.name, "size": f.stat().st_size, "text": f.read_text(encoding="utf-8")}
            for f in sorted(d.iterdir()) if f.is_file()]


# -- human decisions ----------------------------------------------------------------------------------------------
def app_of(store: Store, fingerprint: str, app: str | None) -> str:
    apps = store.apps_of_fingerprint(fingerprint)
    if app:
        return str(app)
    if len(apps) != 1:
        raise ConfigError("fingerprint not found" if not apps else f"fingerprint exists in several apps {apps}; use --app")
    return str(apps[0])


def check_target_exists(ctx: Ctx, app_id: str) -> None:
    find_target(ctx.cfg, app_id)


def set_override(store: Store, fingerprint: str, reason: str, severity: str | None, verdict: str | None,
                 app: str | None = None) -> str:
    app_id = app_of(store, fingerprint, app)
    try:
        ov = ManualOverride(severity=severity, verdict=verdict, reason=reason)
    except ValidationError as e:
        raise BadRequest(str(e)) from e
    if not (severity or verdict):
        raise BadRequest("give --severity and/or --verdict")
    store.set_override(app_id, fingerprint, ov.model_dump_json())
    return app_id


def remove_override(store: Store, fingerprint: str, app: str | None = None) -> str:
    app_id = app_of(store, fingerprint, app)
    if not store.delete_override(app_id, fingerprint):
        raise NotFound("no override for this finding")
    return app_id
