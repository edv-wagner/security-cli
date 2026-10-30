"""Scan orchestration shared by `secaudit scan` and the web UI: validation, gates, plan, execution."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from secaudit.config.loader import ConfigError, load_targets
from secaudit.config.models import TargetConfig, ToolsConfig
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import RunOutcome, run_target
from secaudit.pipeline.plan import STAGES, Step, build_plan
from secaudit.pipeline.rebuild import find_run
from secaudit.report.service import make_reports
from secaudit.runner.tooling import REGISTRY, ToolStatus, docker_running, probe
from secaudit.scope.gates import GateResult, confirm_active, evaluate_gates
from secaudit.scope.guard import ScopeGuard
from secaudit.services.context import Ctx, triage_api_key
from secaudit.services.errors import BadRequest
from secaudit.services.targets import load_target_strict
from secaudit.store.db import Store

PROFILES = ("passive", "active")
TRIAGE_MODES = ("sync", "batch")


@dataclass
class ScanOptions:
    app: str | None = None
    all_targets: bool = False
    profile: str = "passive"
    stages: str | list[str] = "sast,dast"
    triage: bool = False
    triage_dry_run: bool = False
    triage_mode: str = "sync"
    baseline: str | None = None
    sarif_out: Path | None = None
    require_auth: bool = False


@dataclass
class Normalized:
    wanted: set[str]
    triage: str | None          # None | sync | batch | dry-run


def normalize(o: ScanOptions) -> Normalized:
    """The validations of `secaudit scan`; BadRequest carries the CLI's error message."""
    if o.profile not in PROFILES:
        raise BadRequest("--profile must be passive or active")
    parts = o.stages.split(",") if isinstance(o.stages, str) else o.stages
    wanted = {s.strip() for s in parts if s.strip()}
    if not wanted or not wanted <= set(STAGES):
        raise BadRequest(f"--stages must be a subset of: {', '.join(STAGES)}")
    if o.triage_mode not in TRIAGE_MODES:
        raise BadRequest("--triage-mode must be sync or batch")
    if bool(o.app) == o.all_targets:
        raise BadRequest("give exactly one of: a target id, or --all")
    if o.all_targets and (o.profile == "active" or o.baseline):
        raise BadRequest("--all cannot be combined with --profile active or --baseline (decide per target)")
    mode = "dry-run" if o.triage_dry_run else (o.triage_mode if o.triage else None)
    return Normalized(wanted, mode)


def resolve_names(ctx: Ctx, o: ScanOptions) -> list[str]:
    names = sorted(load_targets(ctx.cfg)) if o.all_targets else [str(o.app)]
    if not names:
        raise BadRequest(f"no targets in {ctx.cfg.targets_dir}")
    return names


def resolve_baseline(ctx: Ctx, o: ScanOptions) -> tuple[str | None, str | None]:
    """-> (run id or None, info message). The baseline must belong to the scanned app."""
    if not o.baseline:
        return None, None
    store = Store(ctx.cfg.workspace)
    try:
        if o.baseline == "latest" and store.latest_run(str(o.app)) is None:
            return None, "--baseline latest: no previous run (first run) — the gate counts all findings"
        return find_run(store, o.baseline, o.app), None
    except ConfigError as e:
        raise BadRequest(str(e)) from e
    finally:
        store.close()


async def probe_all(out: Output, tools: ToolsConfig, docker_ok: bool | None = None) -> dict[str, ToolStatus]:
    if docker_ok is None:
        docker_ok = await docker_running(out)
    return {n: await probe(s, tools, out, docker_ok) for n, s in REGISTRY.items()}


@dataclass
class Prepared:
    target: TargetConfig
    gate: GateResult
    steps: list[Step]
    tools: dict[str, ToolStatus]
    warnings: list[str] = field(default_factory=list)

    @property
    def missing_tools(self) -> list[str]:
        return sorted({s.tool for s in self.steps if not s.available})


async def prepare(ctx: Ctx, name: str, profile: str, wanted: set[str], out: Output,
                  tools: dict[str, ToolStatus] | None = None) -> Prepared:
    """Load target, evaluate gates, probe tools, build the plan. A rejected gate is returned, not raised
    (callers print the reasons); a missing/invalid target raises NotFound/ConfigError."""
    t, _, warns = load_target_strict(ctx, name)
    gate = evaluate_gates(t, ScopeGuard(ctx.cfg.scope), profile, has_network_stages="dast" in wanted)  # type: ignore[arg-type]
    if not gate.ok:
        return Prepared(t, gate, [], {}, warns)
    tools = tools if tools is not None else await probe_all(out, ctx.cfg.tools)
    steps = build_plan(ctx.cfg, t, profile, wanted, tools)  # type: ignore[arg-type]
    return Prepared(t, gate, steps, tools, warns)


def plan_dict(p: Prepared) -> dict[str, Any]:
    return {"target": p.target.id, "environment": p.target.environment, "exposure": p.target.exposure,
            "gate": {"ok": p.gate.ok, "reasons": p.gate.reasons, "notes": p.gate.notes,
                     "needs_confirmation": p.gate.needs_confirmation},
            "steps": [{"stage": s.stage, "tool": s.tool, "what": s.what, "cmd": s.cmd, "ready": s.available,
                       "note": s.note} for s in p.steps],
            "missing_tools": p.missing_tools, "warnings": p.warnings}


def check_active_confirmation(p: Prepared, wanted: set[str], typed: str | None) -> bool:
    """True if no confirmation is needed or the typed target id matches."""
    if not (p.gate.needs_confirmation and "dast" in wanted):
        return True
    return confirm_active(p.target, typed or "")


@dataclass
class ScanResult:
    outcome: RunOutcome
    files: list[Path]
    data: dict[str, Any]
    exit_code: int
    sarif_copy: Path | None = None
    llm_summary: bool = False


async def execute(ctx: Ctx, p: Prepared, wanted: set[str], profile: str, out: Output, *,
                  triage: str | None = None, baseline: str | None = None, require_auth: bool = False,
                  sarif_out: Path | None = None, confirm: Callable[[float], bool] | None = None,
                  scanners: list[Any] | None = None, dast: list[Any] | None = None,
                  triage_client: object | None = None) -> ScanResult:
    """run_target + reports. Raises RuntimeError (e.g. --require-auth failed) / CancelledError."""
    outcome = await run_target(ctx.cfg, p.target, profile, wanted, out, p.tools, ctx.config_dir,
                               require_auth=require_auth, triage=triage, baseline=baseline, confirm=confirm,
                               scanners=scanners, dast=dast, triage_client=triage_client,
                               api_key=triage_api_key(ctx, out) if triage and triage_client is None else None)
    tri_ran = bool(outcome.triage and outcome.triage.triaged and triage == "sync")
    out.audit("phase", phase="report")
    cfg = ctx.cfg
    if sarif_out and "sarif" not in cfg.report.formats:
        cfg.report.formats = [*cfg.report.formats, "sarif"]
    written, data = await asyncio.to_thread(make_reports, cfg, p.target, outcome, profile, p.tools, out,
                                            with_llm_summary=tri_ran)
    copy: Path | None = None
    if sarif_out:
        src = next((f for f in written if f.suffix == ".sarif"), None)
        if src:
            sarif_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, sarif_out)
            copy = sarif_out
    return ScanResult(outcome, written, data, outcome.exit_code, copy, tri_ran)
