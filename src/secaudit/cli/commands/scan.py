from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from secaudit.cli.common import load_cfg, load_one_target
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError, load_targets
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.logging import Verbosity
from secaudit.pipeline.orchestrator import run_target
from secaudit.pipeline.plan import STAGES, build_plan
from secaudit.pipeline.rebuild import find_run
from secaudit.report.builder import location_str
from secaudit.report.service import make_reports
from secaudit.runner.docker import kill_all_secaudit_containers
from secaudit.runner.tooling import REGISTRY, ToolStatus, docker_running, probe
from secaudit.scope.gates import confirm_active, evaluate_gates
from secaudit.scope.guard import ScopeGuard
from secaudit.store.db import Store


async def _probe_all(state: AppState, tools) -> dict[str, ToolStatus]:  # type: ignore[no-untyped-def]
    docker_ok = await docker_running(state.out)
    return {n: await probe(s, tools, state.out, docker_ok) for n, s in REGISTRY.items()}


def scan_cmd(
    ctx: typer.Context,
    app: Annotated[str | None, typer.Argument(help="Target id (file in targets_dir). Omit with --all.")] = None,
    all_targets: Annotated[bool, typer.Option("--all", help="Scan every target in targets_dir, one after another.")] = False,
    profile: Annotated[str, typer.Option("--profile", help="passive | active")] = "passive",
    stages: Annotated[str, typer.Option("--stages", help="comma list: sast,dast")] = "sast,dast",
    triage: Annotated[bool, typer.Option("--triage", help="Send findings to Claude for triage (opt-in).")] = False,
    triage_dry_run: Annotated[bool, typer.Option("--triage-dry-run", help="Write the exact triage payloads; send nothing.")] = False,
    triage_mode: Annotated[str, typer.Option("--triage-mode", help="sync | batch (50% cheaper, async)")] = "sync",
    baseline: Annotated[str | None, typer.Option("--baseline", help="Run id (or 'latest') to compare against; the gate then only counts NEW findings.")] = None,
    sarif_out: Annotated[Path | None, typer.Option("--sarif-out", help="Also copy the SARIF report to this path (CI upload).")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the plan; execute nothing.")] = False,
    require_auth: Annotated[bool, typer.Option("--require-auth", help="Abort if the DAST login fails.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Skip interactive confirmations (CI only).")] = False,
) -> None:
    """Scan one target (or --all): SAST -> DAST -> (triage) -> report.

    Exit codes: 0 ok · 1 findings at/above fail_on · 2 config/scope/gate error (nothing scanned) · 130 aborted.
    """
    state: AppState = ctx.obj
    out = state.out
    if profile not in ("passive", "active"):
        out.error("--profile must be passive or active")
        raise typer.Exit(2)
    wanted = {s.strip() for s in stages.split(",") if s.strip()}
    if not wanted or not wanted <= set(STAGES):
        out.error(f"--stages must be a subset of: {', '.join(STAGES)}")
        raise typer.Exit(2)
    if triage_mode not in ("sync", "batch"):
        out.error("--triage-mode must be sync or batch")
        raise typer.Exit(2)
    if bool(app) == all_targets:
        out.error("give exactly one of: a target id, or --all")
        raise typer.Exit(2)
    if all_targets and (profile == "active" or baseline):
        out.error("--all cannot be combined with --profile active or --baseline (decide per target)")
        raise typer.Exit(2)

    cfg, cfg_path = load_cfg(state)
    names = sorted(load_targets(cfg)) if all_targets else [str(app)]
    if not names:
        out.error(f"no targets in {cfg.targets_dir}")
        raise typer.Exit(2)
    base_id: str | None = None
    if baseline:
        store = Store(cfg.workspace)
        try:
            if baseline == "latest" and store.latest_run(str(app)) is None:
                out.info("--baseline latest: no previous run (first run) — the gate counts all findings")
            else:
                base_id = find_run(store, baseline, app)
        except ConfigError as e:
            out.error(str(e))
            raise typer.Exit(2) from None
        finally:
            store.close()
    mode = "dry-run" if triage_dry_run else (triage_mode if triage else None)

    codes: dict[str, int] = {}
    for name in names:
        if len(names) > 1:
            out.info(f"\n=== {name} ===")
        codes[name] = _scan_one(state, cfg, cfg_path, name, profile, wanted, mode, base_id, dry_run, require_auth, yes,
                                tolerate_load_errors=all_targets, sarif_out=sarif_out)
    if len(names) > 1:
        out.result("\nsummary: " + ", ".join(f"{n}={'ok' if c == 0 else ('FINDINGS' if c == 1 else 'ERROR')}" for n, c in codes.items()))
    raise typer.Exit(2 if 2 in codes.values() else (1 if 1 in codes.values() else 0))


def _scan_one(state: AppState, cfg: GlobalConfig, cfg_path: Path, name: str, profile: str, wanted: set[str],
              triage: str | None, baseline: str | None, dry_run: bool, require_auth: bool, yes: bool,
              tolerate_load_errors: bool = False, sarif_out: Path | None = None) -> int:
    out = state.out
    try:
        t, _ = load_one_target(state, cfg, name)
    except typer.Exit as e:
        if tolerate_load_errors:
            return int(e.exit_code or 2)
        raise
    gate = evaluate_gates(t, ScopeGuard(cfg.scope), profile, has_network_stages="dast" in wanted)  # type: ignore[arg-type]

    out.info(f"target: {t.id} ({t.environment}, exposure={t.exposure}) profile={profile}")
    for n in gate.notes:
        out.verbose(f"gate: {n}")
    if not gate.ok:
        out.error(f"target {t.id} rejected — nothing was scanned:")
        for r in gate.reasons:
            out.result(f"  - {r}")
        return 2

    tools = asyncio.run(_probe_all(state, cfg.tools))
    steps = build_plan(cfg, t, profile, wanted, tools)  # type: ignore[arg-type]
    table = Table(title=f"Plan: {t.id}")
    for c in ("stage", "tool", "what", "ready"):
        table.add_column(c)
    for s in steps:
        table.add_row(s.stage, s.tool, s.what, "yes" if s.available else f"NO — {s.note}")
    if out.verbosity >= Verbosity.NORMAL:
        out.console.print(table)
    for s in steps:
        out.verbose(f"  {s.tool}: {s.cmd}")
    if triage and triage != "dry-run":
        out.info(f"triage: enabled ({cfg.triage.model}, effort={cfg.triage.effort}, budget ${cfg.triage.max_cost_usd:.2f})")
    if dry_run:
        out.result("dry-run: nothing was executed")
        return 0
    missing = [x.tool for x in steps if not x.available]
    if missing:
        out.warn(f"tools missing, these scanners will be skipped: {', '.join(sorted(set(missing)))}")
    if gate.needs_confirmation and "dast" in wanted and not yes:
        out.warn("ACTIVE scan: ZAP submits forms and may modify data on this target. "
                 "Only run against a disposable environment with dedicated test accounts.")
        if not confirm_active(t, typer.prompt(f"Type the target id ({t.id}) to confirm")):
            out.error("confirmation failed — nothing was scanned")
            return 2
    return _execute(state, cfg, cfg_path, t, profile, wanted, tools, require_auth, triage, yes, baseline, sarif_out)


def _execute(state: AppState, cfg: GlobalConfig, cfg_path: Path, t: TargetConfig, profile: str, wanted: set[str],
             tools: dict[str, ToolStatus], require_auth: bool = False, triage: str | None = None,
             yes: bool = False, baseline: str | None = None, sarif_out: Path | None = None) -> int:
    out = state.out
    try:
        outcome = asyncio.run(run_target(
            cfg, t, profile, wanted, out, tools, cfg_path.parent, require_auth=require_auth, triage=triage,
            baseline=baseline,
            confirm=(lambda est: True) if yes else (lambda est: typer.confirm(f"Estimated triage cost ${est:.2f} exceeds the budget. Continue?"))))
    except KeyboardInterrupt:
        out.error("aborted — stopping containers started by secaudit")
        asyncio.run(kill_all_secaudit_containers(out))
        raise typer.Exit(130) from None
    except RuntimeError as e:
        out.error(str(e))
        return 2
    tri_ran = bool(outcome.triage and outcome.triage.triaged and triage == "sync")
    if sarif_out and "sarif" not in cfg.report.formats:
        cfg.report.formats = [*cfg.report.formats, "sarif"]
    written, data = make_reports(cfg, t, outcome, profile, tools, out, with_llm_summary=tri_ran)
    for n in data.get("notes", []):
        out.info(n)
    for w in outcome.warnings:
        out.warn(w)
    c = data["counts"]
    out.result(f"\n{t.id}: {c['total_open']} open findings — "
               f"{c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low, {c['info']} info"
               + (f" ({c['suppressed']} suppressed)" if c["suppressed"] else ""))
    d = data["diff"]
    if d["previous_run"]:
        what = f"baseline {d['previous_run']}" if baseline else "last run"
        out.result(f"since {what}: {d['new']} new, {d['fixed']} fixed, {d['unchanged']} unchanged")
    if data["gaps"]:
        out.warn(f"coverage gaps: {', '.join(data['gaps'])} (see report)")
    for f in data["findings"][:5]:
        out.info(f"  [{f.severity.upper():8}] {f.title}  ({location_str(f)})")
    if sarif_out:
        src = next((p for p in written if p.suffix == ".sarif"), None)
        if src:
            sarif_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, sarif_out)
            out.result(f"sarif: {sarif_out}")
    rep = next((p for p in written if p.suffix == ".md"), written[0])
    out.result(f"report: {rep}")
    if outcome.exit_code:
        scope = "NEW findings" if baseline else "findings"
        out.result(f"gate: {scope} at or above '{cfg.fail_on}' present → exit 1")
    return outcome.exit_code
