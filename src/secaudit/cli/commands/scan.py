from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from secaudit.cli.common import fail, load_ctx
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.logging import Verbosity
from secaudit.report.builder import location_str
from secaudit.runner.docker import kill_all_secaudit_containers
from secaudit.services import scans as svc
from secaudit.services.context import Ctx
from secaudit.services.errors import ServiceError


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
    opts = svc.ScanOptions(app, all_targets, profile, stages, triage, triage_dry_run, triage_mode, baseline, sarif_out,
                           require_auth)
    try:
        norm = svc.normalize(opts)
    except ServiceError as e:
        raise fail(state, e) from e

    c = load_ctx(state)
    try:
        names = svc.resolve_names(c, opts)
        base_id, info = svc.resolve_baseline(c, opts)
    except ServiceError as e:
        raise fail(state, e) from e
    if info:
        out.info(info)

    codes: dict[str, int] = {}
    for name in names:
        if len(names) > 1:
            out.info(f"\n=== {name} ===")
        codes[name] = _scan_one(state, c, name, profile, norm.wanted, norm.triage, base_id, dry_run, require_auth, yes,
                                tolerate_load_errors=all_targets, sarif_out=sarif_out)
    if len(names) > 1:
        out.result("\nsummary: " + ", ".join(f"{n}={'ok' if cd == 0 else ('FINDINGS' if cd == 1 else 'ERROR')}" for n, cd in codes.items()))
    raise typer.Exit(2 if 2 in codes.values() else (1 if 1 in codes.values() else 0))


def _scan_one(state: AppState, c: Ctx, name: str, profile: str, wanted: set[str],
              triage: str | None, baseline: str | None, dry_run: bool, require_auth: bool, yes: bool,
              tolerate_load_errors: bool = False, sarif_out: Path | None = None) -> int:
    out = state.out
    try:
        p = asyncio.run(svc.prepare(c, name, profile, wanted, out))
    except (ConfigError, ServiceError) as e:
        out.error(str(e))
        return 2
    t, gate, steps = p.target, p.gate, p.steps
    for w in p.warnings:
        out.warn(w)

    out.info(f"target: {t.id} ({t.environment}, exposure={t.exposure}) profile={profile}")
    for n in gate.notes:
        out.verbose(f"gate: {n}")
    if not gate.ok:
        out.error(f"target {t.id} rejected — nothing was scanned:")
        for r in gate.reasons:
            out.result(f"  - {r}")
        return 2

    table = Table(title=f"Plan: {t.id}")
    for col in ("stage", "tool", "what", "ready"):
        table.add_column(col)
    for s in steps:
        table.add_row(s.stage, s.tool, s.what, "yes" if s.available else f"NO — {s.note}")
    if out.verbosity >= Verbosity.NORMAL:
        out.console.print(table)
    for s in steps:
        out.verbose(f"  {s.tool}: {s.cmd}")
    cfg = c.cfg
    if triage and triage != "dry-run":
        out.info(f"triage: enabled ({cfg.triage.model}, effort={cfg.triage.effort}, budget ${cfg.triage.max_cost_usd:.2f})")
    if dry_run:
        out.result("dry-run: nothing was executed")
        return 0
    if p.missing_tools:
        out.warn(f"tools missing, these scanners will be skipped: {', '.join(p.missing_tools)}")
    if gate.needs_confirmation and "dast" in wanted and not yes:
        out.warn("ACTIVE scan: ZAP submits forms and may modify data on this target. "
                 "Only run against a disposable environment with dedicated test accounts.")
        if not svc.check_active_confirmation(p, wanted, typer.prompt(f"Type the target id ({t.id}) to confirm")):
            out.error("confirmation failed — nothing was scanned")
            return 2
    return _execute(state, c, p, profile, wanted, require_auth, triage, yes, baseline, sarif_out)


def _execute(state: AppState, c: Ctx, p: svc.Prepared, profile: str, wanted: set[str], require_auth: bool = False,
             triage: str | None = None, yes: bool = False, baseline: str | None = None,
             sarif_out: Path | None = None) -> int:
    out = state.out
    t, cfg = p.target, c.cfg
    try:
        res = asyncio.run(svc.execute(
            c, p, wanted, profile, out, triage=triage, baseline=baseline, require_auth=require_auth, sarif_out=sarif_out,
            confirm=(lambda est: True) if yes else (lambda est: typer.confirm(f"Estimated triage cost ${est:.2f} exceeds the budget. Continue?"))))
    except KeyboardInterrupt:
        out.error("aborted — stopping containers started by secaudit")
        asyncio.run(kill_all_secaudit_containers(out))
        raise typer.Exit(130) from None
    except RuntimeError as e:
        out.error(str(e))
        return 2
    outcome, written, data = res.outcome, res.files, res.data
    for n in data.get("notes", []):
        out.info(n)
    for w in outcome.warnings:
        out.warn(w)
    cnt = data["counts"]
    out.result(f"\n{t.id}: {cnt['total_open']} open findings — "
               f"{cnt['critical']} critical, {cnt['high']} high, {cnt['medium']} medium, {cnt['low']} low, {cnt['info']} info"
               + (f" ({cnt['suppressed']} suppressed)" if cnt["suppressed"] else ""))
    d = data["diff"]
    if d["previous_run"]:
        what = f"baseline {d['previous_run']}" if baseline else "last run"
        out.result(f"since {what}: {d['new']} new, {d['fixed']} fixed, {d['unchanged']} unchanged")
    if data["gaps"]:
        out.warn(f"coverage gaps: {', '.join(data['gaps'])} (see report)")
    for f in data["findings"][:5]:
        out.info(f"  [{f.severity.upper():8}] {f.title}  ({location_str(f)})")
    if res.sarif_copy:
        out.result(f"sarif: {res.sarif_copy}")
    rep = next((x for x in written if x.suffix == ".md"), written[0])
    out.result(f"report: {rep}")
    if outcome.exit_code:
        scope = "NEW findings" if baseline else "findings"
        out.result(f"gate: {scope} at or above '{cfg.fail_on}' present → exit 1")
    return outcome.exit_code
