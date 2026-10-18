from __future__ import annotations

import asyncio
from datetime import date, timedelta
from typing import Annotated

import typer
import yaml

from secaudit.cli.common import load_cfg
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.findings.suppress import MAX_DAYS
from secaudit.pipeline.rebuild import find_run, find_target, load_outcome
from secaudit.report.service import make_reports
from secaudit.runner.tooling import REGISTRY, probe
from secaudit.store.db import Store
from secaudit.triage import batch as batch_mod
from secaudit.triage.pipeline import apply_overrides, run_triage
from secaudit.triage.schemas import ManualOverride

triage_app = typer.Typer(help="LLM triage of an existing run, plus human decisions (accept/override).",
                         no_args_is_help=True)


def _store(cfg) -> Store:  # type: ignore[no-untyped-def]
    return Store(cfg.workspace)


def _persist(state: AppState, cfg, store: Store, outcome, t, profile: str, llm_summary: bool = True) -> None:  # type: ignore[no-untyped-def]
    store.replace_findings(outcome.run_id, outcome.findings)
    tools = asyncio.run(_probe(state, cfg))
    files, _data = make_reports(cfg, t, outcome, profile, tools, state.out, with_llm_summary=llm_summary)
    state.out.result(f"report updated: {next((p for p in files if p.suffix == '.md'), files[0])}")


async def _probe(state: AppState, cfg):  # type: ignore[no-untyped-def]
    return {n: await probe(s, cfg.tools, state.out, False) for n, s in REGISTRY.items()}


@triage_app.command("run")
def run_cmd(
    ctx: typer.Context, run: Annotated[str, typer.Argument(help="Run id/prefix, or 'latest' with --app.")],
    app: Annotated[str | None, typer.Option("--app")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Write the exact payloads, send nothing.")] = False,
    mode: Annotated[str, typer.Option("--mode", help="sync | batch (50% cheaper, async)")] = "sync",
    yes: Annotated[bool, typer.Option("--yes", help="Accept cost above max_cost_usd.")] = False,
) -> None:
    """Triage (or re-triage) the findings of a finished run."""
    state: AppState = ctx.obj
    out = state.out
    cfg, _ = load_cfg(state)
    store = _store(cfg)
    try:
        rid = find_run(store, run, app)
        outcome, t, profile = load_outcome(cfg, store, rid)
    except (ConfigError, KeyError) as e:
        out.error(str(e))
        raise typer.Exit(2) from None
    apply_overrides(outcome.findings, store, t.id)
    confirm = (lambda est: True) if yes else (lambda est: typer.confirm(f"Estimated ${est:.2f} exceeds budget. Continue?"))
    if mode == "batch":
        res = asyncio.run(batch_mod.submit(outcome.findings, t, cfg, out, store, outcome.run_dir))
    else:
        res = asyncio.run(run_triage(outcome.findings, t, cfg, out, store, confirm=confirm,
                                     dry_run_dir=outcome.run_dir / "triage" / "payloads" if dry_run else None))
    if res.skipped:
        out.result(res.skipped)
    out.result(f"triaged {res.triaged}, cached {res.from_cache}, fallback {res.fallback}; "
               f"cost ${res.cost_usd:.3f} ({res.usage.input_tokens} in / {res.usage.output_tokens} out / "
               f"{res.usage.cache_read_tokens} cache-read tokens)")
    for n in sorted(set(res.notes)):
        out.warn(n)
    if not dry_run and (res.triaged or res.from_cache or res.fallback):
        _persist(state, cfg, store, outcome, t, profile)


@triage_app.command("collect")
def collect_cmd(ctx: typer.Context, run: str, app: Annotated[str | None, typer.Option("--app")] = None) -> None:
    """Fetch the results of a batch-mode triage."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = _store(cfg)
    try:
        rid = find_run(store, run, app)
        outcome, t, profile = load_outcome(cfg, store, rid)
    except (ConfigError, KeyError) as e:
        state.out.error(str(e))
        raise typer.Exit(2) from None
    res = asyncio.run(batch_mod.collect(outcome.findings, cfg, state.out, store, outcome.run_dir))
    if res.skipped:
        state.out.result(res.skipped)
        raise typer.Exit(0)
    state.out.result(f"collected: triaged {res.triaged}, fallback {res.fallback}, cost ${res.cost_usd:.3f} (batch rate)")
    _persist(state, cfg, store, outcome, t, profile)


def _app_of(store: Store, fp: str, app: str | None) -> str:
    rows = store.db.execute("SELECT DISTINCT app_id FROM seen WHERE fingerprint=?", (fp,)).fetchall()
    apps = [r[0] for r in rows]
    if app:
        return str(app)
    if len(apps) != 1:
        raise ConfigError("fingerprint not found" if not apps else f"fingerprint exists in several apps {apps}; use --app")
    return str(apps[0])


@triage_app.command("accept")
def accept_cmd(
    ctx: typer.Context, fingerprint: str, reason: Annotated[str, typer.Option("--reason")],
    days: Annotated[int, typer.Option("--days", help=f"Expiry (max {MAX_DAYS}).")] = 90,
    app: Annotated[str | None, typer.Option("--app")] = None,
) -> None:
    """Accept a finding (e.g. an LLM-suggested false positive) as a time-limited suppression."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = _store(cfg)
    try:
        app_id = _app_of(store, fingerprint, app)
        find_target(cfg, app_id)
    except ConfigError as e:
        state.out.error(str(e))
        raise typer.Exit(2) from None
    if not 1 <= days <= MAX_DAYS or len(reason.strip()) < 3:
        state.out.error(f"--days must be 1..{MAX_DAYS} and --reason is required")
        raise typer.Exit(2)
    path = cfg.targets_dir / f"{app_id}.ignore.yaml"
    doc = yaml.safe_load(path.read_text()) if path.exists() else {}
    doc = doc or {}
    doc.setdefault("suppressions", []).append(
        {"fingerprint": fingerprint, "reason": reason, "expires": (date.today() + timedelta(days=days)).isoformat()})
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    state.out.result(f"suppressed {fingerprint} until {doc['suppressions'][-1]['expires']} → {path}")


@triage_app.command("override")
def override_cmd(
    ctx: typer.Context, fingerprint: str, reason: Annotated[str, typer.Option("--reason")],
    severity: Annotated[str | None, typer.Option("--severity")] = None,
    verdict: Annotated[str | None, typer.Option("--verdict")] = None,
    app: Annotated[str | None, typer.Option("--app")] = None,
) -> None:
    """Human decision on severity/verdict. Beats the LLM; persists across runs."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = _store(cfg)
    try:
        app_id = _app_of(store, fingerprint, app)
        ov = ManualOverride(severity=severity, verdict=verdict, reason=reason)
    except (ConfigError, ValueError) as e:
        state.out.error(str(e))
        raise typer.Exit(2) from None
    if not (severity or verdict):
        state.out.error("give --severity and/or --verdict")
        raise typer.Exit(2)
    store.set_override(app_id, fingerprint, ov.model_dump_json())
    state.out.result(f"override stored for {fingerprint} ({app_id}); applied from the next run/report on")
