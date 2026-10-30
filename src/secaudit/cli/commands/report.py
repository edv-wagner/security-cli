from __future__ import annotations

import asyncio
from typing import Annotated

import typer

from secaudit.cli.common import fail, load_ctx
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.services import reports as reports_svc
from secaudit.services import runs as runs_svc
from secaudit.services.errors import ServiceError
from secaudit.store.db import Store

report_app = typer.Typer(help="Regenerate reports of finished runs; portfolio index.", no_args_is_help=True)
runs_app = typer.Typer(help="List and compare runs.", no_args_is_help=True)


@report_app.command("generate")
def generate_cmd(
    ctx: typer.Context, run: Annotated[str, typer.Argument(help="Run id/prefix or 'latest' (with --app).")] = "latest",
    app: Annotated[str | None, typer.Option("--app")] = None,
    formats: Annotated[str | None, typer.Option("--formats", help="comma list, e.g. md,html,pdf,sarif,json")] = None,
) -> None:
    """(Re)generate md/html/pdf/json/sarif for a run."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        wanted = reports_svc.parse_formats(formats)
        _rid, files, data = asyncio.run(reports_svc.generate(c, store, run, app, wanted, state.out))
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    for f in files:
        state.out.result(str(f))
    for n in data.get("notes", []):
        state.out.info(n)


@report_app.command("index")
def index_cmd(ctx: typer.Context) -> None:
    """Portfolio overview over the latest run of every app → <workspace>/reports/index.md"""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        path = runs_svc.write_index(c, store)
    except ServiceError as e:
        raise fail(state, e) from e
    finally:
        store.close()
    state.out.result(str(path))


@runs_app.command("list")
def list_cmd(ctx: typer.Context, app: Annotated[str | None, typer.Option("--app")] = None) -> None:
    """List runs (newest first)."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    rows = store.list_runs(app)
    store.close()
    if not rows:
        state.out.info("no runs yet")
        return
    for run_id, app_id, started, status, n in rows:
        state.out.result(f"{run_id}  {app_id:20} {status:10} {n:4} findings  {started[:19]}")


@runs_app.command("diff")
def diff_cmd(ctx: typer.Context, old: str, new: str,
             app: Annotated[str | None, typer.Option("--app", help="Needed for 'latest'.")] = None) -> None:
    """Compare two runs of the same app: new / fixed / unchanged."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        d = runs_svc.diff_runs(store, old, new, app)
    except (ConfigError, KeyError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    state.out.result(f"{d.app_id}: {d.old} → {d.new}: {len(d.new_findings)} new, {len(d.fixed_findings)} fixed, {d.unchanged} unchanged")
    for label, items in (("NEW", d.new_findings), ("FIXED", d.fixed_findings)):
        for f in sorted(items, key=lambda x: -x.sev_rank):
            state.out.result(f"  {label:5} [{f.severity.upper():8}] {f.title}  ({f.fingerprint})")


@runs_app.command("prune")
def prune_cmd(
    ctx: typer.Context,
    raw_older_than: Annotated[int, typer.Option("--raw-older-than", help="Delete raw scanner output of runs older than N days.")] = 30,
    keep: Annotated[int | None, typer.Option("--keep", help="Keep only the newest N runs per app (reports, findings and DB rows).")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Rotate old data. The newest completed run of every app is never deleted."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        res = runs_svc.prune(c, store, raw_older_than, keep, dry_run)
    finally:
        store.close()
    for a in res.actions:
        state.out.info(a)
    state.out.result(f"{'dry-run: ' if dry_run else ''}{res.removed_runs} runs, {res.removed_raw} raw dirs, {res.freed_bytes / 1e6:.1f} MB")
