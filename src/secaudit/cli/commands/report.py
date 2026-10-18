from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Annotated

import typer
from jinja2 import Environment, StrictUndefined

from secaudit.cli.common import load_cfg
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.pipeline.rebuild import find_run, load_outcome
from secaudit.report.i18n import LABELS
from secaudit.report.service import make_reports
from secaudit.runner.tooling import REGISTRY, probe
from secaudit.store.db import Store, private_mkdir
from secaudit.triage.pipeline import apply_overrides

report_app = typer.Typer(help="Regenerate reports of finished runs; portfolio index.", no_args_is_help=True)
runs_app = typer.Typer(help="List and compare runs.", no_args_is_help=True)

_INDEX = """# {{ L.portfolio }}

_{{ generated }}_

| {{ L.app }} | {{ L.last_run }} | {{ L.critical }} | {{ L.high }} | {{ L.medium }} | {{ L.low }} | {{ L.new }} | {{ L.gaps }} | Report |
|---|---|---:|---:|---:|---:|---:|---|---|
{% for r in rows %}
| {{ r.app }} | `{{ r.run_id }}` | {{ r.critical }} | {{ r.high }} | {{ r.medium }} | {{ r.low }} | {{ r.new }} | {{ r.gaps or L.none }} | {{ r.report }} |
{% endfor %}
"""


@report_app.command("generate")
def generate_cmd(
    ctx: typer.Context, run: Annotated[str, typer.Argument(help="Run id/prefix or 'latest' (with --app).")] = "latest",
    app: Annotated[str | None, typer.Option("--app")] = None,
    formats: Annotated[str | None, typer.Option("--formats", help="comma list, e.g. md,html,pdf,sarif,json")] = None,
) -> None:
    """(Re)generate md/html/pdf/json/sarif for a run."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    if formats:
        wanted = [f.strip() for f in formats.split(",") if f.strip()]
        bad = set(wanted) - {"md", "html", "pdf", "json", "sarif"}
        if bad:
            state.out.error(f"unknown format(s): {', '.join(sorted(bad))}")
            raise typer.Exit(2)
        cfg.report.formats = wanted  # type: ignore[assignment]
    store = Store(cfg.workspace)
    try:
        rid = find_run(store, run, app)
        outcome, t, profile = load_outcome(cfg, store, rid)
    except (ConfigError, KeyError) as e:
        state.out.error(str(e))
        raise typer.Exit(2) from None
    apply_overrides(outcome.findings, store, t.id)
    tools = asyncio.run(_probe(state, cfg))
    files, data = make_reports(cfg, t, outcome, profile, tools, state.out)
    for f in files:
        state.out.result(str(f))
    for n in data.get("notes", []):
        state.out.info(n)


async def _probe(state: AppState, cfg):  # type: ignore[no-untyped-def]
    return {n: await probe(s, cfg.tools, state.out, False) for n, s in REGISTRY.items()}


@report_app.command("index")
def index_cmd(ctx: typer.Context) -> None:
    """Portfolio overview over the latest run of every app → <workspace>/reports/index.md"""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = Store(cfg.workspace)
    apps = sorted({r[1] for r in store.list_runs()})
    rows = []
    for app in apps:
        rid = store.latest_run(app)
        if not rid:
            continue
        info = store.run_info(rid)
        fs = [f for f in store.findings_of(rid) if f.status == "open"]
        diff = store.diff(app, rid, fs, info["covered"])
        gaps = [s["name"] for s in info["manifest"].get("scanners", []) if s["status"] != "ok"]
        rows.append({"app": app, "run_id": rid, **{s: sum(1 for f in fs if f.severity == s) for s in ("critical", "high", "medium", "low")},
                     "new": len(diff.new), "gaps": ", ".join(gaps),
                     "report": f"runs/{app}/{rid}/report/report.md"})
    if not rows:
        state.out.error("no completed runs in the workspace")
        raise typer.Exit(2)
    L = LABELS[cfg.report.language]
    env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True, autoescape=False)  # noqa: S701
    text = env.from_string(_INDEX).render(L=L, rows=rows, generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"))
    out = cfg.workspace / "reports"
    private_mkdir(out, cfg.workspace)
    (out / "index.md").write_text(text, encoding="utf-8")
    (out / "index.md").chmod(0o600)
    state.out.result(str(out / "index.md"))


@runs_app.command("list")
def list_cmd(ctx: typer.Context, app: Annotated[str | None, typer.Option("--app")] = None) -> None:
    """List runs (newest first)."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = Store(cfg.workspace)
    rows = store.list_runs(app)
    if not rows:
        state.out.info("no runs yet")
        return
    for run_id, app_id, started, status, n in rows:
        state.out.result(f"{run_id}  {app_id:20} {status:10} {n:4} findings  {started[:19]}")


@runs_app.command("diff")
def diff_cmd(ctx: typer.Context, old: str, new: str) -> None:
    """Compare two runs of the same app: new / fixed / unchanged."""
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = Store(cfg.workspace)
    try:
        a, b = find_run(store, old), find_run(store, new)
        ia, ib = store.run_info(a), store.run_info(b)
    except (ConfigError, KeyError) as e:
        state.out.error(str(e))
        raise typer.Exit(2) from None
    if ia["app_id"] != ib["app_id"]:
        state.out.error("runs belong to different apps")
        raise typer.Exit(2)
    fa = {f.fingerprint: f for f in store.findings_of(a)}
    fb = {f.fingerprint: f for f in store.findings_of(b)}
    covered = ia["covered"] & ib["covered"]
    new_ = [f for fp, f in fb.items() if fp not in fa]
    fixed = [f for fp, f in fa.items() if fp not in fb and f.category in covered]
    state.out.result(f"{ia['app_id']}: {a} → {b}: {len(new_)} new, {len(fixed)} fixed, {len(set(fa) & set(fb))} unchanged")
    for label, items in (("NEW", new_), ("FIXED", fixed)):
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
    import shutil
    from datetime import timedelta
    state: AppState = ctx.obj
    cfg, _ = load_cfg(state)
    store = Store(cfg.workspace)
    cutoff = datetime.now(UTC) - timedelta(days=raw_older_than)
    freed = removed_raw = removed_runs = 0
    by_app: dict[str, list[tuple[str, str, str, str, int]]] = {}
    for row in store.list_runs():
        by_app.setdefault(row[1], []).append(row)         # newest first
    for app_id, rows in by_app.items():
        newest = store.latest_run(app_id)
        for idx, (run_id, _a, started, _s, _n) in enumerate(rows):
            run_dir = cfg.workspace / "runs" / app_id / run_id
            drop_run = keep is not None and idx >= keep and run_id != newest
            if drop_run and run_dir.exists():
                freed += sum(f.stat().st_size for f in run_dir.rglob("*") if f.is_file())
                state.out.info(f"{'would delete' if dry_run else 'delete'} run {run_id}")
                if not dry_run:
                    shutil.rmtree(run_dir, ignore_errors=True)
                    store.db.execute("DELETE FROM findings WHERE run_id=?", (run_id,))
                    store.db.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
                removed_runs += 1
                continue
            raw = run_dir / "raw"
            if raw.exists() and datetime.fromisoformat(started) < cutoff:
                freed += sum(f.stat().st_size for f in raw.rglob("*") if f.is_file())
                state.out.info(f"{'would delete' if dry_run else 'delete'} raw output of {run_id}")
                if not dry_run:
                    shutil.rmtree(raw, ignore_errors=True)
                removed_raw += 1
    if not dry_run:
        store.db.commit()
    state.out.result(f"{'dry-run: ' if dry_run else ''}{removed_runs} runs, {removed_raw} raw dirs, {freed / 1e6:.1f} MB")
