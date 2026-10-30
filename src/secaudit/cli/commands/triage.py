from __future__ import annotations

import asyncio
from typing import Annotated

import typer

from secaudit.cli.common import fail, load_ctx
from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError
from secaudit.findings.suppress import MAX_DAYS
from secaudit.services import suppressions as sup_svc
from secaudit.services import triage as svc
from secaudit.services.errors import ServiceError
from secaudit.store.db import Store

triage_app = typer.Typer(help="LLM triage of an existing run, plus human decisions (accept/override).",
                         no_args_is_help=True)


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
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    confirm = (lambda est: True) if yes else (lambda est: typer.confirm(f"Estimated ${est:.2f} exceeds budget. Continue?"))
    try:
        tr = asyncio.run(svc.run(c, store, run, app, out, dry_run=dry_run, mode=mode, confirm=confirm))
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    res = tr.result
    if res.skipped:
        out.result(res.skipped)
    out.result(f"triaged {res.triaged}, cached {res.from_cache}, fallback {res.fallback}; "
               f"cost ${res.cost_usd:.3f} ({res.usage.input_tokens} in / {res.usage.output_tokens} out / "
               f"{res.usage.cache_read_tokens} cache-read tokens)")
    for n in sorted(set(res.notes)):
        out.warn(n)
    if tr.persisted:
        out.result(f"report updated: {next((p for p in tr.report_files if p.suffix == '.md'), tr.report_files[0])}")


@triage_app.command("collect")
def collect_cmd(ctx: typer.Context, run: str, app: Annotated[str | None, typer.Option("--app")] = None) -> None:
    """Fetch the results of a batch-mode triage."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        tr = asyncio.run(svc.collect(c, store, run, app, state.out))
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    res = tr.result
    if res.skipped:
        state.out.result(res.skipped)
        raise typer.Exit(0)
    state.out.result(f"collected: triaged {res.triaged}, fallback {res.fallback}, cost ${res.cost_usd:.3f} (batch rate)")
    state.out.result(f"report updated: {next((p for p in tr.report_files if p.suffix == '.md'), tr.report_files[0])}")


@triage_app.command("accept")
def accept_cmd(
    ctx: typer.Context, fingerprint: str, reason: Annotated[str, typer.Option("--reason")],
    days: Annotated[int, typer.Option("--days", help=f"Expiry (max {MAX_DAYS}).")] = 90,
    app: Annotated[str | None, typer.Option("--app")] = None,
) -> None:
    """Accept a finding (e.g. an LLM-suggested false positive) as a time-limited suppression."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        app_id = svc.app_of(store, fingerprint, app)
        svc.check_target_exists(c, app_id)
        res = sup_svc.accept_fingerprint(c, app_id, fingerprint, reason, days)
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    state.out.result(f"suppressed {fingerprint} until {res['expires']} → {res['path']}")


@triage_app.command("override")
def override_cmd(
    ctx: typer.Context, fingerprint: str, reason: Annotated[str, typer.Option("--reason")],
    severity: Annotated[str | None, typer.Option("--severity")] = None,
    verdict: Annotated[str | None, typer.Option("--verdict")] = None,
    app: Annotated[str | None, typer.Option("--app")] = None,
) -> None:
    """Human decision on severity/verdict. Beats the LLM; persists across runs."""
    state: AppState = ctx.obj
    c = load_ctx(state)
    store = Store(c.cfg.workspace)
    try:
        app_id = svc.set_override(store, fingerprint, reason, severity, verdict, app)
    except (ConfigError, ServiceError) as e:
        raise fail(state, e) from e
    finally:
        store.close()
    state.out.result(f"override stored for {fingerprint} ({app_id}); applied from the next run/report on")
