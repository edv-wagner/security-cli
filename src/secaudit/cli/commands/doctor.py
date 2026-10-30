from __future__ import annotations

import asyncio
import shutil

import typer
from rich.table import Table

from secaudit.cli.state import AppState
from secaudit.services.system import doctor


def doctor_cmd(ctx: typer.Context) -> None:
    """Check config, external tools, Docker, Anthropic credentials and PDF support."""
    state: AppState = ctx.obj
    out = state.out
    rep = asyncio.run(doctor(out, state.config_path))
    if rep.config_error:
        out.error(rep.config_error)
    else:
        out.info(f"config: {rep.config_path}  (scope entries: {rep.scope_entries})")
        for w in rep.warnings:
            out.warn(w)
    table = Table(title="Tools")
    for col in ("tool", "mode", "version / image", "note"):
        table.add_column(col)
    for s in rep.tools:
        style = "red" if (s.mode == "missing" and s.required) else ("yellow" if s.mode == "missing" else None)
        table.add_row(s.name, s.mode, s.version or s.image or "-", s.note, style=style)
    for n in rep.notes:
        out.verbose(n)
    if out.verbosity >= 1:
        out.console.print(table)

    out.info(f"docker: {'running' if rep.docker_ok else 'not available'}")
    out.info("anthropic credentials: " + ("found in env" if rep.anthropic_credentials else
             "not in env (only needed for --triage; `ant auth login` profiles also work)"))
    out.info("pdf: " + {"weasyprint": "weasyprint available", "chrome": "headless Chrome/Chromium available"}.get(
        rep.pdf_engine or "", "no engine (pip install 'secaudit[pdf]' + brew install pango, or install Chrome) — HTML only"))
    out.verbose(f"python: {shutil.which('python3')}")

    if rep.problems:
        out.result(f"doctor: {rep.problems} problem(s) found")
        raise typer.Exit(2)
    out.result("doctor: ok")
