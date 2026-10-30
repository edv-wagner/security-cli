"""Typer root: global verbosity options and command registration."""

from __future__ import annotations

from typing import Annotated

import typer

from secaudit import __version__
from secaudit.cli.commands import doctor, init, report, scan, schema, targets, triage, update, web
from secaudit.cli.state import AppState
from secaudit.logging import Output, resolve_verbosity

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Defensive security orchestrator for your own, authorized applications.")


def _version(value: bool) -> None:
    if value:
        typer.echo(f"secaudit {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    ctx: typer.Context,
    quiet: Annotated[bool, typer.Option("-q", "--quiet", help="Only final results, warnings, errors.")] = False,
    verbose: Annotated[int, typer.Option("-v", "--verbose", count=True,
                                         help="-v: commands & decisions, -vv: debug.")] = 0,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable colors (also: NO_COLOR).")] = False,
    config: Annotated[str | None, typer.Option("--config", help="Path to secaudit.yaml.")] = None,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    try:
        verbosity = resolve_verbosity(quiet, verbose)
    except ValueError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from e
    ctx.obj = AppState(out=Output(verbosity, no_color), config_path=config, debug=verbosity >= 3)


app.command("init")(init.init_cmd)
app.command("doctor")(doctor.doctor_cmd)
app.command("update")(update.update_cmd)
app.command("scan")(scan.scan_cmd)
app.command("schema")(schema.schema_cmd)
app.command("web")(web.web_cmd)
app.add_typer(targets.targets_app, name="targets")
app.add_typer(triage.triage_app, name="triage")
app.add_typer(report.report_app, name="report")
app.add_typer(report.runs_app, name="runs")


def main() -> None:
    app()
