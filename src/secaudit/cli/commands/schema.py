from __future__ import annotations

import json

import typer

from secaudit.findings.models import Finding


def finding_schema() -> dict:  # type: ignore[type-arg]
    return Finding.model_json_schema()


def schema_cmd() -> None:
    """Print the JSON Schema of a normalized finding (findings.json → findings[])."""
    typer.echo(json.dumps(finding_schema(), indent=2, sort_keys=True))
