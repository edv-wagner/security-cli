from __future__ import annotations

import asyncio
import json
import re
import shutil
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from secaudit.cli.state import AppState
from secaudit.config.loader import ConfigError, discover_config, load_global
from secaudit.config.models import ToolsConfig
from secaudit.logging import Output
from secaudit.runner.process import run
from secaudit.runner.tooling import PINNED_VERSIONS, REGISTRY, docker_running, parse_version, probe

BREW_TOOLS = ("semgrep", "gitleaks", "trivy", "nuclei")
# docker-pinned tools / templates -> GitHub repo whose latest release is the reference
GITHUB_REPOS = {"zap": "zaproxy/zaproxy", "testssl": "testssl/testssl.sh", "nuclei-templates": "projectdiscovery/nuclei-templates"}


@dataclass
class Row:
    name: str
    installed: str | None
    latest: str | None
    state: str  # current | outdated | unknown | missing
    action: str = ""


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", v)[:4])


def is_newer(latest: str, installed: str) -> bool:
    return _vtuple(latest) > _vtuple(installed)


def parse_brew_outdated(raw: str) -> dict[str, str]:
    """`brew outdated --json=v2` -> {formula: newest version}."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return {f["name"]: f.get("current_version", "?") for f in data.get("formulae", [])}


def _latest_release(repo: str) -> str | None:
    """Latest GitHub release tag (read-only call to the public API)."""
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "secaudit-update"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - fixed https URL
            tag = json.load(resp).get("tag_name", "")
    except (OSError, ValueError):
        return None
    return parse_version(tag)


async def _latest(repo: str) -> str | None:
    return await asyncio.to_thread(_latest_release, repo)


def _row(name: str, installed: str | None, latest: str | None, action: str) -> Row:
    if installed is None:
        return Row(name, None, latest, "missing")
    if latest is None or installed == "?":
        return Row(name, installed, latest, "unknown")
    if is_newer(latest, installed):
        return Row(name, installed, latest, "outdated", action)
    return Row(name, installed, latest, "current")


async def _templates_version(out: Output) -> str | None:
    if not shutil.which("nuclei"):
        return None
    r = await run(["nuclei", "-tv"], out=out, timeout_s=30)
    m = re.search(r"templates version:\s*(\S+)", r.stdout + r.stderr)
    return parse_version(m.group(1)) if m else None


async def _check(state: AppState, tools: ToolsConfig) -> tuple[list[Row], dict[str, str]]:
    out = state.out
    docker_ok = await docker_running(out)
    rows: list[Row] = []
    brew = shutil.which("brew")
    outdated: dict[str, str] = {}
    if brew:
        r = await run([brew, "outdated", "--json=v2", "--formula", *BREW_TOOLS], out=out, timeout_s=120,
                      env={"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1"})
        outdated = parse_brew_outdated(r.stdout)
    else:
        out.warn("brew not found: native tool versions cannot be compared")
    for name in BREW_TOOLS:
        st = await probe(REGISTRY[name], tools, out, docker_ok)
        latest = outdated.get(name) or (st.version if brew and st.mode == "native" else None)
        rows.append(_row(name, st.version if st.mode == "native" else None, latest, f"brew upgrade {name}"))
    for name in ("zap", "testssl"):
        rows.append(_row(f"{name} (docker pin)", PINNED_VERSIONS[name], await _latest(GITHUB_REPOS[name]),
                         "update tools.images + PINNED_VERSIONS manually (digest pin)"))
    rows.append(_row("nuclei-templates", await _templates_version(out), await _latest(GITHUB_REPOS["nuclei-templates"]),
                     "nuclei -ut"))
    return rows, outdated


async def _apply(rows: list[Row], outdated: dict[str, str], out: Output) -> int:
    failed = 0
    brew_names = [n for n in BREW_TOOLS if n in outdated]
    if brew_names:
        out.info(f"brew upgrade {' '.join(brew_names)}")
        r = await run(["brew", "upgrade", *brew_names], out=out, timeout_s=1800, stream_stderr=True)
        failed += 0 if r.ok else 1
        if not r.ok:
            out.error(f"brew upgrade failed: {r.error or r.stderr[-300:]}")
    if any(r.name == "nuclei-templates" and r.state in ("outdated", "unknown") for r in rows):
        if shutil.which("nuclei"):
            out.info("nuclei -ut (updating templates)")
            r = await run(["nuclei", "-ut", "-nc"], out=out, timeout_s=600, stream_stderr=True)
            failed += 0 if r.ok else 1
            if not r.ok:
                out.error(f"nuclei -ut failed: {r.error or r.stderr[-300:]}")
    return failed


def update_cmd(
    ctx: typer.Context,
    apply: Annotated[bool, typer.Option("--apply", help="Actually upgrade (brew upgrade, nuclei -ut). "
                                        "Default: only report.")] = False,
) -> None:
    """Compare installed tools, Docker pins and nuclei templates with the latest releases (report only by default)."""
    state: AppState = ctx.obj
    out = state.out
    tools = ToolsConfig()
    try:
        tools = load_global(discover_config(Path(state.config_path) if state.config_path else None))[0].tools
    except ConfigError as e:
        out.warn(f"config not loaded, using defaults: {e}")
    rows, outdated = asyncio.run(_check(state, tools))

    table = Table(title="Updates")
    for col in ("component", "installed", "latest", "status", "how"):
        table.add_column(col)
    style = {"outdated": "yellow", "missing": "red", "unknown": "dim"}
    for r in rows:
        table.add_row(r.name, r.installed or "-", r.latest or "?", r.state, r.action if r.state == "outdated" else "",
                      style=style.get(r.state))
    out.console.print(table)
    n = sum(r.state == "outdated" for r in rows)
    if not apply:
        out.result(f"update: {n} component(s) outdated" + (" — run `secaudit update --apply` for brew tools + templates" if n else ""))
        return
    failed = asyncio.run(_apply(rows, outdated, out))
    out.result("update: done" + (f" ({failed} step(s) failed)" if failed else "")
               + "; Docker pins (zap/testssl) are never changed automatically")
    if failed:
        raise typer.Exit(1)
