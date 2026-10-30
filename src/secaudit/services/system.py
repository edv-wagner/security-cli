"""doctor / init / update — environment and tooling, independent of any run."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import urllib.request
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from secaudit.config.loader import ConfigError, discover_config, load_global
from secaudit.config.models import ToolsConfig
from secaudit.logging import Output
from secaudit.report.pdf import available_engine
from secaudit.runner.process import run
from secaudit.runner.tooling import (
    PINNED_VERSIONS,
    REGISTRY,
    ToolStatus,
    docker_running,
    parse_version,
    probe,
)
from secaudit.vault import ANTHROPIC_KEY, Vault, VaultError

# -- doctor ---------------------------------------------------------------------------------------------------------


@dataclass
class DoctorReport:
    config_path: str | None = None
    config_error: str | None = None
    scope_entries: int = 0
    warnings: list[str] = field(default_factory=list)
    docker_ok: bool = False
    tools: list[ToolStatus] = field(default_factory=list)
    anthropic_credentials: bool = False
    pdf_engine: str | None = None
    problems: int = 0
    notes: list[str] = field(default_factory=list)


async def doctor(out: Output, explicit_config: str | Path | None = None) -> DoctorReport:
    rep = DoctorReport()
    tools = ToolsConfig()
    workspace: Path | None = None
    try:
        path = discover_config(Path(explicit_config) if explicit_config else None)
        cfg, warns = load_global(path)
        rep.config_path, rep.scope_entries, rep.warnings, tools = str(path), len(cfg.scope.allow), warns, cfg.tools
        workspace = cfg.workspace
    except ConfigError as e:
        rep.config_error = str(e)
        rep.problems += 1
    rep.docker_ok = await docker_running(out)
    for spec in REGISTRY.values():
        s = await probe(spec, tools, out, rep.docker_ok)
        rep.tools.append(s)
        if s.mode == "missing" and s.required:
            rep.problems += 1
        if s.mode == "docker" and s.image and "@sha256:" not in s.image:
            rep.notes.append(f"{s.name}: docker image is not digest-pinned")
    rep.anthropic_credentials = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    if workspace is not None:
        vault = Vault(workspace)
        try:
            rep.anthropic_credentials = rep.anthropic_credentials or vault.get(ANTHROPIC_KEY) is not None
        except VaultError as e:
            rep.problems += 1
            rep.warnings.append(f"vault: {e}")
        if vault.key_inside_workspace():
            rep.notes.append(f"vault: the master key {vault.key_file} lies inside the workspace, next to the data it protects")
    rep.pdf_engine = await asyncio.to_thread(available_engine)
    return rep


# -- init -----------------------------------------------------------------------------------------------------------
TEMPLATES = (("secaudit.example.yaml", "secaudit.yaml"), ("example-symfony-app.yaml", "targets/example-symfony-app.yaml"))


@dataclass
class InitResult:
    created: list[str]
    skipped: list[str]


def init_files(dest: Path, force: bool = False) -> InitResult:
    """Create secaudit.yaml and an example target in dest. Templates ship inside the package."""
    created: list[str] = []
    skipped: list[str] = []
    root = resources.files("secaudit") / "templates"
    for src_name, dst_rel in TEMPLATES:
        dst = dest / dst_rel
        if dst.exists() and not force:
            skipped.append(dst_rel)
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((root / src_name).read_bytes())
        created.append(dst_rel)
    return InitResult(created, skipped)


# -- update ---------------------------------------------------------------------------------------------------------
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


async def update_check(out: Output, tools: ToolsConfig) -> tuple[list[Row], dict[str, str]]:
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


async def update_apply(rows: list[Row], outdated: dict[str, str], out: Output) -> int:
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
