"""One entry point to (re)generate every report of a run; used by scan, triage run and report generate."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from typing import Any

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import RunOutcome
from secaudit.report.builder import build, write_reports
from secaudit.report.summary import llm_summary
from secaudit.runner.tooling import ToolStatus
from secaudit.triage.client import TriageClient


def git_info(repo: Path | None) -> dict[str, str]:
    if repo is None or not (repo / ".git").exists():
        return {}
    info: dict[str, str] = {}
    for key, args in (("commit", ["rev-parse", "--short", "HEAD"]), ("branch", ["branch", "--show-current"])):
        try:
            r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and r.stdout.strip():
            info[key] = r.stdout.strip()
    return info


def make_reports(cfg: GlobalConfig, t: TargetConfig, o: RunOutcome, profile: str, tools: dict[str, ToolStatus],
                 out: Output, *, with_llm_summary: bool = False,
                 client: TriageClient | None = None) -> tuple[list[Path], dict[str, Any]]:
    """Returns (written files, report data). The LLM summary is cached in <run>/triage/summary.txt."""
    sf = o.run_dir / "triage" / "summary.txt"
    text = sf.read_text() if sf.exists() else None
    data = build(cfg, t, o, profile, tools, git_info(t.repo.path if t.repo else None), text)
    if text is None and with_llm_summary and data["triage"]["ran"]:
        cl = client or TriageClient(cfg.triage, out)
        try:
            text, usage = asyncio.run(llm_summary(cl, data))
        except Exception:  # noqa: BLE001 - template summary remains
            text = None
        if text:
            sf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            sf.write_text(text)
            sf.chmod(0o600)
            data = build(cfg, t, o, profile, tools, git_info(t.repo.path if t.repo else None), text)
    files = write_reports(data, o.run_dir / "report", cfg.report.formats)
    return files, data
