"""Scanner adapter protocol. Adapters: applies -> build argv -> run -> parse (parse is pure)."""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings.models import Finding
from secaudit.logging import Output
from secaudit.runner.process import RunnerState
from secaudit.runner.tooling import ToolStatus

Status = Literal["ok", "skipped", "failed", "timeout"]
_CWE = re.compile(r"CWE-\d+", re.I)


@dataclass
class DastEnv:
    """Everything a DAST adapter needs: proxies (scope enforcement), auth session."""
    proxy_native: str          # http://secaudit:TOKEN@127.0.0.1:PORT
    proxy_docker: str          # same, host.docker.internal
    tokenless_native: str      # proxy without credentials (testssl)
    tokenless_docker_hostport: str   # host.docker.internal:PORT
    session: Any               # secaudit.auth.manager.AuthSession
    proxy_port: int = 0
    activity: Callable[[], int] = lambda: 0   # monotonically increasing proxy request counter


@dataclass
class ScanContext:
    target: TargetConfig
    cfg: GlobalConfig
    out: Output
    run_id: str
    run_dir: Path
    state: RunnerState
    secret_key: bytes
    tools: dict[str, ToolStatus]
    dast: DastEnv | None = None
    profile: str = "passive"
    deadline: float | None = None            # time.monotonic() value; None = unlimited

    @property
    def raw_dir(self) -> Path:
        d = self.run_dir / "raw"
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        return d

    def tool_version(self, name: str) -> str | None:
        s = self.tools.get(name)
        return s.version if s else None

    def timeout(self, name: str) -> int:
        """Per-tool timeout, shortened to what is left of the total run budget."""
        t = self.cfg.tools.timeouts_s.get(name, 900)
        if self.deadline is None:
            return t
        return int(max(10, min(t, self.deadline - time.monotonic())))

    @property
    def tool_verbosity(self) -> int:
        """0 normal, 1 = -v (tool's verbose mode), 2 = -vv (tool's debug mode)."""
        return max(0, int(self.out.verbosity) - 1)

    def budget_exhausted(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline


@dataclass
class ScannerResult:
    name: str
    status: Status
    findings: list[Finding] = field(default_factory=list)
    detail: str = ""
    duration_s: float = 0.0
    version: str | None = None


class Scanner(ABC):
    name: str
    stage: Literal["sast", "dast"] = "sast"
    tool: str = ""                      # key into tool registry
    modes: tuple[str, ...] = ("native",)  # execution modes this adapter supports

    def skip_reason(self, ctx: ScanContext) -> str | None:
        """None = runnable. Otherwise the human-readable reason why it is skipped."""
        s = ctx.tools.get(self.tool)
        if s is None or s.mode == "missing":
            return f"{self.tool} not installed" + (f" ({s.note})" if s and s.note else "")
        if s.mode not in self.modes:
            return f"{self.tool} adapter requires a native install"
        return self.not_applicable(ctx)

    @abstractmethod
    def not_applicable(self, ctx: ScanContext) -> str | None: ...

    @abstractmethod
    async def run(self, ctx: ScanContext) -> ScannerResult: ...


def extract_cwes(values: list[str] | str | None) -> list[str]:
    if not values:
        return []
    items = [values] if isinstance(values, str) else values
    out: list[str] = []
    for v in items:
        for m in _CWE.findall(v):
            c = m.upper()
            if c not in out:
                out.append(c)
    return out


def read_snippet(repo: Path, rel: str, start: int | None, end: int | None, ctx_lines: int = 3,
                 numbered: bool = True) -> str | None:
    """Source lines around a finding (semgrep OSS returns no code without login)."""
    if not start:
        return None
    try:
        p = (repo / rel).resolve()
        p.relative_to(repo.resolve())          # never read outside the repo
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
    lo = max(0, start - 1 - ctx_lines)
    hi = min(len(lines), (end or start) + ctx_lines)
    return "\n".join((f"{i + 1:>5}  {lines[i]}" if numbered else lines[i]) for i in range(lo, hi))
