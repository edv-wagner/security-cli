"""gitleaks adapter. The raw report contains secrets: it lives in a 0700 dir and is deleted
immediately after parsing; findings only ever carry redacted evidence + an HMAC fingerprint."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import CodeLocation, Finding, Source
from secaudit.findings.redact import redact_secret, redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult

Mode = Literal["dir", "git"]


def build_config(excludes: list[str]) -> str:
    """Extends the default ruleset; allowlists excluded paths (gitleaks dir has no --exclude)."""
    pats = ", ".join(f"'''(^|/){re.escape(e.strip('/'))}/'''" for e in excludes)
    return f"[extend]\nuseDefault = true\n\n[allowlist]\npaths = [{pats}]\n"


def build_argv(mode: Mode, report: Path, config: Path, verbosity: int = 0) -> list[str]:
    """Scans "." with cwd=repo: reported paths must be repo-relative, otherwise exclude patterns
    like 'var/' would also match a repo living under /var/www and silently skip everything."""
    return ["gitleaks", mode, ".", "--report-format", "json", "--report-path", str(report),
            "--config", str(config), "--exit-code", "0", "--no-banner",
            "--log-level", {0: "error", 1: "info"}.get(verbosity, "debug")]


def parse(leaks: list[dict[str, Any]], key: bytes, mode: Mode, app_id: str = "", run_id: str = "",
          tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    for lk in leaks or []:
        rule, path, secret = lk["RuleID"], lk["File"], lk.get("Secret", "")
        in_hist = mode == "git"
        sev, tags = severity.gitleaks(rule, in_hist)
        match = redact_secret(lk.get("Match", ""), secret, f"REDACTED:{rule}")
        commit = lk.get("Commit") or None
        out.append(Finding(
            fingerprint=fingerprint.secret(rule, path, secret, key),
            app_id=app_id, run_id=run_id, category="secret",
            title=f"Secret im Code: {rule}",
            description=lk.get("Description", ""),
            severity=sev, severity_original="n/a (gitleaks)",
            sources=[Source(tool="gitleaks", tool_version=tool_version, rule_id=rule, rule_name=rule)],
            location=CodeLocation(path=path, start_line=lk.get("StartLine"), end_line=lk.get("EndLine"),
                                  start_col=lk.get("StartColumn"), commit=commit),
            evidence=redact_text(match, (secret,)),
            remediation="Secret rotieren/widerrufen, aus dem Code entfernen und per Env/Secret-Store bereitstellen; "
                        "bei Fund in der Historie gilt es als kompromittiert.",
            tags=tags,
        ))
    return out


class GitleaksScanner(Scanner):
    name = "gitleaks"
    tool = "gitleaks"

    def not_applicable(self, ctx: ScanContext) -> str | None:
        return None if ctx.target.repo else "target has no repo"

    async def _one(self, ctx: ScanContext, mode: Mode) -> tuple[list[Finding], str | None, float]:
        repo = ctx.target.repo
        if repo is None:
            raise RuntimeError("scanner invoked without repo")
        report = Path(tempfile.mkdtemp(prefix="gl-", dir=ctx.raw_dir)) / "report.json"
        cfg = report.parent / "gitleaks.toml"
        cfg.write_text(build_config(repo.exclude))
        try:
            r = await run(build_argv(mode, report, cfg, ctx.tool_verbosity), out=ctx.out, cwd=repo.path,
                          timeout_s=ctx.timeout("gitleaks"), state=ctx.state)
            if not r.ok or not report.exists():
                return [], f"gitleaks {mode}: {r.error or 'no report'} {r.stderr[-200:]}".strip(), r.duration_s
            try:
                leaks = json.loads(report.read_text() or "[]")
            except json.JSONDecodeError as e:
                return [], f"gitleaks {mode}: parse error: {e}", r.duration_s
            return parse(leaks, ctx.secret_key, mode, ctx.target.id, ctx.run_id,
                         ctx.tool_version("gitleaks")), None, r.duration_s
        finally:
            report.unlink(missing_ok=True)       # never leave raw secrets on disk
            cfg.unlink(missing_ok=True)
            report.parent.rmdir()

    async def run(self, ctx: ScanContext) -> ScannerResult:
        repo = ctx.target.repo
        if repo is None:
            raise RuntimeError("scanner invoked without repo")
        findings: list[Finding] = []
        errors: list[str] = []
        total = 0.0
        modes: list[Mode] = ["dir"]
        if repo.history and (repo.path / ".git").exists():
            modes.append("git")
        for m in modes:
            f, err, dur = await self._one(ctx, m)
            total += dur
            findings += f
            if err:
                errors.append(err)
        if errors and not findings:
            return ScannerResult(self.name, "failed", detail="; ".join(errors), duration_s=total)
        detail = f"{len(findings)} findings ({'+'.join(modes)})" + (f"; partial: {'; '.join(errors)}" if errors else "")
        return ScannerResult(self.name, "ok", findings, detail, total, ctx.tool_version("gitleaks"))
