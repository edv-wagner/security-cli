from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import CodeLocation, Finding, Source
from secaudit.findings.redact import redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult, extract_cwes, read_snippet


def build_argv(configs: list[str], excludes: list[str], out_file: Path, verbosity: int = 0) -> list[str]:
    argv = ["semgrep", "scan", "--json", "--output", str(out_file), "--metrics=off", "--disable-version-check"]
    argv.append({0: "--quiet", 1: "--verbose"}.get(verbosity, "--debug"))
    for c in configs:
        argv += ["--config", c]
    for e in excludes:
        argv += ["--exclude", e.rstrip("/")]
    return [*argv, "."]


def _title(check_id: str) -> str:
    return check_id.rsplit(".", 1)[-1].replace("-", " ").replace("_", " ").capitalize()


def parse(data: dict[str, Any], repo: Path, app_id: str = "", run_id: str = "",
          tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev, tags = severity.semgrep(extra.get("severity", ""), meta.get("impact"))
        path = r["path"]
        start, end = r["start"]["line"], r["end"]["line"]
        matched = read_snippet(repo, path, start, end, ctx_lines=0, numbered=False)
        context = read_snippet(repo, path, start, end, ctx_lines=3)
        conf = (meta.get("confidence") or "").lower()
        refs = list(meta.get("references") or [])
        if meta.get("source"):
            refs.append(meta["source"])
        out.append(Finding(
            fingerprint=fingerprint.sast(r["check_id"], path, matched),
            app_id=app_id, run_id=run_id, category="sast",
            title=_title(r["check_id"]),
            description=redact_text(extra.get("message", "")) or "",
            severity=sev, severity_original=extra.get("severity", ""),
            confidence=conf if conf in ("low", "medium", "high") else None,
            sources=[Source(tool="semgrep", tool_version=tool_version, rule_id=r["check_id"],
                            rule_name=_title(r["check_id"]))],
            cwe=extract_cwes(meta.get("cwe")), owasp=list(meta.get("owasp") or []),
            location=CodeLocation(path=path, start_line=start, end_line=end,
                                  start_col=r["start"].get("col"), snippet=redact_text(context)),
            evidence=redact_text(matched), references=refs, tags=tags,
        ))
    return out


class SemgrepScanner(Scanner):
    name = "semgrep"
    tool = "semgrep"

    def not_applicable(self, ctx: ScanContext) -> str | None:
        return None if ctx.target.repo else "target has no repo"

    async def run(self, ctx: ScanContext) -> ScannerResult:
        repo = ctx.target.repo
        if repo is None:
            raise RuntimeError("scanner invoked without repo")
        out_file = ctx.raw_dir / "semgrep.json"
        argv = build_argv(ctx.cfg.tools.semgrep.configs, repo.exclude, out_file, ctx.tool_verbosity)
        r = await run(argv, out=ctx.out, timeout_s=ctx.timeout("semgrep"), cwd=repo.path,
                      state=ctx.state, stream_stderr=True, ok_codes=(0, 1))
        if r.timed_out:
            return ScannerResult(self.name, "timeout", detail=r.error or "", duration_s=r.duration_s)
        if not r.ok or not out_file.exists():
            tail = (r.stderr or r.error or "")[-300:]
            return ScannerResult(self.name, "failed", detail=f"{r.error}: {tail}".strip(), duration_s=r.duration_s)
        try:
            data = json.loads(out_file.read_text())
        except json.JSONDecodeError as e:
            return ScannerResult(self.name, "failed", detail=f"parse error: {e}", duration_s=r.duration_s)
        findings = parse(data, repo.path, ctx.target.id, ctx.run_id, ctx.tool_version("semgrep"))
        errs = len(data.get("errors", []))
        detail = f"{len(findings)} findings" + (f", {errs} scan warnings" if errs else "")
        return ScannerResult(self.name, "ok", findings, detail, r.duration_s, ctx.tool_version("semgrep"))
