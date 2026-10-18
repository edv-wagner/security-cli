from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import (
    Category,
    CodeLocation,
    Cvss,
    DependencyLocation,
    Finding,
    ImageLocation,
    Source,
)
from secaudit.findings.redact import redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult, extract_cwes

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _v(verbosity: int) -> list[str]:
    return {0: ["--quiet"], 1: []}.get(verbosity, ["--debug"])


def build_argv_fs(repo: Path, excludes: list[str], out_file: Path, verbosity: int = 0) -> list[str]:
    argv = ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "--output", str(out_file),
            "--no-progress", *_v(verbosity)]
    for e in excludes:
        argv += ["--skip-dirs", f"**/{e.strip('/')}"]
    return [*argv, str(repo)]


def build_argv_image(image: str, out_file: Path, verbosity: int = 0) -> list[str]:
    return ["trivy", "image", "--scanners", "vuln", "--format", "json", "--output", str(out_file),
            "--no-progress", *_v(verbosity), image]


def _cvss(v: dict[str, Any]) -> Cvss | None:
    for vendor in ("nvd", "ghsa", *v.keys()):
        c = v.get(vendor)
        if not c:
            continue
        if c.get("V3Score") is not None:
            return Cvss(version="3", score=c["V3Score"], vector=c.get("V3Vector"))
        if c.get("V40Score") is not None:
            return Cvss(version="4.0", score=c["V40Score"], vector=c.get("V40Vector"))
    return None


def _vuln(v: dict[str, Any], res: dict[str, Any], image: str | None, app_id: str, run_id: str,
          ver: str | None) -> Finding:
    sev, tags = severity.trivy(v.get("Severity", ""))
    pkg, inst = v["PkgName"], v.get("InstalledVersion", "")
    fixed = [x.strip() for x in v.get("FixedVersion", "").split(",") if x.strip()]
    vid = v["VulnerabilityID"]
    if v.get("Status") and v["Status"] != "fixed":
        tags.append(f"status-{v['Status']}")
    if not fixed:
        tags.append("no-fix")
    refs = [v["PrimaryURL"]] if v.get("PrimaryURL") else []
    refs += [r for r in v.get("References", []) if r not in refs][:8]
    if image:
        cat: Category
        loc: Any = ImageLocation(image=image, package=pkg, installed_version=inst, fixed_versions=fixed)
        fp, cat = fingerprint.container(image, pkg, inst, vid), "container"
    else:
        loc = DependencyLocation(ecosystem=res.get("Type", "unknown"), package=pkg, installed_version=inst,
                                 fixed_versions=fixed, manifest_path=res["Target"])
        fp, cat = fingerprint.dependency(res.get("Type", ""), pkg, inst, vid, res["Target"]), "dependency"
    return Finding(
        fingerprint=fp, app_id=app_id, run_id=run_id, category=cat,
        title=f"{pkg} {inst}: {vid}", description=redact_text(v.get("Description") or v.get("Title", "")) or "",
        severity=sev, severity_original=v.get("Severity", ""),
        sources=[Source(tool="trivy", tool_version=ver, rule_id=vid, rule_name=v.get("Title"))],
        cwe=extract_cwes(v.get("CweIDs")), vuln_ids=[vid], cvss=_cvss(v.get("CVSS", {}) or {}),
        location=loc,
        remediation=(f"Update auf {' / '.join(fixed)}" if fixed else "Kein Fix verfügbar – Nutzung prüfen/mitigieren."),
        references=refs, tags=tags,
    )


def _misconf(m: dict[str, Any], res: dict[str, Any], app_id: str, run_id: str, ver: str | None) -> Finding:
    sev, tags = severity.trivy(m.get("Severity", ""))
    cm = m.get("CauseMetadata", {}) or {}
    lines = (cm.get("Code") or {}).get("Lines") or []
    code = "\n".join(f"{ln['Number']:>5}  {ln['Content']}" for ln in lines) or None
    path = res["Target"]
    return Finding(
        fingerprint=fingerprint.iac(m["ID"], path, "\n".join(ln["Content"] for ln in lines if ln.get("IsCause"))),
        app_id=app_id, run_id=run_id, category="iac", title=m.get("Title", m["ID"]),
        description=m.get("Description", ""), severity=sev, severity_original=m.get("Severity", ""),
        sources=[Source(tool="trivy", tool_version=ver, rule_id=m["ID"], rule_name=m.get("Title"))],
        location=CodeLocation(path=path, start_line=cm.get("StartLine"), end_line=cm.get("EndLine"),
                              snippet=redact_text(code)),
        evidence=m.get("Message"), remediation=m.get("Resolution"),
        references=[r for r in m.get("References", [])][:6], tags=tags,
    )


def parse(data: dict[str, Any], image: str | None = None, app_id: str = "", run_id: str = "",
          tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            out.append(_vuln(v, res, image, app_id, run_id, tool_version))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") == "FAIL":
                out.append(_misconf(m, res, app_id, run_id, tool_version))
    return out


class TrivyScanner(Scanner):
    name = "trivy"
    tool = "trivy"

    def not_applicable(self, ctx: ScanContext) -> str | None:
        return None if (ctx.target.repo or ctx.target.images) else "target has no repo or images"

    async def _exec(self, ctx: ScanContext, argv: list[str], out_file: Path) -> tuple[dict[str, Any] | None, str | None, float]:
        r = await run(argv, out=ctx.out, timeout_s=ctx.timeout("trivy"), state=ctx.state, stream_stderr=True)
        if not r.ok or not out_file.exists():
            return None, _ANSI.sub("", f"{r.error}: {r.stderr[-250:]}").strip(), r.duration_s
        try:
            return json.loads(out_file.read_text()), None, r.duration_s
        except json.JSONDecodeError as e:
            return None, f"parse error: {e}", r.duration_s

    async def run(self, ctx: ScanContext) -> ScannerResult:
        ver = ctx.tool_version("trivy")
        findings: list[Finding] = []
        errors: list[str] = []
        total = 0.0
        jobs: list[tuple[list[str], Path, str | None]] = []
        if ctx.target.repo:
            f = ctx.raw_dir / "trivy_fs.json"
            jobs.append((build_argv_fs(ctx.target.repo.path, ctx.target.repo.exclude, f, ctx.tool_verbosity), f, None))
        for i, image in enumerate(ctx.target.images):
            f = ctx.raw_dir / f"trivy_image_{i}.json"
            jobs.append((build_argv_image(image, f, ctx.tool_verbosity), f, image))
        for argv, f, img in jobs:
            data, err, dur = await self._exec(ctx, argv, f)
            total += dur
            if err or data is None:
                errors.append(f"{img or 'fs'}: {err}")
                continue
            findings += parse(data, img, ctx.target.id, ctx.run_id, ver)
        if errors and not findings and len(errors) == len(jobs):
            return ScannerResult(self.name, "failed", detail="; ".join(errors), duration_s=total)
        detail = f"{len(findings)} findings" + (f"; partial: {'; '.join(errors)}" if errors else "")
        return ScannerResult(self.name, "ok", findings, detail, total, ver)
