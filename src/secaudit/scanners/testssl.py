"""testssl.sh adapter (native binary or Docker). HTTPS goes through the tokenless scope proxy;
STARTTLS endpoints cannot use an HTTP proxy, their host:port was validated in preflight."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import Finding, Source, TlsLocation
from secaudit.findings.redact import redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult
from secaudit.scanners.dast_common import docker_argv

_FLAGS = ["--warnings", "off", "--color", "0", "--overwrite"]


def split_endpoint(ep: str) -> tuple[str, int, str | None]:
    hp, _, proto = ep.partition("/")
    host, _, port = hp.rpartition(":")
    return host.strip("[]"), int(port), proto or None


def build_args(host: str, port: int, starttls: str | None, json_path: str, proxy_hostport: str | None,
               verbosity: int = 0) -> list[str]:
    args = [*_FLAGS, *(["--quiet"] if verbosity == 0 else []), "--jsonfile", json_path]
    if starttls:
        args += ["--starttls", starttls]
    elif proxy_hostport:
        args += ["--proxy", proxy_hostport]
    return [*args, f"{host}:{port}"]


def parse(entries: list[dict[str, Any]], host: str, port: int, starttls: str | None = None,
          include_info: bool = False, app_id: str = "", run_id: str = "", tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for e in entries:
        sev = severity.testssl(e.get("severity", ""))
        if sev is None or (sev == "info" and not include_info):
            continue
        tid = e.get("id", "")
        if tid in seen:
            continue
        seen.add(tid)
        cve = e.get("cve", "")
        out.append(Finding(
            fingerprint=fingerprint.tls(host, port, tid), app_id=app_id, run_id=run_id, category="tls",
            title=f"TLS: {tid}", description=redact_text(e.get("finding", "")) or "",
            severity=sev, severity_original=e.get("severity", ""),
            sources=[Source(tool="testssl", tool_version=tool_version, rule_id=tid, rule_name=tid)],
            cwe=[c for c in e.get("cwe", "").split() if c.startswith("CWE-")],
            vuln_ids=[c for c in cve.replace(",", " ").split() if c.startswith("CVE-")],
            location=TlsLocation(host=host, port=port, starttls=starttls),
            evidence=redact_text(e.get("finding", "")),
            references=["https://testssl.sh/"],
        ))
    return out


class TestsslScanner(Scanner):
    name = "testssl"
    tool = "testssl"
    stage = "dast"
    modes = ("native", "docker")

    def not_applicable(self, ctx: ScanContext) -> str | None:
        if not ctx.target.tls.endpoints:
            return "target has no tls.endpoints"
        return None if ctx.dast else "DAST environment (scope proxy) not available"

    async def run(self, ctx: ScanContext) -> ScannerResult:
        if ctx.dast is None:
            raise RuntimeError("DAST env missing")
        mode = ctx.tools[self.tool].mode
        findings: list[Finding] = []
        errors: list[str] = []
        total = 0.0
        work = ctx.raw_dir / "testssl"
        for i, ep in enumerate(ctx.target.tls.endpoints):
            host, port, proto = split_endpoint(ep)
            jf = f"testssl_{i}.json"
            if mode == "docker":
                args = build_args(host, port, proto, f"/out/{jf}", ctx.dast.tokenless_docker_hostport,
                                  ctx.tool_verbosity)
                argv, _ = docker_argv(ctx, "testssl", args, work, "/out")
            else:
                work.mkdir(parents=True, exist_ok=True)
                args = build_args(host, port, proto, str(work / jf),
                                  ctx.dast.tokenless_native.removeprefix("http://"), ctx.tool_verbosity)
                argv = [shutil.which("testssl.sh") or "testssl.sh", *args]
            r = await run(argv, out=ctx.out, timeout_s=ctx.timeout("testssl"), state=ctx.state,
                          stream_stderr=True, ok_codes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10))
            total += r.duration_s
            path: Path = work / jf
            if not path.exists():
                errors.append(f"{ep}: {r.error or 'no output'} {r.stderr[-150:]}".strip())
                continue
            try:
                entries = json.loads(path.read_text())
            except json.JSONDecodeError as e:
                errors.append(f"{ep}: parse error {e}")
                continue
            if isinstance(entries, dict):
                entries = entries.get("scanResult", [])
            if not entries:
                errors.append(f"{ep}: testssl produced no results (connection failed?)")
                continue
            findings += parse(entries, host, port, proto, False, ctx.target.id, ctx.run_id,
                              ctx.tool_version("testssl"))
        if errors and not findings and len(errors) == len(ctx.target.tls.endpoints):
            return ScannerResult(self.name, "failed", detail="; ".join(errors), duration_s=total)
        detail = f"{len(findings)} findings" + (f"; partial: {'; '.join(errors)}" if errors else "")
        return ScannerResult(self.name, "ok", findings, detail, total, ctx.tool_version("testssl"))
