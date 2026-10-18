from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import Finding, HttpLocation, Source
from secaudit.findings.redact import redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult
from secaudit.scanners.dast_common import docker_argv
from secaudit.scanners.zap.plan_builder import build_plan, dump

_TAG = re.compile(r"<[^>]+>")
_URL = re.compile(r"https?://[^\s<>\"']+")
MAX_ADDITIONAL = 50


def _text(s: str) -> str:
    return html.unescape(_TAG.sub(" ", s.replace("</p>", "\n"))).strip()


def parse(report: dict[str, Any], app_id: str = "", run_id: str = "", tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    for site in report.get("site", []):
        host = site.get("@host", "")
        for a in site.get("alerts", []):
            sev, tags = severity.zap(int(a.get("riskcode", 0)), int(a.get("confidence", 2)))
            inst = a.get("instances") or []
            first = inst[0] if inst else {}
            uri = first.get("uri") or site.get("@name", "")
            method = first.get("method", "GET")
            norm = fingerprint.normalize_path(uri)
            locs: list[HttpLocation] = []
            seen: set[tuple[str, str, str]] = set()
            for i in inst:
                key = (i.get("method", "GET"), fingerprint.normalize_path(i.get("uri", "")), i.get("param", ""))
                if key in seen:
                    continue
                seen.add(key)
                locs.append(HttpLocation(url=i.get("uri", ""), method=i.get("method", "GET"),
                                         parameter=i.get("param") or None, normalized_path=key[1]))
            cwe = [f"CWE-{a['cweid']}"] if str(a.get("cweid", "-1")) not in ("-1", "0", "") else []
            conf = {"1": "low", "2": "medium", "3": "high", "4": "high"}.get(str(a.get("confidence", "")))
            out.append(Finding(
                # One finding per alert type and host; instances are aggregated (occurrences/additional_locations).
                fingerprint=fingerprint.dast(f"zap:{a.get('pluginid', a.get('alertRef', ''))}", "*", host, "*", None),
                app_id=app_id, run_id=run_id, category="dast", title=a.get("name") or a.get("alert", "ZAP alert"),
                description=redact_text(_text(a.get("desc", ""))) or "",
                severity=sev, severity_original=a.get("riskdesc", str(a.get("riskcode", ""))),
                confidence=conf,
                sources=[Source(tool="zap", tool_version=tool_version, rule_id=str(a.get("pluginid", "")),
                                rule_name=a.get("name"))],
                cwe=cwe, location=locs[0] if locs else HttpLocation(url=uri, method=method, normalized_path=norm),
                occurrences=int(a.get("count", len(inst) or 1)), additional_locations=list(locs[1:MAX_ADDITIONAL]),
                evidence=redact_text(first.get("evidence") or first.get("attack") or None),
                remediation=redact_text(_text(a.get("solution", ""))) or None,
                references=_URL.findall(a.get("reference", ""))[:6], tags=tags,
            ))
    return out


class ZapScanner(Scanner):
    name = "zap"
    tool = "zap"
    stage = "dast"
    modes = ("docker",)

    def not_applicable(self, ctx: ScanContext) -> str | None:
        if not ctx.target.web:
            return "target has no web.base_url"
        return None if ctx.dast else "DAST environment (scope proxy) not available"

    async def run(self, ctx: ScanContext) -> ScannerResult:
        web = ctx.target.web
        if web is None or ctx.dast is None:
            raise RuntimeError("web target / DAST env missing")
        profile: Literal["active", "passive"] = "active" if ctx.profile == "active" else "passive"
        work = ctx.raw_dir / "zap"
        hdrs = ctx.dast.session.request_headers() if ctx.dast.session.authenticated else {}
        plan_file = work / "plan.yaml"
        report = work / "zap-report.json"
        work.mkdir(parents=True, exist_ok=True)
        plan_file.write_text(dump(build_plan(web, ctx.cfg.tools.zap, profile, hdrs))) 
        plan_file.chmod(0o644)       # readable by the container user; parent dir is inside the 0700 run dir
        host, _, port = ctx.dast.tokenless_docker_hostport.partition(":")
        cmd = ["zap.sh", "-cmd", "-silent", "-autorun", "/zap/wrk/plan.yaml",
               "-config", "network.connection.httpProxy.enabled=true",
               "-config", f"network.connection.httpProxy.host={host}",
               "-config", f"network.connection.httpProxy.port={port}",
               "-config", "network.connection.httpProxy.authEnabled=false"]
        argv, _ = docker_argv(ctx, "zap", cmd, work, "/zap/wrk")
        timeout = ctx.timeout("zap_active" if profile == "active" else "zap_passive")
        try:
            r = await run(argv, out=ctx.out, timeout_s=timeout, state=ctx.state, stream_stderr=True,
                          ok_codes=(0, 1, 2))
        finally:
            plan_file.unlink(missing_ok=True)       # may contain auth header values
        if r.timed_out:
            return ScannerResult(self.name, "timeout", detail=r.error or "", duration_s=r.duration_s)
        if not report.exists():
            return ScannerResult(self.name, "failed", detail=f"no report produced ({r.error or ''}) {r.stderr[-200:]}".strip(),
                                 duration_s=r.duration_s)
        try:
            fs = parse(json.loads(report.read_text()), ctx.target.id, ctx.run_id, ctx.tool_version("zap"))
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            return ScannerResult(self.name, "failed", detail=f"parse error: {e}", duration_s=r.duration_s)
        auth = "authenticated" if hdrs else "unauthenticated"
        return ScannerResult(self.name, "ok", fs, f"{len(fs)} alerts ({profile}, {auth})", r.duration_s,
                             ctx.tool_version("zap"))


__all__ = ["ZapScanner", "Path", "urlsplit"]
