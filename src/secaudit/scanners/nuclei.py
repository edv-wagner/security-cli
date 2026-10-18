"""nuclei adapter: HTTP templates only, no OAST/interactsh, no redirects, scope proxy enforced,
auth via 0600 secret file (never on the command line)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from secaudit.findings import fingerprint, severity
from secaudit.findings.models import Finding, HttpLocation, Source
from secaudit.findings.redact import redact_text
from secaudit.runner.process import run
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult, extract_cwes
from secaudit.scanners.dast_common import hostport

NUCLEI_IDLE_S = 45     # nuclei finishes its requests and then stalls on shutdown; stop it after this much proxy silence


def build_argv(base_url: str, out_file: Path, rps: int, severities: list[str], include_tags: list[str],
               exclude_tags: list[str], proxy: str, secret_file: Path | None, verbosity: int = 0) -> list[str]:
    argv = ["nuclei", "-u", base_url, "-jsonl", "-o", str(out_file), "-rl", str(rps), "-c", "10",
            "-pt", "http", "-ni", "-duc", "-nc", "-or", "-timeout", "10", "-retries", "0",
            "-severity", ",".join(severities), "-etags", ",".join(exclude_tags), "-proxy", proxy]
    # -silent hides progress; at -v nuclei prints template loading, matches and stats (never -debug: it dumps raw responses)
    argv += ["-silent"] if verbosity == 0 else ["-v", "-stats", "-si", "15"]
    if include_tags:
        argv += ["-tags", ",".join(include_tags)]
    if secret_file:
        argv += ["-sf", str(secret_file)]
    return argv


def secret_file_content(host: str, headers: dict[str, str]) -> str:
    return yaml.safe_dump({"static": [{"type": "header", "domains": [host],
                                       "headers": [{"key": k, "value": v} for k, v in headers.items()]}]})


def _as_list(v: Any) -> list[str]:
    return [v] if isinstance(v, str) and v else [x for x in (v or []) if isinstance(x, str)]


def parse(lines: list[str], app_id: str = "", run_id: str = "", tool_version: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    for ln in lines:
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            d = json.loads(ln)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {})
        sev, tags = severity.nuclei(info.get("severity", ""))
        url = d.get("matched-at") or d.get("url") or d.get("host", "")
        host, _ = hostport(url if "://" in url else f"http://{url}")
        tid = d.get("template-id", "unknown")
        matcher = d.get("matcher-name", "")
        cls = info.get("classification", {}) or {}
        extracted = ", ".join(map(str, d.get("extracted-results") or []))
        out.append(Finding(
            fingerprint=fingerprint.dast(f"nuclei:{tid}:{matcher}", "GET", host, fingerprint.normalize_path(url), None),
            app_id=app_id, run_id=run_id, category="dast", title=info.get("name", tid),
            description=redact_text(info.get("description", "")) or "",
            severity=sev, severity_original=info.get("severity", ""),
            sources=[Source(tool="nuclei", tool_version=tool_version, rule_id=tid, rule_name=info.get("name"))],
            cwe=extract_cwes(_as_list(cls.get("cwe-id"))),
            vuln_ids=[c.upper() for c in _as_list(cls.get("cve-id"))],
            location=HttpLocation(url=url, method="GET", normalized_path=fingerprint.normalize_path(url)),
            evidence=redact_text(f"matched at {url}" + (f"; extracted: {extracted}" if extracted else "")),
            remediation=info.get("remediation"), references=_as_list(info.get("reference"))[:6],
            tags=tags + [t for t in _as_list(info.get("tags"))][:6],
        ))
    return out


class NucleiScanner(Scanner):
    name = "nuclei"
    tool = "nuclei"
    stage = "dast"

    def not_applicable(self, ctx: ScanContext) -> str | None:
        if not ctx.target.web:
            return "target has no web.base_url"
        return None if ctx.dast else "DAST environment (scope proxy) not available"

    async def run(self, ctx: ScanContext) -> ScannerResult:
        web = ctx.target.web
        if web is None or ctx.dast is None:
            raise RuntimeError("web target / DAST env missing")
        out_file = ctx.raw_dir / "nuclei.jsonl"
        secret: Path | None = None
        hdrs = ctx.dast.session.request_headers() if ctx.dast.session.authenticated else {}
        try:
            if hdrs:
                secret = ctx.raw_dir / "nuclei-secrets.yaml"
                secret.write_text(secret_file_content(hostport(web.base_url)[0], hdrs))
                secret.chmod(0o600)
            n = ctx.cfg.tools.nuclei
            argv = build_argv(web.base_url, out_file, web.rate_limit_rps, list(n.severity), n.include_tags,
                              n.exclude_tags_passive, ctx.dast.proxy_native, secret, ctx.tool_verbosity)
            r = await run(argv, out=ctx.out, timeout_s=ctx.timeout("nuclei"), state=ctx.state, stream_stderr=True,
                          activity=ctx.dast.activity, idle_s=NUCLEI_IDLE_S)
        finally:
            if secret:
                secret.unlink(missing_ok=True)
        if r.timed_out:
            return ScannerResult(self.name, "timeout", detail=r.error or "", duration_s=r.duration_s)
        if not r.ok:
            return ScannerResult(self.name, "failed", detail=f"{r.error}: {r.stderr[-250:]}", duration_s=r.duration_s)
        lines = out_file.read_text().splitlines() if out_file.exists() else []
        fs = parse(lines, ctx.target.id, ctx.run_id, ctx.tool_version("nuclei"))
        auth = "authenticated" if hdrs else "unauthenticated"
        note = f"; stopped after {NUCLEI_IDLE_S}s without traffic (nuclei end-of-scan stall)" if r.idle_stopped else ""
        return ScannerResult(self.name, "ok", fs, f"{len(fs)} findings ({auth}){note}", r.duration_s,
                             ctx.tool_version("nuclei"))
