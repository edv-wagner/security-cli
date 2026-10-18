"""Builds the app context (stable per run -> cacheable) and the per-finding evidence payloads."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from secaudit.config.models import TargetConfig, TriageConfig
from secaudit.findings.models import Finding
from secaudit.findings.redact import redact_text
from secaudit.scanners.base import read_snippet
from secaudit.triage.outbound_filter import filter_text

_CONFIG_FILES = ["config/packages/security.yaml", "config/packages/framework.yaml", "config/packages/nelmio_cors.yaml"]
_TEST_HINT = re.compile(r"(^|/)(tests?|spec|fixtures?|__tests__|examples?|docs?)(/|$)|\.(example|sample|dist)$|\.test\.", re.I)
MAX_CTX_FILE = 2500


def _read(p: Path, limit: int) -> str | None:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return None


def detect_stack(repo: Path) -> dict[str, str]:
    stack: dict[str, str] = {}
    lock = _read(repo / "composer.lock", 5_000_000)
    if lock:
        try:
            pk = {p["name"]: p["version"] for p in json.loads(lock).get("packages", [])}
            for name, label in (("symfony/framework-bundle", "symfony"), ("doctrine/orm", "doctrine-orm"),
                                ("twig/twig", "twig"), ("api-platform/core", "api-platform")):
                if name in pk:
                    stack[label] = pk[name]
        except (json.JSONDecodeError, KeyError):
            pass
    pkg = _read(repo / "package.json", 200_000)
    if pkg:
        try:
            deps = {**json.loads(pkg).get("dependencies", {}), **json.loads(pkg).get("devDependencies", {})}
            for name in ("vue", "nuxt", "vite", "webpack", "@symfony/webpack-encore"):
                if name in deps:
                    stack[name] = deps[name]
        except json.JSONDecodeError:
            pass
    return stack


def build_app_context(t: TargetConfig, cfg: TriageConfig, language: str) -> str:
    ctx: dict[str, Any] = {
        "answer_language": "German" if language == "de" else "English",
        "application": t.name, "environment": t.environment, "exposure": t.exposure,
        "data_classes": t.data_classes, "operator_notes": t.context_notes.strip(),
    }
    if t.repo:
        ctx["stack"] = detect_stack(t.repo.path)
        if cfg.send_code_snippets:
            files = {}
            for rel in _CONFIG_FILES:
                txt = _read(t.repo.path / rel, MAX_CTX_FILE)
                if txt:
                    files[rel] = redact_text(txt, limit=MAX_CTX_FILE)
            if files:
                ctx["config_excerpts"] = files
    body = json.dumps(ctx, ensure_ascii=False, indent=1).replace("<", "\\u003c")
    return f"<app_context>\n{filter_text(body).text}\n</app_context>"


def _is_direct(repo: Path, package: str) -> bool | None:
    for fn in ("composer.json", "package.json"):
        txt = _read(repo / fn, 500_000)
        if txt and f'"{package}"' in txt:
            return True
    return False if (repo / "composer.json").exists() or (repo / "package.json").exists() else None


def evidence_for(f: Finding, t: TargetConfig, cfg: TriageConfig) -> dict[str, Any]:
    loc: Any = f.location
    d: dict[str, Any] = {
        "fingerprint": f.fingerprint, "category": f.category, "title": f.title,
        "scanner_severity": f.severity, "scanner_confidence": f.confidence,
        "rule": [{"tool": s.tool, "rule_id": s.rule_id} for s in f.sources], "cwe": f.cwe, "cve": f.vuln_ids,
        "scanner_description": (f.description or "")[:1500], "tags": f.tags, "occurrences": f.occurrences,
    }
    if f.cvss:
        d["cvss"] = {"score": f.cvss.score, "vector": f.cvss.vector}
    repo = t.repo.path if t.repo else None
    if f.category in ("sast", "iac"):
        d["file"], d["line"] = loc.path, loc.start_line
        d["is_test_or_example_path"] = bool(_TEST_HINT.search(loc.path))
        if cfg.send_code_snippets and repo and loc.start_line:
            d["code_context"] = read_snippet(repo, loc.path, loc.start_line, loc.end_line, ctx_lines=25)
        elif cfg.send_code_snippets and loc.snippet:
            d["code_context"] = loc.snippet
    elif f.category in ("dependency", "container"):
        d.update(package=loc.package, installed=loc.installed_version, fixed_in=loc.fixed_versions)
        if f.category == "dependency":
            d["manifest"] = loc.manifest_path
            if repo:
                d["declared_directly"] = _is_direct(repo, loc.package)
    elif f.category == "dast":
        d.update(url=loc.url, method=loc.method, parameter=loc.parameter,
                 other_affected_urls=len(f.additional_locations))
        if cfg.send_http_evidence:
            d["http_evidence"] = f.evidence
    elif f.category == "secret":
        # never the value - only where and what kind
        d.update(file=loc.path, line=loc.start_line, in_git_history=bool(loc.commit),
                 is_test_or_example_path=bool(_TEST_HINT.search(loc.path)))
    elif f.category == "tls":
        d.update(host=loc.host, port=loc.port, starttls=loc.starttls, testssl_finding=f.evidence)
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def related(findings: list[Finding], f: Finding) -> list[str]:
    key = {c for c in f.cwe}
    loc: Any = f.location
    path = getattr(loc, "path", None) or getattr(loc, "url", None)
    return [o.fingerprint for o in findings if o is not f and path and (getattr(o.location, "path", None) or
            getattr(o.location, "url", None)) == path and (set(o.cwe) & key or o.sources[0].rule_id == f.sources[0].rule_id)][:5]


def render_finding(ev: dict[str, Any]) -> str:
    # '<' becomes the JSON escape \u003c: scanner/code/HTTP data can never forge or close a <finding> tag
    body = json.dumps(ev, ensure_ascii=False, indent=1).replace("<", "\\u003c")
    r = filter_text(body)
    return f'<finding fingerprint="{ev["fingerprint"]}">\n{r.text}\n</finding>'
