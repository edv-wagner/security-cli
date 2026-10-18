"""Report data model (one source for all output formats) + writers for JSON and Markdown."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from jinja2 import Environment, StrictUndefined, select_autoescape

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings.models import SEVERITY_ORDER, Finding
from secaudit.pipeline.orchestrator import RunOutcome
from secaudit.report.i18n import LABELS, verdict_labels
from secaudit.report.summary import template_summary
from secaudit.runner.tooling import ToolStatus
from secaudit.store.db import private_mkdir

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CATEGORIES = ["sast", "secret", "dependency", "container", "iac", "dast", "tls"]


def build(cfg: GlobalConfig, t: TargetConfig, o: RunOutcome, profile: str, tools: dict[str, ToolStatus],
          git_info: dict[str, str] | None = None, summary_text: str | None = None) -> dict[str, Any]:
    lang = cfg.report.language
    open_f = [f for f in o.findings if f.status == "open"]
    supp = [f for f in o.findings if f.status == "suppressed"]
    fp_verdicts = ("false_positive", "likely_false_positive")
    likely_fp = [f for f in open_f if f.effective_verdict in fp_verdicts]
    main = [f for f in open_f if f.effective_verdict not in fp_verdicts]
    key = lambda f: (-SEVERITY_ORDER[f.effective_severity], f.category, f.title)  # noqa: E731
    matrix: dict[str, Counter[str]] = {c: Counter(f.severity for f in open_f if f.category == c) for c in CATEGORIES}
    triaged = [f for f in o.findings if f.triage]
    verdicts = Counter(f.effective_verdict for f in triaged)
    tri = o.triage
    data: dict[str, Any] = {
        "meta": {"app": t.name, "app_id": t.id, "run_id": o.run_id, "profile": profile,
                 "environment": t.environment, "exposure": t.exposure, "git": git_info or {},
                 "started": o.started, "finished": o.finished,
                 "generated": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
                 "tool_versions": {**{r.name: r.version for r in o.results if r.version},
                                   **{n: s.version for n, s in tools.items() if s.version}}},
        "counts": {s: sum(1 for f in open_f if f.severity == s) for s in SEVERITIES}
                  | {"total_open": len(open_f), "suppressed": len(supp)},
        "matrix": {c: {s: matrix[c].get(s, 0) for s in SEVERITIES} for c in CATEGORIES if any(matrix[c].values())},
        "diff": {"new": len(o.diff.new), "fixed": len(o.diff.fixed), "unchanged": len(o.diff.unchanged),
                 "previous_run": o.diff.previous_run, "fixed_items": o.diff.fixed},
        "coverage": [{"name": r.name, "status": r.status, "detail": r.detail, "version": r.version,
                      "duration_s": round(r.duration_s, 1)} for r in o.results],
        "gaps": [r.name for r in o.results if r.status != "ok"],
        "findings": sorted(main, key=key),
        "likely_fp": sorted(likely_fp, key=key),
        "new_fps": set(o.diff.new),
        "suppressed": supp,
        "warnings": o.warnings,
        "scope": {"allow": [e.host or e.cidr for e in cfg.scope.allow], "authorization": t.authorization.statement,
                  "valid_until": t.authorization.valid_until.isoformat()},
        "proxy": o.proxy_stats, "auth": o.auth,
        "triage": {"ran": bool(triaged), "n": len(triaged), "cached": sum(1 for f in triaged if f.triage and f.triage.source == "cache"),
                   "fallback": sum(1 for f in triaged if f.triage and f.triage.source == "fallback"),
                   "model": cfg.triage.model, "cost": f"{tri.cost_usd:.2f}" if tri else "0.00",
                   "verdicts": dict(verdicts)},
        "lang": lang, "L": LABELS[lang], "verdict_label": verdict_labels(lang), "loc": location_str,
    }
    data["exec_summary"] = summary_text or template_summary(data)
    return data


def _env() -> Environment:
    env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True, autoescape=False)  # noqa: S701 - Markdown output, not HTML
    env.filters["loc"] = location_str
    env.filters["fence"] = md_fence
    return env


def md_fence(text: str) -> str:
    """Untrusted evidence goes into ``` fences: neutralise ``` inside it so it cannot break out into the document."""
    return text.replace("```", "`\u200b``")


def location_str(f: Finding) -> str:
    L: Any = f.location
    if L.kind == "code":
        return f"{L.path}:{L.start_line}" + (f" @ {L.commit[:8]}" if L.commit else "")
    if L.kind == "dependency":
        return f"{L.package} {L.installed_version} ({L.manifest_path})"
    if L.kind == "image":
        return f"{L.image}: {L.package} {L.installed_version}"
    if L.kind == "http":
        return f"{L.method} {L.url}"
    return f"{L.host}:{L.port}"


def _template(name: str, lang: str) -> str:
    tdir = resources.files("secaudit.report").joinpath("templates")
    return tdir.joinpath(name).read_text("utf-8")


def render_markdown(data: dict[str, Any]) -> str:
    return _env().from_string(_template("report.md.j2", data["lang"])).render(**data)


def render_html(data: dict[str, Any]) -> str:
    env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True, autoescape=select_autoescape(default=True))
    env.filters["loc"] = location_str
    env.filters["md_inline"] = lambda s: s
    css = _template("style.css", data["lang"])
    return env.from_string(_template("report.html.j2", data["lang"])).render(css=css, **data)


def write_reports(data: dict[str, Any], out_dir: Path, formats: Sequence[str]) -> list[Path]:
    from secaudit.report.pdf import html_to_pdf
    from secaudit.report.sarif import to_sarif
    private_mkdir(out_dir, out_dir.parents[3] if len(out_dir.parents) > 3 else out_dir.parent)
    written: list[Path] = []
    all_f = data["findings"] + data["likely_fp"] + data["suppressed"]
    findings_json = out_dir.parent / "findings.json"
    findings_json.write_text(json.dumps(
        {"schema_version": "1", "meta": data["meta"], "counts": data["counts"], "coverage": data["coverage"],
         "triage": data["triage"], "findings": [f.model_dump(mode="json") for f in all_f]}, indent=2, default=str))
    written.append(findings_json)
    if "md" in formats:
        p = out_dir / "report.md"
        p.write_text(render_markdown(data), encoding="utf-8")
        written.append(p)
    if "html" in formats or "pdf" in formats:
        h = out_dir / "report.html"
        h.write_text(render_html(data), encoding="utf-8")
        if "html" in formats:
            written.append(h)
        if "pdf" in formats:
            try:
                ok, how = html_to_pdf(h, out_dir / "report.pdf")
            except Exception as e:  # noqa: BLE001 - a PDF problem must never cost us the other formats
                ok, how = False, f"pdf generation failed: {type(e).__name__}: {str(e)[:120]}"
            data.setdefault("notes", []).append(f"pdf: {how}")
            if ok:
                written.append(out_dir / "report.pdf")
        if "html" not in formats:
            h.unlink(missing_ok=True)
    if "sarif" in formats:
        p = out_dir / "findings.sarif"
        p.write_text(json.dumps(to_sarif(all_f, data["meta"]["app_id"]), indent=2))
        written.append(p)
    for p in written:
        p.chmod(0o600)
    return written
