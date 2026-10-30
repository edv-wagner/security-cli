"""Runs: list, detail, compare, prune, portfolio."""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jinja2 import Environment, StrictUndefined

from secaudit.config.loader import ConfigError
from secaudit.findings.models import Finding
from secaudit.pipeline.rebuild import find_run
from secaudit.report.i18n import LABELS
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, NotFound
from secaudit.store.db import Store, private_mkdir
from secaudit.triage.pipeline import apply_overrides

SEVERITIES = ("critical", "high", "medium", "low", "info")

INDEX_TEMPLATE = """# {{ L.portfolio }}

_{{ generated }}_

| {{ L.app }} | {{ L.last_run }} | {{ L.critical }} | {{ L.high }} | {{ L.medium }} | {{ L.low }} | {{ L.new }} | {{ L.gaps }} | Report |
|---|---|---:|---:|---:|---:|---:|---|---|
{% for r in rows %}
| {{ r.app }} | `{{ r.run_id }}` | {{ r.critical }} | {{ r.high }} | {{ r.medium }} | {{ r.low }} | {{ r.new }} | {{ r.gaps or L.none }} | {{ r.report }} |
{% endfor %}
"""


def resolve(store: Store, ref: str, app: str | None = None) -> str:
    try:
        return find_run(store, ref, app)
    except ConfigError as e:
        raise NotFound(str(e)) from e


def run_row(r: tuple[str, str, str, str, int]) -> dict[str, Any]:
    return {"run_id": r[0], "app_id": r[1], "started": r[2], "status": r[3], "findings": r[4]}


def list_runs(store: Store, app: str | None = None, status: str | None = None, limit: int = 50,
              offset: int = 0) -> dict[str, Any]:
    return {"total": store.count_runs(app, status),
            "items": [run_row(r) for r in store.query_runs(app, status, limit, offset)]}


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    open_ = [f for f in findings if f.status == "open"]
    c = {s: sum(1 for f in open_ if f.effective_severity == s) for s in SEVERITIES}
    c["total_open"] = len(open_)
    c["suppressed"] = sum(1 for f in findings if f.status == "suppressed")
    return c


def run_detail(ctx: Ctx, store: Store, ref: str, app: str | None = None) -> dict[str, Any]:
    rid = resolve(store, ref, app)
    info = store.run_info(rid)
    findings = store.findings_of(rid)
    apply_overrides(findings, store, info["app_id"])       # decisions made after the run count immediately
    diff = store.diff(info["app_id"], rid, [f for f in findings], info["covered"])
    run_dir = ctx.workspace / "runs" / info["app_id"] / rid
    manifest = info["manifest"]
    return {
        "run_id": rid, "app_id": info["app_id"], "profile": info["profile"], "started": info["started"],
        "finished": info["finished"], "status": info["status"], "covered": sorted(info["covered"]),
        "manifest": manifest, "counts": severity_counts(findings),
        "diff": {"previous_run": diff.previous_run, "new": diff.new, "unchanged": len(diff.unchanged),
                 "fixed": [{"fingerprint": f.fingerprint, "title": f.title, "severity": f.severity,
                            "category": f.category} for f in diff.fixed]},
        "gaps": [s["name"] for s in manifest.get("scanners", []) if s["status"] != "ok"],
        "artifacts": artifacts(run_dir),
        "batch_pending": (run_dir / "triage" / "batch.json").is_file(),
    }


def artifacts(run_dir: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rel in ("report/report.md", "report/report.html", "report/report.pdf", "report/findings.sarif",
                "findings.json", "audit.log.jsonl"):
        p = run_dir / rel
        if p.is_file():
            out.append({"name": rel, "size": p.stat().st_size})
    return out


@dataclass
class RunDiff:
    app_id: str
    old: str
    new: str
    new_findings: list[Finding]
    fixed_findings: list[Finding]
    unchanged: int


def diff_runs(store: Store, old: str, new: str, app: str | None = None) -> RunDiff:
    a, b = resolve(store, old, app), resolve(store, new, app)
    ia, ib = store.run_info(a), store.run_info(b)
    if ia["app_id"] != ib["app_id"]:
        raise BadRequest("runs belong to different apps")
    fa = {f.fingerprint: f for f in store.findings_of(a)}
    fb = {f.fingerprint: f for f in store.findings_of(b)}
    covered = ia["covered"] & ib["covered"]
    return RunDiff(ia["app_id"], a, b, [f for fp, f in fb.items() if fp not in fa],
                   [f for fp, f in fa.items() if fp not in fb and f.category in covered], len(set(fa) & set(fb)))


# -- prune ------------------------------------------------------------------------------------------------------
@dataclass
class PruneResult:
    removed_runs: int = 0
    removed_raw: int = 0
    freed_bytes: int = 0
    actions: list[str] = field(default_factory=list)


def _size(d: Path) -> int:
    return sum(f.stat().st_size for f in d.rglob("*") if f.is_file())


def prune(ctx: Ctx, store: Store, raw_older_than: int = 30, keep: int | None = None, dry_run: bool = False) -> PruneResult:
    """Rotate old data. The newest completed run of every app is never deleted; running runs are skipped."""
    res = PruneResult()
    cutoff = datetime.now(UTC) - timedelta(days=raw_older_than)
    by_app: dict[str, list[tuple[str, str, str, str, int]]] = {}
    for row in store.list_runs():
        by_app.setdefault(row[1], []).append(row)         # newest first
    verb = "would delete" if dry_run else "delete"
    for app_id, rows in by_app.items():
        newest = store.latest_run(app_id)
        for idx, (run_id, _a, started, status, _n) in enumerate(rows):
            if status == "running":
                continue
            run_dir = ctx.workspace / "runs" / app_id / run_id
            if keep is not None and idx >= keep and run_id != newest:
                if run_dir.exists():
                    res.freed_bytes += _size(run_dir)
                res.actions.append(f"{verb} run {run_id}")
                if not dry_run:
                    shutil.rmtree(run_dir, ignore_errors=True)
                    store.delete_run(run_id)
                res.removed_runs += 1
                continue
            raw = run_dir / "raw"
            if raw.exists() and datetime.fromisoformat(started) < cutoff:
                res.freed_bytes += _size(raw)
                res.actions.append(f"{verb} raw output of {run_id}")
                if not dry_run:
                    shutil.rmtree(raw, ignore_errors=True)
                res.removed_raw += 1
    return res


# -- portfolio ----------------------------------------------------------------------------------------------------
def portfolio(store: Store) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for app in sorted({r[1] for r in store.list_runs()}):
        rid = store.latest_run(app)
        if not rid:
            continue
        info = store.run_info(rid)
        fs = store.findings_of(rid)
        apply_overrides(fs, store, app)
        fs = [f for f in fs if f.status == "open"]
        diff = store.diff(app, rid, fs, info["covered"])
        gaps = [s["name"] for s in info["manifest"].get("scanners", []) if s["status"] != "ok"]
        trend = [store.run_info(r[0]) and sum(1 for f in store.findings_of(r[0]) if f.status == "open")
                 for r in store.query_runs(app, "completed", 10)][::-1]
        rows.append({"app": app, "run_id": rid, "started": info["started"], "profile": info["profile"],
                     **{s: sum(1 for f in fs if f.effective_severity == s) for s in SEVERITIES}, "total": len(fs),
                     "new": len(diff.new), "fixed": len(diff.fixed), "gaps": gaps, "trend": trend,
                     "report": f"runs/{app}/{rid}/report/report.md"})
    return rows


def write_index(ctx: Ctx, store: Store) -> Path:
    rows = portfolio(store)
    if not rows:
        raise NotFound("no completed runs in the workspace")
    for r in rows:
        r["gaps"] = ", ".join(r["gaps"])
    env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True, autoescape=False)  # noqa: S701
    text = env.from_string(INDEX_TEMPLATE).render(L=LABELS[ctx.cfg.report.language], rows=rows,
                                                  generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"))
    out = ctx.workspace / "reports"
    private_mkdir(out, ctx.workspace)
    (out / "index.md").write_text(text, encoding="utf-8")
    (out / "index.md").chmod(0o600)
    return out / "index.md"
