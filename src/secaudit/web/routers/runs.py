"""Runs, findings, artifacts, audit log, portfolio, human decisions on findings."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from secaudit.findings.models import SEVERITY_ORDER, Finding
from secaudit.report.builder import location_str
from secaudit.services import runs as runs_svc
from secaudit.services import suppressions as sup_svc
from secaudit.services import triage as triage_svc
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, NotFound
from secaudit.store.db import Store
from secaudit.triage.pipeline import apply_overrides
from secaudit.web.deps import actor, app_ctx, get_ctx, get_store, writable

router = APIRouter(prefix="/api/v1", tags=["runs"])


# -- runs -------------------------------------------------------------------------------------------------------
@router.get("/runs")
def list_runs(app: str | None = None, status: str | None = None, limit: int = Query(50, ge=1, le=500),
              offset: int = Query(0, ge=0), store: Store = Depends(get_store)) -> dict[str, Any]:
    return runs_svc.list_runs(store, app, status, limit, offset)


@router.get("/runs/diff")
def diff_runs(a: str, b: str, app: str | None = None, store: Store = Depends(get_store)) -> dict[str, Any]:
    d = runs_svc.diff_runs(store, a, b, app)
    return {"app_id": d.app_id, "old": d.old, "new": d.new, "unchanged": d.unchanged,
            "new_findings": [summary(f, set()) for f in d.new_findings],
            "fixed_findings": [summary(f, set()) for f in d.fixed_findings]}


@router.get("/runs/{ref}")
def run_detail(ref: str, app: str | None = None, ctx: Ctx = Depends(get_ctx),
               store: Store = Depends(get_store)) -> dict[str, Any]:
    return runs_svc.run_detail(ctx, store, ref, app)


# -- findings ---------------------------------------------------------------------------------------------------
def summary(f: Finding, new: set[str]) -> dict[str, Any]:
    s = f.sources[0] if f.sources else None
    return {"fingerprint": f.fingerprint, "title": f.title, "category": f.category, "severity": f.severity,
            "effective_severity": f.effective_severity, "status": f.status, "tool": s.tool if s else "",
            "rule_id": s.rule_id if s else "", "location": location_str(f), "location_kind": f.location.kind,
            "cwe": f.cwe, "vuln_ids": f.vuln_ids, "occurrences": f.occurrences,
            "first_seen": f.first_seen, "last_seen": f.last_seen, "is_new": f.fingerprint in new,
            "verdict": f.effective_verdict, "triaged": f.triage is not None, "overridden": f.override is not None,
            "confidence": f.triage.result.confidence if f.triage else None}


def _matches(f: Finding, q: str) -> bool:
    hay = " ".join([f.title, f.description, location_str(f), *f.cwe, *f.vuln_ids,
                    *(s.rule_id for s in f.sources), *(s.tool for s in f.sources)]).lower()
    return all(part in hay for part in q.lower().split())


FACETS = ("effective_severity", "category", "tool", "status", "verdict")


@router.get("/runs/{ref}/findings")
def findings(ref: str, app: str | None = None, severity: list[str] = Query(default=[]),
             category: list[str] = Query(default=[]), tool: list[str] = Query(default=[]),
             status: list[str] = Query(default=[]), verdict: list[str] = Query(default=[]),
             q: str | None = None, only_new: bool = False, cwe: str | None = None,
             sort: str = "severity", limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
             store: Store = Depends(get_store)) -> dict[str, Any]:
    rid = runs_svc.resolve(store, ref, app)
    info = store.run_info(rid)
    fs = store.findings_of(rid)
    apply_overrides(fs, store, info["app_id"])          # decisions made after the run are visible immediately
    diff = store.diff(info["app_id"], rid, fs, info["covered"])
    new = set(diff.new)
    rows = [summary(f, new) for f in fs]
    facets: dict[str, dict[str, int]] = {k: {} for k in FACETS}
    for r in rows:
        for k in FACETS:
            v = str(r[k] if r[k] is not None else "none")
            facets[k][v] = facets[k].get(v, 0) + 1

    def keep(r: dict[str, Any], f: Finding) -> bool:
        return ((not severity or r["effective_severity"] in severity) and (not category or r["category"] in category)
                and (not tool or r["tool"] in tool) and (not status or r["status"] in status)
                and (not verdict or str(r["verdict"] or "none") in verdict) and (not only_new or r["is_new"])
                and (not cwe or cwe in r["cwe"]) and (not q or _matches(f, q)))
    pairs = [(r, f) for r, f in zip(rows, fs, strict=True) if keep(r, f)]
    keyfn: dict[str, Callable[[dict[str, Any]], Any]] = {"severity": lambda r: (-SEVERITY_ORDER[r["effective_severity"]], r["title"]),
             "title": lambda r: r["title"].lower(), "location": lambda r: r["location"],
             "first_seen": lambda r: str(r["first_seen"] or ""), "category": lambda r: (r["category"], r["title"])}
    if sort not in keyfn:
        raise BadRequest(f"sort must be one of {', '.join(keyfn)}")
    pairs.sort(key=lambda p: keyfn[sort](p[0]))
    return {"run_id": rid, "app_id": info["app_id"], "total": len(pairs), "facets": facets,
            "items": [p[0] for p in pairs[offset:offset + limit]]}


@router.get("/findings/{fingerprint}")
def finding_detail(fingerprint: str, run: str = "latest", app: str | None = None,
                   store: Store = Depends(get_store)) -> dict[str, Any]:
    apps = store.apps_of_fingerprint(fingerprint)
    app_id = app or (apps[0] if len(apps) == 1 else None)
    if app_id is None:
        raise NotFound("finding not found" if not apps else f"fingerprint exists in several apps {apps}; pass app")
    rid = runs_svc.resolve(store, run, app_id)
    info = store.run_info(rid)
    fs = {f.fingerprint: f for f in store.findings_of(rid)}
    f = fs.get(fingerprint)
    if f is None:
        raise NotFound("finding is not part of this run")
    apply_overrides([f], store, info["app_id"])
    diff = store.diff(info["app_id"], rid, list(fs.values()), info["covered"])
    return {"run_id": rid, "app_id": info["app_id"], "is_new": fingerprint in set(diff.new),
            "finding": f.model_dump(mode="json"), "history": store.finding_history(info["app_id"], fingerprint)[0]}


class AcceptBody(BaseModel):
    reason: str = Field(min_length=3)
    days: int = Field(90, ge=1, le=365)
    app: str | None = None


class OverrideBody(BaseModel):
    reason: str = Field(min_length=3)
    severity: str | None = None
    verdict: str | None = None
    app: str | None = None


@router.post("/findings/{fingerprint}/accept", dependencies=[Depends(writable)])
def accept(fingerprint: str, body: AcceptBody, request: Request, ctx: Ctx = Depends(get_ctx),
           store: Store = Depends(get_store)) -> dict[str, Any]:
    app_id = triage_svc.app_of(store, fingerprint, body.app)
    triage_svc.check_target_exists(ctx, app_id)
    return sup_svc.accept_fingerprint(ctx, app_id, fingerprint, body.reason, body.days, actor(request))


@router.put("/findings/{fingerprint}/override", dependencies=[Depends(writable)])
def put_override(fingerprint: str, body: OverrideBody, request: Request, ctx: Ctx = Depends(get_ctx),
                 store: Store = Depends(get_store)) -> dict[str, Any]:
    from secaudit.services.audit import web_audit
    app_id = triage_svc.set_override(store, fingerprint, body.reason, body.severity, body.verdict, body.app)
    web_audit(ctx.workspace, "override:set", actor(request), app=app_id, fingerprint=fingerprint,
              severity=body.severity, verdict=body.verdict, reason=body.reason)
    return {"app_id": app_id, "fingerprint": fingerprint}


@router.delete("/findings/{fingerprint}/override", dependencies=[Depends(writable)])
def delete_override(fingerprint: str, request: Request, app: str | None = None, ctx: Ctx = Depends(get_ctx),
                    store: Store = Depends(get_store)) -> dict[str, Any]:
    from secaudit.services.audit import web_audit
    app_id = triage_svc.remove_override(store, fingerprint, app)
    web_audit(ctx.workspace, "override:delete", actor(request), app=app_id, fingerprint=fingerprint)
    return {"app_id": app_id, "fingerprint": fingerprint}


@router.get("/overrides")
def overrides(app: str | None = None, store: Store = Depends(get_store)) -> list[dict[str, Any]]:
    return [{"app_id": a, "fingerprint": fp, **json.loads(d), "created": c} for a, fp, d, c in store.list_overrides(app)]


# -- portfolio ----------------------------------------------------------------------------------------------------
@router.get("/portfolio")
def portfolio(store: Store = Depends(get_store)) -> list[dict[str, Any]]:
    return runs_svc.portfolio(store)


# -- artifacts / audit log ------------------------------------------------------------------------------------------
# Files that hold live credentials while a scanner runs (deleted right after use by the CLI): never served.
_TRANSIENT = ("raw/nuclei-secrets.yaml", "raw/zap/plan.yaml")
_TRANSIENT_DIR_PREFIX = "raw/gl-"            # unredacted gitleaks report + config
_TOP_FILES = {"findings.json", "audit.log.jsonl"}
_TOP_DIRS = {"report", "triage", "raw"}
_TEXT = {".md": "text/plain", ".json": "application/json", ".jsonl": "text/plain", ".sarif": "application/json",
         ".txt": "text/plain", ".yaml": "text/plain", ".yml": "text/plain", ".toml": "text/plain"}


def _raw_allowed(request: Request, store: Store, rid: str) -> None:
    """Raw scanner output is NOT redacted (matched source lines, responses of the target). Opt-in, and never while
    the run is still in progress."""
    if not app_ctx(request).settings.expose_raw:
        raise NotFound("raw scanner output is disabled (webui.expose_raw)")
    if store.run_info(rid)["status"] == "running":
        raise NotFound("raw output of a running scan is not available")


def _run_dir(ctx: Ctx, store: Store, ref: str, app: str | None) -> tuple[str, Path]:
    rid = runs_svc.resolve(store, ref, app)
    return rid, ctx.workspace / "runs" / store.run_info(rid)["app_id"] / rid


def is_transient_secret(rel: str) -> bool:
    return rel in _TRANSIENT or rel.startswith(_TRANSIENT_DIR_PREFIX)


def safe_artifact(run_dir: Path, rel: str) -> Path:
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise NotFound("artifact not found")
    if not (str(p) in _TOP_FILES or p.parts[0] in _TOP_DIRS):
        raise NotFound("artifact not found")
    if is_transient_secret(str(p)):
        raise NotFound("artifact not found")
    full = (run_dir / rel).resolve()
    try:
        full.relative_to(run_dir.resolve())
    except ValueError:
        raise NotFound("artifact not found") from None
    if not full.is_file():
        raise NotFound("artifact not found")
    return full


@router.get("/runs/{ref}/artifacts/{rel:path}")
def artifact(ref: str, rel: str, request: Request, app: str | None = None, download: bool = False,
             ctx: Ctx = Depends(get_ctx), store: Store = Depends(get_store)) -> Response:
    rid, run_dir = _run_dir(ctx, store, ref, app)
    if rel.startswith("raw/"):
        _raw_allowed(request, store, rid)
    full = safe_artifact(run_dir, rel)
    ext = full.suffix.lower()
    if ext == ".html" and not download:
        # the generated report is shown in a sandboxed iframe: no scripts, no network, no same-origin access
        return FileResponse(full, media_type="text/html; charset=utf-8", headers={
            "content-security-policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:",
            "x-frame-options": "SAMEORIGIN"})
    if ext == ".pdf" and not download:
        return FileResponse(full, media_type="application/pdf", headers={"content-security-policy": "sandbox"})
    if ext in _TEXT and not download and not rel.startswith("raw/"):
        return FileResponse(full, media_type=f"{_TEXT[ext]}; charset=utf-8")
    return FileResponse(full, media_type="application/octet-stream", filename=full.name)


@router.get("/runs/{ref}/raw")
def raw_files(ref: str, request: Request, app: str | None = None, ctx: Ctx = Depends(get_ctx),
              store: Store = Depends(get_store)) -> list[dict[str, Any]]:
    rid, run_dir = _run_dir(ctx, store, ref, app)
    if not app_ctx(request).settings.expose_raw:
        return []                                     # disabled: the UI hides the section
    if store.run_info(rid)["status"] == "running":
        return []
    raw = run_dir / "raw"
    if not raw.is_dir():
        return []
    return [{"name": str(f.relative_to(run_dir)), "size": f.stat().st_size}
            for f in sorted(raw.rglob("*")) if f.is_file() and not is_transient_secret(str(f.relative_to(run_dir)))]


@router.get("/runs/{ref}/audit")
def audit_log(ref: str, app: str | None = None, event: list[str] = Query(default=[]), q: str | None = None,
              offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=2000), ctx: Ctx = Depends(get_ctx),
              store: Store = Depends(get_store)) -> dict[str, Any]:
    _, run_dir = _run_dir(ctx, store, ref, app)
    f = run_dir / "audit.log.jsonl"
    if not f.is_file():
        return {"total": 0, "events": {}, "items": []}
    counts: dict[str, int] = {}
    items: list[dict[str, Any]] = []
    total = 0
    with f.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            counts[rec.get("event", "?")] = counts.get(rec.get("event", "?"), 0) + 1
            if event and rec.get("event") not in event:
                continue
            if q and q.lower() not in line.lower():
                continue
            if total >= offset and len(items) < limit:
                items.append(rec)
            total += 1
    return {"total": total, "events": counts, "items": items}
