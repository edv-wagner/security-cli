"""Scans, jobs (list / SSE events / cancel / confirm) and the actions that run as jobs."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from secaudit.config.loader import ConfigError
from secaudit.logging import Output
from secaudit.services import runs as runs_svc
from secaudit.services import scans as scans_svc
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, GateRejected, ServiceError, ValidationFailed
from secaudit.store.db import Store
from secaudit.web.deps import app_ctx, get_ctx, get_store, writable
from secaudit.web.jobs import runners
from secaudit.web.jobs.manager import TERMINAL

router = APIRouter(prefix="/api/v1", tags=["jobs"])

_EXPORT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(sarif|json)$")


class ScanBody(BaseModel):
    app: str | None = None
    all_targets: bool = False
    profile: Literal["passive", "active"] = "passive"
    stages: list[Literal["sast", "dast"]] = Field(default_factory=lambda: ["sast", "dast"])  # type: ignore[arg-type]
    triage: bool = False
    triage_dry_run: bool = False
    triage_mode: Literal["sync", "batch"] = "sync"
    baseline: str | None = None
    require_auth: bool = False
    confirm_target_id: str | None = Field(None, description="active scans: type the target id")
    sarif_export: str | None = Field(None, description="file name; the SARIF is copied to <workspace>/exports/")


def _job(request: Request, kind: str, params: dict[str, Any], targets: set[str]) -> dict[str, Any]:
    return app_ctx(request).jobs.submit(kind, params, targets, runners.RUNNERS[kind]).public()


def _opts(b: ScanBody) -> scans_svc.ScanOptions:
    return runners.scan_options(b.model_dump())


# -- scans -----------------------------------------------------------------------------------------------------
@router.post("/scans/plan")
async def plan(body: ScanBody, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    """`secaudit scan --dry-run`: gates, tool availability, the exact steps — nothing is executed."""
    opts = _opts(body)
    norm = scans_svc.normalize(opts)
    names = scans_svc.resolve_names(ctx, opts)
    tools = await scans_svc.probe_all(Output(silent=True), ctx.cfg.tools)
    plans: list[dict[str, Any]] = []
    for name in names:
        try:
            p = await scans_svc.prepare(ctx, name, opts.profile, norm.wanted, Output(silent=True), tools)
            plans.append(scans_svc.plan_dict(p))
        except (ConfigError, ServiceError) as e:
            plans.append({"target": name, "error": str(e), "gate": {"ok": False, "reasons": [str(e)], "notes": []},
                          "steps": [], "missing_tools": [], "warnings": []})
    return {"plans": plans, "triage": norm.triage, "model": ctx.cfg.triage.model, "budget_usd": ctx.cfg.triage.max_cost_usd}


@router.post("/scans")
async def start_scan(body: ScanBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    opts = _opts(body)
    norm = scans_svc.normalize(opts)
    names = scans_svc.resolve_names(ctx, opts)
    scans_svc.resolve_baseline(ctx, opts)                       # fail early on a bad baseline
    if body.sarif_export and not _EXPORT_NAME.fullmatch(body.sarif_export):
        raise ValidationFailed([{"loc": "sarif_export", "msg": "use a plain file name ending in .sarif or .json"}])
    # gates are re-evaluated by the job; here a rejected single target and a missing active confirmation fail fast
    if not body.all_targets:
        p = await scans_svc.prepare(ctx, names[0], opts.profile, norm.wanted, Output(silent=True), tools={})
        if not p.gate.ok:
            raise GateRejected(names[0], p.gate.reasons)
        if not scans_svc.check_active_confirmation(p, norm.wanted, body.confirm_target_id):
            raise ValidationFailed([{"loc": "confirm_target_id",
                                     "msg": f"ACTIVE scan: type the target id ({names[0]}) to confirm"}])
    params = body.model_dump()
    params["sarif_export"] = body.sarif_export
    return _job(request, "scan", params, set(names))


# -- jobs ------------------------------------------------------------------------------------------------------
@router.get("/jobs")
def list_jobs(request: Request, status: str | None = None, limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    return app_ctx(request).jobs.list(limit, status)


@router.post("/jobs/cancel-all")
async def cancel_all(request: Request) -> dict[str, Any]:
    """Emergency stop: cancel every job and kill all containers labelled secaudit.run."""
    ids = await asyncio.to_thread(app_ctx(request).jobs.cancel_all, True)
    return {"cancelled": ids}


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request) -> dict[str, Any]:
    return app_ctx(request).jobs.public(job_id)


@router.get("/jobs/{job_id}/events.json")
def job_events_json(job_id: str, request: Request, after: int = 0, limit: int = Query(2000, ge=1, le=10000)) -> dict[str, Any]:
    jobs = app_ctx(request).jobs
    return {"job": jobs.public(job_id), "events": jobs.events_after(job_id, after, limit)}


@router.get("/jobs/{job_id}/events")
async def job_events(job_id: str, request: Request, after: int = 0) -> StreamingResponse:
    """Server-Sent Events. Reconnects resume with Last-Event-ID (or ?after=); the stream ends after the job did."""
    jobs = app_ctx(request).jobs
    jobs.public(job_id)                                           # 404 early
    last_id = request.headers.get("last-event-id")
    pos = int(last_id) if last_id and last_id.isdigit() else after

    async def gen() -> AsyncIterator[bytes]:
        nonlocal pos
        idle = 0.0
        while True:
            evs = await asyncio.to_thread(jobs.events_after, job_id, pos, 500)
            for e in evs:
                pos = e["id"]
                yield f"id: {e['id']}\nevent: {e['type']}\ndata: {json.dumps(e, default=str)}\n\n".encode()
            if evs:
                idle = 0.0
                continue
            if jobs.public(job_id)["status"] in TERMINAL and not await asyncio.to_thread(jobs.events_after, job_id, pos, 1):
                yield b"event: end\ndata: {}\n\n"
                return
            if await request.is_disconnected():
                return
            idle += 0.3
            if idle >= 15:
                idle = 0.0
                yield b": keepalive\n\n"
            await asyncio.sleep(0.3)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"cache-control": "no-store", "x-accel-buffering": "no"})


@router.post("/jobs/{job_id}/cancel")
def cancel(job_id: str, request: Request) -> dict[str, Any]:
    return app_ctx(request).jobs.cancel(job_id).public()


class ConfirmBody(BaseModel):
    accept: bool


@router.post("/jobs/{job_id}/confirm")
def confirm(job_id: str, body: ConfirmBody, request: Request) -> dict[str, Any]:
    try:
        return app_ctx(request).jobs.answer(job_id, body.accept).public()
    except KeyError as e:
        if str(e).strip("'\"") == job_id:
            raise
        raise BadRequest("no confirmation is pending for this job") from None


# -- actions on runs (all run as jobs) --------------------------------------------------------------------------------
class TriageBody(BaseModel):
    app: str | None = None
    dry_run: bool = False
    mode: Literal["sync", "batch"] = "sync"


class ReportBody(BaseModel):
    app: str | None = None
    formats: list[Literal["md", "html", "pdf", "json", "sarif"]] | None = None


class PruneBody(BaseModel):
    raw_older_than: int = Field(30, ge=0, le=3650)
    keep: int | None = Field(None, ge=1)
    dry_run: bool = True


def _app_of_run(store: Store, ref: str, app: str | None) -> tuple[str, str]:
    rid = runs_svc.resolve(store, ref, app)
    return rid, store.run_info(rid)["app_id"]


@router.post("/runs/{ref}/triage")
def run_triage(ref: str, body: TriageBody, request: Request, store: Store = Depends(get_store)) -> dict[str, Any]:
    rid, app_id = _app_of_run(store, ref, body.app)
    return _job(request, "triage", {"run": rid, "app": app_id, "dry_run": body.dry_run, "mode": body.mode}, {app_id})


@router.post("/runs/{ref}/triage/collect")
def collect_triage(ref: str, request: Request, app: str | None = None, store: Store = Depends(get_store)) -> dict[str, Any]:
    rid, app_id = _app_of_run(store, ref, app)
    return _job(request, "triage_collect", {"run": rid, "app": app_id}, {app_id})


@router.get("/runs/{ref}/triage/payloads")
def triage_payloads(ref: str, app: str | None = None, ctx: Ctx = Depends(get_ctx),
                    store: Store = Depends(get_store)) -> list[dict[str, Any]]:
    from secaudit.services import triage as triage_svc
    return triage_svc.payloads(ctx, store, ref, app)


@router.post("/runs/{ref}/reports")
def make_reports(ref: str, body: ReportBody, request: Request, store: Store = Depends(get_store)) -> dict[str, Any]:
    rid, app_id = _app_of_run(store, ref, body.app)
    return _job(request, "report", {"run": rid, "app": app_id, "formats": body.formats}, {app_id})


@router.post("/portfolio/index", dependencies=[Depends(writable)])
def portfolio_index(request: Request) -> dict[str, Any]:
    return _job(request, "portfolio_index", {}, set())


@router.post("/maintenance/prune", dependencies=[Depends(writable)])
def prune(body: PruneBody, request: Request, store: Store = Depends(get_store)) -> dict[str, Any]:
    return _job(request, "prune", body.model_dump(), {"*"})
