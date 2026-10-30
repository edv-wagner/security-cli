from __future__ import annotations

import json
import platform
import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from secaudit import __version__
from secaudit.config.loader import ConfigError, discover_config
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings.models import Finding
from secaudit.logging import Output
from secaudit.services import system as sys_svc
from secaudit.services.audit import web_audit
from secaudit.services.context import Ctx
from secaudit.services.errors import Conflict
from secaudit.web.deps import actor, app_ctx, get_ctx, writable
from secaudit.web.jobs import runners

router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/system/info")
def info(request: Request) -> dict[str, Any]:
    sx = app_ctx(request)
    cfg_path: str | None = None
    err: str | None = None
    ws: str | None = None
    try:
        path = discover_config(sx.config_path)
        cfg_path = str(path)
        ws = str(Ctx.load(sx.config_path).workspace)
    except ConfigError as e:
        err = str(e)
    s = sx.settings
    return {"version": __version__, "configured": cfg_path is not None and err is None, "config_path": cfg_path,
            "config_error": err, "workspace": ws,
            "settings": {"read_only": s.read_only, "expose_raw": s.expose_raw, "max_jobs": s.max_jobs, "host": s.host, "port": s.port,
                         "allow_cidrs": s.allow_cidrs, "allowed_hosts": s.effective_hosts(),
                         "confirm_timeout_minutes": s.confirm_timeout_minutes,
                         "secrets_remote_write": s.secrets_remote_write},
            "python": platform.python_version(), "platform": platform.platform(),
            "init_dir": str((sx.config_path.parent if sx.config_path else Path.cwd()).resolve()),
            "running_jobs": sum(1 for j in sx.jobs.list(50) if j["status"] in ("running", "waiting_confirmation"))}


@router.get("/system/doctor")
async def doctor(request: Request) -> dict[str, Any]:
    rep = await sys_svc.doctor(Output(silent=True), app_ctx(request).config_path)
    return {"config_path": rep.config_path, "config_error": rep.config_error, "scope_entries": rep.scope_entries,
            "warnings": rep.warnings, "docker": rep.docker_ok, "anthropic_credentials": rep.anthropic_credentials,
            "pdf_engine": rep.pdf_engine, "problems": rep.problems, "notes": rep.notes,
            "tools": [{"name": t.name, "mode": t.mode, "version": t.version, "image": t.image, "note": t.note,
                       "required": t.required} for t in rep.tools]}


class InitBody(BaseModel):
    force: bool = False


@router.post("/system/init", dependencies=[Depends(writable)])
def init(body: InitBody, request: Request) -> dict[str, Any]:
    sx = app_ctx(request)
    dest = (sx.config_path.parent if sx.config_path else Path.cwd()).resolve()
    if not body.force:
        try:
            discover_config(sx.config_path)
            raise Conflict("a configuration already exists; use force to overwrite the example files")
        except ConfigError:
            pass
    res = sys_svc.init_files(dest, body.force)
    if sx.config_path and sx.config_path.name != "secaudit.yaml" and (dest / "secaudit.yaml").is_file():
        shutil.move(dest / "secaudit.yaml", sx.config_path)
    web_audit(dest / ".secaudit", "init", actor(request), dest=str(dest), created=res.created, force=body.force)
    return {"dest": str(dest), "created": res.created, "skipped": res.skipped}


@router.get("/schema/finding")
def finding_schema() -> dict[str, Any]:
    return Finding.model_json_schema()


@router.get("/schema/config")
def config_schema() -> dict[str, Any]:
    return GlobalConfig.model_json_schema()


@router.get("/schema/target")
def target_schema() -> dict[str, Any]:
    return TargetConfig.model_json_schema()


def _job(request: Request, kind: str, params: dict[str, Any], targets: set[str]) -> dict[str, Any]:
    j = app_ctx(request).jobs.submit(kind, params, targets, runners.RUNNERS[kind])
    return j.public()


@router.post("/system/update/check")
def update_check(request: Request) -> dict[str, Any]:
    return _job(request, "update_check", {}, set())


@router.post("/system/update/apply", dependencies=[Depends(writable)])
def update_apply(request: Request) -> dict[str, Any]:
    return _job(request, "update_apply", {}, {"*"})


@router.get("/system/web-audit")
def web_audit_log(ctx: Ctx = Depends(get_ctx), limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> dict[str, Any]:
    """Changes made through the web UI (newest first): who, when, which file, the diff."""
    f = ctx.workspace / "web-audit.log.jsonl"
    if not f.is_file():
        return {"total": 0, "items": []}
    recs: list[dict[str, Any]] = []
    for line in f.read_text(encoding="utf-8").splitlines():
        try:
            recs.append(json.loads(line))
        except ValueError:
            continue
    recs.reverse()
    return {"total": len(recs), "items": recs[offset:offset + limit]}
