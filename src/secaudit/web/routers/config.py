"""secaudit.yaml, targets, suppressions and the scope tester."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from secaudit.config.loader import ConfigError
from secaudit.config.models import ScopeConfig
from secaudit.scope.guard import ScopeGuard
from secaudit.services import config_files as cf
from secaudit.services import suppressions as sup
from secaudit.services import targets as targets_svc
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, NotFound, ValidationFailed
from secaudit.web.deps import actor, get_ctx, writable

router = APIRouter(prefix="/api/v1", tags=["config"])


def _val(v: cf.Validation) -> dict[str, Any]:
    return {"ok": v.ok, "errors": v.errors, "warnings": v.warnings, **v.extra}


# -- global config ---------------------------------------------------------------------------------------------
class TextBody(BaseModel):
    text: str
    etag: str | None = None


class PatchBody(BaseModel):
    patch: dict[str, Any]
    etag: str | None = None


@router.get("/config")
def get_config(ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    g = cf.read_global(ctx)
    return {**g, "history": len(cf.list_history(ctx, "global"))}


@router.post("/config/validate")
def validate_config(body: TextBody, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    v = cf.validate_global(body.text, ctx.cfg_path.read_text(encoding="utf-8"), ctx.config_dir)
    return {**_val(v), "scope_changes": cf.scope_changes(ctx.cfg_path.read_text(encoding="utf-8"), body.text),
            "diff": cf.unified_diff(ctx.cfg_path.read_text(encoding="utf-8"), body.text, ctx.cfg_path.name)}


@router.put("/config", dependencies=[Depends(writable)])
def put_config(body: TextBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.write_global(ctx, body.text, body.etag, actor(request))


@router.patch("/config", dependencies=[Depends(writable)])
def patch_config(body: PatchBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    """Form-based edit: a JSON merge patch applied to the raw YAML (comments survive)."""
    g = cf.read_global(ctx)
    return cf.write_global(ctx, cf.patch_text(g["text"], body.patch), body.etag or g["etag"], actor(request))


class VersionBody(BaseModel):
    version: str


@router.get("/config/history")
def config_history(ctx: Ctx = Depends(get_ctx)) -> list[dict[str, str]]:
    return cf.list_history(ctx, "global")


@router.get("/config/history/{version}")
def config_history_entry(version: str, ctx: Ctx = Depends(get_ctx)) -> dict[str, str]:
    return {"version": version, "text": cf.read_history(ctx, "global", "", version)}


@router.post("/config/restore", dependencies=[Depends(writable)])
def config_restore(body: VersionBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.restore(ctx, "global", "", body.version, actor(request))


class ScopeTestBody(BaseModel):
    value: str = Field(min_length=1, description="URL, host, host:port, IP or CIDR-address")
    scope_text: str | None = Field(None, description="test against this (unsaved) secaudit.yaml instead")
    resolve: bool = False


@router.post("/config/scope-test")
async def scope_test(body: ScopeTestBody, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    if body.scope_text is not None:
        v = cf.validate_global(body.scope_text)
        if not v.ok:
            raise ValidationFailed(v.errors)
        scope = ScopeConfig.model_validate(cf.to_plain(cf.parse_text(body.scope_text)).get("scope"))
    else:
        scope = ctx.cfg.scope
    guard = ScopeGuard(scope)
    val = body.value.strip()
    if "://" in val:
        d = guard.check_url(val)
    else:
        host, port = val, None
        if val.count(":") == 1 and val.rsplit(":", 1)[1].isdigit():
            host, port_s = val.rsplit(":", 1)
            port = int(port_s)
        d = await guard.resolve_and_check(host, port) if body.resolve else guard.check_hostport(host, port)
    return {"allowed": d.allowed, "reason": d.reason, "host": d.host, "port": d.port, "ips": list(d.ips)}


# -- targets ----------------------------------------------------------------------------------------------------
class TargetCreate(BaseModel):
    id: str
    text: str


class TargetValidate(BaseModel):
    text: str
    id: str | None = None


class Duplicate(BaseModel):
    new_id: str


@router.get("/targets")
def list_targets(ctx: Ctx = Depends(get_ctx)) -> list[dict[str, Any]]:
    from dataclasses import asdict
    return [asdict(r) for r in targets_svc.list_targets(ctx)]


@router.post("/targets/validate")
def validate_target(body: TargetValidate, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return _val(cf.validate_target(ctx, body.text, body.id))


@router.get("/targets/{tid}")
def get_target(tid: str, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    raw = cf.read_target(ctx, tid)
    row = next((r for r in targets_svc.list_targets(ctx) if r.key == tid), None)
    from dataclasses import asdict
    v = cf.validate_target(ctx, cf.read_text(ctx, "target", tid), tid)
    return {**raw, "status": asdict(row) if row else None, "validation": _val(v),
            "parsed": cf.to_plain(cf.parse_text(raw["text"])), "history": len(cf.list_history(ctx, "target", tid))}


@router.post("/targets", dependencies=[Depends(writable)])
def create_target(body: TargetCreate, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.write_target(ctx, body.id, body.text, None, actor(request), create=True)


@router.put("/targets/{tid}", dependencies=[Depends(writable)])
def put_target(tid: str, body: TextBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.write_target(ctx, tid, body.text, body.etag, actor(request))


@router.patch("/targets/{tid}", dependencies=[Depends(writable)])
def patch_target(tid: str, body: PatchBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    text = cf.read_text(ctx, "target", tid)
    return cf.write_target(ctx, tid, cf.patch_text(text, body.patch), body.etag or cf.etag(text), actor(request))


@router.delete("/targets/{tid}", dependencies=[Depends(writable)])
def delete_target(tid: str, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.delete_target(ctx, tid, actor(request))


@router.post("/targets/{tid}/duplicate", dependencies=[Depends(writable)])
def duplicate_target(tid: str, body: Duplicate, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.duplicate_target(ctx, tid, body.new_id, actor(request))


@router.get("/targets/{tid}/history")
def target_history(tid: str, ctx: Ctx = Depends(get_ctx)) -> list[dict[str, str]]:
    return cf.list_history(ctx, "target", cf.check_id(tid))


@router.get("/targets/{tid}/history/{version}")
def target_history_entry(tid: str, version: str, ctx: Ctx = Depends(get_ctx)) -> dict[str, str]:
    return {"version": version, "text": cf.read_history(ctx, "target", cf.check_id(tid), version)}


@router.post("/targets/{tid}/restore", dependencies=[Depends(writable)])
def restore_target(tid: str, body: VersionBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return cf.restore(ctx, "target", cf.check_id(tid), body.version, actor(request))


# -- suppressions -------------------------------------------------------------------------------------------------
class RuleBody(BaseModel):
    fingerprint: str | None = None
    rule_id: str | None = None
    path_glob: str | None = None
    vuln_id: str | None = None
    package: str | None = None
    reason: str
    expires: str


def _scope_ok(ctx: Ctx, scope: str) -> str:
    if scope != "global":
        cf.check_id(scope)
        if scope not in {p.stem for p in ctx.cfg.targets_dir.glob("*.y*ml") if not p.name.endswith(".ignore.yaml")}:
            raise NotFound(f"unknown target {scope!r}")
    return scope


@router.get("/suppressions")
def list_suppressions(scope: str = "global", ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return sup.list_suppressions(ctx, _scope_ok(ctx, scope))


@router.get("/suppressions-overview")
def suppressions_overview(ctx: Ctx = Depends(get_ctx)) -> list[dict[str, Any]]:
    scopes = ["global", *sorted(p.stem for p in ctx.cfg.targets_dir.glob("*.y*ml") if not p.name.endswith(".ignore.yaml"))]
    out = []
    for s in scopes:
        try:
            out.append(sup.list_suppressions(ctx, s))
        except (ValidationFailed, ConfigError, BadRequest) as e:
            out.append({"scope": s, "items": [], "error": str(e)})
    return out


@router.post("/suppressions", dependencies=[Depends(writable)])
def add_suppression(body: RuleBody, request: Request, scope: str = "global", ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return sup.add_suppression(ctx, _scope_ok(ctx, scope), body.model_dump(exclude_none=True), actor(request))


@router.put("/suppressions/{index}", dependencies=[Depends(writable)])
def update_suppression(index: int, body: RuleBody, request: Request, scope: str = "global",
                       ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return sup.update_suppression(ctx, _scope_ok(ctx, scope), index, body.model_dump(exclude_none=True), actor(request))


@router.delete("/suppressions/{index}", dependencies=[Depends(writable)])
def delete_suppression(index: int, request: Request, scope: str = "global", ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return sup.delete_suppression(ctx, _scope_ok(ctx, scope), index, actor(request))
