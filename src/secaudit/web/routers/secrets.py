"""Credentials for the ${VAR} references: status, set, delete. Values are write-only — no endpoint returns one."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, SecretStr

from secaudit.services import secrets as secrets_svc
from secaudit.services.context import Ctx
from secaudit.services.errors import Forbidden, ReadOnly
from secaudit.web.deps import actor, app_ctx, get_ctx

router = APIRouter(prefix="/api/v1", tags=["secrets"])


class SecretBody(BaseModel):
    value: SecretStr           # SecretStr: a repr or a stray log line of this model never shows the value


def is_loopback(host: str | None) -> bool:
    try:
        addr = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def write_block(request: Request) -> str | None:
    """Why this request may not change secrets: "read_only" | "local_only" | None (it may)."""
    s = app_ctx(request).settings
    if s.read_only:
        return "read_only"
    if not s.secrets_remote_write and not is_loopback(request.client.host if request.client else None):
        return "local_only"
    return None


def writable_secrets(request: Request) -> None:
    block = write_block(request)
    if block == "read_only":
        raise ReadOnly("the web UI runs in read-only mode (webui.read_only / --read-only)")
    if block == "local_only":
        raise Forbidden("secrets can only be changed from the machine the server runs on "
                        "(webui.secrets_remote_write allows other clients)")


@router.get("/secrets")
def list_secrets(request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    block = write_block(request)
    return {**secrets_svc.list_secrets(ctx), "can_write": block is None, "write_blocked": block}


@router.put("/secrets/{name}", dependencies=[Depends(writable_secrets)])
def put_secret(name: str, body: SecretBody, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return secrets_svc.set_secret(ctx, name, body.value.get_secret_value(), actor(request))


@router.delete("/secrets/{name}", dependencies=[Depends(writable_secrets)])
def delete_secret(name: str, request: Request, ctx: Ctx = Depends(get_ctx)) -> dict[str, Any]:
    return secrets_svc.delete_secret(ctx, name, actor(request))
