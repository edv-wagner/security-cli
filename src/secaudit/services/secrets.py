"""The credentials behind the ${VAR} references: which exist, where they come from, set and delete them.

Values go in and never come out: nothing in here returns one, writes one to the audit log or puts one in a message."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from secaudit.config.loader import load_targets
from secaudit.services.audit import web_audit
from secaudit.services.context import Ctx
from secaudit.services.errors import Conflict, NotFound, ValidationFailed
from secaudit.vault import ANTHROPIC_KEY, INFRA_ENV, VaultError, check_name, check_value

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
TRIAGE = "triage"            # what ANTHROPIC_API_KEY is used by; it is not referenced from a target


@dataclass
class SecretRow:
    name: str
    source: str | None               # where ${NAME} resolves from right now: "env" | "vault" | None
    in_vault: bool
    shadowed: bool                   # stored in the vault, but the process environment overrides it
    updated: str | None              # when the vault entry was last written
    settable: bool                   # the vault may hold it (False: host/cloud variables, or outside webui.env_allowlist)
    referenced_by: list[str] = field(default_factory=list)       # target ids, or "triage"


def _references(ctx: Ctx) -> dict[str, list[str]]:
    refs: dict[str, list[str]] = {}
    for key, f in load_targets(ctx.cfg).items():
        try:
            names = set(_ENV_REF.findall(f.read_text(encoding="utf-8")))
        except OSError:
            continue
        for n in names:
            refs.setdefault(n, []).append(key)
    refs.setdefault(ANTHROPIC_KEY, []).append(TRIAGE)
    return {n: sorted(v) for n, v in refs.items()}


def is_settable(ctx: Ctx, name: str) -> bool:
    if name == ANTHROPIC_KEY:
        return True                  # read directly by the triage client, never through a ${VAR}
    if INFRA_ENV.search(name):
        return False
    allow = ctx.cfg.webui.env_allowlist
    return not allow or name in allow


def _status(ctx: Ctx) -> dict[str, Any]:
    v = ctx.vault
    err: str | None = None
    count = 0
    try:
        count = len(v.entries())
    except VaultError as e:
        err = str(e)
    return {"exists": v.exists(), "count": count, "error": err, "path": str(v.path), "key_file": str(v.key_file),
            "key_exists": v.key_file.exists(), "key_inside_workspace": v.key_inside_workspace()}


def _rows(ctx: Ctx, names: set[str] | None = None) -> list[SecretRow]:
    refs = _references(ctx)
    try:
        stored = {e.name: e.updated for e in ctx.vault.entries()}
    except VaultError:
        stored = {}                  # reported through the vault status; the rows then show what the environment has
    rows: list[SecretRow] = []
    for n in sorted(set(refs) | set(stored) | (names or set())):
        if names is not None and n not in names:
            continue
        in_env = os.environ.get(n) is not None
        usable = n in stored and (n == ANTHROPIC_KEY or not INFRA_ENV.search(n))
        rows.append(SecretRow(n, "env" if in_env else ("vault" if usable else None), n in stored, in_env and n in stored,
                              stored.get(n), is_settable(ctx, n), refs.get(n, [])))
    return rows


def list_secrets(ctx: Ctx) -> dict[str, Any]:
    return {"vault": _status(ctx), "items": [asdict(r) for r in _rows(ctx)]}


def _row(ctx: Ctx, name: str) -> dict[str, Any]:
    return asdict(next(r for r in _rows(ctx, {name})))


def _validate(ctx: Ctx, name: str) -> None:
    try:
        check_name(name)
    except VaultError as e:
        raise ValidationFailed([{"loc": "name", "msg": str(e)}]) from e
    if not is_settable(ctx, name):
        why = ("reserved for the host environment and never handed to a target"
               if INFRA_ENV.search(name) else "not listed in webui.env_allowlist")
        raise ValidationFailed([{"loc": "name", "msg": f"{name} cannot be stored: {why}"}])


def set_secret(ctx: Ctx, name: str, value: str, actor: dict[str, Any] | None) -> dict[str, Any]:
    _validate(ctx, name)
    try:
        check_value(value)
    except VaultError as e:
        raise ValidationFailed([{"loc": "value", "msg": str(e)}]) from e
    existed = False
    try:
        existed = name in {e.name for e in ctx.vault.entries()}
        ctx.vault.set(name, value)
    except VaultError as e:
        raise Conflict(str(e)) from e
    web_audit(ctx.workspace, "secret.update" if existed else "secret.create", actor, name=name)   # never the value
    return _row(ctx, name)


def delete_secret(ctx: Ctx, name: str, actor: dict[str, Any] | None) -> dict[str, Any]:
    try:
        check_name(name)
    except VaultError as e:
        raise ValidationFailed([{"loc": "name", "msg": str(e)}]) from e
    try:
        removed = ctx.vault.delete(name)
    except VaultError as e:
        raise Conflict(str(e)) from e
    if not removed:
        raise NotFound(f"{name} is not stored in the vault")
    web_audit(ctx.workspace, "secret.delete", actor, name=name)
    return _row(ctx, name)
