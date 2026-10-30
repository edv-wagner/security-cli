"""CRUD for suppression files (global secaudit.ignore.yaml and <target>.ignore.yaml); comments survive."""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from pydantic import ValidationError

from secaudit.findings.suppress import MAX_DAYS, SuppressionRule
from secaudit.services import config_files as cf
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, NotFound, ValidationFailed

SOON_DAYS = 14


def kind_for(scope: str) -> tuple[str, str]:
    """scope: 'global' or a target id."""
    return ("ignore-global", "") if scope == "global" else ("ignore-target", scope)


def _items(text: str) -> tuple[Any, Any]:
    doc = cf.parse_text(text)
    if not isinstance(doc, dict):
        raise ValidationFailed([{"loc": "<root>", "msg": "top level must be a mapping"}])
    items = doc.get("suppressions")
    if items is None:
        doc["suppressions"] = []
        items = doc["suppressions"]
    return doc, items


def _state(expires: date, today: date) -> str:
    if expires < today:
        return "expired"
    return "expiring" if expires <= today + timedelta(days=SOON_DAYS) else "active"


def list_suppressions(ctx: Ctx, scope: str, today: date | None = None) -> dict[str, Any]:
    today = today or date.today()
    kind, name = kind_for(scope)
    text = cf.read_text(ctx, kind, name)
    _, items = _items(text)
    out = []
    for i, it in enumerate(items):
        plain = cf.to_plain(it)
        exp = plain.get("expires")
        exp_d = exp if isinstance(exp, date) else date.fromisoformat(str(exp)) if exp else None
        out.append({"index": i, **{k: (v.isoformat() if isinstance(v, date) else v) for k, v in plain.items()},
                    "state": _state(exp_d, today) if exp_d else "invalid"})
    return {"scope": scope, "path": str(cf.path_for(ctx, kind, name)), "etag": cf.etag(text), "items": out}


def _validate(rule: dict[str, Any]) -> dict[str, Any]:
    try:
        r = SuppressionRule.model_validate({**rule, "source": ""})
    except ValidationError as e:
        raise ValidationFailed(cf._pyd_errors(e)) from e
    clean = {k: v for k, v in rule.items() if v not in (None, "") and k != "source"}
    clean["expires"] = r.expires.isoformat()
    return clean


def add_suppression(ctx: Ctx, scope: str, rule: dict[str, Any], actor: dict[str, Any] | None) -> dict[str, Any]:
    kind, name = kind_for(scope)
    clean = _validate(rule)
    text = cf.read_text(ctx, kind, name)
    doc, items = _items(text)
    items.append(clean)
    return cf._write(ctx, kind, name, cf.dump_text(doc), None, actor)


def update_suppression(ctx: Ctx, scope: str, index: int, rule: dict[str, Any],
                       actor: dict[str, Any] | None) -> dict[str, Any]:
    kind, name = kind_for(scope)
    clean = _validate(rule)
    doc, items = _items(cf.read_text(ctx, kind, name))
    if not 0 <= index < len(items):
        raise NotFound(f"suppression #{index} not found")
    items[index] = clean
    return cf._write(ctx, kind, name, cf.dump_text(doc), None, actor)


def delete_suppression(ctx: Ctx, scope: str, index: int, actor: dict[str, Any] | None) -> dict[str, Any]:
    kind, name = kind_for(scope)
    doc, items = _items(cf.read_text(ctx, kind, name))
    if not 0 <= index < len(items):
        raise NotFound(f"suppression #{index} not found")
    del items[index]
    return cf._write(ctx, kind, name, cf.dump_text(doc), None, actor)


def accept_fingerprint(ctx: Ctx, app_id: str, fingerprint: str, reason: str, days: int,
                       actor: dict[str, Any] | None = None) -> dict[str, Any]:
    """`secaudit triage accept`: a time-limited suppression for one finding in <app>.ignore.yaml."""
    if not 1 <= days <= MAX_DAYS or len(reason.strip()) < 3:
        raise BadRequest(f"--days must be 1..{MAX_DAYS} and --reason is required")
    expires = (date.today() + timedelta(days=days)).isoformat()
    res = add_suppression(ctx, app_id, {"fingerprint": fingerprint, "reason": reason, "expires": expires}, actor)
    res["expires"] = expires
    return res
