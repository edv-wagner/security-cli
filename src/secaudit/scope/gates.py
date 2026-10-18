"""Authorization, environment and active-scan gates + whole-target scope validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Literal
from urllib.parse import urljoin

from secaudit.config.models import TargetConfig
from secaudit.scope.guard import ScopeGuard

Profile = Literal["passive", "active"]


@dataclass
class GateResult:
    ok: bool
    reasons: list[str] = field(default_factory=list)      # blocking
    notes: list[str] = field(default_factory=list)        # informational (decisions taken)
    needs_confirmation: bool = False                      # active scan needs typed confirmation


def target_addresses(t: TargetConfig) -> list[tuple[str, str]]:
    """(label, url-or-endpoint) for every network address the target will touch."""
    out: list[tuple[str, str]] = []
    if t.web:
        out.append(("web.base_url", t.web.base_url))
        for label, val in (("web.openapi", t.web.openapi), ("web.auth.login_url", t.web.auth.login_url)):
            if val and "://" in val:
                out.append((label, val))
            elif val:
                out.append((label, urljoin(t.web.base_url, val)))
    out += [(f"tls.endpoints[{i}]", ep) for i, ep in enumerate(t.tls.endpoints)]
    return out


def evaluate_gates(t: TargetConfig, guard: ScopeGuard, profile: Profile, *,
                   today: date | None = None, has_network_stages: bool = True) -> GateResult:
    today = today or date.today()
    res = GateResult(ok=True)

    if t.authorization.valid_until < today:
        res.reasons.append(f"authorization expired on {t.authorization.valid_until}")
    else:
        res.notes.append(f"authorization valid until {t.authorization.valid_until}")

    # One out-of-scope address rejects the WHOLE target.
    for label, addr in target_addresses(t):
        d = guard.check_endpoint(addr) if label.startswith("tls.") else guard.check_url(addr)
        if d.allowed:
            res.notes.append(f"{label}: {d.reason}")
        else:
            res.reasons.append(f"{label} ({addr}): {d.reason}")

    if t.environment == "production" and (t.web or t.tls.endpoints) and has_network_stages:
        if not t.allow_production_passive:
            res.reasons.append("environment=production: network scans need allow_production_passive: true")
        if profile == "active":
            res.reasons.append("active profile is never allowed against production")

    if profile == "active":
        if not t.allow_active:
            res.reasons.append("active profile requires allow_active: true in the target (gate 1/2)")
        else:
            res.needs_confirmation = True
            res.notes.append("active profile: typed confirmation required (gate 2/2)")

    res.ok = not res.reasons
    return res


def confirm_active(t: TargetConfig, typed: str) -> bool:
    return typed.strip() == t.id
