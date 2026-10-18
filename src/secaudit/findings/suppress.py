"""Suppressions: reason + expiry are mandatory (max 365 days); expired entries stop applying."""

from __future__ import annotations

from datetime import date, timedelta
from fnmatch import fnmatch
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from secaudit.findings.models import Finding, Suppression

MAX_DAYS = 365


class SuppressionRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fingerprint: str | None = None
    rule_id: str | None = None
    path_glob: str | None = None
    vuln_id: str | None = None
    package: str | None = None
    reason: str = Field(min_length=3)
    expires: date
    source: str = ""

    @model_validator(mode="after")
    def _matcher(self) -> SuppressionRule:
        styles = [bool(self.fingerprint), bool(self.rule_id and self.path_glob),
                  bool(self.vuln_id and self.package)]
        if sum(styles) != 1:
            raise ValueError("exactly one matcher required: fingerprint | rule_id+path_glob | vuln_id+package")
        if self.expires > date.today() + timedelta(days=MAX_DAYS):
            raise ValueError(f"expires must be within {MAX_DAYS} days from today")
        return self

    def matches(self, f: Finding) -> bool:
        if self.fingerprint:
            return f.fingerprint == self.fingerprint
        loc = f.location
        path = getattr(loc, "path", None) or getattr(loc, "manifest_path", None) or ""
        if self.rule_id and self.path_glob:
            return any(s.rule_id == self.rule_id for s in f.sources) and fnmatch(path, self.path_glob)
        pkg = getattr(loc, "package", None)
        return bool(self.vuln_id in f.vuln_ids and pkg == self.package)


class SuppressionError(Exception):
    pass


def load_file(path: Path) -> list[SuppressionRule]:
    if not path.is_file():
        return []
    try:
        raw = yaml.safe_load(path.read_text()) or {}
        items = raw.get("suppressions", [])
        return [SuppressionRule.model_validate({**i, "source": str(path)}) for i in items]
    except (yaml.YAMLError, ValidationError, AttributeError, TypeError) as e:
        raise SuppressionError(f"{path}: {e}") from e


def apply(findings: list[Finding], rules: list[SuppressionRule],
          today: date | None = None) -> tuple[list[Finding], list[str]]:
    """Returns (findings with status updated, warnings about expired rules)."""
    today = today or date.today()
    warnings = [f"suppression expired {r.expires} ({r.source}): "
                f"{r.fingerprint or r.rule_id or r.vuln_id} — finding is visible again"
                for r in rules if r.expires < today]
    active = [r for r in rules if r.expires >= today]
    for f in findings:
        for r in active:
            if r.matches(f):
                f.status = "suppressed"
                f.suppression = Suppression(reason=r.reason, expires=r.expires.isoformat(), source=r.source)
                break
    return findings, warnings
