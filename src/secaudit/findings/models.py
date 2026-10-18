"""Normalized finding schema v1 shared by all scanners."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from secaudit.triage.schemas import ManualOverride, TriageRecord

Category = Literal["sast", "secret", "dependency", "container", "iac", "dast", "tls"]
Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SCHEMA_VERSION: Literal["1"] = "1"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CodeLocation(_M):
    kind: Literal["code"] = "code"
    path: str
    start_line: int | None = None
    end_line: int | None = None
    start_col: int | None = None
    snippet: str | None = None
    commit: str | None = None


class DependencyLocation(_M):
    kind: Literal["dependency"] = "dependency"
    ecosystem: str
    package: str
    installed_version: str
    fixed_versions: list[str] = Field(default_factory=list)
    manifest_path: str
    direct: bool | None = None


class ImageLocation(_M):
    kind: Literal["image"] = "image"
    image: str
    package: str
    installed_version: str
    fixed_versions: list[str] = Field(default_factory=list)
    layer: str | None = None


class HttpLocation(_M):
    kind: Literal["http"] = "http"
    url: str
    method: str = "GET"
    parameter: str | None = None
    normalized_path: str = ""


class TlsLocation(_M):
    kind: Literal["tls"] = "tls"
    host: str
    port: int
    starttls: str | None = None


Location = Annotated[
    CodeLocation | DependencyLocation | ImageLocation | HttpLocation | TlsLocation,
    Field(discriminator="kind"),
]


class Source(_M):
    tool: str
    tool_version: str | None = None
    rule_id: str
    rule_name: str | None = None
    raw_ref: str | None = None


class Cvss(_M):
    version: str
    score: float
    vector: str | None = None


class Suppression(_M):
    reason: str
    expires: str
    source: str


class Finding(_M):
    schema_version: Literal["1"] = SCHEMA_VERSION
    fingerprint: str
    app_id: str = ""
    run_id: str = ""
    category: Category
    title: str
    description: str = ""
    severity: Severity
    severity_original: str = ""
    confidence: Literal["low", "medium", "high"] | None = None
    sources: list[Source]
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    vuln_ids: list[str] = Field(default_factory=list)
    cvss: Cvss | None = None
    location: Location
    occurrences: int = 1
    additional_locations: list[Location] = Field(default_factory=list)
    evidence: str | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    status: Literal["open", "suppressed", "fixed"] = "open"
    suppression: Suppression | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    triage: TriageRecord | None = None
    override: ManualOverride | None = None     # human decision; beats the LLM
    related: list[str] = Field(default_factory=list)

    @property
    def sev_rank(self) -> int:
        return SEVERITY_ORDER[self.severity]

    @property
    def effective_severity(self) -> str:
        if self.override and self.override.severity:
            return self.override.severity
        return self.triage.result.adjusted_severity if self.triage else self.severity

    @property
    def effective_verdict(self) -> str | None:
        if self.override and self.override.verdict:
            return self.override.verdict
        return self.triage.result.verdict if self.triage else None
