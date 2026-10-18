"""Structured-output schema for the LLM triage (kept free of validators the API's schema subset rejects)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

Verdict = Literal["true_positive", "likely_true_positive", "needs_review", "likely_false_positive", "false_positive"]
Sev = Literal["info", "low", "medium", "high", "critical"]


class Risk(BaseModel):
    preconditions: str
    attack_surface: Literal["internet", "internal", "local", "none"]
    auth_required: bool
    impact: str


class Fix(BaseModel):
    summary: str
    steps: list[str]
    patch_suggestion: str | None
    effort: Literal["S", "M", "L"]


class TriageResult(BaseModel):
    fingerprint: str
    verdict: Verdict
    confidence: Literal["low", "medium", "high"]
    adjusted_severity: Sev
    severity_rationale: str
    risk: Risk
    reachability: Literal["reachable", "likely_reachable", "unknown", "unreachable"]
    root_cause: str
    fix: Fix
    duplicates_of: list[str]
    injection_suspected: bool
    reviewer_notes: str


class TriageBatchResult(BaseModel):
    results: list[TriageResult]


class ManualOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Verdict | None = None
    severity: Sev | None = None
    reason: str


class TriageRecord(BaseModel):
    """What is stored on a Finding: the LLM result plus provenance."""
    model_config = ConfigDict(extra="forbid")
    result: TriageResult
    source: Literal["llm", "cache", "fallback"] = "llm"
    model: str | None = None
    prompt_version: str | None = None
