"""Tool-severity -> normalized severity (PLAN §5.3). Returns (severity, extra_tags)."""

from __future__ import annotations

from secaudit.findings.models import Severity

_TRIVY: dict[str, Severity] = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_SEMGREP: dict[str, Severity] = {"ERROR": "high", "WARNING": "medium", "INFO": "low",
            "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_GRYPE: dict[str, Severity] = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info"}
_NUCLEI: dict[str, Severity] = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def trivy(sev: str) -> tuple[Severity, list[str]]:
    s = _TRIVY.get(sev.upper())
    return (s, []) if s else ("low", ["severity-unknown"])


def grype(sev: str) -> tuple[Severity, list[str]]:
    s = _GRYPE.get(sev.lower())
    return (s, []) if s else ("low", ["severity-unknown"])


def nuclei(sev: str) -> tuple[Severity, list[str]]:
    s = _NUCLEI.get(sev.lower())
    return (s, []) if s else ("low", ["severity-unknown"])


def semgrep(sev: str, impact: str | None = None) -> tuple[Severity, list[str]]:
    """Higher of rule severity and metadata.impact (never silently downgrade, e.g. SQLi
    rules carry severity ERROR but impact MEDIUM)."""
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    cands = [c for c in (_SEMGREP.get((sev or "").upper()), _SEMGREP.get((impact or "").upper())) if c]
    if not cands:
        return "low", ["severity-unknown"]
    return max(cands, key=lambda c: rank[c]), []


_CRITICAL_SECRET_HINTS = ("private-key", "aws", "gcp", "azure", "gcp-service-account", "stripe",
                          "github-pat", "gitlab-pat", "slack-bot", "openai", "anthropic")


def gitleaks(rule_id: str, in_history: bool) -> tuple[Severity, list[str]]:
    rid = rule_id.lower()
    sev: Severity = "critical" if any(h in rid for h in _CRITICAL_SECRET_HINTS) else "high"
    if in_history and sev == "high":
        return sev, ["history"]
    return sev, (["history"] if in_history else [])


def zap(riskcode: int, confidence: int) -> tuple[Severity, list[str]]:
    levels: dict[int, Severity] = {3: "high", 2: "medium", 1: "low"}
    sev = levels.get(riskcode, "info")
    if confidence == 0:
        return "info", ["tool-fp"]
    return sev, []


def testssl(sev: str) -> Severity | None:
    """None = discard (OK / WARN / FATAL are not findings)."""
    levels: dict[str, Severity] = {"INFO": "info", "LOW": "low", "MEDIUM": "medium", "HIGH": "high",
                                   "CRITICAL": "critical"}
    return levels.get(sev.upper())
