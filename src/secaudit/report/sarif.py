"""SARIF 2.1.0 export (GitHub code scanning / IDEs)."""

from __future__ import annotations

from typing import Any

from secaudit import __version__
from secaudit.findings.models import Finding

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _rule_id(f: Finding) -> str:
    s = f.sources[0]
    return f"{s.tool}/{s.rule_id}"


def _location(f: Finding) -> dict[str, Any]:
    loc: Any = f.location
    if loc.kind == "code":
        region: dict[str, Any] = {}
        if loc.start_line:
            region["startLine"] = loc.start_line
            region["endLine"] = loc.end_line or loc.start_line
        if loc.start_col:
            region["startColumn"] = loc.start_col
        phys: dict[str, Any] = {"artifactLocation": {"uri": loc.path, "uriBaseId": "%SRCROOT%"}}
        if region:
            phys["region"] = region
        return {"physicalLocation": phys}
    if loc.kind == "dependency":
        return {"physicalLocation": {"artifactLocation": {"uri": loc.manifest_path, "uriBaseId": "%SRCROOT%"},
                                     "region": {"startLine": 1}},
                "logicalLocations": [{"name": f"{loc.package}@{loc.installed_version}", "kind": "package"}]}
    if loc.kind == "image":
        return {"logicalLocations": [{"name": f"{loc.image}: {loc.package}@{loc.installed_version}", "kind": "package"}]}
    if loc.kind == "http":
        return {"physicalLocation": {"artifactLocation": {"uri": loc.url}},
                "logicalLocations": [{"name": f"{loc.method} {loc.normalized_path or loc.url}", "kind": "endpoint"}]}
    return {"logicalLocations": [{"name": f"{loc.host}:{loc.port}", "kind": "endpoint"}]}


def to_sarif(findings: list[Finding], app: str, include_suppressed: bool = True) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if f.status == "suppressed" and not include_suppressed:
            continue
        rid = _rule_id(f)
        rule = rules.setdefault(rid, {
            "id": rid, "name": f.sources[0].rule_name or f.sources[0].rule_id,
            "shortDescription": {"text": f.title[:200]},
            "fullDescription": {"text": (f.description or f.title)[:1000]},
            "defaultConfiguration": {"level": LEVEL[f.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "tags": ["security", f.category, *f.cwe]},
        })
        if f.references and "helpUri" not in rule:
            rule["helpUri"] = f.references[0]
        res: dict[str, Any] = {
            "ruleId": rid, "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}" + (f" — {f.remediation}" if f.remediation else "")},
            "locations": [_location(f)],
            "partialFingerprints": {"secaudit/v1": f.fingerprint},
            "properties": {"severity": f.severity, "category": f.category, "occurrences": f.occurrences,
                           **({"triageVerdict": f.effective_verdict} if f.effective_verdict else {})},
        }
        if f.status == "suppressed" and f.suppression:
            res["suppressions"] = [{"kind": "external", "justification": f.suppression.reason}]
        results.append(res)
    return {"$schema": SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "secaudit", "version": __version__,
                                           "informationUri": "https://github.com/", "rules": list(rules.values())}},
                      "automationDetails": {"id": f"secaudit/{app}"},
                      "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///"}}, "results": results}]}
