"""Merge findings with identical fingerprints (same issue reported more than once)."""

from __future__ import annotations

from secaudit.findings.models import Finding

MAX_ADDITIONAL = 50


def merge(findings: list[Finding]) -> list[Finding]:
    by_fp: dict[str, Finding] = {}
    for f in findings:
        cur = by_fp.get(f.fingerprint)
        if cur is None:
            by_fp[f.fingerprint] = f.model_copy(deep=True)
            continue
        if f.sev_rank > cur.sev_rank:
            cur.severity, cur.severity_original = f.severity, f.severity_original
        for s in f.sources:
            if not any((s.tool, s.rule_id) == (x.tool, x.rule_id) for x in cur.sources):
                cur.sources.append(s)
        for attr in ("cwe", "owasp", "vuln_ids", "references", "tags"):
            merged = getattr(cur, attr) + [v for v in getattr(f, attr) if v not in getattr(cur, attr)]
            setattr(cur, attr, merged)
        cur.occurrences += f.occurrences
        if f.location != cur.location and len(cur.additional_locations) < MAX_ADDITIONAL \
                and f.location not in cur.additional_locations:
            cur.additional_locations.append(f.location)
        cur.cvss = cur.cvss or f.cvss
        cur.evidence = cur.evidence or f.evidence
        cur.remediation = cur.remediation or f.remediation
    return sorted(by_fp.values(), key=lambda x: (-x.sev_rank, x.category, x.fingerprint))
