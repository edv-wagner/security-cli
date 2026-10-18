"""Measure triage quality against evals/triage/cases.json.   REAL API CALLS (costs money).

    .venv/bin/python evals/triage/run_eval.py [--model claude-opus-5-5] [--effort medium] [--out result.json]

Reports: binary accuracy (true_positive/likely_true_positive vs false_positive/likely_false_positive),
needs_review rate, severity inflation on false positives, token usage and cost.
Re-run after changing the prompt (bump PROMPT_VERSION), the model or the effort level.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import date, timedelta
from pathlib import Path

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings import fingerprint
from secaudit.findings.models import (
    CodeLocation,
    DependencyLocation,
    Finding,
    HttpLocation,
    Source,
    TlsLocation,
)
from secaudit.logging import Output
from secaudit.store.db import Store
from secaudit.triage.client import TriageAuthError, TriageClient
from secaudit.triage.pipeline import cost_of, run_triage

POSITIVE = {"true_positive", "likely_true_positive"}
NEGATIVE = {"false_positive", "likely_false_positive"}


def to_finding(c: dict) -> Finding:  # type: ignore[type-arg]
    cat = c["category"]
    base = dict(category=cat, title=c["title"], severity=c["severity"], description=c.get("description", ""),
                sources=[Source(tool="eval", rule_id=c["rule"])], cwe=c.get("cwe", []), evidence=c.get("evidence"))
    if cat == "sast":
        loc: object = CodeLocation(path=c["path"], start_line=c["line"], end_line=c["line"], snippet=c["snippet"])
        fp = fingerprint.sast(c["rule"], c["path"], c["id"])
    elif cat == "dependency":
        loc = DependencyLocation(ecosystem="composer", package=c["package"], installed_version=c["installed"],
                                 fixed_versions=c["fixed_in"], manifest_path="composer.lock", direct=c.get("direct"))
        fp = fingerprint.dependency("composer", c["package"], c["installed"], c["rule"], "composer.lock")
        base["vuln_ids"] = [c["rule"]]
        if c.get("notes"):
            base["description"] += " | Operator note: " + c["notes"]
    elif cat == "secret":
        loc = CodeLocation(path=c["path"], start_line=c["line"], commit="abc12345" if c.get("in_history") else None)
        fp = fingerprint.secret(c["rule"], c["path"], c["id"], b"eval-key")
    elif cat == "dast":
        loc = HttpLocation(url=c["url"], method="GET", normalized_path=fingerprint.normalize_path(c["url"]))
        fp = fingerprint.dast(c["rule"], "GET", "app.example.com", fingerprint.normalize_path(c["url"]), None)
    else:
        loc = TlsLocation(host=c["host"], port=c["port"])
        fp = fingerprint.tls(c["host"], c["port"], c["rule"])
    return Finding(fingerprint=fp, location=loc, **base)  # type: ignore[arg-type]


async def main(args: argparse.Namespace) -> int:
    data = json.loads(Path(__file__).with_name("cases.json").read_text())
    a = data["app"]
    cfg = GlobalConfig.model_validate({"scope": {"allow": [{"host": "localhost"}]}, "workspace": args.workspace,
                                       "triage": {"model": args.model, "effort": args.effort, "min_severity": "info",
                                                  "max_cost_usd": 20, "group_size": 5}})
    t = TargetConfig.model_validate({"id": "eval", "name": a["name"], "environment": a["environment"], "exposure": a["exposure"],
                                     "data_classes": a["data_classes"], "context_notes": a["notes"],
                                     "authorization": {"statement": "eval", "valid_until": date.today() + timedelta(days=1)},
                                     "images": ["eval:latest"]})
    fs = [to_finding(c) for c in data["cases"]]
    label = {f.fingerprint: c["label"] for f, c in zip(fs, data["cases"], strict=True)}
    cid = {f.fingerprint: c["id"] for f, c in zip(fs, data["cases"], strict=True)}
    client = TriageClient(cfg.triage, Output())
    try:
        res = await run_triage(fs, t, cfg, Output(), Store(Path(args.workspace)), client=client, yes=True)
    except TriageAuthError as e:
        print(f"no credentials: {e}")
        return 2
    if res.skipped:
        print(res.skipped)
        return 2
    rows, correct, review, inflated = [], 0, 0, 0
    for f in fs:
        v = f.triage.result.verdict if f.triage else "none"
        truth = label[f.fingerprint]
        ok = (v in POSITIVE and truth == "true_positive") or (v in NEGATIVE and truth == "false_positive")
        review += v == "needs_review"
        correct += ok
        if truth == "false_positive" and f.triage and f.triage.result.adjusted_severity == f.severity:
            inflated += 1
        rows.append({"case": cid[f.fingerprint], "truth": truth, "verdict": v, "ok": ok,
                     "severity": f"{f.severity}->{f.triage.result.adjusted_severity if f.triage else '-'}"})
    n = len(fs)
    summary = {"model": args.model, "effort": args.effort, "cases": n, "accuracy": round(correct / n, 3),
               "needs_review_rate": round(review / n, 3), "fp_severity_not_lowered": inflated,
               "cost_usd": round(cost_of(res.usage, cfg.triage), 4), "tokens": res.usage.__dict__}
    for r in rows:
        print(("OK  " if r["ok"] else "MISS"), f"{r['case']:22} truth={r['truth']:15} verdict={r['verdict']:22} sev {r['severity']}")
    print(json.dumps(summary, indent=1))
    if args.out:
        Path(args.out).write_text(json.dumps({"summary": summary, "rows": rows}, indent=1))
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--effort", default="medium")
    ap.add_argument("--workspace", default=".secaudit-eval")
    ap.add_argument("--out")
    sys.exit(asyncio.run(main(ap.parse_args())))
