import asyncio
import json
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace

import jsonschema
from typer.testing import CliRunner

from secaudit.cli.app import app
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import run_target
from secaudit.report.builder import build, render_html, render_markdown, write_reports
from secaudit.report.sarif import to_sarif
from secaudit.report.summary import llm_summary, template_summary
from secaudit.scanners import gitleaks, nuclei, semgrep, testssl, trivy
from secaudit.scanners.zap import adapter as zap
from secaudit.store.db import Store
from secaudit.triage.client import TriageClient
from secaudit.triage.schemas import ManualOverride, TriageRecord
from tests.unit.test_orchestrator import Fake, mk_finding, setup
from tests.unit.test_triage import result_for, usage

FX = Path(__file__).parent.parent / "fixtures"
RAW = FX / "raw"


def real_findings():
    fs = []
    fs += semgrep.parse(json.loads((RAW / "semgrep.json").read_text()), FX / "sample_app")
    fs += gitleaks.parse(json.loads((RAW / "gitleaks.json").read_text()), b"k" * 32, "dir")
    fs += trivy.parse(json.loads((RAW / "trivy_fs.json").read_text()))
    fs += nuclei.parse((RAW / "nuclei_lab.jsonl").read_text().splitlines())
    fs += zap.parse(json.loads((RAW / "zap_lab.json").read_text()))
    fs += testssl.parse(json.loads((RAW / "testssl_lab.json").read_text()), "localhost", 8443)
    return fs


# ----------------------------------------------------------------------------- SARIF
def test_sarif_validates_against_official_schema_with_real_scanner_output():
    fs = real_findings()
    assert {f.category for f in fs} >= {"sast", "secret", "dependency", "iac", "dast", "tls"}
    fs[0].status = "suppressed"
    doc = to_sarif(fs, "shop")
    schema = json.loads((FX / "sarif-2.1.0-schema.json").read_text())
    jsonschema.Draft7Validator(schema).validate(doc)
    run = doc["runs"][0]
    assert len(run["results"]) == len(fs)
    assert all(r["partialFingerprints"]["secaudit/v1"].startswith("v1:") for r in run["results"])
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning", "note"} and "error" in levels
    rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rules for r in run["results"])
    assert "sk_live_4eC39HqLyjWDarjtT1zdp7dc" not in json.dumps(doc)


# ----------------------------------------------------------------------------- render
def report_data(tmp_path, lang="de", scanners=None):
    cfg, t = setup(tmp_path)
    cfg.report.language = lang
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                               scanners or [Fake([mk_finding("a", "high"), mk_finding("b", "medium")])]))
    return cfg, t, o


def test_html_escapes_untrusted_content(tmp_path):
    f = mk_finding("xss", "high")
    f.title = "<script>alert(1)</script>"
    f.description = "<img src=x onerror=alert(2)>"
    cfg, t, o = report_data(tmp_path, scanners=[Fake([f])])
    html = render_html(build(cfg, t, o, "passive", {}))
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html and "&lt;img src=x" in html
    assert "<style>" in html and "<!doctype html>" in html


def test_triage_sections_badges_override_and_likely_fp(tmp_path):
    cfg, t, o = report_data(tmp_path, scanners=[Fake([mk_finding("a", "high"), mk_finding("b", "high"),
                                                       mk_finding("c", "medium")])])
    a, b, c = sorted(o.findings, key=lambda f: f.sources[0].rule_id)
    a.triage = TriageRecord(result=result_for(a.fingerprint, "true_positive", "critical"))
    b.triage = TriageRecord(result=result_for(b.fingerprint, "likely_false_positive", "info"))
    c.override = ManualOverride(severity="low", reason="behind VPN")
    o.triage = SimpleNamespace(cost_usd=0.12)
    data = build(cfg, t, o, "passive", {})
    assert [f.fingerprint for f in data["likely_fp"]] == [b.fingerprint]
    assert b not in data["findings"] and a in data["findings"]
    md, html = render_markdown(data), render_html(data)
    for text in (md, html):
        assert "Wahrscheinliche False Positives" in text and "behind VPN" in text
        assert "Treffer" in text
    assert "(high → critical)" in md and "(medium → low)" in md
    assert "LLM-Triage" in md and "0.12" in md


def test_english_labels(tmp_path):
    cfg, t, o = report_data(tmp_path, lang="en")
    md = render_markdown(build(cfg, t, o, "passive", {}))
    assert "# Security report" in md and "Executive summary" in md and "Coverage" in md and "Kategorie" not in md


def test_template_summary_orders_secrets_first_and_mentions_gaps(tmp_path):
    sec = mk_finding("s", "critical")
    sec.category = "secret"
    cfg, t, o = report_data(tmp_path, scanners=[Fake([sec, mk_finding("a", "high")])])
    o.results[0].status = "failed"
    s = template_summary(build(cfg, t, o, "passive", {}))
    assert s.index("Secrets rotieren") < s.index("kritische/hohe") and "Achtung" in s


def test_llm_summary_uses_fake_sdk_and_falls_back_on_refusal(tmp_path):
    cfg, t, o = report_data(tmp_path)
    data = build(cfg, t, o, "passive", {})
    seen = {}

    class Msgs:
        def __init__(self, stop):
            self.stop = stop

        async def create(self, **kw):
            seen.update(kw)
            return SimpleNamespace(stop_reason=self.stop, usage=usage(), content=[SimpleNamespace(type="text", text="Lage ruhig.")])

    ok, _ = asyncio.run(llm_summary(TriageClient(cfg.triage, Output(), SimpleNamespace(messages=Msgs("end_turn"))), data))
    assert ok == "Lage ruhig." and seen["output_config"] == {"effort": "low"} and "sk-ant" not in json.dumps(seen["messages"])
    none, _ = asyncio.run(llm_summary(TriageClient(cfg.triage, Output(), SimpleNamespace(messages=Msgs("refusal"))), data))
    assert none is None


def test_write_reports_all_formats_permissions_and_sarif_file(tmp_path):
    cfg, t, o = report_data(tmp_path)
    data = build(cfg, t, o, "passive", {})
    files = write_reports(data, o.run_dir / "report", ["md", "html", "sarif", "json"])
    names = {p.name for p in files}
    assert {"report.md", "report.html", "findings.sarif", "findings.json"} <= names
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in files)
    sarif = json.loads((o.run_dir / "report" / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 2


def test_pdf_failure_is_non_fatal_and_noted(tmp_path, monkeypatch):
    cfg, t, o = report_data(tmp_path)
    data = build(cfg, t, o, "passive", {})
    import secaudit.report.pdf as pdf
    monkeypatch.setattr(pdf, "available_engine", lambda: None)
    files = write_reports(data, o.run_dir / "report", ["md", "pdf", "json"])
    assert "report.pdf" not in {p.name for p in files} and any("no PDF engine" in n for n in data["notes"])
    assert (o.run_dir / "report" / "report.md").exists()


# ----------------------------------------------------------------------------- CLI: report / runs / index
def make_workspace(tmp_path):
    cfg_file = tmp_path / "secaudit.yaml"
    cfg_file.write_text("version: 1\nscope:\n  allow:\n    - host: localhost\nworkspace: ws\ntargets_dir: targets\n"
                        "report:\n  formats: [md, json]\n")
    (tmp_path / "targets").mkdir()
    until = (date.today() + timedelta(days=30)).isoformat()
    for app_id in ("shop", "blog"):
        (tmp_path / "targets" / f"{app_id}.yaml").write_text(
            f"id: {app_id}\nname: {app_id.title()}\nenvironment: local\nauthorization:\n  statement: mine\n"
            f"  valid_until: {until}\nrepo:\n  path: {tmp_path}\n")
    from secaudit.config.loader import load_global, load_target
    cfg, _ = load_global(cfg_file)
    runs: dict[str, list[str]] = {}
    for app_id, rules in (("shop", ["a", "b"]), ("shop", ["b", "c"]), ("blog", ["x"])):
        t, _ = load_target(tmp_path / "targets" / f"{app_id}.yaml")
        o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                                   [Fake([mk_finding(r, "high") for r in rules])]))
        runs.setdefault(app_id, []).append(o.run_id)
    return cfg_file, runs


def test_runs_list_diff_report_generate_and_index(tmp_path):
    cfg_file, runs = make_workspace(tmp_path)
    r = CliRunner()
    base = ["--config", str(cfg_file)]
    lst = r.invoke(app, [*base, "runs", "list"])
    assert lst.exit_code == 0 and lst.output.count("completed") == 3
    old, new = runs["shop"]
    d = r.invoke(app, [*base, "runs", "diff", old, new])
    assert d.exit_code == 0 and "1 new, 1 fixed, 1 unchanged" in d.output
    assert r.invoke(app, [*base, "runs", "diff", old, runs["blog"][0]]).exit_code == 2
    g = r.invoke(app, [*base, "report", "generate", "latest", "--app", "shop", "--formats", "md,html,sarif"])
    assert g.exit_code == 0, g.output
    rep = tmp_path / "ws" / "runs" / "shop" / new / "report"
    assert (rep / "report.html").exists() and (rep / "findings.sarif").exists()
    assert "**1 neu**" in (rep / "report.md").read_text()
    assert r.invoke(app, [*base, "report", "generate", "latest", "--formats", "bogus", "--app", "shop"]).exit_code == 2
    assert r.invoke(app, [*base, "report", "generate", "nope"]).exit_code == 2
    assert r.invoke(app, [*base, "report", "index"]).exit_code == 0
    text = (tmp_path / "ws" / "reports" / "index.md").read_text()
    assert "shop" in text and "blog" in text and new in text and runs["blog"][0] in text
    assert Store(tmp_path / "ws").latest_run("shop") == new


def test_evidence_cannot_break_out_of_markdown_fence(tmp_path):
    f = mk_finding("fence", "high")
    f.evidence = "x\n```\n# INJECTED HEADING\n[click](http://evil.example)\n```"
    f.triage = TriageRecord(result=result_for(f.fingerprint))
    f.triage.result.fix.patch_suggestion = "```\n## injected via patch\n```"
    cfg, t, o = report_data(tmp_path, scanners=[Fake([f])])
    md = render_markdown(build(cfg, t, o, "passive", {}))
    assert md.count("```") % 2 == 0
    in_fence, leaked = False, []
    for ln in md.splitlines():
        if ln.strip() == "```":
            in_fence = not in_fence
        elif not in_fence and ("INJECTED" in ln or "injected via patch" in ln):
            leaked.append(ln)
    assert leaked == []
