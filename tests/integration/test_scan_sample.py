"""End-to-end scan of the sample app with the real tools (semgrep needs network for p/php)."""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secaudit.cli.app import app

pytestmark = pytest.mark.integration
SAMPLE = Path(__file__).parent.parent / "fixtures" / "sample_app"
SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
UNTIL = "2099-01-01"


@pytest.mark.skipif(not all(shutil.which(t) for t in ("semgrep", "gitleaks", "trivy")), reason="tools missing")
def test_full_sast_scan(tmp_path):
    repo = tmp_path / "sample"
    shutil.copytree(SAMPLE, repo)           # outside tests/ -> semgrep's default ignore does not apply
    (tmp_path / "targets").mkdir()
    (tmp_path / "secaudit.yaml").write_text(
        "version: 1\nscope:\n  allow:\n    - host: localhost\nfail_on: high\n"
        "tools:\n  semgrep:\n    configs: [p/php, p/javascript]\n")
    (tmp_path / "targets" / "sample.yaml").write_text(
        f"id: sample\nname: Sample\nenvironment: local\nauthorization:\n  statement: mine\n"
        f"  valid_until: 2027-01-01\nrepo:\n  path: {repo}\n  history: false\n")
    r = CliRunner().invoke(app, ["--config", str(tmp_path / "secaudit.yaml"), "scan", "sample", "--stages", "sast"])
    assert r.exit_code == 1, r.output                     # high/critical findings -> gate
    run_dirs = list((tmp_path / ".secaudit" / "runs" / "sample").iterdir())
    assert len(run_dirs) == 1
    data = json.loads((run_dirs[0] / "findings.json").read_text())
    cats = {f["category"] for f in data["findings"]}
    assert {"sast", "secret", "dependency", "iac"} <= cats, cats
    # the secret must appear nowhere on disk
    for p in (tmp_path / ".secaudit").rglob("*"):
        if p.is_file() and p.name != "secaudit.db":
            assert SECRET not in p.read_text(errors="ignore"), p
    assert not list((run_dirs[0] / "raw").rglob("report.json"))      # gitleaks raw report deleted
    report = (run_dirs[0] / "report" / "report.md").read_text()
    assert "SQL" in report or "sql" in report
