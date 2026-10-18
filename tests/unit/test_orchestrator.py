import asyncio
from datetime import date, timedelta

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings import fingerprint
from secaudit.findings.models import CodeLocation, Finding, Source
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import exceeds_gate, run_target
from secaudit.report.builder import build, write_reports
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult


def mk_finding(rule, sev="medium", cat="sast"):
    return Finding(fingerprint=fingerprint.sast(rule, "a.php", rule), category=cat, title=f"T {rule}",
                   severity=sev, sources=[Source(tool="fake", rule_id=rule)],
                   location=CodeLocation(path="a.php", start_line=3), evidence="x = 1")


class Fake(Scanner):
    name, tool = "semgrep", "semgrep"

    def __init__(self, findings=None, boom=False, skip=None):
        self.findings, self.boom, self.skip = findings or [], boom, skip

    def skip_reason(self, ctx):
        return self.skip

    def not_applicable(self, ctx):
        return None

    async def run(self, ctx: ScanContext):
        if self.boom:
            raise ValueError("kaboom")
        return ScannerResult(self.name, "ok", list(self.findings), f"{len(self.findings)} findings", 0.1)


class Fake2(Fake):
    name, tool = "trivy", "trivy"


def setup(tmp_path, fail_on="high"):
    cfg = GlobalConfig.model_validate({"scope": {"allow": [{"host": "localhost"}]},
                                       "workspace": str(tmp_path / "ws"), "targets_dir": str(tmp_path / "t"),
                                       "fail_on": fail_on})
    t = TargetConfig.model_validate({
        "id": "shop", "name": "Shop", "environment": "local",
        "authorization": {"statement": "mine", "valid_until": date.today() + timedelta(days=9)},
        "repo": {"path": str(tmp_path)}})
    return cfg, t


def go(cfg, t, scanners, tmp_path):
    return asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, scanners))


def test_crash_is_isolated_and_reported_as_gap(tmp_path):
    cfg, t = setup(tmp_path)
    o = go(cfg, t, [Fake([mk_finding("a", "high")]), Fake2(boom=True)], tmp_path)
    st = {r.name: r for r in o.results}
    assert st["trivy"].status == "failed" and "kaboom" in st["trivy"].detail
    assert len(o.findings) == 1 and o.exit_code == 1


def test_gate_levels(tmp_path):
    f = [mk_finding("a", "medium")]
    assert not exceeds_gate(f, "high") and exceeds_gate(f, "medium") and not exceeds_gate(f, "none")
    f[0].status = "suppressed"
    assert not exceeds_gate(f, "low")


def test_second_run_diff_and_failed_scanner_not_fixed(tmp_path):
    cfg, t = setup(tmp_path)
    go(cfg, t, [Fake([mk_finding("a"), mk_finding("b")])], tmp_path)
    o2 = go(cfg, t, [Fake([mk_finding("b"), mk_finding("c")])], tmp_path)
    assert len(o2.diff.new) == 1 and len(o2.diff.fixed) == 1 and len(o2.diff.unchanged) == 1
    o3 = go(cfg, t, [Fake(boom=True)], tmp_path)                 # semgrep crashed: nothing may count as fixed
    assert o3.diff.fixed == []


def test_suppression_file_applied(tmp_path):
    cfg, t = setup(tmp_path, fail_on="low")
    f = mk_finding("a", "high")
    exp = (date.today() + timedelta(days=5)).isoformat()
    (tmp_path / "secaudit.ignore.yaml").write_text(
        f"suppressions:\n  - fingerprint: '{f.fingerprint}'\n    reason: accepted risk\n    expires: {exp}\n")
    o = go(cfg, t, [Fake([f])], tmp_path)
    assert o.findings[0].status == "suppressed" and o.exit_code == 0


def test_report_written_with_permissions_and_content(tmp_path):
    cfg, t = setup(tmp_path)
    o = go(cfg, t, [Fake([mk_finding("a", "high")]), Fake2(skip="trivy not installed")], tmp_path)
    data = build(cfg, t, o, "passive", {})
    files = write_reports(data, o.run_dir / "report", ["md", "json"])
    md = (o.run_dir / "report" / "report.md").read_text()
    assert "[HIGH] T a" in md and "Lücken" in md and "trivy" in md and "a.php:3" in md
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in files)
    assert oct((o.run_dir).stat().st_mode & 0o777) == "0o700"
    assert (o.run_dir / "audit.log.jsonl").exists()
