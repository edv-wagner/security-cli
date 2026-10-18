import asyncio
import os
import time
from datetime import date, timedelta

from typer.testing import CliRunner

from secaudit.cli.app import app
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import exceeds_gate, run_target
from secaudit.scanners.base import ScannerResult
from secaudit.store.db import Store
from tests.unit.test_orchestrator import Fake, mk_finding, setup
from tests.unit.test_report import make_workspace


def test_baseline_gate_only_counts_new_findings(tmp_path):
    cfg, t = setup(tmp_path)
    first = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                                   [Fake([mk_finding("old", "high")])]))
    assert first.exit_code == 1
    # same known finding again + a new MEDIUM one: with the baseline the gate (high) does not fire
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                               [Fake([mk_finding("old", "high"), mk_finding("new", "medium")])], baseline=first.run_id))
    assert o.exit_code == 0 and len(o.diff.new) == 1 and o.diff.previous_run == first.run_id
    # a NEW high finding fails it
    o2 = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                                [Fake([mk_finding("old", "high"), mk_finding("new2", "high")])], baseline=first.run_id))
    assert o2.exit_code == 1


def test_exceeds_gate_only_param():
    a, b = mk_finding("a", "high"), mk_finding("b", "low")
    assert exceeds_gate([a, b], "high") and not exceeds_gate([a, b], "high", only={b.fingerprint})


def test_total_time_budget_skips_remaining_scanners(tmp_path):
    cfg, t = setup(tmp_path)
    cfg.max_run_minutes = 1

    class Slow(Fake):
        async def run(self, ctx):
            ctx.deadline = time.monotonic() - 1            # budget gone after the first scanner
            return ScannerResult(self.name, "ok", [], "slow", 0.1)

    class Second(Fake):
        name, tool = "trivy", "trivy"
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Slow(), Second()]))
    assert {r.name: r.status for r in o.results}["semgrep"] == "ok"
    # scanners run concurrently in stage 1, so assert the mechanism directly:
    from secaudit.scanners.base import ScanContext
    ctx = ScanContext(t, cfg, Output(), "r", tmp_path, None, b"k", {}, deadline=time.monotonic() - 1)  # type: ignore[arg-type]
    assert ctx.budget_exhausted() and ctx.timeout("semgrep") == 10
    ctx.deadline = time.monotonic() + 3600
    assert ctx.timeout("semgrep") == cfg.tools.timeouts_s["semgrep"] and not ctx.budget_exhausted()


def test_scan_all_continues_after_a_bad_target_and_reports_summary(tmp_path):
    cfg_file, _ = make_workspace(tmp_path)
    (tmp_path / "targets" / "broken.yaml").write_text("id: broken\nname: B\nenvironment: nope\n")
    r = CliRunner().invoke(app, ["--config", str(cfg_file), "scan", "--all", "--stages", "sast"])
    assert r.exit_code == 2, r.output
    assert "summary:" in r.output and "blog=" in r.output and "shop=" in r.output and "broken=ERROR" in r.output


def test_scan_all_validations(tmp_path):
    cfg_file, runs = make_workspace(tmp_path)
    r, base = CliRunner(), ["--config", str(cfg_file), "scan"]
    assert r.invoke(app, base).exit_code == 2                                     # neither app nor --all
    assert r.invoke(app, [*base, "shop", "--all"]).exit_code == 2                 # both
    assert r.invoke(app, [*base, "--all", "--profile", "active"]).exit_code == 2
    assert r.invoke(app, [*base, "--all", "--baseline", runs["shop"][0]]).exit_code == 2
    assert r.invoke(app, [*base, "shop", "--baseline", "doesnotexist", "--dry-run"]).exit_code == 2


def test_prune_keeps_newest_and_removes_raw(tmp_path):
    cfg_file, runs = make_workspace(tmp_path)
    ws = tmp_path / "ws"
    old, new = runs["shop"]
    for rid in (old, new):
        raw = ws / "runs" / "shop" / rid / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        (raw / "x.json").write_text("x" * 1000)
    s = Store(ws)
    s.db.execute("UPDATE runs SET started='2020-01-01T00:00:00+00:00' WHERE run_id=?", (old,))
    s.db.commit()
    r, base = CliRunner(), ["--config", str(cfg_file), "runs", "prune"]
    dry = r.invoke(app, [*base, "--dry-run"])
    assert dry.exit_code == 0 and (ws / "runs" / "shop" / old / "raw").exists()
    real = r.invoke(app, base)
    assert real.exit_code == 0 and not (ws / "runs" / "shop" / old / "raw").exists()
    assert (ws / "runs" / "shop" / new / "raw").exists()                         # recent run keeps its raw data
    r.invoke(app, [*base, "--keep", "1"])
    assert not (ws / "runs" / "shop" / old).exists() and (ws / "runs" / "shop" / new).exists()
    s2 = Store(ws)
    assert s2.latest_run("shop") == new and old not in [x[0] for x in s2.list_runs("shop")]
    assert os.path.exists(ws / "runs" / "blog")                                  # other apps untouched
    _ = (date.today() + timedelta(days=1))


def test_stale_credential_files_are_swept(tmp_path):
    cfg, t = setup(tmp_path)
    stale = tmp_path / "ws" / "runs" / "shop" / "20200101T000000Z-dead" / "raw"
    (stale / "zap").mkdir(parents=True)
    (stale / "nuclei-secrets.yaml").write_text("Authorization: Bearer leftover")
    (stale / "zap" / "plan.yaml").write_text("replacementString: Bearer leftover")
    (stale / "zap" / "zap-report.json").write_text("{}")            # not a credential file: must survive
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    assert not (stale / "nuclei-secrets.yaml").exists() and not (stale / "zap" / "plan.yaml").exists()
    assert (stale / "zap" / "zap-report.json").exists()


def test_every_directory_secaudit_creates_is_private(tmp_path):
    cfg, t = setup(tmp_path)
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    from secaudit.report.builder import build, write_reports
    write_reports(build(cfg, t, o, "passive", {}), o.run_dir / "report", ["md", "json"])
    ws = tmp_path / "ws"
    for d in (ws, ws / "runs", ws / "runs" / "shop", o.run_dir, o.run_dir / "raw" if (o.run_dir / "raw").exists() else o.run_dir,
              o.run_dir / "report"):
        assert oct(d.stat().st_mode & 0o777) == "0o700", d


def test_baseline_latest_first_run_and_followup(tmp_path):
    cfg_file, runs = make_workspace(tmp_path)
    (tmp_path / "targets" / "fresh.yaml").write_text((tmp_path / "targets" / "blog.yaml").read_text().replace("id: blog", "id: fresh"))
    r, base = CliRunner(), ["--config", str(cfg_file), "scan"]
    first = r.invoke(app, [*base, "fresh", "--stages", "sast", "--baseline", "latest"])
    assert first.exit_code == 0 and "first run" in first.output
    second = r.invoke(app, [*base, "fresh", "--stages", "sast", "--baseline", "latest"])
    assert second.exit_code == 0 and "since baseline" in second.output


def test_sarif_out_copies_valid_sarif(tmp_path):
    import json
    cfg_file, _ = make_workspace(tmp_path)
    dest = tmp_path / "out" / "ci.sarif"
    r = CliRunner().invoke(app, ["--config", str(cfg_file), "scan", "blog", "--stages", "sast", "--sarif-out", str(dest)])
    assert r.exit_code == 0, r.output
    assert json.loads(dest.read_text())["version"] == "2.1.0"
