import asyncio
from pathlib import Path

import pytest

from secaudit.config.loader import load_target
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import run_target
from secaudit.services import runs as runs_svc
from secaudit.services import scans as scans_svc
from secaudit.services import system as sys_svc
from secaudit.services import targets as targets_svc
from secaudit.services import triage as triage_svc
from secaudit.services.errors import BadRequest, NotFound
from secaudit.store.db import Store
from tests.unit.test_orchestrator import Fake, mk_finding

ROOT = Path(__file__).resolve().parents[3]


def scan(ws, findings, app_target=None):
    t, _ = load_target(ws.config_dir / "targets" / "shop.yaml", allow_missing_env=True)
    return asyncio.run(run_target(ws.cfg, t, "passive", {"sast"}, Output(silent=True), {}, ws.config_dir, [Fake(findings)]))


def test_scan_options_validation():
    n = scans_svc.normalize(scans_svc.ScanOptions(app="shop", stages="sast", triage=True, triage_mode="batch"))
    assert n.wanted == {"sast"} and n.triage == "batch"
    assert scans_svc.normalize(scans_svc.ScanOptions(app="shop", triage_dry_run=True)).triage == "dry-run"
    assert scans_svc.normalize(scans_svc.ScanOptions(app="shop", stages=["sast", "dast"])).wanted == {"sast", "dast"}
    for bad in (dict(profile="loud"), dict(stages="zap"), dict(stages=""), dict(triage_mode="fast"),
                dict(app=None), dict(app="a", all_targets=True), dict(app=None, all_targets=True, profile="active"),
                dict(app=None, all_targets=True, baseline="latest")):
        with pytest.raises(BadRequest):
            scans_svc.normalize(scans_svc.ScanOptions(**{"app": "shop", **bad}))


def test_prepare_plan_and_gates(ws, monkeypatch):
    monkeypatch.setenv("SHOP_USER", "u")
    monkeypatch.setenv("SHOP_PASS", "p")
    p = asyncio.run(scans_svc.prepare(ws, "shop", "passive", {"sast"}, Output(silent=True), tools={}))
    d = scans_svc.plan_dict(p)
    assert d["gate"]["ok"] and d["target"] == "shop" and {s["tool"] for s in d["steps"]} >= {"semgrep"}
    with pytest.raises(NotFound):
        asyncio.run(scans_svc.prepare(ws, "nope", "passive", {"sast"}, Output(silent=True), tools={}))
    active = asyncio.run(scans_svc.prepare(ws, "shop", "active", {"sast", "dast"}, Output(silent=True), tools={}))
    assert not active.gate.ok                                     # allow_active is false
    assert scans_svc.check_active_confirmation(p, {"sast"}, None)


def test_baseline_must_belong_to_app(ws):
    scan(ws, [mk_finding("a")])
    opts = scans_svc.ScanOptions(app="shop", baseline="latest")
    rid, _ = scans_svc.resolve_baseline(ws, opts)
    assert rid
    with pytest.raises(BadRequest):
        scans_svc.resolve_baseline(ws, scans_svc.ScanOptions(app="other", baseline=rid))
    assert scans_svc.resolve_baseline(ws, scans_svc.ScanOptions(app="other", baseline="latest"))[0] is None


def test_runs_list_detail_diff_latest(ws):
    scan(ws, [mk_finding("a"), mk_finding("b")])
    o2 = scan(ws, [mk_finding("b"), mk_finding("c")])
    store = Store(ws.workspace)
    lst = runs_svc.list_runs(store, "shop")
    assert lst["total"] == 2 and lst["items"][0]["run_id"] == o2.run_id
    det = runs_svc.run_detail(ws, store, "latest", "shop")
    assert det["counts"]["total_open"] == 2 and det["diff"]["unchanged"] == 1 and len(det["diff"]["fixed"]) == 1
    assert det["run_id"] == o2.run_id and not det["batch_pending"]
    d = runs_svc.diff_runs(store, "latest", "latest", "shop")        # `latest` works with an app
    assert (len(d.new_findings), len(d.fixed_findings)) == (0, 0)
    other = runs_svc.list_runs(store, "shop")["items"][-1]["run_id"]
    d = runs_svc.diff_runs(store, other, o2.run_id)
    assert (len(d.new_findings), len(d.fixed_findings), d.unchanged) == (1, 1, 1)
    with pytest.raises(NotFound):
        runs_svc.run_detail(ws, store, "latest", "ghost")


def test_prune_keep_and_dry_run(ws):
    for _ in range(3):
        scan(ws, [mk_finding("a")])
    store = Store(ws.workspace)
    res = runs_svc.prune(ws, store, keep=1, dry_run=True)
    assert res.removed_runs == 2 and store.count_runs("shop") == 3
    res = runs_svc.prune(ws, store, keep=1)
    assert res.removed_runs == 2 and store.count_runs("shop") == 1
    assert store.latest_run("shop")


def test_portfolio_and_index(ws):
    scan(ws, [mk_finding("a", "high")])
    store = Store(ws.workspace)
    rows = runs_svc.portfolio(store)
    assert rows[0]["app"] == "shop" and rows[0]["high"] == 1 and rows[0]["trend"] == [1]
    path = runs_svc.write_index(ws, store)
    assert "shop" in path.read_text() and (path.stat().st_mode & 0o777) == 0o600


def test_triage_mode_validation_and_dry_run_never_submits(ws, monkeypatch):
    scan(ws, [mk_finding("a", "high")])
    store = Store(ws.workspace)
    with pytest.raises(BadRequest):
        asyncio.run(triage_svc.run(ws, store, "latest", "shop", Output(silent=True), mode="fast"))

    async def boom(*a, **k):
        raise AssertionError("batch submit must not happen on --dry-run")
    monkeypatch.setattr("secaudit.services.triage.batch_mod.submit", boom)
    tr = asyncio.run(triage_svc.run(ws, store, "latest", "shop", Output(silent=True), dry_run=True, mode="batch"))
    assert tr.payload_dir and not tr.persisted
    files = triage_svc.payloads(ws, store, "latest", "shop")
    assert any(f["name"] == "system_prompt.md" for f in files)


def test_override_roundtrip(ws):
    scan(ws, [mk_finding("a", "high")])
    store = Store(ws.workspace)
    fp = mk_finding("a").fingerprint
    assert triage_svc.set_override(store, fp, "business decision", "low", None) == "shop"
    with pytest.raises(BadRequest):
        triage_svc.set_override(store, fp, "x", None, None)
    with pytest.raises(BadRequest):
        triage_svc.set_override(store, fp, "x", "huge", None)
    assert triage_svc.remove_override(store, fp) == "shop"
    with pytest.raises(NotFound):
        triage_svc.remove_override(store, fp)


def test_targets_service(ws, monkeypatch):
    assert targets_svc.list_targets(ws)[0].status == "INVALID"      # unset ${ENV} is reported, like the CLI
    assert "SHOP_USER" in (targets_svc.list_targets(ws)[0].error or "")
    monkeypatch.setenv("SHOP_USER", "u")
    monkeypatch.setenv("SHOP_PASS", "p")
    rows = targets_svc.list_targets(ws)
    assert [(r.id, r.status) for r in rows] == [("shop", "ok")] and rows[0].stages == ["repo", "web"]
    (ws.config_dir / "targets" / "broken.yaml").write_text("id: broken\n")
    assert {r.key: r.status for r in targets_svc.list_targets(ws)}["broken"] == "INVALID"
    with pytest.raises(NotFound):
        targets_svc.validate_targets(ws, "nope")


def test_show_target_masked_hides_credentials(ws, monkeypatch):
    monkeypatch.setenv("SHOP_USER", "alice")
    monkeypatch.setenv("SHOP_PASS", "s3cr3t-pass-value-123")
    d = targets_svc.show_target_masked(ws, "shop")
    assert d["web"]["auth"]["password"] == "***" and "s3cr3t" not in str(d)


def test_init_files_and_templates_match_repo(tmp_path):
    r = sys_svc.init_files(tmp_path)
    assert r.created == ["secaudit.yaml", "targets/example-symfony-app.yaml"] and not r.skipped
    assert (tmp_path / "secaudit.yaml").read_text() == (ROOT / "secaudit.example.yaml").read_text()
    assert (tmp_path / "targets/example-symfony-app.yaml").read_text() == (ROOT / "targets/example-symfony-app.yaml").read_text()
    (tmp_path / "secaudit.yaml").write_text("mine")
    r2 = sys_svc.init_files(tmp_path)
    assert r2.skipped == ["secaudit.yaml", "targets/example-symfony-app.yaml"] and (tmp_path / "secaudit.yaml").read_text() == "mine"
    assert sys_svc.init_files(tmp_path, force=True).created
